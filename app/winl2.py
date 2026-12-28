"""Windows version of l2.py, built on the IP Helper API.

Windows has no network namespaces, so units on other subnets are reached by adding a
temporary address to the PC's own adapter. AddIPAddress never writes these to the
registry: they leave DHCP settings alone, are removed on exit, and can't survive a reboot.
"""
import ctypes
import ipaddress
import logging
import random
import select
import socket
import struct
import subprocess
import threading
import time
import traceback
import webbrowser
from concurrent.futures import ThreadPoolExecutor

from l2 import DISCOVERY_GROUP, DISCOVERY_PORT, OUI, clip, mac_str

log = logging.getLogger("winl2")


class IpHelper:
    """Thin wrapper, kept separate so tests can replace it."""
    def __init__(self):
        self.dll = ctypes.WinDLL("iphlpapi")
        for f in ("GetIpAddrTable", "SendARP", "AddIPAddress", "DeleteIPAddress"):
            getattr(self.dll, f).restype = ctypes.c_uint32

    def addresses(self):
        """[(interface index, ip_interface)] for connected adapters."""
        size = ctypes.c_uint32(0)
        self.dll.GetIpAddrTable(None, ctypes.byref(size), 0)
        for _ in range(3):  # the table can grow between the two calls
            buf = ctypes.create_string_buffer(max(size.value, 4))
            err = self.dll.GetIpAddrTable(buf, ctypes.byref(size), 0)
            if not err:
                break
        else:
            raise OSError(f"GetIpAddrTable failed ({err})")
        out = []
        for n in range(struct.unpack_from("<I", buf)[0]):
            addr, idx, mask, _, _, _, kind = struct.unpack_from("<4sI4sIIHH", buf, 4 + n * 24)
            if addr == b"\0" * 4 or addr[0] == 127 or kind & 0x48:  # disconnected or being deleted
                continue
            out.append((idx, ipaddress.ip_interface(f"{socket.inet_ntoa(addr)}/{socket.inet_ntoa(mask)}")))
        return out

    @staticmethod
    def _u32(addr):
        return ctypes.c_uint32(struct.unpack("<I", socket.inet_aton(addr))[0])

    def arp(self, addr, src="0.0.0.0"):
        """MAC address, or None. Takes about 3 s when nobody answers."""
        mac, size = ctypes.create_string_buffer(8), ctypes.c_uint32(6)
        err = self.dll.SendARP(self._u32(addr), self._u32(src), mac, ctypes.byref(size))
        return mac.raw[:6] if not err and size.value == 6 else None

    def add(self, idx, addr, mask):
        ctx, inst = ctypes.c_uint32(), ctypes.c_uint32()
        err = self.dll.AddIPAddress(self._u32(addr), self._u32(mask), ctypes.c_uint32(idx),
                                    ctypes.byref(ctx), ctypes.byref(inst))
        if err:
            raise OSError(f"Windows refused a temporary address ({ctypes.FormatError(err).strip()})")
        return ctx.value

    def remove(self, ctx):
        self.dll.DeleteIPAddress(ctypes.c_uint32(ctx))

    def pin(self, idx, addr, mac):
        base = ["netsh", "interface", "ipv4"]
        quiet = {"capture_output": True, "creationflags": 0x08000000}  # no console window
        subprocess.run([*base, "delete", "neighbors", str(idx), addr], **quiet)
        if mac:
            subprocess.run([*base, "add", "neighbors", str(idx), addr, mac.replace(":", "-"), "store=active"], **quiet)


def usable(addr, wait=6):
    """Windows checks a new address for conflicts before it can be bound."""
    end = time.time() + wait
    while time.time() < end:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind((addr, 0))
                return True
        except OSError:
            time.sleep(0.2)
    return False


class L2:
    iface, kind = "this PC", "temporary addresses"
    MIN_PREFIX = 22
    SWEEP_NOTE = "On Windows a /24 takes around 10 seconds per network adapter, and /22 is the largest."

    def __init__(self, iface=None, api=None):
        self.api = api or IpHelper()
        self._lock = threading.RLock()
        self._temp = {}      # (interface, network) -> [address, delete handle, last used]
        self._seen_on = {}   # unit MAC -> interface
        self._last_mac = {}  # (interface, address) -> MAC, to spot duplicate addresses
        self._pinned = set()
        self._ip_locks = {}

    # ---- interfaces
    def _host(self):
        with self._lock:
            temp = {t[0] for t in self._temp.values()}
        return [(i, a) for i, a in self.api.addresses() if str(a.ip) not in temp]

    def host_networks(self):
        return list(dict.fromkeys(a.network for _, a in self._host()))

    def scan_networks(self):
        return list(dict.fromkeys(clip(a, self.MIN_PREFIX) for _, a in self._host()))

    def _iface_for(self, mac, host):
        idx = self._seen_on.get(mac)
        if any(i == idx for i, _ in host):
            return idx
        if not host:
            raise OSError("this PC has no connected network adapter")
        return host[0][0]

    # ---- finding units
    def listen(self, on_packet):
        """Listens on every adapter, following cables being plugged in and addresses changing."""
        socks, checked, joined = {}, 0, time.time()
        group = socket.inet_aton(DISCOVERY_GROUP)
        try:
            while True:
                now = time.time()
                rejoin = now - joined > 60  # keeps snooping switches forwarding to us
                if rejoin:
                    joined = now
                if now - checked > 10 or rejoin:
                    checked = now
                    want = {str(a.ip): i for i, a in self._host()}
                    for a in list(socks):
                        if a not in want or rejoin:
                            socks.pop(a)[0].close()
                    for a, idx in want.items():
                        if a in socks:
                            continue
                        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        try:
                            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                            s.bind((a, DISCOVERY_PORT))
                            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group + socket.inet_aton(a))
                            socks[a] = (s, idx)
                        except OSError as e:
                            s.close()
                            log.info("can't listen on %s yet: %s", a, e)
                if not socks:
                    time.sleep(2)
                    continue
                by_sock = {s: i for s, i in socks.values()}
                for s in select.select(list(by_sock), [], [], 2)[0]:
                    try:
                        p = s.recv(2048)
                    except OSError:
                        continue
                    if len(p) >= 22:
                        self._seen_on[mac_str(p[16:22])] = by_sock[s]
                    on_packet(p)
        finally:
            for s, _ in socks.values():
                s.close()

    def sniff(self, found):
        threading.Event().wait()  # needs a capture driver on Windows, so rely on the rest

    def sweep(self, nets, found, progress):
        host = self._host()
        with ThreadPoolExecutor(128) as pool:
            for net in nets:
                local = [(i, str(a.ip)) for i, a in host if net.subnet_of(a.network)]
                jobs = [(i, src, net) for i, src in local]
                if not local:
                    subs = net.subnets(new_prefix=24) if net.prefixlen < 24 else [net]
                    jobs = [(i, None, n) for n in subs for i in dict.fromkeys(i for i, _ in host)]
                for k, (idx, src, n) in enumerate(jobs):
                    progress(net, k * 100 // len(jobs))
                    try:
                        src = src or self._source_for(idx, str(n[1]), str(n.netmask))
                    except OSError as e:
                        log.info("can't sweep %s on adapter %s: %s", n, idx, e)
                        continue
                    addrs = [str(a) for a in n.hosts()]
                    for a, m in zip(addrs, pool.map(lambda a: self.api.arp(a, src), addrs)):
                        if m and m[:3] == OUI:
                            self._seen_on[mac_str(m)] = idx
                            found(mac_str(m), a, "ARP")

    # ---- reaching units
    def on_host_subnet(self, addr):
        a = ipaddress.ip_address(addr)
        return any(a in n for n in self.host_networks())

    def _source_for(self, idx, addr, mask):
        try:
            net = ipaddress.ip_network(f"{addr}/{mask}", strict=False)
        except ValueError:
            net = ipaddress.ip_network(f"{addr}/24", strict=False)
        if net.prefixlen < 24:
            net = ipaddress.ip_network(f"{addr}/24", strict=False)
        with self._lock:
            if hit := self._temp.get((idx, net)):
                hit[2] = time.time()
                return hit[0]
            pick = [str(h) for h in net.hosts() if str(h) != addr and not str(h).endswith((".1", ".254"))]
            for src in random.sample(pick, min(4, len(pick))):
                ctx = self.api.add(idx, src, str(net.netmask))
                if usable(src):
                    log.info("temporary address %s on adapter %s", src, idx)
                    self._temp[idx, net] = [src, ctx, time.time()]
                    return src
                self.api.remove(ctx)
        raise OSError(f"couldn't get a free address in {net} to talk to {addr} from")

    def address_taken(self, addr, mask=None, mac=None):
        if self.on_host_subnet(addr):
            return self.api.arp(addr) is not None
        src = self._source_for(self._iface_for(mac, self._host()), addr, mask)
        return self.api.arp(addr, src) is not None

    def reap(self, idle=180):
        with self._lock:
            for key, (src, ctx, used) in list(self._temp.items()):
                if time.time() - used > idle:
                    self.api.remove(ctx)
                    del self._temp[key]

    def close(self):
        with self._lock:
            self.reap(-1)
            for idx, addr in self._pinned:
                self.api.pin(idx, addr, None)
            self._pinned.clear()

    def ip_lock(self, addr):
        with self._lock:
            return self._ip_locks.setdefault(addr, threading.RLock())

    def socket(self, kind, addr, mask, mac):
        """Socket able to reach addr. Hold ip_lock(addr) while using it."""
        host = self._host()
        a = ipaddress.ip_address(addr)
        local = [(i, str(h.ip)) for i, h in host if a in h.network]
        idx = self._iface_for(mac, host)
        if local:
            idx, src = next((x for x in local if x[0] == idx), local[0])
        else:
            src = self._source_for(idx, addr, mask)
        if self._last_mac.get((idx, addr), mac) != mac:  # two units share this address
            self.api.pin(idx, addr, mac)
            self._pinned.add((idx, addr))
        self._last_mac[idx, addr] = mac
        s = socket.socket(socket.AF_INET, kind)
        try:
            s.bind((src, 0))
        except OSError:
            s.close()
            raise
        return s

    # ---- running as a desktop app
    def run_app(self, httpd, url):
        handler = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint32)(lambda event: self.close() or 0)
        ctypes.windll.kernel32.SetConsoleCtrlHandler(handler, 1)  # window closed, log off, shutdown
        print(f"\n  SVSI Manager is running at {url}\n  Close this window to quit.\n", flush=True)
        webbrowser.open(url)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self.close()


def start(main, url):
    """Keep the window open on errors, since it would otherwise vanish unread."""
    try:
        main()
    except OSError as e:
        if getattr(e, "winerror", None) in (10048, 10013):
            print("SVSI Manager looks to be running already, so opening it in your browser.")
            webbrowser.open(url)
            time.sleep(4)
            return
        traceback.print_exc()
        input("\nSVSI Manager couldn't start. Press Enter to close.")
    except Exception:
        traceback.print_exc()
        input("\nSVSI Manager couldn't start. Press Enter to close.")
