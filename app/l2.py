"""Layer-2 access to units on any IP subnet, without touching the host's network config.

A dedicated thread moves itself into a private network namespace that holds an
ipvlan child of the LAN interface. Sockets created on that thread stay in the
namespace, so other threads can use them. Temporary addresses only ever exist
in there, and the kernel destroys it all when the process exits.
"""
import ctypes
import ipaddress
import json
import logging
import os
import queue
import random
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import Future

log = logging.getLogger("l2")
OUI = b"\x00\x19\x0b"
DISCOVERY_GROUP, DISCOVERY_PORT = "239.254.12.16", 50019
LINK = "svsi0"
ETH_ARP = 0x0806
# Only gives IGMP joins a source address. Benchmarking range, and random because
# ipvlan refuses an address that another instance on the same interface already has.
BASE_ADDR = f"198.18.{random.randrange(256)}.{random.randrange(1, 255)}"


def ip(*args):
    r = subprocess.run(["ip", *args], capture_output=True, text=True)
    if r.returncode:
        raise OSError(f"ip {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout


def default_iface():
    for r in json.loads(ip("-j", "-4", "route", "show", "default")):
        return r["dev"]
    raise OSError("no default route; set IFACE")


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def clip(iface, prefix):
    """The part of an interface's network worth sweeping by default."""
    return iface.network if iface.network.prefixlen >= prefix else ipaddress.ip_network(f"{iface.ip}/24", strict=False)


class L2:
    MIN_PREFIX = 16
    SWEEP_NOTE = "A /16 takes a little over two minutes."

    def __init__(self, iface=None):
        self.iface = iface or default_iface()
        self._q = queue.Queue()
        self._lock = threading.RLock()
        self._src = {}  # network -> [source address, last used]
        self._ip_locks = {}
        ready = Future()
        threading.Thread(target=self._ns_thread, args=(ready,), daemon=True).start()
        ready.result(20)

    # ---- namespace plumbing
    def _ns_thread(self, ready):
        try:
            tid = threading.get_native_id()
            tmp = f"svsi{os.getpid() % 100000}"
            # ipvlan first: macvlan on a bridge is known to crash Unraid, and the
            # two kinds cannot share a parent, so fall back only if ipvlan is refused.
            os.unshare(os.CLONE_NEWNET)
            made = Future()

            def create():  # runs in the host namespace
                try:
                    err = None
                    for kind in (["ipvlan", "mode", "l2"], ["macvlan", "mode", "bridge"]):
                        try:
                            ip("link", "add", tmp, "link", self.iface, "type", *kind)
                            self.kind = kind[0]
                            break
                        except OSError as e:
                            err = e
                    else:
                        raise err
                    try:
                        ip("link", "set", tmp, "netns", str(tid), "name", LINK)
                    except OSError:
                        ip("link", "del", tmp)
                        raise
                    made.set_result(True)
                except Exception as e:
                    made.set_exception(e)

            self._host_run(create)
            made.result(10)
            ip("link", "set", "lo", "up")
            ip("link", "set", LINK, "up")
            ip("addr", "add", f"{BASE_ADDR}/32", "dev", LINK)
            ready.set_result(True)
        except Exception as e:
            ready.set_exception(e)
            return
        while True:
            fn, fut = self._q.get()
            try:
                fut.set_result(fn())
            except Exception as e:
                fut.set_exception(e)

    @staticmethod
    def _host_run(fn):
        """New threads inherit the creator's namespace, so step back to the main thread's."""
        def go():
            fd = os.open(f"/proc/{os.getpid()}/ns/net", os.O_RDONLY)
            try:
                os.setns(fd, os.CLONE_NEWNET)
            finally:
                os.close(fd)
            fn()
        t = threading.Thread(target=go)
        t.start()
        t.join()

    def ns(self, fn):
        fut = Future()
        self._q.put((fn, fut))
        return fut.result(30)

    # ---- raw sockets
    def raw(self, proto=ETH_ARP):
        """Raw socket on the LAN interface itself. ipvlan only passes on frames for its own
        addresses, so replies to address-less ARP probes never reach the namespace."""
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(proto))
        s.bind((self.iface, proto))
        return s

    def sniffer(self):
        """ARP and IGMP frames sent by SVSI hardware. Filtered in the kernel so that
        multicast video flooding the LAN never reaches Python."""
        s = self.raw(0x0003)
        code = [
            (0x20, 0, 0, 6),               # 0 load source MAC bytes 0-3
            (0x54, 0, 0, 0xFFFFFF00),      # 1
            (0x15, 0, 5, 0x00190B00),      # 2 SVSI OUI, else drop
            (0x28, 0, 0, 12),              # 3 load ethertype
            (0x15, 4, 0, ETH_ARP),         # 4 ARP: accept
            (0x15, 0, 2, 0x0800),          # 5 not IPv4: drop
            (0x30, 0, 0, 23),              # 6 load IP protocol
            (0x15, 1, 0, 2),               # 7 IGMP: accept
            (0x06, 0, 0, 0),               # 8 drop
            (0x06, 0, 0, 2048),            # 9 accept
        ]
        prog = b"".join(struct.pack("HBBI", *c) for c in code)
        buf = ctypes.create_string_buffer(prog)
        s.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HL", len(code), ctypes.addressof(buf)))
        idx = socket.if_nametoindex(self.iface)
        for g in ("01005e000002", "01005e000016"):  # IGMP leave / v3 report
            s.setsockopt(263, 1, struct.pack("iHH8s", idx, 0, 6, bytes.fromhex(g)))
        return s

    def arp_probe(self, sock, addr):
        me = sock.getsockname()[4]
        sock.send(b"\xff" * 6 + me + struct.pack("!H", ETH_ARP)
                  + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
                  + me + b"\0" * 4 + b"\0" * 6 + socket.inet_aton(addr))

    def listen(self, on_packet):
        """Blocks, passing on every discovery packet."""
        def make():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("", DISCOVERY_PORT))
            return s, socket.if_nametoindex(LINK)
        s, idx = self.ns(make)
        req = struct.pack("4s4si", socket.inet_aton(DISCOVERY_GROUP), b"\0" * 4, idx)
        with s:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, req)
            s.settimeout(5)
            joined = time.time()
            while True:
                # Leave and rejoin, so snooping switches with no IGMP querier keep forwarding to us
                if time.time() - joined > 60:
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_DROP_MEMBERSHIP, req)
                    time.sleep(0.05)
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, req)
                    joined = time.time()
                try:
                    on_packet(s.recv(2048))
                except TimeoutError:
                    pass

    def sniff(self, found):
        """Blocks, reporting units from ARP and IGMP they send for any reason."""
        with self.sniffer() as s:
            while True:
                p = s.recv(2048)
                if len(p) >= 34 and p[6:9] == OUI:
                    arp = p[12:14] == b"\x08\x06"
                    found(mac_str(p[6:12]), socket.inet_ntoa(p[28:32] if arp else p[26:30]), "ARP" if arp else "IGMP")

    def sweep(self, nets, found, progress):
        """ARP every address. The replies are picked up by sniff()."""
        total, done = sum(n.num_addresses for n in nets), 0
        with self.raw() as s:
            for n in nets:
                for a in n:
                    self.arp_probe(s, str(a))
                    done += 1
                    if done % 10 == 0:
                        progress(n, done * 100 // total)
                        time.sleep(0.02)  # ~500 broadcasts/s, gentle on Wi-Fi

    def in_use(self, addr):
        s = self.raw()
        try:
            want = socket.inet_aton(addr)
            for _ in range(2):
                self.arp_probe(s, addr)
                end = time.time() + 0.35
                while (left := end - time.time()) > 0:
                    s.settimeout(left)
                    try:
                        p = s.recv(200)
                    except TimeoutError:
                        break
                    if p[28:32] == want:
                        return True
            return False
        finally:
            s.close()

    def address_taken(self, addr, mask=None, mac=None):
        # An ipvlan child gets no ARP reply from its own host, so check that separately
        own = json.loads(ip("-j", "-4", "addr", "show"))
        return any(a.get("local") == addr for d in own for a in d.get("addr_info", [])) or self.in_use(addr)

    # ---- reaching units
    def host_networks(self):
        return [i.network for i in self._host_ifaces()]

    def scan_networks(self):
        return [clip(i, 20) for i in self._host_ifaces()]

    def _host_ifaces(self):
        try:
            data = json.loads(ip("-j", "-4", "addr", "show", "dev", self.iface))
        except OSError:
            return []
        return [ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
                for d in data for a in d.get("addr_info", []) if a.get("local")]

    def on_host_subnet(self, addr):
        a = ipaddress.ip_address(addr)
        return any(a in n for n in self.host_networks())

    def _source_for(self, addr, mask):
        try:
            net = ipaddress.ip_network(f"{addr}/{mask}", strict=False)
        except ValueError:
            net = ipaddress.ip_network(f"{addr}/24", strict=False)
        if net.prefixlen < 24:
            net = ipaddress.ip_network(f"{addr}/24", strict=False)
        with self._lock:
            if net in self._src:
                self._src[net][1] = time.time()
                return self._src[net][0]
            hosts = [str(h) for h in net.hosts() if str(h) != addr]
            # .1 and .254 are usually gateways, so leave those until last
            pick = random.sample(hosts, len(hosts))
            pick.sort(key=lambda h: h.endswith((".1", ".254")))
            for src in pick[:20]:
                if not self.in_use(src):
                    self.ns(lambda: ip("addr", "add", f"{src}/32", "dev", LINK))
                    self._src[net] = [src, time.time()]
                    return src
        raise OSError(f"no free address in {net} to talk to {addr} from")

    def reap(self, idle=180):
        with self._lock:
            for net, (src, used) in list(self._src.items()):
                if time.time() - used > idle:
                    self.ns(lambda: ip("addr", "del", f"{src}/32", "dev", LINK))
                    del self._src[net]

    def ip_lock(self, addr):
        with self._lock:
            return self._ip_locks.setdefault(addr, threading.RLock())

    def socket(self, kind, addr, mask, mac):
        """Unconnected socket able to reach addr. Hold ip_lock(addr) while using it:
        the ARP entry is pinned to mac, so units sharing a duplicate IP stay distinct."""
        if self.on_host_subnet(addr):
            return socket.socket(socket.AF_INET, kind)
        src = self._source_for(addr, mask)

        def make():
            ip("route", "replace", f"{addr}/32", "dev", LINK, "scope", "link", "src", src)
            ip("neigh", "replace", addr, "lladdr", mac, "dev", LINK, "nud", "permanent")
            s = socket.socket(socket.AF_INET, kind)
            s.bind((src, 0))
            return s
        return self.ns(make)
