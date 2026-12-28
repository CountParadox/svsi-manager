"""SVSI Manager: finds AMX SVSI units on the LAN at any IP address and configures them."""
import ipaddress
import json
import logging
import os
import re
import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import svsi

WINDOWS = sys.platform == "win32"
if WINDOWS:
    from winl2 import L2
else:
    from l2 import L2

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
log = logging.getLogger("svsi")
PORT = int(os.environ.get("PORT", 8470))
POLL = 30          # seconds between status refreshes
OFFLINE_AFTER = 75
HTML = open(os.path.join(os.path.dirname(__file__), "index.html"), "rb").read()

units, lock = {}, threading.RLock()
scan = {"running": False, "msg": "", "at": 0}


class Bad(Exception):
    """Message is shown to the user."""


# ---------------------------------------------------------------- discovery
def seen(mac, addr, via, **extra):
    if not addr or addr == "0.0.0.0":
        return
    with lock:
        new = mac not in units
        u = units.setdefault(mac, {"mac": mac, "ip": None, "status": None, "job": None, "poll_at": 0, "polling": False})
        if u["ip"] != addr:
            log.info("%s %s at %s (%s)", "found" if new else "moved", mac, addr, via)
            u.update(ip=addr, poll_at=0)
            u.pop("netmask", None)
        u.update({k: v for k, v in extra.items() if v}, last_seen=time.time(), via=via)


def forever(fn):
    def run():
        while True:
            try:
                fn()
            except Exception:
                log.exception("%s failed, retrying", fn.__name__)
                time.sleep(5)
    threading.Thread(target=run, name=fn.__name__, daemon=True).start()


def listen():
    def packet(p):
        if d := svsi.parse_discovery(p):
            seen(d.pop("mac"), d.pop("ip"), "announcement", **d)
    l2.listen(packet)


def sniff():
    l2.sniff(seen)


def poll_unit(mac):
    try:
        with lock:
            snap = dict(units[mac])
        st = svsi.get_status(l2, snap)
        with lock:
            u = units.get(mac)
            # A duplicate IP could be answered by a different unit
            if u and st and st["MAC"].lower() == mac and st.get("IP") == u["ip"]:
                u.update(status=st, last_seen=time.time(), netmask=st.get("NM"),
                         serial=st["_serial"], name=st.get("NAME"))
    except Exception as e:
        log.info("status from %s: %s", mac, e)
    finally:
        with lock:
            if mac in units:
                units[mac].update(poll_at=time.time() + POLL, polling=False)


def poller():
    while True:
        with lock:
            due = [m for m, u in units.items() if u["poll_at"] < time.time() and not u["polling"]]
            for m in due[:16]:
                units[m]["polling"] = True
        for m in due[:16]:
            threading.Thread(target=poll_unit, args=(m,), daemon=True).start()
        l2.reap()
        time.sleep(1)


def do_scan(nets):
    try:
        l2.sweep(nets, seen, lambda n, pct: scan.update(msg=f"Sweeping {n} ({pct}%)"))
        scan["msg"] = "Listening for announcements"
        time.sleep(12)  # units announce every 10 s by default
        scan["msg"] = ""
    except Exception as e:
        log.exception("scan")
        scan["msg"] = f"Scan failed: {e}"
    finally:
        scan.update(running=False, at=time.time())


def start_scan(body):
    nets = l2.scan_networks()
    for part in re.split(r"[\s,]+", str(body.get("ranges", "")).strip()):
        if part:
            try:
                nets.append(ipaddress.IPv4Network(part, strict=False))
            except ValueError:
                raise Bad(f"“{part}” is not a valid range. Use a form like 10.0.33.0/24.")
    nets = [n for n in dict.fromkeys(nets)]
    if any(n.prefixlen < l2.MIN_PREFIX for n in nets):
        raise Bad(f"Ranges larger than /{l2.MIN_PREFIX} are too big to sweep.")
    with lock:
        if scan["running"]:
            raise Bad("A scan is already running.")
        scan.update(running=True, msg="Starting")
        for u in units.values():
            u["poll_at"] = 0
    threading.Thread(target=do_scan, args=(nets,), daemon=True).start()


# ---------------------------------------------------------------- configuration
def get_unit(mac):
    with lock:
        if mac not in units:
            raise Bad("That unit is no longer in the list.")
        return dict(units[mac])


def role(st):
    t = (st or {}).get("_type", "")
    return "decoder" if "_RX" in t else "encoder" if "_TX" in t else "unit"


def send(u, cmd):
    log.info("%s <- %s", u["mac"], cmd)
    try:
        r = svsi.command(l2, u, cmd)
    except OSError as e:
        raise Bad(f"Couldn't reach the unit at {u['ip']}: {e}")
    if "unknown command" in r.lower():
        raise Bad(f"This model doesn't support “{cmd}”.")
    return r


def onoff(v):
    if not isinstance(v, bool):
        raise Bad("Expected on or off.")
    return "on" if v else "off"


def number(lo, hi):
    def check(v):
        try:
            n = int(v)
        except (TypeError, ValueError):
            n = None
        if n is None or not lo <= n <= hi:
            raise Bad(f"Enter a whole number from {lo} to {hi}.")
        return str(n)
    return check


def name(v):
    v = str(v).strip()
    # Commands end at a carriage return, so control characters must never get through
    if not v or len(v) > 64 or not v.isprintable() or not v.isascii():
        raise Bad("Names must be 1 to 64 plain characters.")
    return v


SETTINGS = {
    "name": (name, "setSettings:name:{}"),
    "stream": (number(0, 32767), {"decoder": "set:{}", "*": "setSettings:setStream:{}"}),
    "audioStream": (number(0, 32767), {"decoder": "seta:{}"}),
    "mute": (onoff, {"on": "mute", "off": "unmute"}),
    "mediaPort1": (onoff, "setSettings:mediaPort1:{}"),
    "discovery": (onoff, "setSettings:enableDiscoveryPackets:{}"),
    "discoveryInterval": (number(1, 255), "setSettings:discoveryIntervalSec:{}"),
    "garp": (onoff, "setSettings:gratuitousARP:{}"),
}


def apply_settings(mac, body):
    u = get_unit(mac)
    cmds = []
    for k, v in body.items():
        if k not in SETTINGS:
            raise Bad(f"Unknown setting {k}.")
        check, cmd = SETTINGS[k]
        v = check(v)
        if isinstance(cmd, dict):
            cmd = cmd.get(v) or cmd.get(role(u["status"])) or cmd.get("*")
            if not cmd:
                raise Bad(f"{k} doesn't apply to this unit.")
        cmds.append(cmd.format(v))
    for c in cmds:
        send(u, c)
        time.sleep(0.5)  # the API guide asks for a gap between commands
    poll_unit(mac)


def action(mac, body):
    u = get_unit(mac)
    cmd = {"identify": "idOn", "reboot": "setSettings:reboot:reboot"}.get(body.get("action"))
    if not cmd:
        raise Bad("Unknown action.")
    send(u, cmd)


def set_network(mac, body):
    u = get_unit(mac)
    mode, target = body.get("mode"), None
    if u["job"] and u["job"]["state"] == "running":
        raise Bad("An address change is already in progress.")
    if mode == "DHCP":
        cmd = "setSettings:ipdhcp"
    elif mode == "AUTO IP":
        cmd = "setSettings:ipautoip"
    elif mode == "STATIC":
        try:
            i = ipaddress.IPv4Interface(f"{body.get('ip')}/{body.get('netmask')}")
            gw = ipaddress.IPv4Address(body.get("gateway") or "0.0.0.0")
        except ValueError:
            raise Bad("Check the address, netmask and gateway. One isn't valid.")
        n = i.network
        if not 8 <= n.prefixlen <= 30 or i.ip in (n.network_address, n.broadcast_address) \
                or i.ip.is_multicast or i.ip.is_loopback or i.ip.is_reserved or i.ip.is_unspecified:
            raise Bad(f"{i.ip} can't be used as a unit address with netmask {n.netmask}.")
        if int(gw) and (gw not in n or gw == i.ip):
            raise Bad("The gateway must be a different address in the same subnet.")
        target = str(i.ip)
        if target != u["ip"] and l2.address_taken(target, str(n.netmask), mac):
            raise Bad(f"{target} is already in use by another device.")
        cmd = f"setSettings:ipset:{target},{n.netmask},{gw}"
    else:
        raise Bad("Choose DHCP, static or AutoIP.")
    with lock:
        units[mac]["job"] = {"state": "running", "msg": "Sending the new address settings"}
    threading.Thread(target=network_job, args=(mac, u, cmd, mode, target), daemon=True).start()


def network_job(mac, before, cmd, mode, target):
    """Apply (the unit holds it as a trial), find the unit at its new address, then save."""
    def say(msg, state="running"):
        with lock:
            units[mac]["job"] = {"state": state, "msg": msg}

    def settled(secs, want_saved=False):
        end = time.time() + secs
        while time.time() < end:
            time.sleep(2)
            poll = get_unit(mac)
            st = svsi.get_status(l2, poll) if poll["ip"] else None
            if not st and target:  # don't wait for the next announcement
                poll.update(ip=target)
                st = svsi.get_status(l2, poll)
            if st and st["MAC"].lower() == mac and st.get("IPMODE") == mode \
                    and (not target or st.get("IP") == target) and st.get("IP") != "0.0.0.0" \
                    and (not want_saved or st.get("IPTRIAL") == "0"):
                seen(mac, st["IP"], "status", netmask=st.get("NM"))
                return get_unit(mac)
        return None
    try:
        send(before, cmd)
        say("Waiting for the unit at its new address")
        u = settled(45)
        if not u:
            # Newer families (N2600, N3300) hold the change until ipsave
            cur = get_unit(mac)
            if cur["ip"] == before["ip"] and svsi.get_status(l2, cur):
                say("Saving")
                send(cur, "setSettings:ipsave")
                u = settled(120, want_saved=True)
        else:
            say(f"Found at {u['ip']}, saving")
            send(u, "setSettings:ipsave")
            u = settled(60, want_saved=True)
        if not u:
            return say("The unit didn't confirm the new address. If it wasn't saved, a power "
                       "cycle restores the previous one.", "failed")
        poll_unit(mac)
        say(f"Saved. The unit is now at {u['ip']}.", "done")
    except Exception as e:
        log.exception("network change")
        say(str(e), "failed")


# ---------------------------------------------------------------- bulk
HANDLERS = {"settings": apply_settings, "network": set_network, "action": action}
BULK_MAX = 256


def bulk(body):
    """Run many single-unit requests side by side. One failing doesn't stop the others."""
    items = body.get("items")
    if not isinstance(items, list) or not 0 < len(items) <= BULK_MAX or not all(
            isinstance(i, dict) and i.get("kind") in HANDLERS and isinstance(i.get("body"), dict) for i in items):
        raise Bad(f"Expected 1 to {BULK_MAX} changes.")
    if len({i.get("mac") for i in items}) != len(items):
        raise Bad("The same unit is listed twice.")
    targets = [str(i["body"].get("ip")).strip() for i in items
               if i["kind"] == "network" and i["body"].get("mode") == "STATIC"]
    if len(set(targets)) != len(targets):
        raise Bad("Two units would get the same address.")

    def one(i):
        try:
            HANDLERS[i["kind"]](i["mac"], i["body"])
            return {"mac": i["mac"], "error": None}
        except Bad as e:
            return {"mac": i["mac"], "error": str(e)}
        except Exception as e:
            log.exception("bulk change")
            return {"mac": i["mac"], "error": f"Something went wrong: {e}"}
    with ThreadPoolExecutor(16) as pool:
        return {"results": list(pool.map(one, items))}


def plan(body):
    """Give each unit the next free address from start, skipping any already in use."""
    macs = body.get("macs")
    if not isinstance(macs, list) or not 0 < len(macs) <= BULK_MAX or len(set(map(str, macs))) != len(macs):
        raise Bad("Select some units first.")
    try:
        first = ipaddress.IPv4Interface(f"{body.get('start')}/{body.get('netmask')}")
        gw = ipaddress.IPv4Address(body.get("gateway") or "0.0.0.0")
    except ValueError:
        raise Bad("Check the first address, netmask and gateway. One isn't valid.")
    net = first.network
    if not 8 <= net.prefixlen <= 30:
        raise Bad("Use a netmask between 255.0.0.0 and 255.255.255.252.")
    if int(gw) and gw not in net:
        raise Bad("The gateway must be in the same subnet.")
    current = {get_unit(m)["ip"]: m for m in macs}
    todo, out, skipped = list(macs), [], []
    addr = max(first.ip, net.network_address + 1)
    with ThreadPoolExecutor(32) as pool:
        while todo and addr < net.broadcast_address and len(skipped) < 1024:
            batch = [addr + n for n in range(min(32, int(net.broadcast_address) - int(addr)))]
            # Selected units answer for their own address, so that alone isn't a conflict
            taken = list(pool.map(lambda a: a == gw or l2.address_taken(str(a), str(net.netmask), macs[0]), batch))
            for a, used in zip(batch, taken):
                if not todo:
                    break
                if used and current.get(str(a)) != todo[0]:
                    skipped.append(str(a))
                else:
                    out.append({"mac": todo.pop(0), "ip": str(a)})
            addr = batch[-1] + 1
    if todo:
        raise Bad(f"Only {len(out)} free addresses from {first.ip} up, but {len(macs)} units are selected.")
    return {"plan": out, "skipped": skipped, "netmask": str(net.netmask), "gateway": str(gw)}


# ---------------------------------------------------------------- web
def view():
    now = time.time()
    with lock:
        out = []
        for u in units.values():
            v = {k: u.get(k) for k in ("mac", "ip", "netmask", "serial", "name", "status", "job", "via")}
            v.update(role=role(u["status"]), online=now - u["last_seen"] < OFFLINE_AFTER,
                     ago=int(now - u["last_seen"]), local=l2_local(u["ip"]),
                     duplicate=sum(x["ip"] == u["ip"] for x in units.values()) > 1)
            out.append(v)
        return {"units": out, "scan": dict(scan), "iface": l2.iface, "sweepNote": l2.SWEEP_NOTE, "networks": [str(n) for n in nets_cache()]}


_nets = [0, []]


def nets_cache():
    if time.time() - _nets[0] > 30:
        _nets[:] = [time.time(), l2.host_networks()]
    return _nets[1]


def l2_local(addr):
    return any(ipaddress.ip_address(addr) in n for n in nets_cache())


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body, ctype="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def trusted(self):
        """On a PC the server is local only, so refuse other hostnames (DNS rebinding)."""
        if not WINDOWS or self.headers.get("Host") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}"):
            return True
        self.reply(403, {"error": "Open this app at 127.0.0.1."})

    def do_GET(self):
        if not self.trusted():
            return
        if self.path == "/":
            self.reply(200, HTML, "text/html; charset=utf-8")
        elif self.path == "/api/units":
            self.reply(200, view())
        else:
            self.reply(404, {"error": "Not found"})

    def do_POST(self):
        if not self.trusted():
            return
        try:
            # A JSON content type forces a CORS preflight, so other sites can't post here
            if self.headers.get_content_type() != "application/json":
                raise Bad("Expected JSON.")
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 65536)) or b"{}")
            if not isinstance(body, dict):
                raise Bad("Expected a JSON object.")
            m = re.fullmatch(r"/api/units/([0-9a-f:]{17})/(settings|network|action)", self.path)
            result = {"ok": True}
            if self.path == "/api/bulk":
                result = bulk(body)
            elif self.path == "/api/bulk/plan":
                result = plan(body)
            elif self.path == "/api/scan":
                start_scan(body)
            elif m:
                HANDLERS[m[2]](m[1], body)
            else:
                return self.reply(404, {"error": "Not found"})
            self.reply(200, result)
        except (Bad, json.JSONDecodeError) as e:
            self.reply(400, {"error": str(e)})
        except Exception as e:
            log.exception("request")
            self.reply(500, {"error": f"Something went wrong: {e}"})

    def log_message(self, *a):
        pass


def main():
    global l2
    # Claim the port first, so a second copy exits before touching the network
    httpd = ThreadingHTTPServer(("127.0.0.1" if WINDOWS else "", PORT), Handler)
    l2 = L2(os.environ.get("IFACE") or None)
    log.info("scanning on %s via %s, web UI on port %d", l2.iface, l2.kind, PORT)
    for f in (listen, sniff, poller):
        forever(f)
    start_scan({})
    if WINDOWS:
        l2.run_app(httpd, f"http://127.0.0.1:{PORT}/")
    else:
        signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
        httpd.serve_forever()


if __name__ == "__main__":
    if WINDOWS:
        import winl2
        winl2.start(main, f"http://127.0.0.1:{PORT}/")
    else:
        main()
