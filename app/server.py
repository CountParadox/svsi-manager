"""SVSI Manager: finds AMX SVSI units on the LAN at any IP address and configures them."""
import base64
import binascii
import ipaddress
import json
import logging
import os
import platform
import re
import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import edid
import svsi
import webui

WINDOWS = sys.platform == "win32"
if WINDOWS:
    from winl2 import L2
else:
    from l2 import L2

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
log = logging.getLogger("svsi")
VERSION = "1.2.1"
PORT = int(os.environ.get("PORT", 8470))
BIND = os.environ.get("BIND", "127.0.0.1" if WINDOWS else "")
ALLOW = os.environ.get("ALLOW", "").split()  # client addresses, empty for any (the Home Assistant add-on only allows ingress)
POLL = 30          # seconds between status refreshes
OFFLINE_AFTER = 75
HERE = os.path.dirname(__file__)
HTML = open(os.path.join(HERE, "index.html"), "rb").read()
THEME = {"/eva.css": "text/css", "/eva.js": "text/javascript"}
THEME = {path: (open(os.path.join(HERE, path[1:]), "rb").read(), kind + "; charset=utf-8") for path, kind in THEME.items()}

units, lock = {}, threading.RLock()
scan = {"running": False, "msg": "", "at": 0}


class Bad(Exception):
    """Message is shown to the user."""


class NeedLogin(Bad):
    """The unit's own web login is needed."""


def about():
    """Version and build details. The builds write build.json; running from source has none."""
    try:
        with open(os.path.join(HERE, "build.json")) as f:
            build = json.load(f)
    except (OSError, ValueError):
        build = {}
    return {"version": VERSION, "built": build.get("built"), "commit": str(build.get("commit") or "")[:7],
            "system": f"{'Windows' if WINDOWS else 'Linux'}, Python {platform.python_version()}"}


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
    log.info("%s <- %s", u["mac"], cmd[:80])
    try:
        r = svsi.command(l2, u, cmd)
    except OSError as e:
        raise Bad(f"Couldn't reach the unit at {u['ip']}: {e}")
    if "unknown command" in r.lower():
        raise Bad(f"This model doesn't support “{cmd[:60]}”.")
    if r.upper().startswith("ERROR"):
        raise Bad("The unit refused that: " + r.split("\r")[0][6:200].strip())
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


def ipv4(v):
    try:
        return ipaddress.IPv4Address(str(v).strip())
    except ValueError:
        raise Bad("That isn't a valid IP address.")


def need(ok, what):
    if not ok:
        raise Bad(f"This unit doesn't have {what}.")


def fields(v, *allowed):
    if not isinstance(v, dict) or not v or set(v) - set(allowed):
        raise Bad("Some of those values aren't recognised.")
    return v


def aes67(v, u):
    st = u["status"] or {}
    need(role(st) == "encoder" and "AESTX" in st, "AES67 output")
    fields(v, "on", "ip", "port", "channels")
    cmds, addr = [], st["AESTX"].split(":")[0]
    if v.get("ip"):
        a = ipv4(v["ip"])
        if a.packed[0] != 239 or str(a) == "239.254.12.16":
            raise Bad("AES67 addresses must start with 239 and not be the units' own 239.254.12.16.")
        addr = str(a)
        cmds.append(f"aes67MCIPAddr:{addr}")
    if v.get("port"):
        cmds.append(f"aes67Port:{number(1024, 65535)(v['port'])}")
    if v.get("channels"):
        if str(v["channels"]) not in ("2", "8"):
            raise Bad("AES67 sends 2 or 8 channels.")
        cmds.append(f"aes67Channels:{v['channels']}")
    if "on" in v:
        if v["on"] is True and addr == "0.0.0.0":
            raise Bad("Give the unit an AES67 address before turning it on.")
        cmds.append(f"aes67Audio:{onoff(v['on'])}")
    return cmds


def prefix_ip(v):
    """The unit swaps the last number for its stream number, and adds 128 to the third for audio."""
    a = ipv4(v).packed
    if a[0] != 239 or a[2] > 127 or a[:3] == bytes((239, 254, 12)) or (a[1] % 128 == 0 and a[2] == 0):
        raise Bad("Use a prefix like 239.10.20. The first number must be 239 and the third 0 to 127. "
                  "239.254.12, 239.0.0 and 239.128.0 are reserved.")
    return f"239.{a[1]}.{a[2]}.1"


def multicast(v, u):
    need("USERMCMODE" in (u["status"] or {}), "a custom multicast setting")
    fields(v, "on", "ip")
    if v.get("on"):
        return [f"setSettings:userMCIP:{prefix_ip(v.get('ip'))}", "setSettings:enableUserMCIP:on"]
    return ["setSettings:enableUserMCIP:off"]


def set_edid(v, u):
    need(role(u["status"]) == "encoder", "a video input")
    v = str(v)
    if v in edid.MODES:
        return ["setSettings:setedid:" + edid.build(v).hex()]
    if v in edid.FACTORY:
        return [f"setSettings:resetedid:{v}"]
    raise Bad("Choose one of the listed EDIDs.")


def serial(v, u):
    need("BAUD" in (u["status"] or {}), "a serial port")
    fields(v, "baud", "bits", "parity", "stop")
    if str(v.get("baud")) not in ("300", "600", "1200", "2400", "4800", "9600", "19200", "38400", "57600", "115200", "230400") \
            or str(v.get("bits")) not in ("7", "8") or str(v.get("stop")) not in ("1", "2") \
            or v.get("parity") not in ("none", "odd", "even"):
        raise Bad("Those serial settings aren't valid.")
    # The unit reads "odd" and "even" as none, but accepts these numbers
    return [f"serSet:{v['baud']},{v['bits']},{ {'none': 'none', 'odd': 1, 'even': 2}[v['parity']]},{v['stop']}"]


def usb(v, u):
    st = u["status"] or {}
    need("USB" in st, "USB")
    fields(v, "usb", "kvm", "host")
    cmds = [f"setSettings:{k}Enable:{onoff(v[k])}" for k in ("usb", "kvm") if k in v]
    if v.get("host"):
        need(role(st) == "decoder", "a USB host setting")
        a = ipv4(v["host"])
        if a.is_multicast or a.is_loopback or a.is_unspecified:
            raise Bad("Enter the encoder's address.")
        cmds.append(f"KVMMasterIP:{a},0")
    return cmds


GROUPS = {"aes67": aes67, "multicast": multicast, "edid": set_edid, "serial": serial, "usb": usb}


def send_all(u, cmds):
    for c in cmds:
        send(u, c)
        time.sleep(0.5)  # the API guide asks for a gap between commands


def apply_settings(mac, body):
    u = get_unit(mac)
    cmds = []
    for k, v in body.items():
        if k in GROUPS:
            cmds += GROUPS[k](v, u)
            continue
        if k not in SETTINGS:
            raise Bad(f"Unknown setting {k}.")
        check, cmd = SETTINGS[k]
        v = check(v)
        if isinstance(cmd, dict):
            cmd = cmd.get(v) or cmd.get(role(u["status"])) or cmd.get("*")
            if not cmd:
                raise Bad(f"{k} doesn't apply to this unit.")
        cmds.append(cmd.format(v))
    send_all(u, cmds)
    poll_unit(mac)


# ---------------------------------------------------------------- routing
def prefix(st):
    return st.get("USERMCIP", "").rpartition(".")[0] if st.get("USERMCMODE") == "on" else ""


def sources():
    """Which encoder each decoder is showing and playing: {decoder: (video mac, audio mac)}."""
    with lock:
        known = {m: u["status"] for m, u in units.items() if u["status"]}
    enc = {}
    for m in sorted(known):
        if role(known[m]) == "encoder":
            enc.setdefault((prefix(known[m]), known[m].get("STREAM")), m)
    out = {}
    for m, st in known.items():
        if role(st) == "decoder":
            video, audio = st.get("STREAM"), st.get("STREAMAUDIO", "0")
            v = enc.get((prefix(st), video))
            out[m] = (v, v if audio in ("0", video) else enc.get((prefix(st), audio)))
    return out


def fresh(mac, kind):
    poll_unit(mac)
    u = get_unit(mac)
    if role(u["status"]) != kind:
        raise Bad(f"That isn't {'an encoder' if kind == 'encoder' else 'a decoder'}.")
    return u


def route(body):
    """Point a decoder at an encoder. follow: audio comes from the same place as video."""
    layer, follow = body.get("layer"), body.get("follow")
    if layer not in ("video", "audio") or not isinstance(follow, bool) or not isinstance(body.get("usb", False), bool):
        raise Bad("Choose what to route.")
    d, e = fresh(str(body.get("decoder")), "decoder"), fresh(str(body.get("encoder")), "encoder")
    connect(d, e, layer, follow, body.get("usb", False))


def connect(d, e, layer, follow, usb_too=False):
    ds, es = d["status"], e["status"]
    stream, cmds = es["STREAM"], []
    want, have = prefix(es), prefix(ds)
    if stream == "0":
        raise Bad(f"{e['name']} has no stream number.")
    separate = ds.get("STREAMAUDIO", "0") not in ("0", ds.get("STREAM"))
    if layer == "audio":
        if want != have:
            raise Bad("Audio can only come from an encoder with the same multicast prefix as the video.")
        cmds.append(f"seta:{stream}")
    else:
        if want != have:
            if not follow and separate:
                raise Bad("That encoder uses a different multicast prefix, so this decoder's separate audio would stop. "
                          "Turn on “Audio follows video” first.")
            cmds += [f"setSettings:userMCIP:{es['USERMCIP']}", "setSettings:enableUserMCIP:on"] if want \
                else ["setSettings:enableUserMCIP:off"]
        if follow:
            if ds.get("STREAMAUDIO", "0") != "0":
                cmds.append("seta:0")
        elif ds.get("STREAMAUDIO") == "0" and want == have and ds.get("STREAM", "0") != "0":
            cmds.append(f"seta:{ds['STREAM']}")  # leave the sound where it was
        cmds.append(f"set:{stream}")
        if usb_too:
            need("USB" in ds, "USB")
            cmds.append(f"KVMMasterIP:{e['ip']},0")
    send_all(d, cmds)
    poll_unit(d["mac"])


def assign(body):
    """Put encoders on one multicast prefix with a unique stream number each, or back on standard
    addresses. Decoders keep showing the same encoder."""
    macs = body.get("macs")
    if not isinstance(macs, list) or not 0 < len(macs) <= BULK_MAX or len(set(map(str, macs))) != len(macs):
        raise Bad("Select some units first.")
    chosen = [m for m in macs if role(get_unit(m)["status"]) == "encoder"]
    if not chosen:
        raise Bad("Select at least one encoder.")
    base = prefix_ip(body["prefix"]) if body.get("prefix") else None
    first = int(number(1, 255)(body.get("first")))
    with lock:
        used = {int(u["status"]["STREAM"]) for m, u in units.items()
                if m not in chosen and role(u["status"]) == "encoder" and u["status"].get("STREAM", "").isdigit()}
    free = [n for n in range(first, 256) if n not in used]
    if len(free) < len(chosen):
        raise Bad(f"Only {len(free)} stream numbers are free from {first} up, but {len(chosen)} encoders are selected.")
    a, b, c = (base or "239.255.37.1").split(".")[:3]
    out = [{"mac": m, "stream": n, "video": f"{a}.{b}.{c}.{n}", "audio": f"{a}.{b}.{int(c) + 128}.{n}"} for m, n in zip(chosen, free)]
    if body.get("apply") is not True:
        return {"plan": out}
    watching = {d: s for d, s in sources().items() if set(s) & set(chosen)}  # before anything moves
    failed = {}

    def one(x):
        try:
            apply_settings(x["mac"], {"multicast": {"on": bool(base), "ip": base}, "stream": x["stream"]})
        except Bad as e:
            failed[x["mac"]] = str(e)

    def follow(item):
        mac, (video, audio) = item
        try:
            d = fresh(mac, "decoder")
            if video:
                connect(d, get_unit(video), "video", True)
            if audio and audio != video:
                connect(get_unit(mac), get_unit(audio), "audio", False)
        except Bad as e:
            failed[mac] = str(e)
    with ThreadPoolExecutor(16) as pool:
        list(pool.map(one, out))
        list(pool.map(follow, watching.items()))
    return {"plan": out, "moved": len(watching), "failed": failed}


# ---------------------------------------------------------------- graphics
def graphics(mac, body):
    """List, add, choose or delete the images a unit shows when it has no video."""
    u, op = get_unit(mac), body.get("op")
    if op not in ("list", "upload", "default", "delete"):
        raise Bad("Unknown action.")
    data = filename = None
    if op == "upload":
        try:
            data = base64.b64decode(str(body.get("data")), validate=True)
        except (binascii.Error, ValueError):
            raise Bad("That file didn't arrive intact.")
        if not (data.startswith(b"\x89PNG\r\n") or data.startswith(b"\xff\xd8\xff")):
            raise Bad("Choose a PNG or JPEG image.")
        if body.get("size") not in webui.SIZES:
            raise Bad("Choose a size.")
        stem = re.sub(r"[^A-Za-z0-9_-]+", "_", str(body.get("name", "")).rpartition(".")[0]).strip("_")[:30] or "image"
        filename = stem + (".png" if data[:1] == b"\x89" else ".jpg")
        if filename.startswith("Default_"):
            filename = "My_" + filename
    file = body.get("file")
    if op in ("default", "delete") and not (isinstance(file, str) and re.fullmatch(r"[\w .()-]{1,120}", file)):
        raise Bad("Choose an image.")
    playlist = (u["status"] or {}).get("PLAYLIST", "1")
    playlist = int(playlist) if playlist.isdigit() and 1 <= int(playlist) <= 8 else 1
    try:
        web = webui.open_web(l2, u, str(body.get("user") or ""), str(body.get("password") or ""))
        if op == "upload":
            file = web.upload(filename, data, body["size"], body.get("keep") is not False)
            if body.get("replace") is True:
                web.drop_older(file, filename)
        if op == "default" or (op == "upload" and body.get("makeDefault") is True):
            web.make_default(file, playlist)
        if op == "delete":
            if file.startswith(webui.STOCK):
                raise Bad("Units don't allow their stock image to be deleted.")
            web.delete([file])
        return web.listing(playlist)
    except webui.LoginError as e:
        raise NeedLogin(str(e))
    except webui.WebError as e:
        raise Bad(str(e))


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
        src = sources()
        streams = [(prefix(u["status"]), u["status"].get("STREAM")) for u in out if u["role"] == "encoder"]
        for v in out:
            if v["role"] == "decoder":
                v["video"], v["audio"] = src.get(v["mac"], (None, None))
            elif v["role"] == "encoder":
                v["clash"] = streams.count((prefix(v["status"]), v["status"].get("STREAM"))) > 1
        return {"edids": {**{k: m[0] for k, m in edid.MODES.items()}, **edid.FACTORY}, "units": out, "scan": dict(scan), "iface": l2.iface, "sweepNote": l2.SWEEP_NOTE, "networks": [str(n) for n in nets_cache()]}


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
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.end_headers()
        self.wfile.write(body)

    def trusted(self):
        """On a PC the server is local only, so refuse other hostnames (DNS rebinding)."""
        if ALLOW and self.client_address[0] not in ALLOW:
            self.close_connection = True
            self.reply(403, {"error": "Open this app from Home Assistant."})
            return False
        if not WINDOWS or self.headers.get("Host") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}"):
            return True
        self.reply(403, {"error": "Open this app at 127.0.0.1."})

    def read_body(self, limit):
        chunked = self.headers.get("Transfer-Encoding", "").lower() == "chunked"  # Home Assistant ingress
        data, size = bytearray(), 0 if chunked else int(self.headers.get("Content-Length") or 0)
        try:
            while True:
                if chunked:
                    size = int(self.rfile.readline(100).split(b";")[0], 16)
                if size < 0 or len(data) + size > limit:
                    self.close_connection = True
                    raise Bad("That's too big. Images can be up to 20 MB.")
                data += self.rfile.read(size)
                if not chunked:
                    return bytes(data)
                self.rfile.readline(100)  # the line break after each chunk
                if not size:
                    return bytes(data)
        except ValueError:
            self.close_connection = True
            raise Bad("That request didn't arrive intact.")

    def do_GET(self):
        if not self.trusted():
            return
        if self.path == "/":
            self.reply(200, HTML, "text/html; charset=utf-8")
        elif self.path in THEME:
            self.reply(200, *THEME[self.path])
        elif self.path == "/api/about":
            self.reply(200, about())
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
            body = json.loads(self.read_body(28_000_000 if self.path.endswith("/graphics") else 262144) or b"{}")
            if not isinstance(body, dict):
                raise Bad("Expected a JSON object.")
            m = re.fullmatch(r"/api/units/([0-9a-f:]{17})/(settings|network|action|graphics)", self.path)
            result = {"ok": True}
            if self.path == "/api/bulk":
                result = bulk(body)
            elif self.path == "/api/bulk/plan":
                result = plan(body)
            elif self.path == "/api/bulk/multicast":
                result = assign(body)
            elif self.path == "/api/route":
                route(body)
            elif self.path == "/api/scan":
                start_scan(body)
            elif m and m[2] == "graphics":
                result = graphics(m[1], body)
            elif m:
                HANDLERS[m[2]](m[1], body)
            else:
                return self.reply(404, {"error": "Not found"})
            self.reply(200, result)
        except (Bad, json.JSONDecodeError) as e:
            self.reply(400, {"error": str(e), "login": isinstance(e, NeedLogin)})
        except Exception as e:
            log.exception("request")
            self.reply(500, {"error": f"Something went wrong: {e}"})

    def log_message(self, *a):
        pass


def main():
    global l2
    # Claim the port first, so a second copy exits before touching the network
    httpd = ThreadingHTTPServer((BIND, PORT), Handler)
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
