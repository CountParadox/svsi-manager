"""Runs the server against simulated units. No network access or privileges needed:
python3 tests/test_server.py"""
import base64
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import edid  # noqa: E402
import server  # noqa: E402
import svsi  # noqa: E402
import webui  # noqa: E402

MAC = "00:19:0b:00:00:01"


class Fake:
    """Replies like an N2412A on firmware 3/2/2022. held=True mimics models that wait for ipsave."""
    def __init__(self, mac=MAC, ip="10.0.33.130", kind="TX"):
        self.mac, self.home, self.kind = mac, ip, kind
        self.reset()

    def reset(self, held=False):
        self.held, self.pending, self.log = held, None, []
        self.s = {f"SVSI_{self.kind}GEN2": f"N24{'12' if self.kind == 'TX' else '22'}A-1", "NAME": f"Fake {self.mac[-2:]}", "MAC": self.mac.upper(), "IP": self.home,
                  "NM": "255.255.255.0", "GW": "10.0.33.1", "IPTRIAL": "0", "IPMODE": "STATIC",
                  "STREAM": "1", "MUTE": "0", "GARP": "0", "MEDIAPORT1": "on", "enableDiscoveryPackets": "on",
                  "discoveryIntervalSec": "10", "USERMCMODE": "off", "USERMCIP": "0.0.0.0", "USB": "0", "KVM": "0",
                  "BAUD": "9600", "SNUMB": "8", "SPAR": "none", "SP2S": "1", "PLAYLIST": "1"}
        if self.kind == "RX":
            self.s.update(STREAMAUDIO="0", KVMMasterIP="0.0.0.0")
        else:
            self.s.update(STREAM=str(int(self.mac[-2:], 16)), AES67="0", AESTX="0.0.0.0:5004")
        if self.home.startswith("169.254."):
            self.s.update(IPMODE="AUTO IP", NM="255.255.0.0", GW="169.254.1.1")

    def handle(self, line):
        if line != "getStatus":
            self.log.append(line)
        reply = "\r".join(f"{k}:{v}" for k, v in self.s.items()) + "\r"
        p = line.split(":", 2)
        new = None
        rest = line.partition(":")[2]
        if p[0] in ("set", "seta"):
            self.s["STREAM" if p[0] == "set" else "STREAMAUDIO"] = rest
        elif p[0] == "KVMMasterIP":
            self.s["KVMMasterIP"] = rest.split(",")[0]
        elif p[0] == "aes67MCIPAddr":
            self.s["AESTX"] = rest + ":" + self.s["AESTX"].split(":")[1]
        elif p[0] == "aes67Port":
            self.s["AESTX"] = self.s["AESTX"].split(":")[0] + ":" + rest
        elif p[0] == "aes67Audio":
            self.s["AES67"] = "1" if rest == "on" else "0"
        elif p[0] == "serSet":
            v = rest.split(",")
            self.s.update(BAUD=v[0], SNUMB=v[1], SPAR={"1": "odd", "2": "even"}.get(v[2], "none"), SP2S=v[3])
        elif p[0] == "mute":
            self.s["MUTE"] = "1"
        elif p[0] == "setSettings":
            if p[1] == "ipdhcp":
                new = {"IPMODE": "DHCP", "IP": f"172.16.0.{133 + int(self.mac[-2:], 16)}", "GW": "172.16.0.1"}
            elif p[1] == "ipset":
                a, n, g = p[2].split(",")
                new = {"IPMODE": "STATIC", "IP": a, "NM": n, "GW": g}
            elif p[1] == "ipsave":
                self.s.update(self.pending or {}, IPTRIAL="0")
                self.pending = None
            elif p[1] in ("usbEnable", "kvmEnable"):
                self.s[p[1][:3].upper()] = "1" if p[2] == "on" else "0"
            elif p[1] == "enableUserMCIP":
                self.s["USERMCMODE"] = p[2]
            elif p[1] == "userMCIP":
                self.s["USERMCIP"] = p[2]
            elif p[1] == "setedid" and len(p[2]) != 512:
                return b"ERROR:EDID_as_string_of_hex_values must be 256 2 bytes\r"
            elif p[1] in ("name", "setStream", "gratuitousARP"):
                self.s[{"name": "NAME", "setStream": "STREAM", "gratuitousARP": "GARP"}[p[1]]] = p[2]
        if new and self.held:
            self.pending = new
        elif new:
            self.s.update(new, IPTRIAL="1")
        return reply.encode()


fake = Fake()
fakes = [fake] + [Fake(f"00:19:0b:00:00:{n:02x}", f"169.254.7.{n}", "TX" if n < 4 else "RX") for n in range(2, 6)]


class Pipe:
    def __init__(self): self.buf = []
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def settimeout(self, t): pass
    def connect(self, a):
        self.unit = next((f for f in fakes if f.s["IP"] == a[0]), None)
        if not self.unit:
            raise TimeoutError("timed out")
    def send(self, b): self.buf += [self.unit.handle(x) for x in b.decode().split("\r") if x]
    sendall = send
    def recv(self, n): return self.buf.pop(0) if self.buf else b""


class FakeL2:
    iface, kind, SWEEP_NOTE, MIN_PREFIX = "test0", "fake", "", 16
    def host_networks(self): return [ipaddress.ip_network("172.16.0.0/24")]
    def ip_lock(self, a): return threading.RLock()
    def socket(self, *a): return Pipe()
    def address_taken(self, a, mask=None, mac=None): return a in ("172.16.0.1", "172.16.0.202") or any(f.s["IP"] == a for f in fakes)


def call(path, body):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(req))
    except urllib.error.HTTPError as e:
        return json.load(e)


def post(path, body, ctype="application/json"):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/api/units/{MAC}/{path}", json.dumps(body).encode(), {"Content-Type": ctype})
    try:
        return urllib.request.urlopen(req).status, ""
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)["error"]


class Tests(unittest.TestCase):
    def setUp(self):
        server.units.clear()
        for f in fakes:
            f.reset()
            server.seen(f.mac, f.s["IP"], "test")
            server.poll_unit(f.mac)

    def job(self, mac=MAC):
        end = time.time() + 70
        while (j := server.units[mac]["job"])["state"] == "running" and time.time() < end:
            time.sleep(0.1)
        return j

    def test_discovery_packet(self):
        p = (svsi.MAGIC + bytes.fromhex("00190b000007") + socket.inet_aton("10.0.33.130") + socket.inet_aton("255.255.255.0")
             + b"N2412A-10000000007\0\0" + b"Lobby\0" + b"\0" * 60)
        self.assertEqual(svsi.parse_discovery(p), {"mac": "00:19:0b:00:00:07", "ip": "10.0.33.130",
                         "netmask": "255.255.255.0", "serial": "N2412A-10000000007", "name": "Lobby"})
        self.assertIsNone(svsi.parse_discovery(b"junk"))

    def test_bad_input_never_reaches_unit(self):
        s = lambda ip, nm="255.255.255.0", gw="": {"mode": "STATIC", "ip": ip, "netmask": nm, "gateway": gw}
        for path, body in [("settings", {"name": "x\rmute"}), ("settings", {"name": ""}), ("settings", {"stream": "1\rmute"}),
                           ("settings", {"stream": -1}), ("settings", {"mute": "on"}), ("settings", {"nope": 1}),
                           ("settings", {"audioStream": 3}), ("action", {"action": "x"}), ("network", {"mode": "x"}),
                           ("network", s("172.16.0.1")), ("network", s("172.16.0.255")), ("network", s("1.2.3")),
                           ("network", s("172.16.0.9", gw="10.0.0.1")), ("network", s("239.1.1.1"))]:
            with self.subTest(body):
                self.assertEqual(post(path, body)[0], 400)
        self.assertEqual(post("action", {"action": "identify"}, "text/plain")[0], 400)
        self.assertEqual(fake.log, [])

    def test_settings(self):
        self.assertEqual(post("settings", {"name": "Lobby", "stream": 7, "mute": True})[0], 200)
        self.assertEqual(fake.log, ["setSettings:name:Lobby", "setSettings:setStream:7", "mute"])
        self.assertEqual(server.units[MAC]["name"], "Lobby")

    def test_dhcp_then_static(self):
        self.assertEqual(post("network", {"mode": "DHCP"})[0], 200)
        server.seen(MAC, "172.16.0.134", "announcement")
        self.assertEqual(self.job()["state"], "done")
        self.assertEqual((fake.s["IPMODE"], fake.s["IPTRIAL"]), ("DHCP", "0"))
        post("network", {"mode": "STATIC", "ip": "10.0.33.130", "netmask": "255.255.255.0", "gateway": "10.0.33.1"})
        self.assertEqual(self.job()["state"], "done")  # found without any announcement
        self.assertEqual((server.units[MAC]["ip"], fake.s["IPTRIAL"]), ("10.0.33.130", "0"))

    def test_model_that_waits_for_ipsave(self):
        fake.reset(held=True)
        post("network", {"mode": "STATIC", "ip": "172.16.0.50", "netmask": "255.255.255.0", "gateway": "172.16.0.1"})
        self.assertEqual(self.job()["state"], "done")
        self.assertEqual(server.units[MAC]["ip"], "172.16.0.50")

    def test_bulk_static_range(self):
        macs = [f.mac for f in fakes]
        ask = {"macs": macs, "start": "172.16.0.200", "netmask": "255.255.255.0", "gateway": "172.16.0.1"}
        fakes[4].s["IP"] = "172.16.0.201"  # held by a selected unit, but not the one next in line
        server.seen(macs[4], "172.16.0.201", "test")
        p = call("/api/bulk/plan", ask)
        self.assertEqual([x["ip"] for x in p["plan"]], [f"172.16.0.{n}" for n in (200, 203, 204, 205, 206)])
        self.assertEqual(p["skipped"], ["172.16.0.201", "172.16.0.202"])
        self.assertIn("Only 2 free", call("/api/bulk/plan", {**ask, "start": "172.16.0.253"})["error"])
        self.assertIn("gateway", call("/api/bulk/plan", {**ask, "gateway": "10.0.0.1"})["error"])
        self.assertTrue(all(f.log == [] for f in fakes))  # planning changes nothing
        r = call("/api/bulk", {"items": [{"mac": x["mac"], "kind": "network", "body": {
            "mode": "STATIC", "ip": x["ip"], "netmask": p["netmask"], "gateway": p["gateway"]}} for x in p["plan"]]})
        self.assertTrue(all(x["error"] is None for x in r["results"]))
        for f, x in zip(fakes, p["plan"]):
            self.assertEqual(self.job(f.mac)["state"], "done")
            self.assertEqual((f.s["IP"], f.s["IPTRIAL"]), (x["ip"], "0"))

    def test_bulk_settings_and_partial_failure(self):
        items = [{"mac": f.mac, "kind": "settings", "body": {"name": f"Room {n}", "mute": True}} for n, f in enumerate(fakes)]
        items[2]["body"]["name"] = "bad\rname"
        r = call("/api/bulk", {"items": items})["results"]
        self.assertEqual([bool(x["error"]) for x in r], [False, False, True, False, False])
        self.assertEqual([f.s["NAME"] for f in fakes], ["Room 0", "Room 1", "Fake 03", "Room 3", "Room 4"])
        self.assertEqual(fakes[2].log, [])

    def test_bulk_refuses_clashes(self):
        s = {"mode": "STATIC", "ip": "172.16.0.9", "netmask": "255.255.255.0", "gateway": ""}
        two = [{"mac": f.mac, "kind": "network", "body": s} for f in fakes[:2]]
        self.assertIn("same address", call("/api/bulk", {"items": two})["error"])
        self.assertIn("twice", call("/api/bulk", {"items": [two[0], {**two[0], "body": {"mode": "DHCP"}}]})["error"])
        for bad in ({}, {"items": []}, {"items": [1]}, {"items": [{"mac": MAC, "kind": "x", "body": {}}]}):
            self.assertIn("error", call("/api/bulk", bad))
        self.assertTrue(all(f.log == [] for f in fakes))


    # ---- routing. fakes 0-2 are encoders on streams 1-3, 3-4 are decoders on stream 1
    def route(self, d, e, **kw):
        return call("/api/route", {"decoder": fakes[d].mac, "encoder": fakes[e].mac, "layer": "video", "follow": True, **kw})

    def shown(self, d):
        for f in fakes:
            server.poll_unit(f.mac)
        return tuple(next((n for n, f in enumerate(fakes) if f.mac == m), None) for m in server.sources()[fakes[d].mac])

    def test_route_follow_and_breakaway(self):
        self.assertEqual(self.route(3, 1), {"ok": True})
        self.assertEqual((fakes[3].log, self.shown(3), self.shown(4)), (["set:2"], (1, 1), (0, 0)))
        self.route(3, 2, follow=False)  # video moves, sound stays
        self.assertEqual(self.shown(3), (2, 1))
        self.route(3, 0, follow=False, layer="audio")
        self.assertEqual(self.shown(3), (2, 0))
        self.route(3, 1, usb=True)
        self.assertEqual(self.shown(3), (1, 1))
        self.assertEqual(fakes[3].s["KVMMasterIP"], fakes[1].home)
        self.assertIn("decoder", self.route(0, 1)["error"])
        self.assertIn("encoder", self.route(3, 4)["error"])

    def test_route_across_prefixes(self):
        fakes[1].s.update(USERMCMODE="on", USERMCIP="239.10.20.1")
        self.route(3, 1)
        self.assertEqual((fakes[3].s["USERMCMODE"], self.shown(3)), ("on", (1, 1)))
        self.assertIn("same multicast prefix", self.route(3, 0, layer="audio", follow=False)["error"])
        self.route(3, 0)
        self.assertEqual((fakes[3].s["USERMCMODE"], self.shown(3)), ("off", (0, 0)))

    def test_assign_multicast_keeps_routes(self):
        self.route(3, 2)
        self.route(4, 1)
        self.route(4, 0, layer="audio", follow=False)
        ask = {"macs": [f.mac for f in (fakes[2], fakes[1], fakes[0], fakes[3])], "prefix": "239.10.20.1", "first": 1}
        for f in fakes:
            f.log.clear()
        p = call("/api/bulk/multicast", ask)
        self.assertEqual(p["plan"][0], {"mac": fakes[2].mac, "stream": 1, "video": "239.10.20.1", "audio": "239.10.148.1"})
        self.assertTrue(all(f.log == [] for f in fakes))
        r = call("/api/bulk/multicast", {**ask, "apply": True})
        self.assertEqual((r["failed"], r["moved"], [f.s["STREAM"] for f in fakes[:3]]), ({}, 2, ["3", "2", "1"]))
        self.assertEqual((self.shown(3), self.shown(4)), ((2, 2), (1, 0)))  # same pictures as before
        self.assertEqual(call("/api/bulk/multicast", {"macs": [fakes[0].mac], "prefix": "239.10.20.1", "first": 1})["plan"][0]["stream"], 3)
        call("/api/bulk/multicast", {**ask, "prefix": None, "apply": True})
        self.assertEqual((self.shown(3), fakes[3].s["USERMCMODE"]), ((2, 2), "off"))
        for bad in ("239.0.0.1", "239.254.12.1", "239.10.200.1", "10.1.1.1", "x"):
            self.assertIn("error", call("/api/bulk/multicast", {**ask, "prefix": bad}))

    def test_grouped_settings(self):
        self.assertEqual(post("settings", {"aes67": {"on": True, "ip": "239.67.0.1", "port": 5004, "channels": "2"}})[0], 200)
        self.assertEqual(fake.log, ["aes67MCIPAddr:239.67.0.1", "aes67Port:5004", "aes67Channels:2", "aes67Audio:on"])
        fake.log.clear()
        self.assertEqual(post("settings", {"serial": {"baud": "19200", "bits": "8", "parity": "even", "stop": "1"}, "usb": {"usb": True}, "edid": "3"})[0], 200)
        self.assertEqual(fake.log, ["serSet:19200,8,2,1", "setSettings:usbEnable:on", "setSettings:resetedid:3"])
        self.assertEqual(post("settings", {"edid": "1080p60"})[0], 200)
        fake.log.clear()
        for bad in ({"aes67": {"ip": "10.0.0.1"}}, {"aes67": {"ip": "239.1.1.1\rmute"}}, {"aes67": {}}, {"edid": "9"}, {"edid": ["x"]}, {"usb": {"host": "1.2.3.4"}},
                    {"serial": {"baud": "1\r", "bits": "8", "parity": "none", "stop": "1"}}, {"multicast": {"on": True, "ip": "1.1.1.1"}}):
            with self.subTest(bad):
                self.assertEqual(post("settings", bad)[0], 400)
        self.assertEqual(fake.log, [])
        r = call(f"/api/units/{fakes[3].mac}/settings", {"aes67": {"on": False}})
        self.assertIn("AES67", r["error"])

    def test_about_and_theme(self):
        get = lambda p: urllib.request.urlopen(f"http://127.0.0.1:{PORT}{p}")
        self.assertEqual(json.load(get("/api/about"))["version"], server.VERSION)
        for path, kind in (("/eva.css", "text/css"), ("/eva.js", "text/javascript")):
            self.assertEqual(get(path).headers["Content-Type"], kind + "; charset=utf-8")

    def test_edids(self):
        for m, spec in edid.MODES.items():
            d = edid.build(m)
            self.assertEqual((len(d), sum(d[:128]) % 256, sum(d[128:]) % 256), (256, 0, 0))
            t = d[54:72]
            self.assertEqual((t[2] | t[4] >> 4 << 8, t[5] | t[7] >> 4 << 8, int.from_bytes(t[:2], "little") * 10), (spec[1], spec[2], spec[4]))

    def test_ingress(self):
        def raw(text):
            with socket.create_connection(("127.0.0.1", PORT)) as c:
                c.sendall(text.encode())
                c.shutdown(socket.SHUT_WR)
                return b"".join(iter(lambda: c.recv(65536), b"")).decode()
        host = f"Host: 127.0.0.1:{PORT}\r\n"
        head = "POST /api/units/00:00:00:00:00:00/action HTTP/1.1\r\n" + host + "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
        self.assertIn("no longer in the list", raw(head + '8\r\n{"action\r\n4\r\n":1}\r\n0\r\n\r\n'))
        self.assertIn("intact", raw(head + "zz\r\n"))
        self.assertIn("too big", raw(head + "7fffffff\r\n"))
        try:
            server.ALLOW = ["172.30.32.2"]
            self.assertIn(" 403 ", raw("GET /api/units HTTP/1.0\r\n" + host + "\r\n"))
            server.ALLOW = ["127.0.0.1"]
            self.assertIn(" 200 ", raw("GET /api/units HTTP/1.0\r\n" + host + "\r\n"))
        finally:
            server.ALLOW = []

    def test_graphics(self):
        web = GraphicsPage()
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), web.handler())
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        real = server.l2
        server.l2, webui.time = WebL2(httpd.server_port), types.SimpleNamespace(time=time.time, sleep=lambda s: None)
        try:
            g = lambda **b: call(f"/api/units/{MAC}/graphics", {"user": "admin", "password": "pw", **b})
            no = g(op="list", user="", password="")  # this page doesn't use the factory login
            self.assertEqual((no["login"], "factory" in no["error"]), (True, True))
            self.assertTrue(g(op="list", password="no")["login"])
            web.password = "password"
            self.assertIn("images", g(op="list", user="", password=""))
            self.assertIn("images", g(op="list", password="another unit's"))
            web.password = "pw"
            self.assertEqual([(i["stock"], i["default"]) for i in g(op="list")["images"]], [(True, True)])
            png = base64.b64encode(b"\x89PNG\r\n\x1a\nxx").decode()
            up = dict(op="upload", name="../My logo.png", data=png, size="1280x720", makeDefault=True)
            self.assertEqual([(i["title"], i["default"]) for i in g(**up)["images"]], [("Default_Hostplay", False), ("My_logo.png", True)])
            self.assertIn("in use", g(op="delete", file="LP_My_logo.png_1280x720.raw")["error"])
            stock = "LP_Default_Hostplay_1280x720.raw"
            g(op="default", file=stock)
            self.assertEqual(set(web.lists.values()), {stock})  # every playlist goes back, not just the first
            self.assertIn("stock", g(op="delete", file=stock)["error"])  # real units ignore the command
            self.assertEqual([i["title"] for i in g(op="delete", file="LP_My_logo.png_1280x720.raw")["images"]], ["Default_Hostplay"])
            eva = dict(up, name="EVA_x.png", replace=True)
            for _ in range(3):  # sending it again takes the earlier one's place
                self.assertEqual([i["default"] for i in g(**eva)["images"]], [False, True])
            self.assertEqual(len([i for i in g(**dict(eva, name="EVA_y.png", makeDefault=False))["images"]]), 3)
            now = g(**dict(eva, makeDefault=False))["images"]  # still the default, though not asked to be
            self.assertEqual([i["title"].startswith("EVA_x") for i in now if i["default"]], [True])
            for bad in (dict(up, data="!!"), dict(up, data="aGk="), dict(up, size="1x1"), dict(op="delete", file="../x"), dict(op="x")):
                self.assertIn("error", g(**bad))
        finally:
            server.l2, webui.time = real, time
            httpd.shutdown()


class WebL2(FakeL2):
    """Sends web requests to the simulated page instead of the unit's address."""
    def __init__(self, port): self.port = port

    def socket(self, *a):
        port = self.port

        class S(socket.socket):
            def connect(self, addr): super().connect(("127.0.0.1", port))
        return S(socket.AF_INET, socket.SOCK_STREAM)


class GraphicsPage:
    """The parts of the unit's login and HostPlay pages that the app relies on."""
    def __init__(self):
        self.password = "pw"
        self.images, self.lists = ["LP_Default_Hostplay_1280x720.raw"], {1: "LP_Default_Hostplay_1280x720.raw", 2: "LP_Default_Hostplay_1280x720.raw"}

    def html(self):
        opts = "".join(f"<option title=\"{f[3:].rpartition('_')[0]}\" data-width=\"1280\"\n data-height=\"720\" data-internalfilename=\"{f}\"\nvalue=\"/localPlay/thumbnails/{f}.jpg\" >x</option>" for f in self.images)
        lists = "".join(f"<input id=\"name_playlist{n}\" type=\"text\" value=\"List {n}\"><select id=\"mode_playlist{n}\"><option data-width=\"1280\" data-height=\"720\" value=\"0,1\">720p60</option></select>"
                        f"<select multiple id=\"localplayUL{n}\"><option data-binfilename='{f}' value='x'>x</option></select>" for n, f in self.lists.items())
        return f'<script>var x = "<select id=slideselect>";</script>{lists}<select class="a" id="slideselect" multiple>{opts}</select> 91.24 MiB free'

    def handler(page):
        class H(BaseHTTPRequestHandler):
            def out(self, code, body=b"", **h):
                self.send_response(code)
                for k, v in h.items():
                    self.send_header(k.replace("_", "-"), v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/login.php":
                    return self.out(200, b'<form id="loginform">', Set_Cookie="PHPSESSID=abc; path=/")
                if "ok=1" not in self.headers.get("Cookie", ""):
                    return self.out(302, Location="/login.php")
                self.out(200, page.html().encode())

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                if b"filename=" in raw:
                    name = re.search(rb'filename="([^"]*)"', raw)[1].decode()
                    f = f"LP_{name}_1280x720.raw"
                    page.images.append(f if f not in page.images else f"LP_{name}_0_1280x720.raw")
                    return self.out(302, Location="/localplay.php")
                q = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
                if self.path == "/login.php":
                    good = q["password"] == page.password
                    return self.out(302 if good else 200, Location="/index.php", **({"Set_Cookie": "ok=1"} if good else {}))
                if "DeleteLPFile" in q:
                    page.images.remove(q["file0"])
                elif q.get("executesave") == "doLocalPlay":
                    page.lists[int(q["playlistnum"])] = q["image0bin"]
                self.out(200)

            def log_message(self, *a): pass
        return H


if __name__ == "__main__":
    server.l2 = FakeL2()
    httpd = server.ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("PORT", 0))), server.Handler)
    PORT = server.PORT = httpd.server_port
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    if "demo" in sys.argv:  # browse the UI with simulated units
        FakeL2.iface = "br0"
        for f, n in zip(fakes, ("Stage Camera", "Lectern PC", "Media Player", "Main Projector", "Foyer Display")):
            f.s["NAME"] = n
        print(f"http://127.0.0.1:{PORT}/", flush=True)
        while True:
            for f in fakes:
                server.seen(f.mac, f.s["IP"], "announcement")
                server.poll_unit(f.mac)
            time.sleep(3)
    unittest.main()
