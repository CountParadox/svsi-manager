"""Runs the server against a simulated unit. No network access or privileges needed:
python3 tests/test_server.py"""
import ipaddress
import json
import os
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import server  # noqa: E402
import svsi  # noqa: E402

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
                  "discoveryIntervalSec": "10"}
        if self.kind == "RX":
            self.s["STREAMAUDIO"] = "0"
        if self.home.startswith("169.254."):
            self.s.update(IPMODE="AUTO IP", NM="255.255.0.0", GW="169.254.1.1")

    def handle(self, line):
        if line != "getStatus":
            self.log.append(line)
        reply = "\r".join(f"{k}:{v}" for k, v in self.s.items()) + "\r"
        p = line.split(":", 2)
        new = None
        if p[0] == "mute":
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
