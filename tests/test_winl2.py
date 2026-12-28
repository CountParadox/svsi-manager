"""Windows networking logic with the Windows API simulated. Runs anywhere."""
import ipaddress
import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import winl2  # noqa: E402

UNIT, OTHER = "00:19:0b:00:00:01", "00:19:0b:00:00:02"


class Api:
    """Adapter 5 is Wi-Fi with internet, adapter 9 is the AV network."""
    def __init__(self):
        self.temp, self.pins, self.n = {}, [], 0
        self.lan = {"172.16.0.1": b"\x01" * 6, "10.0.33.130": bytes.fromhex("00190b000001")}

    def addresses(self):
        return [(5, ipaddress.ip_interface("172.16.0.50/24")), (9, ipaddress.ip_interface("192.168.7.2/24"))] \
            + [(i, ipaddress.ip_interface(f"{a}/{m}")) for i, a, m in self.temp.values()]

    def arp(self, addr, src="0.0.0.0"): return self.lan.get(addr)

    def add(self, idx, addr, mask):
        self.n += 1
        self.temp[self.n] = (idx, addr, mask)
        return self.n

    def remove(self, ctx): del self.temp[ctx]
    def pin(self, *a): self.pins.append(a)


class FakeSock:
    def __init__(self, *a): self.bound = None
    def bind(self, a): self.bound = a[0]
    def close(self): pass


class Tests(unittest.TestCase):
    def setUp(self):
        self.api = Api()
        self.l2 = winl2.L2(api=self.api)
        self.l2._seen_on[UNIT] = 9
        self.real = socket.socket, winl2.usable
        winl2.usable = lambda a: True
        socket.socket = FakeSock

    def tearDown(self):
        socket.socket, winl2.usable = self.real

    def test_foreign_unit_uses_its_own_adapter_and_cleans_up(self):
        s = self.l2.socket(socket.SOCK_STREAM, "10.0.33.130", "255.255.255.0", UNIT)
        (idx, addr, mask), = self.api.temp.values()
        self.assertEqual((idx, mask, s.bound), (9, "255.255.255.0", addr))
        self.assertIn(ipaddress.ip_address(addr), ipaddress.ip_network("10.0.33.0/24"))
        self.assertNotIn(ipaddress.ip_network("10.0.33.0/24"), self.l2.host_networks())
        self.l2.socket(socket.SOCK_STREAM, "10.0.33.130", "255.255.255.0", UNIT)
        self.assertEqual(len(self.api.temp), 1)  # reused
        self.l2.close()
        self.assertEqual(self.api.temp, {})

    def test_local_unit_needs_no_address(self):
        self.assertEqual(self.l2.socket(socket.SOCK_STREAM, "172.16.0.134", None, UNIT).bound, "172.16.0.50")
        self.assertEqual(self.api.temp, {})

    def test_conflicting_address_is_dropped(self):
        winl2.usable = lambda a: False
        with self.assertRaises(OSError):
            self.l2.socket(socket.SOCK_STREAM, "10.0.33.130", None, UNIT)
        self.assertEqual(self.api.temp, {})

    def test_duplicate_ip_is_pinned_by_mac(self):
        for m in (UNIT, UNIT):
            self.l2.socket(socket.SOCK_STREAM, "172.16.0.134", None, m)
        self.assertEqual(self.api.pins, [])
        self.l2.socket(socket.SOCK_STREAM, "172.16.0.134", None, OTHER)
        self.assertEqual(self.api.pins, [(5, "172.16.0.134", OTHER)])

    def test_address_taken_and_sweep(self):
        self.assertTrue(self.l2.address_taken("172.16.0.1"))
        self.assertFalse(self.l2.address_taken("172.16.0.77"))
        self.assertTrue(self.l2.address_taken("10.0.33.130", "255.255.255.0", UNIT))
        hits = []
        self.l2.sweep([ipaddress.ip_network("172.16.0.0/24"), ipaddress.ip_network("10.0.33.0/24")],
                      lambda *a: hits.append(a), lambda *a: None)
        self.assertEqual(set(hits), {(UNIT, "10.0.33.130", "ARP")})

    def test_huge_networks_are_clipped(self):
        self.api.addresses = lambda: [(1, ipaddress.ip_interface("10.4.5.6/8"))]
        self.assertEqual(self.l2.scan_networks(), [ipaddress.ip_network("10.4.5.0/24")])


if __name__ == "__main__":
    unittest.main()
