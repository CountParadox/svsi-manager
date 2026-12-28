"""AMX SVSI N-Series protocol: discovery packets, status parsing and commands."""
import socket

from l2 import mac_str

MAGIC = b"SVSI-Discovery\0\0"


def _cstr(b):
    return b.split(b"\0", 1)[0].decode("utf-8", "replace").strip()


def parse_discovery(p):
    if not p.startswith(MAGIC) or len(p) < 52:
        return None
    return {"mac": mac_str(p[16:22]), "ip": socket.inet_ntoa(p[22:26]),
            "netmask": socket.inet_ntoa(p[26:30]), "serial": _cstr(p[30:50]), "name": _cstr(p[50:])}


def parse_status(text):
    out = {}
    for line in text.replace("\n", "\r").split("\r"):
        k, sep, v = line.strip().partition(":")
        if sep and k:
            out.setdefault(k, v)
            if k.startswith("SVSI_"):
                out["_type"], out["_serial"] = k, v
    return out


def exchange(l2, unit, cmd, port=50002, timeout=4.0, wait_reply=True):
    """Send one command over TCP and return the raw reply."""
    addr = unit["ip"]
    with l2.ip_lock(addr):
        with l2.socket(socket.SOCK_STREAM, addr, unit.get("netmask"), unit["mac"]) as s:
            s.settimeout(timeout)
            s.connect((addr, port))
            s.sendall(cmd.encode() + b"\r")
            buf = b""
            s.settimeout(timeout if wait_reply else 1.0)
            try:
                while d := s.recv(8192):
                    buf += d
                    s.settimeout(0.4)
            except (TimeoutError, ConnectionResetError):
                pass
            return buf.decode("utf-8", "replace")


def get_status(l2, unit):
    """UDP first, since TCP 50002 only allows one client and a controller may hold it."""
    addr = unit["ip"]
    try:
        with l2.ip_lock(addr):
            with l2.socket(socket.SOCK_DGRAM, addr, unit.get("netmask"), unit["mac"]) as s:
                s.settimeout(1.2)
                s.connect((addr, 50001))
                for _ in range(2):
                    s.send(b"getStatus\r")
                    try:
                        st = parse_status(s.recv(65535).decode("utf-8", "replace"))
                        if "MAC" in st:
                            return st
                    except TimeoutError:
                        pass
    except OSError:  # refused, unreachable, or no usable source address
        pass
    for port in (50001, 50002):
        try:
            st = parse_status(exchange(l2, unit, "getStatus", port))
            if "MAC" in st:
                return st
        except OSError:
            pass
    return None


def command(l2, unit, cmd, **kw):
    err = None
    for port in (50002, 50001):
        try:
            return exchange(l2, unit, cmd, port, **kw)
        except OSError as e:
            err = e
    raise err
