"""The unit's own web pages, needed for graphics: uploads aren't possible over the control port."""
import base64
import html
import http.client
import re
import socket
import ssl
import time
import uuid
from urllib.parse import urlencode

STOCK = "LP_Default_"      # the images units ship with start with this
SIZES = ("1280x720", "1920x1080")
FACTORY_LOGIN = ("admin", "password")
SCREENS = ("unsMode", "cpcMode", "encMode")  # unsupported mode, content protection, encryption


class WebError(Exception):
    """Message is shown to the user."""


def _attrs(tag):
    return {k.lower(): html.unescape(a or b or c) for k, a, b, c in
            re.findall(r"""([\w-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", tag)}


def _select(page, ident):
    """Options of the select with this id, as attribute dicts."""
    m = re.search(rf"""(?s)<select\b[^>]*\bid\s*=\s*["']{ident}["'].*?</select>""", page)
    out = []
    for tag, text in re.findall(r"(?s)<option\b([^>]*)>([^<]*)", m[0] if m else ""):
        tag = re.sub(r"(data-width=\d+)(data-)", r"\1 \2", tag)  # the page leaves out a space
        out.append({**_attrs(tag), "text": html.unescape(text).strip(), "selected": bool(re.search(r"\bselected\b", tag))})
    return out


def parse(page):
    page = re.sub(r"(?s)<script.*?</script>|<!--.*?-->", "", page)
    images = [{"file": o["data-internalfilename"], "title": o.get("title", ""), "width": o.get("data-width"),
               "height": o.get("data-height"), "thumb": o.get("value", "")}
              for o in _select(page, "slideselect") if o.get("data-internalfilename")]
    lists = {}
    for n in re.findall(r"""<select\b[^>]*\bid\s*=\s*["']localplayUL(\d+)["']""", page):
        name = re.search(rf"""<input\b[^>]*\bid\s*=\s*["']name_playlist{n}["'][^>]*>""", page)
        lists[int(n)] = {"name": _attrs(name[0]).get("value", "") if name else f"Default PlayList {n}",
                         "modes": _select(page, f"mode_playlist{n}"),
                         "audio": next((o.get("value") for o in _select(page, f"audio_playlist{n}") if o["selected"]), "-1"),
                         "slides": [o for o in _select(page, f"localplayUL{n}") if o.get("data-binfilename")]}
    free = re.search(r"([\d.]+)\s*MiB free", page)
    return {"images": images, "lists": lists, "screens": {s: _select(page, s) for s in SCREENS},
            "free": float(free[1]) if free else None, "busy": "Image conversion in progress" in page}


class LoginError(WebError):
    pass


def open_web(l2, unit, user="", password=""):
    """Sign in with the login given, if any, then with the one units ship with."""
    for u, p in dict.fromkeys([(user, password), FACTORY_LOGIN]):
        if u and p:
            try:
                return Web(l2, unit, u, p)
            except LoginError:
                pass
    raise LoginError("The unit didn't accept that username and password." if password else
                     "This unit doesn't use the factory login. Enter its username and password.")


class Web:
    def __init__(self, l2, unit, user, password):
        self.l2, self.unit, self.cookies, self.tls = l2, unit, {}, None
        if self.request("GET", "/login.php")[1].startswith("https:"):  # this unit only allows HTTPS
            # Units sign their own certificates, so there is nothing to check them against
            self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self.tls.check_hostname, self.tls.verify_mode = False, ssl.CERT_NONE
            self.tls.minimum_version = ssl.TLSVersion.TLSv1
            self.tls.set_ciphers("DEFAULT:@SECLEVEL=0")
            self.request("GET", "/login.php")
        status, _, _ = self.request("POST", "/login.php", {"username": user, "password": password, "Login": "Login"})
        if status != 302 or 'id="loginform"' in self.page("/localplay.php"):
            raise LoginError("The unit didn't accept that username and password.")

    def request(self, method, path, form=None, raw=None, ctype=None, timeout=30):
        addr = self.unit["ip"]
        head = {"Host": addr, "Connection": "close"}
        if form is not None:
            raw, ctype = urlencode(form).encode(), "application/x-www-form-urlencoded"
        if ctype:
            head["Content-Type"] = ctype
        if self.cookies:
            head["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        try:
            with self.l2.ip_lock(addr), self.l2.socket(socket.SOCK_STREAM, addr, self.unit.get("netmask"), self.unit["mac"]) as s:
                s.settimeout(timeout)
                s.connect((addr, 443 if self.tls else 80))
                c = http.client.HTTPConnection(addr)
                c.sock = self.tls.wrap_socket(s) if self.tls else s
                c.request(method, path, raw, head)
                r = c.getresponse()
                for v in r.headers.get_all("Set-Cookie") or []:
                    k, _, v = v.split(";")[0].partition("=")
                    self.cookies[k.strip()] = v
                return r.status, r.headers.get("Location") or "", r.read(8_000_000)
        except (OSError, http.client.HTTPException) as e:
            raise WebError(f"Couldn't open the unit's web page at {addr}: {e}")

    def page(self, path):
        status, where, body = self.request("GET", path)
        if status == 302 and "login" in where:
            return 'id="loginform"'
        if status != 200:
            raise WebError(f"This unit has no {path} page.")
        return body.decode("utf-8", "replace")

    # ---- graphics
    def state(self):
        return parse(self.page("/localplay.php"))

    def idle(self, secs=90):
        end = time.time() + secs
        while (st := self.state())["busy"]:
            if time.time() > end:
                raise WebError("The unit is still converting an image. Try again in a minute.")
            time.sleep(2)
        return st

    def listing(self, playlist=1):
        st = self.state()
        used = [s["data-binfilename"] for s in st["lists"].get(playlist, {"slides": []})["slides"]]
        for i in st["images"]:
            i.update(stock=i["file"].startswith(STOCK), default=i["file"] in used)
            path = i.pop("thumb")
            if path.startswith("/localPlay/") and i["file"].isascii():
                code, _, data = self.request("GET", re.sub(r"[^\w./-]", lambda m: f"%{ord(m[0]):02X}", path))
                if code == 200 and data[:2] == b"\xff\xd8":
                    i["thumb"] = "data:image/jpeg;base64," + base64.b64encode(data).decode()
        return {"images": st["images"], "free": st["free"], "busy": st["busy"]}

    def upload(self, filename, data, size, keep=True, fill="#000000"):
        """Upload an image, wait for the unit to convert it, and return its internal name."""
        before = {i["file"] for i in self.idle()["images"]}
        mark = uuid.uuid4().hex
        parts = b"".join(f'--{mark}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in
                         {"scaleselect": size, "fillchoose": fill, **({"keepaspect": "on"} if keep else {}),
                          "uploadnewfile": "Upload", "executesave": "executesave"}.items())
        kind = "png" if data[:4] == b"\x89PNG" else "jpeg"
        parts += (f'--{mark}\r\nContent-Disposition: form-data; name="newimageaudiofileArray[]"; filename="{filename}"\r\n'
                  f"Content-Type: image/{kind}\r\n\r\n").encode() + data + f"\r\n--{mark}--\r\n".encode()
        self.request("POST", "/localplay.php", raw=parts, ctype=f"multipart/form-data; boundary={mark}", timeout=120)
        want = f"LP_{filename}_{size}.raw"
        for _ in range(45):
            time.sleep(2)
            st = self.state()
            files = {i["file"] for i in st["images"]}
            if not st["busy"] and files - before:  # a repeated name gets a number added
                return want if want in files - before else (files - before).pop()
        raise WebError("The unit didn't finish converting the image. It may not support that file.")

    def set_list(self, n, pl, image):
        """Make a playlist show one image."""
        w, h = image["width"], image["height"]
        modes = [m for m in pl["modes"] if m.get("data-width") == w and m.get("data-height") == h]
        mode = next((m for want in ("60", "") for m in modes if want in m["text"]), None)
        if not mode:
            raise WebError(f"The unit has no {w} × {h} output mode for its playlist.")
        self.request("POST", "/localplay.php", {
            "executesave": "doLocalPlay", "playlistnum": n, "playlistname": pl["name"], "playlistmode": mode["value"],
            "modewidth": w, "modeheight": h, "playlistaudio": pl["audio"], "image0bin": image["file"],
            "image0": image["title"], "delay0": "1", "playlistorder": image["file"]})

    def replace(self, image, targets, lists=()):
        """Show image in the given playlists, and wherever one of the target files is used."""
        st = self.idle()
        for n, pl in st["lists"].items():
            files = [s["data-binfilename"] for s in pl["slides"]]
            if n in lists or set(files) & targets:
                if files != [image["file"]]:
                    self.set_list(n, pl, image)
        chosen = {s: next((o for o in opts if o["selected"]), {}) for s, opts in st["screens"].items() if opts}
        if any(o.get("data-binfilename") in targets for o in chosen.values()):
            form = {"DoAddScreens": "Set"}
            for s, o in chosen.items():
                if o.get("data-binfilename") in targets:
                    o = next(x for x in st["screens"][s] if x.get("data-binfilename") == image["file"])
                form.update({s: o.get("value", ""), s + "_bin": o.get("data-binfilename", "")})
            self.request("POST", "/localplay.php", form)

    def drop_older(self, file, filename):
        """Put a new upload in place of earlier ones with the same name, then delete those."""
        image = self.find(file)
        old = {i["file"] for i in self.state()["images"]
               if i["file"] != file and re.fullmatch(rf"LP_{re.escape(filename)}(_\d+)?_\d+x\d+\.raw", i["file"])}
        if old:
            self.replace(image, old)
            self.delete(sorted(old))

    def find(self, file):
        for i in self.idle()["images"]:
            if i["file"] == file:
                return i
        raise WebError("That image is no longer on the unit.")

    def make_default(self, file, playlist=1):
        image = self.find(file)
        st = self.state()
        old = {i["file"] for i in st["images"] if i["file"].startswith(STOCK)}
        old |= {s["data-binfilename"] for s in st["lists"][playlist]["slides"]}
        self.replace(image, old - {file}, (playlist,))
        now = [s["data-binfilename"] for s in self.state()["lists"][playlist]["slides"]]
        if now != [file]:
            raise WebError("The unit didn't keep the new default image.")

    def delete(self, files):
        st = self.idle()
        used = {s["data-binfilename"] for pl in st["lists"].values() for s in pl["slides"]}
        if used & set(files):
            raise WebError("That image is still in use. Make another image the default first.")
        self.request("POST", "/localplay.php", {"DeleteLPFile": "DeleteLPFile", **{f"file{n}": f for n, f in enumerate(files)}})
        for _ in range(5):
            if not {i["file"] for i in self.state()["images"]} & set(files):
                return
            time.sleep(1)
        raise WebError("The unit didn't delete the image.")
