#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""公共层：带会话的 HTTP 客户端、节流、彩色输出。纯标准库，Termux 可用。"""
import sys
import time
import gzip
import zlib
import socket
import ssl
import random
import string
import hashlib
import json
from urllib.parse import urljoin, urlencode, quote, urlparse

UA = ("Mozilla/5.0 (Linux; Android 13; SM-G991B) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/119.0.0.0 Mobile Safari/537.36")

C = {"r": "\033[0m", "g": "\033[32m", "y": "\033[33m", "b": "\033[36m",
     "m": "\033[35m", "e": "\033[31m", "d": "\033[90m"}


def cw(s):
    cols = sum(int(x) for x in (1, 2) if x in s.encode("utf-8", "ignore").decode())


def col(tag):
    return C.get(tag, "")


def say(msg, tag=None):
    if tag:
        print("%s%s%s %s" % (col(tag), marks.get(tag, ""), C["r"], msg))
    else:
        print(msg)
    sys.stdout.flush()


marks = {"g": "[+]", "y": "[!]", "e": "[-]", "b": "[*]", "d": "[.]", "m": "[?]"}


def hr(t=""):
    print(C["d"] + ("-" * 78 if not t else "-- " + t + " " + "-" * max(0, 74 - len(t))) + C["r"])


def rand_name(n=8):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


class Resp(object):
    __slots__ = ("status", "headers", "body", "elapsed", "url", "err")

    def __init__(self, status=0, headers=None, body=b"", elapsed=0.0, url="", err=""):
        self.status = status
        self.headers = headers or {}
        self.body = body
        self.elapsed = elapsed
        self.url = url
        self.err = err

    @property
    def text(self):
        enc = "utf-8"
        ct = self.headers.get("content-type", "")
        if "charset=" in ct:
            enc = ct.split("charset=")[-1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(enc, "replace")
        except Exception:
            return self.body.decode("utf-8", "replace")

    def head(self, n=200):
        return self.text[:n].replace("\n", " ").replace("\r", " ")

    def h(self, key):
        key = key.lower()
        for k, v in self.headers.items():
            if k.lower() == key:
                return v
        return ""

    def __repr__(self):
        return "<Resp %s %db %.2fs>" % (self.status, len(self.body), self.elapsed)


class Client(object):
    """极简 HTTP 客户端：cookie 保持、可选节流、原始 socket 兜底（应对怪 header）。"""

    def __init__(self, base="", timeout=10, min_interval=0.0, proxy=None, verify=False):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.min_interval = min_interval
        self.cookies = {}
        self._last = 0.0
        self.proxy = proxy
        self.verify = verify
        self.history = []

    # ---------- cookie ----------
    def cookie_header(self):
        return "; ".join("%s=%s" % (k, v) for k, v in self.cookies.items())

    def eat_cookies(self, headers):
        for key in ("Set-Cookie", "set-cookie"):
            if key not in headers:
                continue
            val = headers[key]
            items = val if isinstance(val, list) else [val]
            for item in items:
                first = item.split(";")[0]
                if "=" in first:
                    k, v = first.split("=", 1)
                    self.cookies[k.strip()] = v.strip()

    def _throttle(self):
        if self.min_interval <= 0:
            return
        wait = self.min_interval - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.time()

    def url(self, path):
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if not path.startswith("/"):
            path = "/" + path
        return self.base + path

    def req(self, method, path, data=None, json_body=None, headers=None,
            urlencode_form=True, raw_body=None, timeout=None, allow_redirects=True):
        url = self.url(path)
        hdrs = {
            "User-Agent": UA,
            "Accept": "*/*",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            "Connection": "close",
        }
        if self.cookies:
            hdrs["Cookie"] = self.cookie_header()
        if headers:
            hdrs.update(headers)

        body = None
        if raw_body is not None:
            body = raw_body if isinstance(raw_body, bytes) else raw_body.encode()
        elif json_body is not None:
            body = json.dumps(json_body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        elif data is not None:
            if isinstance(data, dict):
                if urlencode_form:
                    body = urlencode(data).encode()
                    hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
                else:
                    body = urlencode(data).encode()
                    hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
            elif isinstance(data, str):
                body = data.encode()
            else:
                body = data
        if body is not None:
            hdrs["Content-Length"] = str(len(body))

        self._throttle()
        t0 = time.time()
        try:
            status, rh, rb = self._send(url, method.upper(), hdrs, body,
                                        timeout or self.timeout)
        except Exception as e:
            el = time.time() - t0
            return Resp(0, {}, b"", el, url, err="%s: %s" % (type(e).__name__, e))
        el = time.time() - t0
        self.eat_cookies(rh)
        r = Resp(status, rh, rb, el, url)
        self.history.append(r)
        return r

    def get(self, path, **kw):
        return self.req("GET", path, **kw)

    def post(self, path, data=None, **kw):
        return self.req("POST", path, data=data, **kw)

    # ---------- 底层 ----------
    def _send(self, url, method, hdrs, body, timeout):
        u = urlparse(url)
        host = u.hostname
        port = u.port or (443 if u.scheme == "https" else 80)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        if u.scheme == "https":
            ctx = ssl.create_default_context()
            if not self.verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            sock = socket.create_connection((host, port), timeout=timeout)
            sock = ctx.wrap_socket(sock, server_hostname=host)
        else:
            sock = socket.create_connection((host, port), timeout=timeout)
        try:
            sock.settimeout(timeout)
            hdrs = dict(hdrs)
            hdrs.setdefault("Host", u.netloc)
            lines = ["%s %s HTTP/1.1" % (method, path)]
            for k, v in hdrs.items():
                lines.append("%s: %s" % (k, v))
            lines.append("")
            lines.append("")
            raw = "\r\n".join(lines).encode("latin-1", "replace")
            if body:
                raw += body
            sock.sendall(raw)
            buf = b""
            while True:
                try:
                    chunk = sock.recv(65535)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
                if len(buf) > 8 * 1024 * 1024:
                    break
            return self._parse(buf)
        finally:
            try:
                sock.close()
            except Exception:
                pass

    @staticmethod
    def _parse(buf):
        if b"\r\n\r\n" not in buf:
            return 0, {}, buf
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1", "replace").split("\r\n")
        status_line = lines[0]
        try:
            status = int(status_line.split()[1])
        except Exception:
            status = 0
        headers = {}
        for ln in lines[1:]:
            if ":" not in ln:
                continue
            k, v = ln.split(":", 1)
            k, v = k.strip(), v.strip()
            if k in headers:
                old = headers[k]
                headers[k] = (old if isinstance(old, list) else [old]) + [v]
            else:
                headers[k] = v

        body = rest
        te = ""
        ce = ""
        for k, v in headers.items():
            if k.lower() == "transfer-encoding":
                te = str(v).lower()
            if k.lower() == "content-encoding":
                ce = str(v).lower()
        if "chunked" in te:
            body = Client._dechunk(body)
        if "gzip" in ce:
            try:
                body = gzip.decompress(body)
            except Exception:
                pass
        elif "deflate" in ce:
            try:
                body = zlib.decompress(body)
            except Exception:
                pass
        return status, headers, body

    @staticmethod
    def _dechunk(body):
        out = b""
        while True:
            idx = body.find(b"\r\n")
            if idx < 0:
                break
            try:
                size = int(body[:idx].split(b";")[0], 16)
            except Exception:
                break
            if size == 0:
                break
            out += body[idx + 2: idx + 2 + size]
            body = body[idx + 2 + size + 2:]
        return out


def png_hash(b):
    return hashlib.md5(b).hexdigest()[:16]


TYPE_SIGS = [
    ("image/png", b"\x89PNG"), ("image/jpeg", b"\xff\xd8\xff"),
    ("image/gif", b"GIF8"), ("application/zip", b"PK\x03\x04"),
    ("text/html", b"<"), ("{json", b"{"),
]


def sniff(body):
    for name, sig in TYPE_SIGS:
        if body.startswith(sig):
            return name
    return "unknown"


def multipart(fields, files):
    """fields: dict; files: [(name, filename, content_bytes, ctype)]"""
    boundary = "----WebKitFormBoundary" + rand_name(16)
    out = b""
    for k, v in (fields or {}).items():
        out += ("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n"
                % (boundary, k, v)).encode()
    for name, fname, content, ctype in (files or []):
        out += ("--%s\r\nContent-Disposition: form-data; name=\"%s\"; filename=\"%s\"\r\n"
                "Content-Type: %s\r\n\r\n" % (boundary, name, fname, ctype)).encode()
        out += content + b"\r\n"
    out += ("--%s--\r\n" % boundary).encode()
    return out, "multipart/form-data; boundary=" + boundary


def looks_like_cn(resp_text):
    return resp_text.strip().startswith("{") or "error" in resp_text.lower()
