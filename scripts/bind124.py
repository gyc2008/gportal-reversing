#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bind124.py —— 把 resultCode=124 这条链走到底。

为什么单独做这个：
  124 的语义是「密码正确，只是设备变了，要不要重新绑定」，
  服务端在 resultData 里已经把**签好名的绑定 URL** 直接给你了
  （/Giportal/index.php/Sta/bindSta?token=..&timestamp=..&sign=..）。
  也就是说 sign 不需要你伪造、也更不该去穷举 —— 你只需要在 token 过期前把它请求掉。

本脚本干的事：
  ① GET 登录页 → 抠出 sign / iv / sta_ip 等隐藏字段
  ② AES-128-CBC / ZeroPadding 加密 → POST /gportal/Web/loginAction
  ③ 拿到 resultCode
     - 124 → 立刻请求 resultData 里的绑定 URL（保持同一 PHPSESSID / UA / Referer）
             如果回的是 HTML，自动抠表单再 POST 一次确认（这就是「点确定」那一步）
     - 40/0/1 → 已经直接放行，跳到放行检测
     - 其他   → 打印含义，不猜
  ④ 放行检测：generate_204 拿不拿得到 204

纯标准库，不需要装任何包。手机 Termux 直接跑。

用法：
  # 完整走一遍（推荐）
  python3 bind124.py --user 你的账号 --pwd 你的密码

  # 只把已经拿到的绑定 URL 重放一次（有 timestamp，过期就无效）
  python3 bind124.py --url "/Giportal/index.php/Sta/bindSta?token=..&timestamp=..&sign=.."

  # 试「确认绑定」的几种常见变体
  python3 bind124.py --user 账号 --pwd 密码 --force-confirm

  # 换 AC / 换 Portal 地址 / 指定 wlanuserip
  python3 bind124.py --user 账号 --pwd 密码 --base http://10.101.0.3 --ac sdjsxy --ip 172.25.13.7
"""

import argparse
import base64
import http.cookiejar
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from aes_core import encrypt_cbc

KEY = b"1234567887654321"
UA = ("Mozilla/5.0 (Linux; Android 14; SM111) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36")

# 已实测到的返回码语义；未收录的一律打印原始值，不瞎猜
RESULT_CODE = {
    0: "成功",
    1: "成功(另一种表述)",
    32: "账号或密码错误",
    40: "认证成功",
    114: "账号不存在",
    124: "密码正确 / 设备变化，需要绑定（← 本脚本要处理的）",
    152: "账号被锁定 / 次数超限",
    160: "套餐或余额异常",
}


def q(v):
    return urllib.parse.quote(str(v), safe="")


def hr(t=""):
    print("-" * 78 if not t else "-- %s %s" % (t, "-" * max(0, 74 - len(t))))


def say(tag, msg):
    print("%s %s" % (tag, msg))
    sys.stdout.flush()


class Portal(object):
    def __init__(self, base, ac, timeout=15, delay=0.0, verbose=False, proxy=None):
        self.base = base.rstrip("/")
        self.ac = ac
        self.timeout = timeout
        self.delay = delay
        self.verbose = verbose
        self.jar = http.cookiejar.CookieJar()
        handlers = [urllib.request.HTTPCookieProcessor(self.jar)]
        if proxy:
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        self.opener = urllib.request.build_opener(*handlers)
        self.hidden = {}
        self.client_ip = None

    # ---------------- 底层 ----------------
    def req(self, method, path, data=None, referer=None, extra=None, follow=True):
        url = path if path.startswith("http") else self.base + path
        body = data.encode() if isinstance(data, str) else data
        headers = {"User-Agent": UA, "Accept-Language": "zh-CN,zh;q=0.9"}
        if referer:
            headers["Referer"] = referer
        if method == "POST":
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            headers["X-Requested-With"] = "XMLHttpRequest"
            headers["Origin"] = self.base
        else:
            headers["Accept"] = ("text/html,application/xhtml+xml,application/xml;"
                                 "q=0.9,*/*;q=0.8")
        if extra:
            headers.update(extra)
        rq = urllib.request.Request(url, data=body if method == "POST" else None,
                                    headers=headers, method=method)
        if self.delay:
            time.sleep(self.delay)
        try:
            with self.opener.open(rq, timeout=self.timeout) as r:
                return r.status, r.read(), dict(r.headers), r.geturl()
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers or {}), url
        except Exception as e:
            if self.verbose:
                say("[!]", "请求失败 %s %s: %s" % (method, url, e))
            return 0, b"", {}, url

    # ---------------- 登录页 ----------------
    def login_url(self, ip=None, logintype=1):
        ip = ip or self.client_ip or "127.0.0.1"
        return ("/gportal/web/login?wlanuserip=%s&wlanacname=%s&pagetype=login&logintype=%d"
                % (q(ip), q(self.ac), logintype))

    def fetch_page(self, ip=None):
        st, body, hdr, _ = self.req("GET", self.login_url(ip))
        html = body.decode("utf-8", "replace")
        self.hidden = self.parse_hidden(html)
        m = None
        for k in ("sta_ip", "request_ip", "wlanuserip"):
            if self.hidden.get(k):
                m = self.hidden[k]
                break
        if m:
            self.client_ip = m
        return st, html

    @staticmethod
    def parse_hidden(html):
        import re
        fields = {}
        for tag in re.findall(r"<input\b[^>]*>", html, re.I):
            n = re.search(r'name\s*=\s*["\']([^"\']+)["\']', tag, re.I)
            v = re.search(r'value\s*=\s*["\']([^"\']*)["\']', tag, re.I)
            if n:
                fields[n.group(1)] = v.group(1) if v else ""
        if not fields:  # 兜底：JS 变量形态
            for n, v in re.findall(r'["\'](\w+)["\']\s*:\s*["\']([^"\']*)["\']', html):
                fields.setdefault(n, v)
        return fields

    # ---------------- 报文 ----------------
    @staticmethod
    def build_plaintext(f):
        order = [
            "sign", "sta_vlan", "sta_port", "sta_ip", "nas_ip", "nas_name",
            "last_url", "request_ip", "device_mode", "device_type",
            "device_os_type", "is_mobile", "iv", "sta_type",
            "login_type", "login_type", "account_type",
            "user_account", "user_password",
        ]
        return "&".join("%s=%s" % (k, q(f.get(k, ""))) for k in order)

    def encode_payload(self, f):
        iv = f["iv"]
        plain = self.build_plaintext(f).encode("utf-8")
        ct = encrypt_cbc(plain, KEY, iv.encode("utf-8")[:16])
        return {"data": base64.b64encode(ct).decode(), "iv": iv, "_plain": plain}

    def login(self, user, pwd, account_type="2"):
        st, html = self.fetch_page()
        if st != 200:
            return {"stage": "page", "http": st,
                    "note": "登录页拿不到（多半是没连上这个 SSID，或 IP 不在放行网段）"}
        if "iv" not in self.hidden:
            return {"stage": "page", "http": st,
                    "note": "页面里没有 iv 字段，可能已经处于已认证状态",
                    "hidden_keys": list(self.hidden)[:12]}
        f = dict(self.hidden)
        f.pop("user_account", None)
        f.pop("user_password", None)
        f["user_account"] = user
        f["user_password"] = pwd
        f["account_type"] = account_type
        payload = self.encode_payload(f)
        body = "data=%s&iv=%s" % (q(payload["data"]), q(payload["iv"]))
        st, raw, hdr, _ = self.req("POST", "/gportal/Web/loginAction", body,
                                   referer=self.base + self.login_url())
        text = raw.decode("utf-8", "replace")
        try:
            js = json.loads(text)
        except Exception:
            js = {"_raw": text[:1500]}
        out = {"stage": "login", "http": st, "resp": js,
               "iv": payload["iv"], "plain_len": len(payload["data"])}
        d = js.get("data") if isinstance(js, dict) else None
        if isinstance(d, dict):
            rc = d.get("resultCode")
            out["resultCode"] = rc
            out["meaning"] = RESULT_CODE.get(rc, "未知（看原始 resp）")
            out["resultData"] = d.get("resultData")
            out["info"] = d.get("info") or d.get("message")
        return out

    # ---------------- 绑定 ----------------
    def follow_bind(self, target, referer=None, dump_prefix=None):
        """请求绑定 URL；若返回 HTML，自动抠表单并 POST 一次确认。"""
        out = {"target": target, "steps": []}
        st, raw, hdr, final = self.req("GET", target, referer=referer,
                                       extra={"Accept": "text/html,*/*"})
        text = raw.decode("utf-8", "replace")
        out["steps"].append({"method": "GET", "http": st, "len": len(raw),
                             "ctype": hdr.get("Content-Type", ""),
                             "final_url": final,
                             "head": text[:300]})
        if dump_prefix:
            open("%s.get.html" % dump_prefix, "wb").write(raw)

        # 响应是 JSON：直接返回
        stripped = text.strip()
        if stripped.startswith("{"):
            try:
                out["json"] = json.loads(stripped)
            except Exception:
                out["json_raw"] = stripped[:1200]
            out["done"] = True
            return out

        # 响应是 HTML：找 form / 按钮 / JS 跳转，做「点确认」那一步
        import re
        form = re.search(r"<form\b[^>]*>(.*?)</form>", text, re.I | re.S)
        if form:
            action = re.search(r'action\s*=\s*["\']([^"\']*)["\']', form.group(0), re.I)
            method = re.search(r'method\s*=\s*["\']([^"\']*)["\']', form.group(0), re.I)
            act = action.group(1) if action else target
            if act.startswith("/"):
                act = self.base + act
            fields = {}
            for tag in re.findall(r"<input\b[^>]*>", form.group(1), re.I):
                n = re.search(r'name\s*=\s*["\']([^"\']+)["\']', tag, re.I)
                v = re.search(r'value\s*=\s*["\']([^"\']*)["\']', tag, re.I)
                if n:
                    fields[n.group(1)] = v.group(1) if v else ""
            body = urllib.parse.urlencode(fields)
            m = (method.group(1) if method else "post").lower()
            st2, raw2, hdr2, final2 = self.req(
                "POST" if m == "post" else "GET",
                act + ("?" + body if m != "post" else ""),
                data=body if m == "post" else None,
                referer=final)
            t2 = raw2.decode("utf-8", "replace")
            out["steps"].append({"method": m.upper(), "url": act, "http": st2,
                                 "len": len(raw2), "fields": fields,
                                 "head": t2[:300]})
            if dump_prefix:
                open("%s.post.html" % dump_prefix, "wb").write(raw2)
            out["done"] = True
            return out

        js = re.search(r'(?:location(?:\.href)?\s*=\s*|window\.open\()["\']([^"\']+)["\']', text)
        if js:
            tgt = js.group(1)
            st3, raw3, hdr3, final3 = self.req("GET", tgt, referer=final)
            out["steps"].append({"method": "GET(js)", "url": tgt, "http": st3,
                                 "len": len(raw3),
                                 "head": raw3.decode("utf-8", "replace")[:300]})
            out["done"] = True
            return out

        out["done"] = False
        out["note"] = "返回既不是 JSON 也不是带表单的页面 —— 把 head 那段贴回来"
        return out

    def force_confirm_variants(self, target, referer=None):
        """绑定页可能要显式确认，试几种最常见的表述。"""
        variants = [
            ("GET", target + "&confirm=1", None),
            ("GET", target + "&isConfirm=1", None),
            ("GET", target + "&flag=1", None),
            ("GET", target + "&agree=1", None),
            ("POST", target, {"confirm": "1"}),
            ("POST", target, {"isConfirm": "1"}),
        ]
        res = []
        for m, u, d in variants:
            st, raw, hdr, final = self.req(m, u, data=urllib.parse.urlencode(d) if d else None,
                                           referer=referer)
            txt = raw.decode("utf-8", "replace")
            res.append({"method": m, "url": u, "http": st, "len": len(raw),
                        "head": txt[:200]})
        return res


# ---------------- 放行检测 ----------------
def release_check(base=None, timeout=8):
    """认证前 AC 会把 204 请求劫持成 302 到 portal；放行后就能拿到 204。"""
    tests = [
        ("http://connect.rom.miui.com/generate_204", 204),
        ("http://www.gstatic.com/generate_204", 204),
        ("http://captive.apple.com/hotspot-detect.html", 200),
    ]
    out = []
    opener = urllib.request.build_opener()  # 故意不带 cookie
    for url, want in tests:
        try:
            rq = urllib.request.Request(url, headers={"User-Agent": UA})
            with opener.open(rq, timeout=timeout) as r:
                body = r.read(200)
                out.append({"url": url, "http": r.status,
                            "len": len(body), "released": r.status == want,
                            "final": r.geturl()[:120]})
        except urllib.error.HTTPError as e:
            out.append({"url": url, "http": e.code, "released": False})
        except Exception as e:
            out.append({"url": url, "http": 0, "err": str(e)[:80], "released": False})
    return out


# ---------------- main ----------------
def main():
    ap = argparse.ArgumentParser(description="gportal 124 → 设备绑定 → 放行 全流程")
    ap.add_argument("--base", default="http://10.101.0.3", help="Portal 地址")
    ap.add_argument("--ac", default="sdjsxy", help="AC 名称（wlanacname）")
    ap.add_argument("--user", help="账号（手机号/工号）")
    ap.add_argument("--pwd", help="密码")
    ap.add_argument("--account-type", default="2", help="2=学生 1=教职工")
    ap.add_argument("--ip", help="指定 wlanuserip / sta_ip")
    ap.add_argument("--url", help="直接重放一个已有的 bindSta URL")
    ap.add_argument("--force-confirm", action="store_true", help="额外试几种确认参数")
    ap.add_argument("--no-release-check", action="store_true", help="跳过放行检测")
    ap.add_argument("--delay", type=float, default=0.0)
    ap.add_argument("--dump", default="", help="把响应存成 <前缀>.get.html / .post.html")
    ap.add_argument("--proxy", default=None)
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    p = Portal(a.base, a.ac, delay=a.delay, verbose=a.verbose, proxy=a.proxy)
    result = {}

    # 模式一：直接重放绑定 URL
    if a.url:
        hr("重放绑定 URL")
        say("[*]", "注意：URL 里的 timestamp 有时效，晚了就无效，得重新登录一次拿新的")
        result["bind"] = p.follow_bind(a.url, dump_prefix=a.dump or None)
        print(json.dumps(result["bind"], ensure_ascii=False, indent=2))
        if not a.no_release_check:
            hr("放行检测")
            rc = release_check()
            print(json.dumps(rc, ensure_ascii=False, indent=2))
        return

    if not (a.user and a.pwd):
        ap.error("要么给 --user/--pwd 走完整流程，要么给 --url 重放")

    # 模式二：完整流程
    hr("① 登录")
    r = p.login(a.user, a.pwd, a.account_type)
    result["login"] = r
    print(json.dumps({k: v for k, v in r.items() if k != "resp"}, ensure_ascii=False, indent=2))
    rc = r.get("resultCode")

    if rc != 124:
        say("[*]", "resultCode=%s（%s）" % (rc, r.get("meaning")))
        if rc in (0, 1, 40):
            say("[+]", "看起来已经直接通过了，直接做放行检测")
        else:
            say("[!]", "不是 124，绑定这条链走不到。看上面的原始 resp。")
        if not a.no_release_check:
            hr("② 放行检测")
            print(json.dumps(release_check(), ensure_ascii=False, indent=2))
        return

    target = r.get("resultData") or ""
    if not target:
        say("[-]", "124 但没有 resultData —— 把原始 resp 贴回来")
        print(json.dumps(r.get("resp"), ensure_ascii=False, indent=2)[:2000])
        return

    say("[+]", "拿到绑定 URL（服务端已经签好名，直接请求，不用自己算 sign）")
    print("     " + target[:200] + ("..." if len(target) > 200 else ""))

    hr("② 请求绑定 URL（= 页面上那个「确定」）")
    b = p.follow_bind(target, referer=p.base + p.login_url(), dump_prefix=a.dump or None)
    result["bind"] = b
    print(json.dumps(b, ensure_ascii=False, indent=2))

    if a.force_confirm:
        hr("③ 确认参数变体")
        v = p.force_confirm_variants(target, referer=p.base + p.login_url())
        result["confirm_variants"] = v
        print(json.dumps(v, ensure_ascii=False, indent=2))

    if not a.no_release_check:
        hr("④ 放行检测")
        rcv = release_check()
        result["release"] = rcv
        print(json.dumps(rcv, ensure_ascii=False, indent=2))
        if any(x.get("released") for x in rcv):
            say("[+]", "已经放行了 ✅ 开浏览器试试")
        else:
            say("[!]", "还没放行。把 ② 的输出贴回来 —— 重点看它是不是又回了一个新 URL/新要求")

    print()
    hr("小结")
    print("resultCode=%s  绑定结果 steps=%d  放行=%s"
          % (rc, len(b.get("steps", [])),
             "是" if any(x.get("released") for x in result.get("release", [])) else "否/未测"))


if __name__ == "__main__":
    main()
