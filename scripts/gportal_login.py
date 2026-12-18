#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GiWiFi / 华为 NetEngine gportal 校园网自动认证
--------------------------------------------
流程：
  1. GET  /gportal/web/login?wlanuserip=<IP>&wlanacname=<AC>&pagetype=login&logintype=1
     -> 拿 PHPSESSID、隐藏字段 sign / iv / sta_ip / nas_name / request_ip
  2. 表单序列化 + AES-128-CBC(ZeroPadding, key=1234567887654321) 加密
  3. POST /gportal/Web/loginAction   body: data=<b64>&iv=<iv>
  4. status==1 成功；再定时 GET 门户探活保活

用法：
  python3 gportal_login.py                 # 自动探本机 wlan0 IP 并登录
  python3 gportal_login.py --once          # 只登一次
  python3 gportal_login.py --daemon        # 保活循环（默认）

环境变量：
  GP_USER / GP_PASS / GP_PORTAL / GP_AC / GP_IFACE
"""
import argparse, base64, os, re, subprocess, sys, time, json

try:
    import requests
except ImportError:
    sys.exit("需要 requests：pip install requests")


# ---------------- 配置 ----------------
PORTAL = os.environ.get("GP_PORTAL", "10.101.0.3")
AC     = os.environ.get("GP_AC",     "sdjsxy")
IFACE  = os.environ.get("GP_IFACE",  "wlan0")
USER   = os.environ.get("GP_USER",   "")
PASS   = os.environ.get("GP_PASS",   "")

# 页面里写死的 AES key（16 字节 ASCII）
AES_KEY = b"1234567887654321"
AES_IV_LEN = 16

UA = ("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36")


# ---------------- AES（纯 Python，免装 pycryptodome）----------------
def _xtime(a):
    a <<= 1
    if a & 0x100:
        a = (a ^ 0x1B) & 0xFF
    return a


def _expand_key(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)], nr


def _build_sbox():
    p = q = 1
    sbox = [0] * 256
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        p &= 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        q &= 0xFF
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) \
            ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        x &= 0xFF
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


_SBOX = _build_sbox()


def _add_round_key(s, k):
    return [s[i] ^ k[i] for i in range(16)]


def _sub_bytes(s):
    return [_SBOX[b] for b in s]


def _shift_rows(s):
    return [s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11]]


def _mix_columns(s):
    out = []
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        t = a[0] ^ a[1] ^ a[2] ^ a[3]
        out.append(a[0] ^ t ^ _xtime(a[0] ^ a[1]))
        out.append(a[1] ^ t ^ _xtime(a[1] ^ a[2]))
        out.append(a[2] ^ t ^ _xtime(a[2] ^ a[3]))
        out.append(a[3] ^ t ^ _xtime(a[3] ^ a[0]))
    return out


def aes_encrypt_block(block, rk, nr):
    s = _add_round_key(list(block), rk[0])
    for r in range(1, nr):
        s = _sub_bytes(s)
        s = _shift_rows(s)
        s = _mix_columns(s)
        s = _add_round_key(s, rk[r])
    s = _sub_bytes(s)
    s = _shift_rows(s)
    s = _add_round_key(s, rk[nr])
    return bytes(s)


def crypto_encode(data: str, iv_hex: str) -> dict:
    """复刻页面 cryptoEncode(data, iv) —— AES-128-CBC / ZeroPadding"""
    rk, nr = _expand_key(AES_KEY)
    # JS: CryptoJS.enc.Utf8.parse(iv) —— iv 是 16 字符 ASCII，直接取字节
    iv = iv_hex.encode("utf-8")[:16].ljust(16, b"\0")

    raw = data.encode("utf-8")
    pad = (16 - len(raw) % 16) % 16
    raw += b"\0" * pad                      # ZeroPadding

    prev, enc = iv, b""
    for i in range(0, len(raw), 16):
        blk = bytes(a ^ b for a, b in zip(raw[i:i + 16], prev))
        out = aes_encrypt_block(blk, rk, nr)
        enc += out
        prev = out
    return {"data": base64.b64encode(enc).decode(), "iv": iv_hex}


# ---------------- 网络 ----------------
def iface_ip(iface=IFACE):
    try:
        out = subprocess.check_output(["ip", "addr", "show", iface],
                                      text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return None
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out)
    return m.group(1) if m else None


def ensure_route(ip, iface=IFACE, gw="172.25.0.1"):
    """只对 oif=<iface> 生效的路由表，不动默认路由"""
    cmds = [
        ["ip", "route", "replace", "default", "via", gw, "dev", iface, "table", "500"],
        ["ip", "route", "replace", "172.25.0.0/16", "dev", iface,
         "scope", "link", "table", "500"],
        ["ip", "rule", "del", "pref", "8000"],
        ["ip", "rule", "add", "oif", iface, "lookup", "500", "pref", "8000"],
    ]
    for c in cmds:
        subprocess.run(c, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)


def parse_hidden(html):
    """从登录页抓全部隐藏字段"""
    h = {}
    for m in re.finditer(
            r'<input[^>]*type=["\']hidden["\'][^>]*name=["\']([^"\']+)["\']'
            r'[^>]*value=["\']([^"\']*)["\']', html):
        h[m.group(1)] = m.group(2)
    for m in re.finditer(
            r'<input[^>]*name=["\']([^"\']+)["\'][^>]*type=["\']hidden["\']'
            r'[^>]*value=["\']([^"\']*)["\']', html):
        h.setdefault(m.group(1), m.group(2))
    return h


def login(user, pwd, verbose=True):
    ip = iface_ip()
    if not ip:
        print("[!] wlan0 没有 IP，先连校园 WiFi")
        return False
    ensure_route(ip)

    s = requests.Session()
    s.headers.update({"User-Agent": UA,
                      "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                      "Accept-Language": "zh-CN,zh;q=0.9"})

    url = (f"http://{PORTAL}/gportal/web/login"
           f"?wlanuserip={ip}&wlanacname={AC}&pagetype=login&logintype=1")
    if verbose:
        print(f"[1] GET {url}")
    r = s.get(url, timeout=12)
    if r.status_code != 200:
        print(f"[!] 登录页 HTTP {r.status_code}")
        return False

    hid = parse_hidden(r.text)
    iv = hid.get("iv", "")
    sign = hid.get("sign", "")
    if not iv or not sign:
        print(f"[!] 没抓到 iv/sign，页面可能变了（字节 {len(r.text)}）")
        print("    已有字段:", list(hid)[:20])
        return False
    if verbose:
        print(f"[2] iv={iv}  sign={sign[:24]}...")

    # 表单序列化（顺序按页面 input 出现顺序，服务端不校验顺序但保持一致）
    hidden_order = ["sign", "sta_vlan", "sta_port", "sta_ip", "nas_ip",
                    "nas_name", "last_url", "request_ip", "device_mode",
                    "device_type", "device_os_type", "is_mobile", "iv",
                    "sta_type", "login_type", "account_type"]
    form = []
    for k in hidden_order:
        if k in hid:
            form.append(f"{k}={requests.utils.quote(hid[k], safe='')}")
    form.append(f"user_account={requests.utils.quote(user, safe='')}")
    form.append(f"user_password={requests.utils.quote(pwd, safe='')}")
    payload = "&".join(form)

    enc = crypto_encode(payload, iv)
    if verbose:
        print(f"[3] 明文 {len(payload)}B -> 密文 {len(enc['data'])}B")

    r2 = s.post(f"http://{PORTAL}/gportal/Web/loginAction",
                data=enc, timeout=15,
                headers={"Referer": url,
                         "Origin": f"http://{PORTAL}",
                         "X-Requested-With": "XMLHttpRequest"})
    if verbose:
        print(f"[4] POST loginAction -> {r2.status_code}")
    try:
        j = r2.json()
    except Exception:
        print("[!] 返回不是 JSON：", r2.text[:300])
        return False
    print("[5] 响应:", json.dumps(j, ensure_ascii=False)[:400])

    if str(j.get("status")) == "1":
        return True
    # 失败码解释
    d = j.get("data") or {}
    code = d.get("resultCode") if isinstance(d, dict) else None
    tips = {"40": "需要跳转认证页", "114": "账号需设密码",
            "152": "需要改密码", "32": "密码过期/需重置",
            "124": "需二次确认"}
    if code:
        print(f"[i] resultCode={code} {tips.get(code, '')}")
    return False


def alive():
    """探活：能直连外网 = 已认证"""
    ip = iface_ip()
    if not ip:
        return False
    try:
        r = requests.get("http://connect.rom.miui.com/generate_204",
                         timeout=5, allow_redirects=False,
                         headers={"User-Agent": UA})
    except Exception:
        return False
    return r.status_code == 204


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", default=USER)
    ap.add_argument("--pass", dest="pwd", default=PASS)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--daemon", action="store_true")
    ap.add_argument("--interval", type=int, default=300)
    a = ap.parse_args()

    user, pwd = a.user, a.pwd
    if not user or not pwd:
        sys.exit("用法: GP_USER=学号 GP_PASS=密码 python3 gportal_login.py")

    if a.once:
        ok = login(user, pwd)
        sys.exit(0 if ok else 1)

    # daemon：认证 + 保活
    print(f"[*] 保活模式，间隔 {a.interval}s，Ctrl-C 退出")
    fail = 0
    while True:
        try:
            if not alive():
                print(f"[{time.strftime('%H:%M:%S')}] 掉线，重新认证")
                ok = login(user, pwd, verbose=(fail < 3))
                fail = 0 if ok else fail + 1
            else:
                fail = 0
        except KeyboardInterrupt:
            print("\n退出")
            break
        except Exception as e:
            print("[!]", e)
            fail += 1
        time.sleep(min(a.interval, 30) if fail else a.interval)


if __name__ == "__main__":
    main()
