#!/usr/bin/env python3
"""第 2 步：grab_webroot —— runtime 日志 / session / 文件存在性"""
import subprocess, socket, re, sys, time, os

BASE = "/root/workspace/v5/portal-toolkit-v5"
OUT  = os.path.join(BASE, "webroot_run.txt")
LOG  = open(OUT, "a", encoding="utf-8")
def p(*a):
    s = " ".join(str(x) for x in a); print(s, flush=True); LOG.write(s + "\n"); LOG.flush()

P = "10.101.0.3"; GW = "172.25.0.1"

def ip_of():
    try:
        o = subprocess.run(["ip","addr","show","wlan0"], capture_output=True, text=True).stdout
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", o)
        return m.group(1) if m else None
    except Exception:
        return None

def set_route():
    for c in (["ip","route","replace","172.25.0.0/16","dev","wlan0","scope","link","table","500"],
              ["ip","route","replace","10.101.0.0/24","via",GW,"dev","wlan0","table","500"],
              ["ip","route","replace","default","via",GW,"dev","wlan0","table","500"],
              ["ip","rule","del","pref","7900"], ["ip","rule","del","pref","7901"],
              ["ip","rule","add","to","10.101.0.3/32","lookup","500","pref","7900"],
              ["ip","rule","add","to","172.25.0.0/16","lookup","500","pref","7901"]):
        subprocess.run(c, capture_output=True)

def ready():
    if not ip_of(): return False
    s = socket.socket(); s.settimeout(4)
    try:
        s.connect((P, 80)); return True
    except Exception:
        return False
    finally:
        s.close()

def run(argv, label, timeout=1800):
    p("\n" + "=" * 70)
    p(">>> " + label)
    p("=" * 70)
    t0 = time.time()
    try:
        r = subprocess.run(argv, cwd=BASE, capture_output=True, text=True, timeout=timeout)
        out = (r.stdout or "") + (r.stderr or "")
        p(out)
        p(">>> %s 完成 rc=%d %.0fs" % (label, r.returncode, time.time()-t0))
        return out
    except subprocess.TimeoutExpired:
        p(">>> %s 超时" % label); return ""

def main():
    p("\n" + "#" * 70)
    p("# grab_webroot 第2步 " + time.strftime("%H:%M:%S"))
    p("#" * 70)
    for _ in range(7200):
        if ready(): break
        time.sleep(2)
    else:
        p("等WiFi超时"); return
    set_route()
    p("就绪 IP=" + str(ip_of()))

    # ① 目录探测
    run([sys.executable, "grab_webroot.py", "--base", "http://10.101.0.3",
         "--dirs", "--delay", "2.5"], "① 目录列表探测")

    # ② 日志矩阵（默认前缀自动锁定）
    out = run([sys.executable, "grab_webroot.py", "--base", "http://10.101.0.3",
               "--days", "10", "--delay", "2.5", "-v"], "② runtime 日志矩阵")

    # ③ 若日志没命中，用显式前缀再试
    if "命中" in out and ("log" in out.lower()):
        p("\n>>> 日志似乎有命中，检查是否为真文件")
    else:
        run([sys.executable, "grab_webroot.py", "--base", "http://10.101.0.3",
             "--prefix", "/gportal", "--days", "10", "--delay", "2.5"],
            "③ 显式前缀 /gportal")

    p("\n" + "#" * 70)
    p("# DONE " + time.strftime("%H:%M:%S"))
    p("#" * 70)

if __name__ == "__main__":
    main()
