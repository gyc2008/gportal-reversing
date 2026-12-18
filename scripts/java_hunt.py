#!/usr/bin/env python3
"""第 5 步：8888 Java 应用默认端点枚举（Spring Boot / Tomcat / Druid / Swagger）"""
import socket, subprocess, re, sys, time, os

BASE = "/root/workspace/v5/portal-toolkit-v5"
OUT  = os.path.join(BASE, "java_hunt.txt")
ART  = os.path.join(BASE, "artifacts")
os.makedirs(ART, exist_ok=True)
LOG  = open(OUT, "a", encoding="utf-8")
def p(*a):
    s = " ".join(str(x) for x in a); print(s, flush=True); LOG.write(s + "\n"); LOG.flush()

P = "10.101.0.3"; GW = "172.25.0.1"; PORT = 8888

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

def get(path, port=PORT, t=8):
    s = socket.socket(); s.settimeout(t)
    try:
        s.connect((P, port))
        s.sendall(("GET " + path + " HTTP/1.0\r\nHost: " + P + ":" + str(port) +
                   "\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n").encode())
        d = b""
        while len(d) < 400000:
            c = s.recv(16384)
            if not c: break
            d += c
        raw = d.decode("latin1", "replace")
        head, _, body = raw.partition("\r\n\r\n")
        code = 0
        m = re.search(r"HTTP/[\d.]+\s+(\d+)", head)
        if m: code = int(m.group(1))
        return code, head, body
    except Exception as e:
        return 0, "", "ERR " + str(e)
    finally:
        s.close()

# ---------- Java 应用常见端点 ----------
PATHS = [
    # Spring Boot Actuator
    "/actuator", "/actuator/", "/actuator/env", "/actuator/health",
    "/actuator/info", "/actuator/beans", "/actuator/configprops",
    "/actuator/mappings", "/actuator/metrics", "/actuator/heapdump",
    "/actuator/threaddump", "/actuator/loggers", "/actuator/httptrace",
    "/actuator/auditevents", "/actuator/scheduledtasks", "/actuator/caches",
    "/actuator/gateway/routes", "/actuator/refresh", "/actuator/shutdown",
    # Spring Boot 1.x
    "/env", "/health", "/info", "/beans", "/configprops", "/mappings",
    "/metrics", "/dump", "/trace", "/heapdump", "/jolokia", "/jolokia/list",
    # Druid 连接池
    "/druid", "/druid/", "/druid/index.html", "/druid/login.html",
    "/druid/sql.html", "/druid/datasource.html", "/druid/websession.html",
    "/druid/api.html", "/druid/subqueryList.html",
    # Swagger / OpenAPI
    "/swagger-ui.html", "/swagger-ui/", "/swagger-resources",
    "/v2/api-docs", "/v3/api-docs", "/api-docs", "/openapi.json",
    "/doc.html", "/swagger/index.html",
    # Tomcat
    "/manager/html", "/manager/status", "/host-manager/html",
    "/docs/", "/examples/", "/WEB-INF/web.xml",
    # 通用 Java 应用路径
    "/api/", "/api/login", "/api/v1", "/api/v1/", "/api/health",
    "/api/user", "/api/users", "/api/config", "/api/info",
    "/files/", "/files/list", "/files/upload",
    "/error", "/login", "/logout",
    # 配置/备份
    "/application.yml", "/application.properties", "/bootstrap.yml",
    "/config/application.yml", "/META-INF/MANIFEST.MF",
    "/WEB-INF/classes/application.yml", "/WEB-INF/classes/application.properties",
    # 静态资源
    "/favicon.ico", "/robots.txt", "/crossdomain.xml",
]

# ---------- 特征词 ----------
SIGS = ["spring", "actuator", "druid", "swagger", "openapi",
        "datasource", "jdbc", "mysql", "password", "username",
        "tomcat", "java", "exception", "stacktrace", "jolokia",
        "heapdump", "H2", "redis", "mongo"]

def main():
    p("\n" + "=" * 70)
    p("Java 端点枚举 " + time.strftime("%H:%M:%S"))
    p("=" * 70)
    for _ in range(7200):
        if ready(): break
        time.sleep(2)
    else:
        p("等WiFi超时"); return
    set_route()
    p("就绪 IP=" + str(ip_of()) + "  目标 " + P + ":" + str(PORT))
    p("目标数 " + str(len(PATHS)))

    hits = []
    for i, path in enumerate(PATHS, 1):
        if not ready():
            p("网断，已测 %d/%d" % (i-1, len(PATHS))); break
        code, head, body = get(path)
        if code == 0:
            if "ERR" in (body or ""):
                p("  ERR %s" % path)
            continue
        ln = len(body)
        # 判定：非 401/404 且有实际内容
        interesting = code in (200, 206, 207, 500) and ln > 100
        noheader = "WWW-Authenticate" not in head
        if interesting:
            low = body.lower()
            sig = [s for s in SIGS if s in low]
            mark = " ★ " + ",".join(sig[:4]) if sig else ""
            p("  %d %6dB %s%s" % (code, ln, path, mark))
            if code == 200 or (code == 500 and sig):
                fn = os.path.join(ART, "java_" + path.replace("/", "_")[:60])
                open(fn, "w", encoding="utf-8").write(body)
                hits.append((path, code, ln, sig, fn))
                p("      -> %s" % fn)
                if sig: p("      %r" % body[:250])
        elif code == 401:
            p("  401 %6dB %s  (需认证)" % (ln, path))
        time.sleep(1.2)

    p("\n" + "=" * 70)
    p("命中 " + str(len(hits)) + " 个")
    for path, code, ln, sig, fn in hits:
        p("  %s  %dB  %s  %s" % (path, ln, ",".join(sig[:5]) if sig else "-", fn))
    p("DONE " + time.strftime("%H:%M:%S"))

if __name__ == "__main__":
    main()
