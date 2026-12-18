#!/usr/bin/env python3
"""RADIUS 自动推进：按 Reply-Message 逐个补齐字段，直到 Access-Accept"""
import socket, subprocess, re, sys, time, os, struct, hashlib, json

BASE="/root/workspace/v4"; OUT=os.path.join(BASE,"radius4.txt")
STATE=os.path.join(BASE,"radius4.state.json")
LOG=open(OUT,"a",encoding="utf-8")
def p(*a):
    s=" ".join(str(x) for x in a); print(s,flush=True); LOG.write(s+"\n"); LOG.flush()

P="10.101.0.3"; GW="172.25.0.1"
USER="USER_ACCOUNT"; PWD="USER_PASSWORD"

def ip_of():
    try:
        o=subprocess.run(["ip","addr","show","wlan0"],capture_output=True,text=True).stdout
        m=re.search(r"inet (\d+\.\d+\.\d+\.\d+)",o); return m.group(1) if m else None
    except Exception: return None
def set_route():
    for c in (["ip","route","replace","172.25.0.0/16","dev","wlan0","scope","link","table","500"],
              ["ip","route","replace","10.101.0.0/24","via",GW,"dev","wlan0","table","500"],
              ["ip","route","replace","default","via",GW,"dev","wlan0","table","500"],
              ["ip","rule","del","pref","7900"],["ip","rule","del","pref","7901"],
              ["ip","rule","add","to","10.101.0.3/32","lookup","500","pref","7900"],
              ["ip","rule","add","to","172.25.0.0/16","lookup","500","pref","7901"]):
        subprocess.run(c,capture_output=True)
def ready():
    if not ip_of(): return False
    s=socket.socket(); s.settimeout(4)
    try: s.connect((P,80)); return True
    except Exception: return False
    finally: s.close()

def attr(t,val):
    if len(val)>253: val=val[:253]
    return struct.pack(">BB",t,len(val)+2)+val
def vsa(vid,sub,val):
    inner=struct.pack(">I",vid)+struct.pack(">BB",sub,len(val)+2)+val
    return struct.pack(">BB",26,len(inner)+2)+inner
def enc_pwd(pwd,secret,ra):
    b=pwd.encode()
    if len(b)%16: b+=b"\x00"*(16-len(b)%16)
    out=b"";prev=ra
    for i in range(0,len(b),16):
        h=hashlib.md5(secret+prev).digest()
        blk=bytes(x^y for x,y in zip(b[i:i+16],h))
        out+=blk;prev=blk
    return out
def build(username,password,extra,nas_ip="10.101.0.3",secret=b"",ident=1):
    ra=os.urandom(16)
    a=attr(1,username.encode())+attr(2,enc_pwd(password,secret,ra))+attr(4,socket.inet_aton(nas_ip))
    for e in extra: a+=e
    return struct.pack(">BBH",1,ident,20+len(a))+ra+a, ra

def send(pkt,timeout=4):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(timeout)
    try:
        s.sendto(pkt,(P,1812)); d,_=s.recvfrom(4096); return d
    except socket.timeout: return None
    except Exception as e: return f"ERR {e}".encode()
    finally: s.close()

def parse(d):
    if not d or len(d)<20 or d[:3]==b"ERR": return None
    code=d[0]; raw=d[20:]; attrs=[]; i=0
    while i+2<=len(raw):
        t=raw[i]; ln=raw[i+1]
        if ln<2 or i+ln>len(raw): break
        attrs.append((t,raw[i+2:i+ln])); i+=ln
    return {"code":code,"attrs":attrs}
def msg_of(r):
    if not r: return None
    for t,v in r["attrs"]:
        if t==18: return v.decode("utf-8","replace")
    return None
def missing_field(msg):
    """从 'GI99: error: xxx is empty' 提取字段名"""
    if not msg: return None
    m=re.search(r"error:\s*(\w+)\s*is\s*empty", msg)
    return m.group(1) if m else None

CODE={2:"Access-Accept",3:"Access-Reject",11:"Access-Challenge"}

def main():
    p(f"\n{'='*64}\nradius4 自动推进 {time.strftime('%H:%M:%S')}")
    for _ in range(7200):
        if ready(): break
        time.sleep(2)
    else: p("等WiFi超时"); return
    set_route()
    IP=ip_of(); p(f"就绪 IP={IP}")

    # ===== 已确认的 base: Attr-44 = sessionId =====
    base=[attr(44,b"1")]

    # 字段 -> 候选载体生成器（每个返回 (label, blob)）
    def carriers_for(field, value, ip):
        c=[]
        if field in ("staIp","ip","userIp","framedip"):
            c.append(("Attr-8 Framed-IP", attr(8, socket.inet_aton(ip))))
            c.append(("Attr-4 NAS-IP(val)", attr(4, socket.inet_aton(ip))))
            c.append(("VSA2011/1",  vsa(2011,1,socket.inet_aton(ip))))
            c.append(("VSA14823/1", vsa(14823,1,socket.inet_aton(ip))))
            c.append(("VSA9999/1",  vsa(9999,1,socket.inet_aton(ip))))
            c.append(("Attr-8(str)", attr(8, ip.encode())))
        elif field in ("mac","staMac","macAddr"):
            mac="860b47ed0333"
            raw=bytes.fromhex(mac)
            c.append(("Attr-31 Calling-Station-Id(hex)", attr(31, raw)))
            c.append(("Attr-31 dash", attr(31, b"86-0b-47-ed-03-33")))
            c.append(("Attr-31 colon", attr(31, b"86:0b:47:ed:03:33")))
            c.append(("VSA2011/1(raw)", vsa(2011,1,raw)))
            c.append(("VSA14823/1(raw)", vsa(14823,1,raw)))
            c.append(("VSA9999/1(raw)", vsa(9999,1,raw)))
        elif field in ("nasName","nas","acName","acname"):
            c.append(("Attr-32 NAS-Identifier", attr(32,b"sdjsxy")))
            c.append(("Attr-30 Called-Station", attr(30,b"00-34-cb-46-c8-92:sdjsxy-student")))
            c.append(("VSA2011/1", vsa(2011,1,b"sdjsxy")))
            c.append(("VSA14823/1", vsa(14823,1,b"sdjsxy")))
        elif field in ("vlan","staVlan"):
            c.append(("Attr-81 Tunnel-Private-Group-Id", attr(81,b"1")))
            c.append(("VSA2011/1", vsa(2011,1,b"1")))
        elif field in ("port","staPort"):
            c.append(("Attr-5 NAS-Port", attr(5,struct.pack(">I",1024))))
            c.append(("VSA2011/1", vsa(2011,1,struct.pack(">I",1024))))
        elif field in ("nasIp","nasip"):
            c.append(("Attr-4 NAS-IP", attr(4,socket.inet_aton("10.101.0.3"))))
            c.append(("VSA2011/1", vsa(2011,1,socket.inet_aton("10.101.0.3"))))
        else:
            # 通用：试几个字符串
            c.append(("Attr-32", attr(32,b"sdjsxy")))
            c.append(("VSA2011/1", vsa(2011,1,b"sdjsxy")))
            c.append(("VSA14823/1", vsa(14823,1,b"sdjsxy")))
        return c

    # ===== 自动推进循环 =====
    cur = list(base)
    seen = set()
    for rnd in range(14):
        if not ready(): p("网断，停"); return
        ident = 50+rnd
        pkt,_ = build(USER, PWD, cur, ident=ident)
        d = send(pkt); r = parse(d)
        if not r:
            p(f"\n[轮{rnd}] 无回包"); return
        msg = msg_of(r)
        code = CODE.get(r["code"], f"code={r['code']}")
        p(f"\n[轮{rnd}] {code}  msg={msg!r}  (已带 {len(cur)} 个属性)")

        if r["code"]==2:
            p("\n🔴🔴🔴 ACCESS-ACCEPT ！")
            p(f"    成功包 hex: {d.hex()}")
            p(f"    属性组合: {[a[0] for a in cur]}")
            json.dump({"accept":True,"hex":d.hex(),
                       "attrs":[[int(a[0])] for a in cur]},
                      open(STATE,"w"), indent=1)
            return
        if r["code"]==11:
            p("\n⚠️ Access-Challenge —— 需要二次交互")
            for t,v in r["attrs"]:
                if t!=18: p(f"    attr {t}: {v.hex()[:60]}")
            return

        f = missing_field(msg)
        if not f:
            p("  无法解析缺失字段，停")
            return
        if f in seen:
            p(f"  字段 {f} 已试过，无法推进，停")
            break
        seen.add(f)

        p(f"  → 缺字段: {f}   开始试载体")
        cands = carriers_for(f, IP, IP)
        progressed=False
        for label, blob in cands:
            if not ready(): p("网断，停"); return
            test = cur + [blob]
            pkt2,_ = build(USER, PWD, test, ident=ident+100)
            d2 = send(pkt2); r2 = parse(d2)
            m2 = msg_of(r2)
            if m2 != msg:
                p(f"     ✅ {label:<28} -> {m2!r}")
                cur = test
                progressed=True
                break
            else:
                p(f"        {label:<28} 无变化")
            time.sleep(0.3)
        if not progressed:
            p(f"  ❌ 字段 {f} 的所有载体都无效")
            break
        time.sleep(0.3)

    p(f"\nDONE {time.strftime('%H:%M:%S')}")

if __name__=="__main__":
    main()
