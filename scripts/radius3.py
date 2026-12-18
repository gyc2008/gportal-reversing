#!/usr/bin/env python3
"""RADIUS 错误信息驱动参数补全：一步步补 sessionId 等属性"""
import socket, subprocess, re, sys, time, os, struct, hashlib

BASE="/root/workspace/v4"; OUT=os.path.join(BASE,"radius3.txt")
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

def vsa(vendor_id:int, sub_type:int, val:bytes):
    """Vendor-Specific: Vendor-Id(4) + Vendor-Type(1) + Vendor-Length(1) + Value"""
    inner = struct.pack(">I",vendor_id) + struct.pack(">BB", sub_type, len(val)+2) + val
    return struct.pack(">BB", 26, len(inner)+2) + inner

def enc_pwd(pwd:bytes, secret:bytes, ra:bytes):
    if len(pwd)%16: pwd+=b"\x00"*(16-len(pwd)%16)
    out=b""; prev=ra
    for i in range(0,len(pwd),16):
        h=hashlib.md5(secret+prev).digest()
        blk=bytes(x^y for x,y in zip(pwd[i:i+16],h))
        out+=blk; prev=blk
    return out

def build(username, password=None, secret=b"", nas_ip="10.101.0.3", ident=1, extra=None):
    ra=os.urandom(16)
    a=attr(1,username.encode())
    if password is not None:
        a+=attr(2,enc_pwd(password.encode(),secret,ra))
    a+=attr(4,socket.inet_aton(nas_ip))
    if extra:
        for blob in extra: a+=blob
    length=20+len(a)
    return struct.pack(">BBH",1,ident,length)+ra+a, ra

def send(pkt,port=1812,timeout=4):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(timeout)
    try:
        s.sendto(pkt,(P,port)); d,_=s.recvfrom(4096); return d
    except socket.timeout: return None
    except Exception as e: return f"ERR {e}".encode()
    finally: s.close()

NAME={1:"User-Name",2:"User-Password",4:"NAS-IP-Address",5:"NAS-Port",
 6:"Service-Type",7:"Framed-Protocol",8:"Framed-IP-Address",11:"Filter-Id",
 18:"Reply-Message",24:"State",25:"Class",26:"Vendor-Specific",
 27:"Session-Timeout",28:"Idle-Timeout",30:"Called-Station-Id",
 31:"Calling-Station-Id",32:"NAS-Identifier",33:"Proxy-State",
 40:"Acct-Status-Type",44:"Acct-Session-Id",61:"NAS-Port-Type"}

def parse(d):
    if not d or len(d)<20 or d[:3]==b"ERR": return None
    code=d[0]; attrs_raw=d[20:]; attrs=[]; i=0
    while i+2<=len(attrs_raw):
        t=attrs_raw[i]; ln=attrs_raw[i+1]
        if ln<2 or i+ln>len(attrs_raw): break
        attrs.append((t,attrs_raw[i+2:i+ln])); i+=ln
    return {"code":code,"attrs":attrs}

def msg_of(r):
    if not r: return None
    for t,v in r["attrs"]:
        if t==18: return v.decode("utf-8","replace")
    return None

def main():
    p(f"\n{'='*62}\nradius3 {time.strftime('%H:%M:%S')}")
    for _ in range(7200):
        if ready(): break
        time.sleep(2)
    else: p("等 WiFi 超时"); return
    set_route(); p(f"就绪 IP={ip_of()}")

    # 基线
    pkt,_=build(USER,PWD,b"",ident=20)
    d=send(pkt); r=parse(d)
    base_msg = msg_of(r)
    p(f"\n=== 基线 ===\n  code={r['code'] if r else '?'}  msg={base_msg!r}")

    # 候选 sessionId 值
    SID = ["1","test","a"*16,"a"*32,"0123456789abcdef","20261218193000001",
           "1234567890","session123","sess_1"]
    # 候选载体：标准属性 + VSA
    CARRIERS = [
        ("Attr-44 Acct-Session-Id", lambda v: attr(44, v.encode())),
        ("Attr-24 State",           lambda v: attr(24, v.encode())),
        ("Attr-25 Class",           lambda v: attr(25, v.encode())),
        ("Attr-33 Proxy-State",     lambda v: attr(33, v.encode())),
        ("VSA 2011/1",              lambda v: vsa(2011,1,v.encode())),
        ("VSA 2011/2",              lambda v: vsa(2011,2,v.encode())),
        ("VSA 14823/1",             lambda v: vsa(14823,1,v.encode())),
        ("VSA 935/1",               lambda v: vsa(935,1,v.encode())),
        ("VSA 9999/1",              lambda v: vsa(9999,1,v.encode())),
    ]

    p("\n=== 逐个载体试 sessionId，看 Reply-Message 是否变化 ===")
    changed=[]
    for cname, mk in CARRIERS:
        for sv in SID[:4]:
            if not ready(): p("网断，中止"); return
            pkt,_=build(USER,PWD,b"",ident=30,extra=[mk(sv)])
            d=send(pkt); r=parse(d)
            m=msg_of(r)
            same = (m==base_msg)
            mark = "" if same else "  ★ 变了！"
            p(f"  {cname:<24} sid={sv:<18} -> {m!r}{mark}")
            if not same:
                changed.append((cname,sv,m))
            time.sleep(0.35)

    if changed:
        p(f"\n★★★ 有 {len(changed)} 个载体改变了错误信息，重点看：")
        for c,s,m in changed[:10]:
            p(f"   {c} sid={s} -> {m!r}")
    else:
        p("\n所有载体都没改变错误信息 → sessionId 不是这些属性")

    # 试其它缺失字段
    p("\n=== 补其它常见字段（看错误信息推进）===")
    COMBOS = [
        ("NAS-Port + NAS-Port-Type", [attr(5, struct.pack(">I",1024)),
                                      attr(61, struct.pack(">I",15))]),
        ("NAS-Identifier",           [attr(32, b"sdjsxy")]),
        ("Called-Station-Id",        [attr(30, b"00-34-cb-46-c8-92:sdjsxy-student")]),
        ("Calling-Station-Id(MAC)",  [attr(31, b"86-0b-47-ed-03-33")]),
        ("Service-Type Framed",      [attr(6, struct.pack(">I",2))]),
        ("全都要",                   [attr(5,struct.pack(">I",1024)),
                                      attr(61,struct.pack(">I",15)),
                                      attr(32,b"sdjsxy"),
                                      attr(30,b"00-34-cb-46-c8-92:sdjsxy-student"),
                                      attr(31,b"86-0b-47-ed-03-33"),
                                      attr(6,struct.pack(">I",2))]),
    ]
    for label, ex in COMBOS:
        if not ready(): p("网断，中止"); return
        pkt,_=build(USER,PWD,b"",ident=40,extra=ex)
        d=send(pkt); r=parse(d)
        m=msg_of(r)
        mark = "" if m==base_msg else "  ★ 变了"
        p(f"  {label:<28} -> {m!r}{mark}")
        time.sleep(0.35)

    p(f"\nDONE {time.strftime('%H:%M:%S')}")

if __name__=="__main__":
    main()
