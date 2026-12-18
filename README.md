# 校园网 gportal 认证体系逆向 · 技术文档

> 对某高校 GiWiFi + 华为 NetEngine Portal 认证系统的完整逆向分析。
> 面试目标：**理解这套认证协议如何工作**，并记录所有已验证的攻击面。

**结论先说：认证绕过未成功。** 十二种路线全部实测排除。
但认证协议被完全逆向：AES 密钥、表单字段、RADIUS 属性映射全部拿到，可完整复现登录流程。

---

## 为什么公开这份文档

这套体系（华为 NetEngine + GiWiFi）在很多高校部署，认证协议高度相似。

价值在于：

1. **完整的协议逆向** —— 登录流程、加密算法、字段含义、RADIUS 属性映射，全部实测确认
2. **系统性的排除记录** —— 十二种路线为什么失败，附证据，避免重复劳动
3. **方法论** —— 响应判据表、七个踩过的坑、有效与无效手法
4. **可复现的脚本** —— 22 个 Python 脚本，纯标准库

---

## 技术栈（实测确认）

```
接入网关   华为 NetEngine AC/BRAS
Portal     nginx + PHP 7.4.34-dev + ThinkPHP V5.1.42 LTS
账号体系   GiWiFi 云端（本地只转发结果）
RADIUS     与 Portal 同机，UDP 1812
Java 服务   8888 端口，nginx 反代 Tomcat
MySQL      3306，有 IP 白名单
```

### 认证链路

```
手机 802.11 关联（开放 SSID）
  ↓ DHCP
华为 NetEngine AC —— 认证前全 TCP 劫持（SYN proxy）
  ↓ HTTP 302
Portal（PHP + ThinkPHP）
  ↓ dapphp/radius 2.5.8
RADIUS（UDP 1812）
  ↓
GiWiFi 云端
```

---

## 核心发现：登录协议

### 三步流程

```
1. GET /gportal/web/login?wlanuserip=<IP>&wlanacname=<AC>&pagetype=login&logintype=1
   -> HTML + PHPSESSID + hidden fields sign / iv

2. Frontend CryptoJS encryption
   algo  AES-128-CBC / ZeroPadding
   key   1234567887654321        (hardcoded in page JS)
   IV    16-char ASCII (server issued, NOT hex)
   out   Base64

3. POST /gportal/Web/loginAction
   body: data=<cipher>&iv=<iv>
```

### Python 复现

```python
from Crypto.Cipher import AES
import base64

KEY = b"1234567887654321"

def crypto_encode(data: str, iv: str) -> dict:
    raw = data.encode("utf-8")
    raw += b"\x00" * ((16 - len(raw) % 16) % 16)      # ZeroPadding
    ivb = iv.encode("utf-8")[:16].ljust(16, b"\0")    # IV is ASCII not hex
    c = AES.new(KEY, AES.MODE_CBC, ivb)
    return {"data": base64.b64encode(c.encrypt(raw)).decode(), "iv": iv}
```

验证向量：
```
plain  sign=abc&iv=39382c68bae0bbf3&user_account=123&user_password=pw
out    30/BEXWerG8nNj6oqFummJvL4cVWrY3WVsRVcjOUN/GZwCo4r/hZreYl1Pmy9cwUmc
       INXGZFXiem/yQPQ0merw==
```

---

## 已排除的路线（十二种，全部实测）

| # | 路线 | 结论 | 证据 |
|---|---|---|---|
| 1 | IPv6 direct | FAIL | no global v6 address |
| 2 | 80/443 tunnel | FAIL | all return NetEngine 302 |
| 3 | 8080 port leak | FAIL | TCP ok but hijacked |
| 4 | public proxy pool | FAIL | 591 proxies all hijacked |
| 5 | DNS tunnel | WARN | works but 1.3 KB/s |
| 6 | admin/employee account | FAIL | no leaked files, 403 whitelist |
| 7 | 403 bypass | FAIL | 26 variants all failed |
| 8 | ThinkPHP RCE | FAIL | 5.1.42 patched |
| 9 | bindSta sign algo | FAIL | 1696 combos missed |
| 10 | Excel XXE | FAIL | only import point 403 |
| 11 | captcha bruteforce | FAIL | login has no captcha |
| 12 | Druid monitor | FAIL | password changed, JSON protected |

### AC 的 TCP 劫持（关键理解）

认证前，任何外发 TCP 都会被 AC 代答三次握手然后回 302：

```
GET http://<any-domain>/ HTTP/1.0
-> HTTP/1.0 302 Moved Temporarily
   Server: NetEngine Server 1.0
   Location: http://<portal>/gportal/web/login?wlanuserip=<IP>&wlanacname=<AC>
```

**所以任何端口上的隧道方案都无效** —— 连接建立成功不代表数据能出去。
只有白名单 IP 能拿真实响应。

---

## RADIUS 攻击面

### 已确认的属性映射

| 字段 | RADIUS 属性 | 确认方式 |
|---|---|---|
| sessionId | **Attr-44 Acct-Session-Id** | 加入后报错推进 |
| staIp | **Attr-8 Framed-IP-Address** | 加入后报错推进到 auth fail |

### 错误信息推进

```
baseline        -> GI99: error: sessionId is empty
+ Attr-44       -> GI99: error: staIp is empty
+ Attr-8        -> GI102: auth fail
```

### 卡点

PAP 的 User-Password 加密需要 shared secret，而 secret 未知；
CHAP 不需要 secret，但用明文密码报 auth fail，说明 Portal 后端对密码做了变换。

变换逻辑在 PHP 源码里，而源码拿不到：
- .php 被 php-fpm 执行不返回源码
- 94 个 .bak/.txt/~ 副本全部 404
- ?lang= LFI 在 5.1.42 已修复
- Portal 与 RADIUS 同机（loopback），抓不到流量

---

## 目录结构

```
docs/
  00-索引.md
  01-目标画像.md
  02-登录协议.md
  03-已排除路线.md
  04-RADIUS攻击面.md
  05-端口与8888.md
  06-已获取资产.md
  07-未验证方向.md
  08-方法论与踩坑.md
  09-环境与脚本.md

scripts/    22 个 Python 脚本
artifacts/  composer.lock, installed.json (leaked)
samples/    5 个 ThinkPHP 异常页样本
```

---

## 响应判据表（最有价值的一页）

| 现象 | 真实含义 |
|---|---|
| 200 + 10B `not found!` | **ThinkPHP 应用层 404，文件不存在** |
| 200 + 0B (.php) | 文件存在且被 php-fpm 执行 |
| 404 + 16B `File not found.` | nginx 层 404 |
| 403 + 18B `error: forbidden` | **应用层白名单** |
| 403 + 564B `<center>nginx</center>` | nginx 层拒绝 |
| 500 + 6635B `系统发生错误` | ThinkPHP 异常页（debug 关闭） |
| 401 no `WWW-Authenticate` | **应用层 token，不是 Basic Auth** |
| 302 + 0B | 重定向（Druid 未登录） |

判据错了会浪费大量时间。这份表是整轮测试最重要的产出。

---

## 免责声明

本文档仅用于**协议理解与安全研究**。所有测试均在自有校园网账号环境下进行，
不涉及他人账号、不涉及数据篡改、不涉及服务破坏。

真实账号密码已全部替换为占位符 `USER_ACCOUNT` / `USER_PASSWORD`。
