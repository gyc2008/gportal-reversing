# 校园网 gportal 登录请求原文（实测）

> 抓取自 `10.101.0.3`，客户端 IP `172.25.202.114`，时间 2026-12-18 16:30:15
> 后端指纹：nginx + PHP/7.4.34-dev + **ThinkPHP V5.1.39 LTS**

---

## 一、完整流程（3 个请求）

```
① GET  /gportal/web/login?wlanuserip=<IP>&wlanacname=<AC>&pagetype=login&logintype=1
        → 返回 HTML，下发 PHPSESSID + 隐藏字段 sign / iv
② 浏览器内 CryptoJS 加密：AES-128-CBC(ZeroPadding)，key 硬编码
③ POST /gportal/Web/loginAction   body: data=<base64>&iv=<iv>
        → 返回 JSON: status / data.resultCode / data.resultData
```

---

## 二、原始 HTTP 请求（可直接用 nc 发送）

### 2.1 拉登录页

```http
GET /gportal/web/login?wlanuserip=172.25.202.114&wlanacname=sdjsxy&pagetype=login&logintype=1 HTTP/1.1
Host: 10.101.0.3
User-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8
Accept-Language: zh-CN,zh;q=0.9
Connection: close

```

**响应头（实测）**

```http
HTTP/1.1 200 OK
Server: nginx
Date: Fri, 18 Dec 2026 08:30:12 GMT
Content-Type: text/html; charset=utf-8
Transfer-Encoding: chunked
Connection: keep-alive
Vary: Accept-Encoding
X-Powered-By: PHP/7.4.34-dev
Set-Cookie: PHPSESSID=uk6rd2dhd5eut1vc179vgg2lk3; path=/; HttpOnly
Expires: Thu, 19 Nov 1981 08:52:00 GMT
Cache-Control: no-store, no-cache, must-revalidate
Pragma: no-cache
```

页面 77548 字节。

### 2.2 POST 登录

```http
POST /gportal/Web/loginAction HTTP/1.1
Host: 10.101.0.3
User-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36
Accept: */*
Accept-Encoding: gzip, deflate
Connection: keep-alive
Cookie: PHPSESSID=uk6rd2dhd5eut1vc179vgg2lk3
Content-Type: application/x-www-form-urlencoded
Referer: http://10.101.0.3/gportal/web/login?wlanuserip=172.25.202.114&wlanacname=sdjsxy&pagetype=login&logintype=1
Origin: http://10.101.0.3
X-Requested-With: XMLHttpRequest

data=WupKCwotR5ZU%2BpWnJpTON1q1tg3Fho5sOa5%2By147qLsDoGwc9G5DrDE6uIhYPAGXDuq05Xp2iH0DTaIe4pmwLVNpmmLmCe3CoiMWNaxMQsES7TIh0FI7%2BpEs8MtPOKxKyBEjqDWlcCQcBo%2FaaazaRjDW1wZY1sjEnrobFhQdIc%2FhxoZ6ZXaQfPtLY4gE%2FeM%2F3pApFeM%2FE6WDv7Zoowmvn5oOIsj3IwloNdrchgAF9gWVlx2E1PQ4owkYVlKY8E97UQQLt%2BaAXE5dGbG66kdHD8fote4Rw%2FBNcgJFhEbhRUNe33ytwVCpUm6LiLOKsSItfHSqjuxVXecwZJscHBAwus79n1gwzwd482ETmTELrUA7JoDPwGKQ1eSb%2B2Wgb%2B1NbALhijsLhN%2FFvwEwt2p889yYN51yVOTIGqSa9LRejAjBJ2oBjFbchFKpt4MyB4tbeVyw%2BSAGwMfl7hQ0P%2FKmzPeqdwu1cturzA9YineaAO7VrNSSiS7K%2FNgFZ8Cmv7wspl6xe6Xa6zW4muvHBnoJQtl1OOD5QsCJ3i5Pv7M%2BXsBTELeY7nDxnNaGjD3uyDSULI%2B1DNDq3JwOPPZ3P%2BIcF2ZkG7DfyjUTl1eRavkHqWwwgv3OoTNc8EUE3Y3Zodl8vxwNILPzDH8B%2BETJr1AY8NwB1r8EHDT93YUcvOmMCzP07LkviYQSYl2RvO9VuZPVCJN5nylDK%2BbPditSroy8M%2BZb%2BOlDpPPazIuZ1p543Fkbf75lINIbTH5Bi%2FgR81Uys2N5xooj5tp39QWV0DzQaZkGnxRlg6fP1isZQlK%2B17Q%3D
&iv=5abae4787b4ad155
```

> 注意：`data` 里的 `+` `/` `=` 在 URL 编码时必须转成 `%2B` `%2F` `%3D`，否则服务端 base64 解码会错。

---

## 三、curl 复现

```bash
# 1) 拉页面，存 cookie 和隐藏字段
curl -s -c ck.txt \
  "http://10.101.0.3/gportal/web/login?wlanuserip=172.25.202.114&wlanacname=sdjsxy&pagetype=login&logintype=1" \
  -o login.html

# 2) 从页面里抠 sign 和 iv
SIGN=$(grep -oP 'name="sign" value="\K[^"]+' login.html | head -1)
IV=$(grep -oP 'name="iv" value="\K[^"]+' login.html | head -1)

# 3) 加密（见第五节脚本），得到 DATA
# 4) POST
curl -s -b ck.txt -X POST "http://10.101.0.3/gportal/Web/loginAction" \
  -H "Referer: http://10.101.0.3/gportal/web/login?wlanuserip=172.25.202.114&wlanacname=sdjsxy&pagetype=login&logintype=1" \
  -H "Origin: http://10.101.0.3" \
  -H "X-Requested-With: XMLHttpRequest" \
  --data-urlencode "data=$DATA" \
  --data-urlencode "iv=$IV"
```

---

## 四、参数完整表

### 4.1 页面隐藏字段（GET 后由服务端渲染）

| 字段 | 实测值 | 说明 |
|---|---|---|
| `sign` | `fPIcWzT7YZKGgfd7VQtNj/Hya9XEWNplPSeT1DQRJSIBjPrsy3Q+8jqWG2ZJ+WcSLQO1o/R6jmvi6+HByjrwyZGWct...` | 服务端下发的 196 字符 Base64 票据，**必须原样回传** |
| `sta_vlan` | 空 | VLAN |
| `sta_port` | 空 | 端口 |
| `sta_ip` | `172.25.202.114` | 客户端 IP |
| `nas_ip` | 空 | AC IP |
| `nas_name` | `sdjsxy` | AC 名称（学校标识） |
| `last_url` | 空 | 认证后跳转 |
| `request_ip` | `172.25.202.114` | 请求 IP |
| `device_mode` | `Android 14` | 设备型号 |
| `device_type` | `2` | 2=移动端 |
| `device_os_type` | `1` | 1=Android |
| `is_mobile` | `1` | 移动端标记 |
| `iv` | `5abae4787b4ad155` | AES IV，**16 字符 ASCII** |
| `sta_type` | 空 | 终端类型 |
| `login_type` | `1` | 1=普通登录，2=特殊终端 |
| `account_type` | `2` | **2=学生**（1 可能为教职工） |

### 4.2 用户输入

| 字段 | 实测值 |
|---|---|
| `user_account` | `USER_ACCOUNT` |
| `user_password` | `USER_PASSWORD` |

### 4.3 解密后的内层明文（完整）

```
sign=fPIcWzT7YZKGgfd7VQtNj%2FHya9XEWNplPSeT1DQRJSIBjPrsy3Q%2B8jqWG2ZJ%2BWcSLQO1o%2FR6jmvi6%2BHByjrwyZGWct8Zk8n6LLMgOLcksbxubUxWdyyJKuocy00GvkXsEIxR%2BGgVPGPJtQLbjxPX9XLz3VRKIp4Qyw1ZGNZ41ajHxIIGB0Cb8rIvuUmWwmhSqz%2BbIQLfY38fuyzh4ruW5ppUsICF0lHaKgTFhniL5u5y891USiKeEMsNWRjWeNWoKxerW%2FMQU48n9JingMRJyA%3D%3D
&sta_vlan=
&sta_port=
&sta_ip=172.25.202.114
&nas_ip=
&nas_name=sdjsxy
&last_url=
&request_ip=172.25.202.114
&device_mode=Android%2014
&device_type=2
&device_os_type=1
&is_mobile=1
&iv=5abae4787b4ad155
&sta_type=
&login_type=1
&login_type=1
&account_type=2
&user_account=USER_ACCOUNT
&user_password=USER_PASSWORD
```

**两个细节**：
- `login_type=1` 出现两次（页面 hidden + JS 追加）
- 值都是 URL 编码形态（`Android%2014`），加密的是**编码后**的串

---

## 五、AES 加密（核心）

### 5.1 前端原文（登录页第 505-512 行）

```javascript
function cryptoEncode(data,iv){
    var key = CryptoJS.enc.Utf8.parse("1234567887654321");
    var ivv = CryptoJS.enc.Utf8.parse(iv);
    var encrypted = CryptoJS.AES.encrypt(data, key, {
        iv: ivv, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.ZeroPadding
    });
    data = encrypted.toString();
    var msg = {'data':data,'iv':iv};
    return msg;
}
```

### 5.2 参数

| 项 | 值 |
|---|---|
| 算法 | AES-128-CBC |
| 密钥 | `1234567887654321`（16 字节 ASCII，**硬编码在页面**） |
| IV | 服务端下发，**16 字符 ASCII 直接当字节用，不是 hex 解码** |
| 填充 | ZeroPadding（补 `0x00`） |
| 输出 | Base64 |

### 5.3 Python 复现（已对拍验证）

```python
from Crypto.Cipher import AES   # pip install pycryptodome
import base64, requests

KEY = b"1234567887654321"

def crypto_encode(data: str, iv: str) -> dict:
    raw = data.encode("utf-8")
    raw += b"\x00" * ((16 - len(raw) % 16) % 16)      # ZeroPadding
    ivb = iv.encode("utf-8")[:16].ljust(16, b"\0")    # iv 是 ASCII 不是 hex
    c = AES.new(KEY, AES.MODE_CBC, ivb)
    return {"data": base64.b64encode(c.encrypt(raw)).decode(), "iv": iv}
```

**验证向量**（自写纯 Python 实现与 pycryptodome 逐字节一致）：

```
明文  sign=abc&iv=39382c68bae0bbf3&user_account=123&user_password=pw
IV    39382c68bae0bbf3
输出  30/BEXWerG8nNj6oqFummJvL4cVWrY3WVsRVcjOUN/GZwCo4r/hZreYl1Pmy9cwUmc
      INXGZFXiem/yQPQ0merw==
```

### 5.4 服务端解密行为（从异常页泄露）

```
openssl_decrypt(): IV passed is only 2 bytes long,
cipher expects an IV of precisely 16 bytes, padding with \0
```

→ 服务端用 `openssl_decrypt()`，**IV 不足 16 字节会自动补 `\0`**，传短 IV 也能解。

---

## 六、服务端响应原文

### 6.1 密码验证通过、但需设备绑定

```json
{
  "data": {
    "resultCode": 124,
    "resultData": "/Giportal/index.php/Sta/bindSta?token=7adc78c8cf9de4a7f327d4a8bead9bee28534af9&timestamp=1797582614&sign=b71020cb6601c5438f27c7151a58b229",
    "token": "rMEM4oY259mL8DTQEtpsrRPGGX9pljPjH1HD4ODuDadIiMDJmo%2FTIRo5l9cBeer%2BkHBN7Z5KvzWWk7aEb9PgCFDhocY8Y3j2IB64aHd3nLQ%3D"
  },
  "info": "<div style=\"line-height:1.7;\">设备变化，是否重新绑定？<div style=\"color:#888;font-size:13px;margin-top:8px;line-height:1.6;\">若未更换设备，请关闭「随机MAC地址」 <br><b style=\"color:#e6a23c;\">即可体验无感知认证</b>。</div></div>",
  "status": 0
}
```

### 6.2 resultCode 对照（页面 JS 定义）

| code | 含义 | 页面行为 |
|---|---|---|
| `40` | 需跳转 | `location.href = resultData` |
| `124` | 设备变化需重新绑定 | 弹确认框 → POST `resultData` |
| `114` | 账号需设密码 | 弹框 → `showSetPwd` |
| `152` | 需改密码 | 弹框 → `showChangePwd` |
| `32` | 密码过期/需重置 | 依 resultData 分流 |
| — | 成功 | `status=1` + `showmessage(..., 'succeed')` |

---

## 七、其他接口（同批探测确认存在）

| 接口 | 说明 | 空参响应 |
|---|---|---|
| `/gportal/Web/loginAction` | 登录提交 | `{"data":null,"info":"iv为空!","status":0}` |
| `/gportal/Web/logoutAction` | 登出 | `{"data":0,"info":"error: session id is empty","status":0}` |
| `/gportal/Web/getVcode` | 获取短信验证码 | `iv为空!` |
| `/gportal/Web/modifyPwd` | 改密 | `iv为空!` |
| `/gportal/Web/register` | 注册 | `iv为空!` |
| `/gportal/Web/resetPwd` | 重置密码 | `iv为空!` |
| `/gportal/Apass/portalTempPass` | 临时通行证 | `{"data":0,"info":"error: tdata is empty","status":0}` |
| `/Giportal/index.php/Sta/bindSta` | 设备绑定 | `error: token is empty` → `timestamp is empty` |
| `/Giportal/index.php/User` | 匿名可访问页（836B） | — |
| `/Giportal/index.php/Portal` | 后台入口 | `error: forbidden`（运维网段白名单） |

---

## 八、附带发现（服务器面）

| 发现 | 证据 |
|---|---|
| **框架** | `ThinkPHP V5.1.39 LTS`（异常页标题） |
| **PHP** | `7.4.34-dev`，`display_errors` 开启 |
| **异常页** | POST `data=!!!!&iv=xx` → 500 / 6719B，含 `openssl_decrypt()` 报错 |
| **短 IV 容错** | 服务端自动 `padding with \0` |
| **依赖** | 仅 `phpoffice/phpspreadsheet 1.8.2`（用于导出 Excel） |
| **未泄露** | `.git` / `.env` / 备份包 / SQL 文件（均为假 200 或 403） |
| **403 性质** | `/Giportal/index.php/Portal` 为来源 IP 白名单，14 种 Header 伪造全无效 |

> ⚠️ **ThinkPHP 5.1.39 属 ≤5.1.41 区间，公开存在框架级 RCE 利用链**（`?s=index/\think\...` 系列），这是当前最有价值的攻击面。

---

## 九、完整可运行脚本

见 `/root/workspace/gportal_login.py`（含纯 Python AES 实现，无需 pycryptodome）。

关键函数：

```python
def crypto_encode(data: str, iv_hex: str) -> dict:   # AES-128-CBC / ZeroPadding
def iface_ip(iface="wlan0") -> str:                  # 读 wlan0 IP
def ensure_route(ip, iface, gw):                     # 给 wlan0 建独立路由表
def parse_hidden(html: str) -> dict:                 # 抠 sign/iv 等隐藏字段
def login(user, pwd, verbose=True) -> bool:          # 全流程
def alive() -> bool:                                 # 探活
```

**路由注意**：Android 按 uid 分流，脚本需给 `wlan0` 建 `table 500` + `ip rule oif wlan0`，否则请求走流量。

---

*本文档全部数据来自 2026-12-18 对 10.101.0.3 的实测抓取，非推测。*