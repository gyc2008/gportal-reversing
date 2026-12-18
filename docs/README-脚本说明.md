# 脚本说明

全部脚本**纯标准库**（除 `gportal_login.py` 用到 `requests`，`crypto_encode` 可用纯 Python AES 替代）。

## 环境要求

```
Python 3.8+
Android chroot 或 Linux
```

## 关键：路由配置

Android 按 uid 分流，必须显式给 wlan0 建路由表：

```bash
GW=$(ip route | grep default | awk '{print $3}' | head -1)
ip route replace 172.25.0.0/16 dev wlan0 scope link table 500
ip route replace 10.101.0.0/24 via $GW dev wlan0 table 500
ip rule add to 10.101.0.3/32 lookup 500 pref 7900
ip rule add to 172.25.0.0/16 lookup 500 pref 7901
```

用 `ip rule to <dest>` 比 `ip rule oif wlan0` 可靠，因为 requests 不绑接口。

## 脚本分类

### 登录协议
| 脚本 | 用途 |
|---|---|
| `gportal_login.py` | 完整登录流程 + 纯 Python AES |
| `bind124.py` | resultCode:124 绑定流程 |

### 探测
| 脚本 | 用途 |
|---|---|
| `probe3.py` | 六子命令：exc/bypass/rl/ac/temp/user |
| `grab_webroot.py` | runtime 日志 / session / 文件存在性 |
| `src_hunt.py` | 源码副本探测（94 目标） |
| `deep_ext.py` | 异常页深度提取 |
| `java_hunt.py` | Java 应用 80 个默认端点 |
| `druid.py` / `druid2.py` | Druid 六面探测 |
| `probe8888.py` | 8888/8080 未探索入口 |

### CVE 尝试
| 脚本 | 用途 |
|---|---|
| `cve_lfi.py` | lang LFI + 静态文件抓取 |
| `cve_worker.py` | workerman 端口 |
| `cve_xxe.py` | Excel XXE 载荷 |
| `cve_captcha.py` | 验证码复用判定 |

### RADIUS
| 脚本 | 用途 |
|---|---|
| `radius.py` | 服务器发现 + secret 爆破 |
| `radius2.py` | ResponseAuth 修复 + 真实账号 |
| `radius3.py` | 错误信息驱动参数补全 |
| `radius4.py` | 自动推进到 Accept |
| `radius5.py` | CHAP 认证 |
| `radius6.py` | 密码形态探测 |
| `radius_pap.py` | PAP + secret 离线爆破 |

### 自检
| 脚本 | 用途 |
|---|---|
| `selftest.py` | 本地模拟验证（PASS 24/0） |
| `aes_core.py` | AES 标准库实现 |
| `common.py` | 公共件 |

## 守护模式

等待 WiFi 自动跑的模板：

```python
def ready():
    if not ip_of(): return False
    s = socket.socket(); s.settimeout(4)
    try: s.connect((PORTAL_IP, 80)); return True
    except Exception: return False
    finally: s.close()

for _ in range(7200):
    if ready(): break
    time.sleep(2)
set_route()
# ... 任务，每步前检查 ready()
```

启动：
```bash
(setsid nohup python3 script.py > run.log 2>&1 </dev/null &)
```
