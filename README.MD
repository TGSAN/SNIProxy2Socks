# SNIProxy2Socks

基于 `.NET 10` 构建的高性能 **SNI 代理转 SOCKS5** 服务端，支持单端口 TCP / UDP 复用、多用户独立分流、HTTP / TLS / QUIC 域名嗅探、多协议加密 DNS（UDP / TCP / DoT / DoH）以及全链路 RFC 8305 Happy Eyeballs v2 双栈竞速。

## 核心特性

- **单端口多用户 SOCKS5 服务**：同一监听端口同时处理 TCP (`CONNECT`) 与 UDP (`UDP ASSOCIATE`)，基于 RFC 1929 用户名 / 密码强制鉴权并按用户名映射独立 DNS 规则（TCP 与 UDP 均受鉴权约束，未鉴权请求直接拒绝或丢弃）。
- **协议嗅探（HTTP / TLS / QUIC）**：
  - 当客户端仅发送目标 IP（无 `Redir-Host` 域名）时自动嗅探协议载荷中的域名；
  - 支持单 Record / 多 Record TLS ClientHello（含 Post-Quantum 大包）SNI 提取、明文 HTTP `Host` 提取、QUIC v1 / v2（RFC 9001 / RFC 9369）Initial 解密与多包 CRYPTO 分片重组；
  - 无法嗅探出域名的流量直接通过原始目标 IP 由本机转发。
- **多协议 DNS 与按用户隔离缓存**：
  - 支持 `udp://`、`tcp://`、`tls://`（DoT，带连接池复用）与 `https://`（DoH POST RFC 8484）；
  - 同一用户配置多条 DNS 时并发竞速、单条失效自动降级；UDP 遇到 `TC=1` 截断自动切换 TCP；
  - 解析结果按 `用户名 + 域名` 隔离缓存，过期时间严格遵循 DNS 返回的最小 TTL，超过 `cache_size` 时按 FIFO 淘汰最老记录。
- **全链路 RFC 8305 Happy Eyeballs v2**：
  - 从 DoH / DoT / TCP DNS 上游建连到最终目标服务器 TCP 出站全程启用 IPv4 / IPv6 动态交错竞速与 `50ms` Resolution Delay；
  - 按 `happy_eyeballs_delay_ms` 错峰尝试，快速失败立即补位、首个可用连接胜出后零延迟切入转发。
- **IPv4 / IPv6 双栈支持**：监听 `"::"` 时自动启用 `DualMode` 接受双栈入站，同时支持 IPv4 / IPv6 上游 DNS 与双栈目标出站。
- **可选 DNS 劫持与系统 DNS 回退**：支持劫持经过 SOCKS5 的 53 端口 TCP/UDP DNS 查询，以及规则 DNS 全部无结果时不写缓存的系统 DNS 回退。
- **NativeAOT 跨平台单文件发布**：结合 `StuDev.AotAnywhere`（Zig 交叉编译）与精简裁剪选项，无需安装 `.NET` 运行时或 ICU 多语言依赖即可运行。

---

## 快速开始

1. 复制并修改配置文件（默认查找当前工作目录或可执行文件同目录下的 `config.json`）：

```bash
cp config.example.json config.json
```

2. 启动服务端：

```bash
./SNIProxy2Socks -c config.json
```

成功启动后会输出一行紧凑的状态日志（在非 `silent` 级别下均会输出，停止时同理）：

```text
21:15:15 listen=127.0.0.1:1080 users=[Direct(4), ProxyA(2), ProxyB(2)] cache=10000 sniff=http,tls,quic hijack=off fallback=off log=info
```

### 命令行参数

```text
Usage: SNIProxy2Socks [-c|--config <path>] [-l|--log-level <level>]
Options:
  -c, --config <path>     Path to config file (default: ./config.json)
  -l, --log-level <level> Log level: debug|info|warn|error|silent
  -h, --help              Show help
```

支持通过 `Ctrl+C`（`SIGINT` / `SIGTERM` / `SIGQUIT`）优雅停止服务。

---

## 配置文件说明

配置文件使用 JSON 格式（支持 `//`、`/* */` 注释与尾逗号），参考 [config.example.json](config.example.json)：

```json
{
    "address": "127.0.0.1",
    "port": 1080,
    "settings": {
        "cache_size": 10000,
        "sniffer_http": true,
        "sniffer_tls": true,
        "sniffer_quic": true,
        "dns_hijack": false,
        "dns_fallback_system": false,
        "happy_eyeballs_delay_ms": 250,
        "log_level": "info"
    },
    "rule": {
        "Direct": {
            "password": "change-me-direct",
            "dns": [
                "udp://1.1.1.1:53",
                "tcp://8.8.8.8:53",
                "udp://[2606:4700:4700::1111]:53",
                "tcp://[2001:4860:4860::8888]:53"
            ]
        },
        "ProxyA": {
            "password": "change-me-a",
            "dns": [
                "tls://dns-a.example.com:853",
                "https://dns-a.example.com/dns-query"
            ]
        },
        "ProxyB": {
            "password": "change-me-b",
            "dns": [
                "tls://dns-b.example.com:853",
                "https://dns-b.example.com/dns-query"
            ]
        }
    }
}
```

### 顶层字段

| 字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `address` | `string` | `"127.0.0.1"` | 监听 IP 地址。设为 `"0.0.0.0"` 监听全部 IPv4，设为 `"::"` 开启双栈同时监听 IPv4 / IPv6 |
| `port` | `int` | `1080` | 同时监听 TCP 与 UDP 的端口号（`1..65535`） |
| `settings` | `object` | `{}` | 全局缓存、嗅探、DNS 与竞速超时参数 |
| `rule` | `object` | `{}` | 用户规则字典，Key 为 SOCKS5 鉴权用户名，Value 为密码与对应 DNS 上游列表 |

### `settings` 参数

| 字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `cache_size` | `int` | `10000` | 全局最大 DNS 缓存条目数；设为 `0`（或负数）时禁用缓存 |
| `sniffer_http` | `bool` | `true` | 是否启用无 `Redir-Host` TCP 连接的明文 HTTP `Host` 嗅探 |
| `sniffer_tls` | `bool` | `true` | 是否启用无 `Redir-Host` TCP 连接的 TLS ClientHello SNI 嗅探 |
| `sniffer_quic` | `bool` | `true` | 是否启用无 `Redir-Host` UDP 流量的 QUIC Initial SNI 嗅探 |
| `dns_hijack` | `bool` | `false` | 开启后，经过 SOCKS5 发往 `53` 端口的 TCP / UDP DNS 查询会被劫持到对应用户规则的 DNS 上游解析 |
| `dns_fallback_system` | `bool` | `false` | 开启后，仅当用户规则 DNS 完全无法解析出任何地址（或未配置上游）时回退至系统 DNS，且回退结果**不写入缓存** |
| `sniffer_timeout_ms` | `int` | `500` | TCP 首包嗅探等待超时（毫秒），超时后直接按原始 IP 转发 |
| `dns_timeout_ms` | `int` | `5000` | 单次域名解析总超时（毫秒） |
| `connect_timeout_ms` | `int` | `10000` | 出站连接与 SOCKS5 握手超时（毫秒） |
| `happy_eyeballs_delay_ms` | `int` | `250` | RFC 8305 多 IP 错峰竞速间隔（毫秒，允许范围 `10..5000`） |
| `udp_session_timeout_seconds` | `int` | `120` | 空闲 UDP 转发流的回收超时（秒） |
| `log_level` | `string` | `"info"` | 运行日志等级，可选 `debug`、`info`、`warn`、`error`、`silent`（CLI `-l` / `--log-level` 可覆盖此项） |

### `rule` 与 DNS 上游格式

`rule.<用户名>` 包含 `password`（UTF-8 编码长度需符合 RFC 1929 不超过 255 字节）和 `dns` 上游 URI 列表，支持以下协议：

- **DNS over UDP**：`udp://1.1.1.1:53` 或 `udp://[2606:4700:4700::1111]:53`（省略端口时默认 `53`）
- **DNS over TCP**：`tcp://8.8.8.8:53` 或 `tcp://[2001:4860:4860::8888]:53`（省略端口时默认 `53`）
- **DNS over TLS (DoT)**：`tls://dns.example.com:853`（省略端口时默认 `853`）
- **DNS over HTTPS (DoH)**：`https://dns.example.com/dns-query`（省略端口时默认 `443`）

---

## 路由与安全策略说明

1. **带 `Redir-Host` 请求（`ATYP=0x03`）**：直接使用该域名通过当前用户的 DNS 规则解析（开启 Happy Eyeballs v2 边解析边建连）。
2. **仅 IP 请求（`ATYP=0x01` / `0x04`）**：
   - 若开启对应协议嗅探且首包嗅探出有效域名，则使用该用户规则的 DNS 解析出新 IP 发起连接；
   - 若未嗅探出域名（如非 HTTP/TLS/QUIC 协议或超时），则直接向原始目标 IP 发起连接；
   - 若嗅探出域名但该用户规则 DNS 解析为空（且未开启 `dns_fallback_system` 或回退仍为空），则拒绝该连接 / 丢弃数据包，防止 DNS 泄露。
3. **`dns_fallback_system` 回退边界**：
   - 只要规则 DNS 中任意一个地址族（即使仅返回单栈 IPv4 或 IPv6）解析成功，都会直接使用规则结果并写入 TTL 缓存，**不会**触发系统 DNS 回退；
   - 只有规则 DNS 的 `A` 与 `AAAA` 查询均未得到地址时才会触发系统 DNS，且回退结果仅用于本次连接、不落缓存。

---

## 客户端接入示例

### mihomo (Clash Meta)

```yaml
proxies:
  - name: "SNIProxy-A"
    type: socks5
    server: 127.0.0.1
    port: 1080
    udp: true
    username: ProxyA
    password: "change-me-a"
```

### curl

```bash
# 使用 SOCKS5 远程域名解析（Redir-Host）
curl --socks5-hostname 127.0.0.1:1080 --proxy-user "ProxyA:change-me-a" https://example.com

# 仅传递 IP，由服务端嗅探 TLS SNI 后再按用户规则 DNS 路由
curl --socks5 127.0.0.1:1080 --proxy-user "ProxyA:change-me-a" https://example.com
```
