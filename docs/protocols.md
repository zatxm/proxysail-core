# 协议与示例

选择与服务端一致的协议，再复制对应示例修改。示例中的本地地址、演示密码和证书路径需要根据实际环境替换。

| 协议或功能 | 配置示例 |
| --- | --- |
| Shadowsocks | [客户端](../examples/independent-client.json)、[服务端](../examples/independent-server.json) |
| Shadowsocks2022 | [客户端](../examples/independent-ss2022-client.json)、[服务端](../examples/independent-ss2022-server.json) |
| ShadowsocksR | [客户端](../examples/independent-ssr-client.json) |
| VMess | [客户端](../examples/independent-vmess-mux-client.json)、[服务端](../examples/independent-vmess-mux-server.json) |
| VLESS | [客户端](../examples/independent-vless-mux-client.json)、[服务端](../examples/independent-vless-mux-server.json) |
| Trojan | [客户端](../examples/independent-trojan-mux-client.json)、[服务端](../examples/independent-trojan-mux-server.json) |
| Hysteria | [客户端](../examples/independent-hysteria-client.json) |
| Hysteria2 | [客户端](../examples/independent-hysteria2-client.json)、[服务端](../examples/independent-hysteria2-server.json) |
| TUIC4 | [客户端](../examples/independent-tuic4-client.json)、[服务端](../examples/independent-tuic4-server.json) |
| TUIC5 | [客户端](../examples/independent-tuic-client.json)、[服务端](../examples/independent-tuic-server.json) |
| SSH | [客户端](../examples/independent-ssh-client.json) |
| WireGuard | [客户端](../examples/independent-wireguard-client.json)、[服务端](../examples/independent-wireguard-server.json)、[端点](../examples/independent-wireguard-endpoint.json) |
| AmneziaWG | [客户端](../examples/independent-amnezia-client.json)、[3.x配置](../examples/independent-amnezia3-client.json) |
| Brook | [客户端](../examples/independent-brook-client.json)、[QUIC](../examples/independent-brook-quic-client.json) |
| Snell | [v6 客户端](../examples/independent-snell6-client.json)、[v6 服务端](../examples/independent-snell6-server.json)、[v4 服务端](../examples/independent-snell-server.json) |
| Mieru | [TCP](../examples/independent-mieru-tcp-client.json)、[UDP](../examples/independent-mieru-udp-client.json) |
| OpenConnect | [客户端](../examples/independent-openconnect-client.json)、[交互认证](../examples/independent-openconnect-interactive-client.json) |
| TrustTunnel | [客户端](../examples/independent-trusttunnel-h2-client.json) |
| MASQUE | [客户端](../examples/independent-masque-client.json)、[服务端](../examples/independent-masque-server.json) |
| Juicity | [客户端](../examples/independent-juicity-client.json) |
| Naive | [客户端](../examples/independent-naive-client.json)、[HTTP/3](../examples/independent-naive-quic-client.json) |
| Tailscale | [客户端](../examples/independent-tailscale-client.json)、[交互登录](../examples/independent-tailscale-interactive.json)、[子网路由](../examples/independent-tailscale-router.json) |
| Sudoku | [客户端](../examples/independent-sudoku-client.json)、[服务端](../examples/independent-sudoku-server.json) |
| Lua | [客户端](../examples/independent-lua-client.json) |
| ShadowTLS | [v1](../examples/independent-shadowtls1-client.json)、[v2](../examples/independent-shadowtls2-client.json)、[v3](../examples/independent-shadowtls3-client.json) |

SOCKS4/4a、SOCKS5、HTTP/HTTPS 及 Mixed 入站可提供本地代理。参阅[SOCKS 版本和 UDP 转发](client-server.md#socks-版本和-udp-转发)、[按用户分流](client-server.md#按用户分流)及 [Trojan 网站回落](client-server.md#trojan-网站回落)。AnyTLS 等其他类型和可用算法由 `proxysail-core protocols` 列出。

## AnyTLS

默认复用TLS连接。需要每条代理流独占一条TLS连接时，在AnyTLS出站设置 `"disable_session_reuse": true`。连接关闭后会释放对应的TLS会话，此时无需调整空闲会话设置。

## TrustTunnel

HTTP/2 和 HTTP/3 均可额外开启 TLS 握手认证。在出站和入站填入同一个十六进制 `client_random_auth_key`，并继续设置用户名和密码。出站连接 IP 地址时，在 `tls.server_name` 填写服务端证书对应的域名。HTTP/2 可与 Reality 或 ECH 组合，HTTP/3 可与 ECH 组合。使用 ACME 证书时，只有正在进行的 TLS-ALPN-01 挑战可在同一端口进行独立验证。

## 流式 PacketAddr

在入站和出站设置 `"packet_encoding": "stream"`，即可让 VMess、VLESS、Trojan、Shadowsocks 或 SOCKS 通过一条流发送多个目的地址的 UDP 数据包。Mixed 入站也支持这项设置。启用前请确认对端支持 V2Fly 的流式 PacketAddr。

## VLESS XDRIVE

在入站和出站的 `transport` 中填写 `"type": "xdrive"`，并用 `xdrive` 指定双方可读写的同一存储位置。

| `service` | `remote_folder` | 其他设置 |
| --- | --- | --- |
| `local`（默认） | 共享目录路径 | 双方需能访问该目录 |
| `s3` | 对象前缀 | `s3` 中填写 `endpoint` 和 `bucket`，按需填写 `region` 及 `path_style`。在 `secrets` 中依次填入访问密钥 ID、秘密访问密钥及可选的会话令牌 |
| `google-drive` | Google Drive 共享目录 ID | 在 `secrets` 中依次填入 OAuth 客户端 ID、客户端密钥和刷新令牌 |
| `template` | 存储目录 | `template` 中设置 `put`、`get`、`list` 和 `delete` 的 HTTP 请求 |

可用 `xray vlessenc` 生成 VLESS 加密密钥，分别填写出站 `encryption` 和入站 `decryption`。默认使用完整握手。出站选用 `0rtt`、入站配置非零票据有效期时，后续连接可以复用会话。可在密钥之前设置自定义填充，并按双方一致的顺序配置多个 X25519 或 ML-KEM-768 密钥。使用 Xray 作为客户端时同时启用 Mux。凭据应保存在受保护的配置文件中。

## Tailscale

同样支持混合握手的节点会自动使用 X25519 和 ML-KEM-768。其他节点继续使用常规 WireGuard 握手。

## Snell v6

入站和出站均使用 `"type": "snell"` 和 `"version": "6"`。`password` 对应 Snell 服务端的 PSK，长度为 12–255 字节。客户端和服务端的 `mode` 必须一致。

| `mode` | 线路格式 |
| --- | --- |
| `default`（可省略） | AES-128-GCM 加密，流量整形由 PSK 派生 |
| `unshaped` | AES-128-GCM 加密 |
| `unsafe-raw` | 明文且无 PSK 认证，仅限可信网络或已有安全隧道 |

v6 支持 TCP 和 UDP over TCP。出站可通过 `"multiplex": {"enabled": true}` 复用 TCP 连接。Snell 的 QUIC Proxy Mode 属于 v5，旧版 `obfs` 和 `obfs_param` 属于 v1–v5。参考 [Surge Snell 发布说明](https://kb.nssurge.com/surge-knowledge-base/release-notes/snell)。

## 传输与附加设置

- [XHTTP](../examples/independent-xhttp-advanced-client.json)、[mKCP](../examples/independent-mkcp-client.json)和[通用连接复用](../examples/independent-multiplex-client.json)。
- [Reality](../examples/independent-reality-client.json)、[ECH](../examples/independent-ech-client.json)和[客户端证书](../examples/independent-mtls-client.json)。
- Shadowsocks插件：[混淆](../examples/independent-ss-obfs-client.json)、[v2ray-plugin](../examples/independent-ss-v2ray-ws-client.json)、[KCPTUN](../examples/independent-kcptun-v1-client.json)、[Cloak](../examples/independent-cloak-client.json)、[GOST](../examples/independent-ss-gost-client.json)、[ShadowTLS](../examples/independent-ss-shadowtls-client.json)。

TLS 指纹 `chrome` 默认使用 Chrome 155，也可以按需指定 `chrome150` 或 `chrome155`。

附加设置必须与服务端支持的传输、插件和版本一致。旧算法仅用于连接现有旧节点，新部署优先使用现代AEAD算法及经过验证的TLS配置。

全部示例位于[examples目录](../examples)，可复制后通过`check -c`检查配置。示例并不提供可用的公网服务器。
