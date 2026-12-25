# 客户端与服务端

## 本地代理

最简单的客户端配置：

```json
{
  "log": {"level": "info"},
  "inbounds": [{"type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": 1080}],
  "outbounds": [{"type": "shadowsocks", "tag": "proxy", "server": "proxy.example.com", "server_port": 8388, "method": "aes-256-gcm", "password": "replace-with-your-password"}],
  "route": {"final": "proxy"}
}
```

保存为`client.json`，检查后运行：

```bash
proxysail-core check -c client.json
proxysail-core client -c client.json
```

将应用的SOCKS5或HTTP代理设置为`127.0.0.1:1080`。服务器协议、密码和加密方式必须与远端一致。

需要允许局域网其他设备连接时，将本地监听地址改成局域网IP，并为入站设置`users`：

```json
{"inbounds":[{"type":"mixed","tag":"local","listen":"192.168.1.10","listen_port":1080,"users":[{"username":"proxyuser","password":"replace-with-a-random-password"}]}]}
```

上述片段只展示入站，实际配置仍需包含出站及路由。局域网设备填写该IP和认证信息。

### SOCKS 版本和 UDP 转发

SOCKS 出站默认使用 SOCKS5。连接旧服务器时，`"version": "4"` 在本地解析 IPv4，`"version": "4a"` 将域名交给代理服务器解析。两者仅支持 TCP CONNECT。设置了账号密码的 `socks` 和 `mixed` 入站会拒绝 SOCKS4/4a。

对端支持 UDP over TCP 时，可以在 Shadowsocks、Shadowsocks 2022、SOCKS5 或 Naive 出站中加入 `"udp_over_tcp": true`，默认使用第 2 版。需要第 1 版时使用下面的配置片段。

```json
{"udp_over_tcp": {"enabled": true, "version": 1}}
```

同一出站不能同时启用 UDP over TCP 和 `multiplex` 或 `packet_encoding`。Brook 的 `udp_over_tcp` 仍使用布尔值。

### 按用户分流

路由规则中的 `auth_user` 匹配已通过认证的用户。SOCKS5、HTTP、Relay 和 SSH 使用登录名，VMess、AnyTLS、Hysteria2、TUIC 和 Juicity 使用服务端 `users` 中配置的 `name`。例如，`{"auth_user": ["alice"], "outbound": "direct"}` 让用户 alice 的流量走名为 `direct` 的出站。

## 部署服务端

### Linux 交互安装

需要 Bash、curl、Python 3.8+、systemd 247+，使用 TLS 时还需要 OpenSSL 1.1.1+。可先查看[安装脚本](../scripts/install-server.sh)，在服务器的 Bash 终端中运行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/zatxm/proxysail-core/main/scripts/install-server.sh)
```

普通用户会收到 sudo 授权提示。脚本优先使用本机 Core，缺少时从 GitHub Releases 下载 amd64 或 arm64 版本并校验 SHA-256。也可以在命令末尾加 `--binary /path/to/proxysail-core` 指定本地程序。

1. 用逗号或空格分隔多个协议编号。每个端口留空时随机选择 10000–29999 范围内的空闲端口。密码和 UUID 自动生成。Shadowsocks 使用 `xchacha20-ietf-poly1305`，同一端口同时监听 TCP 和 UDP。
2. TLS 入站共用一套自签名证书，默认有效期 365 天。客户端使用证书指纹校验。选择 Hysteria2 时，证书域名也用于生成伪装网址。
3. 安装成功后，按提示在防火墙及云安全组放行端口。将 `client.json` 安全传给客户端。节点的 `tag` 使用“协议-IP”格式，例如 `hysteria2-203.0.113.10`。如果用 `--host` 指定域名，节点名就使用该域名。默认使用第一个所选协议，可将 `route.final` 改为其他出站的 `tag`。

脚本会自动识别公网 IP，必要时通过 `api64.ipify.org` 查询。服务器在 NAT 后时，建议加 `--host` 指定客户端实际连接的 IP 或域名，跳过自动查询并自行设置端口映射。使用 `--output ./profiles` 可以只在新目录生成和校验配置。

配置和证书统一保存在 `/etc/proxysail-core/`，重复安装不会覆盖已有配置。修改 `server.json` 后重启服务。替换证书时同步更新客户端指纹。

```bash
sudo systemctl status proxysail-core
sudo systemctl restart proxysail-core
sudo systemctl stop proxysail-core
sudo cat /etc/proxysail-core/client.json
```

### 客户端握手分片

安装时可在命令末尾添加 `--tls-fragment --fragment-length 128-256 --fragment-interval 1-3`。分片默认关闭，仅修改客户端配置。已有服务器无需重装，直接在客户端出站的 `tls` 对象中设置即可。例如下面的配置将握手数据分成每片 128–256 字节，间隔 1–3 毫秒。保留已有的证书校验、服务器名称等字段。

```json
{
  "enabled": true,
  "fragment": true,
  "fragment_length": "128-256",
  "fragment_interval": "1-3",
  "fragment_packets": "tlshello"
}
```

- 长度、间隔均支持单值或范围，末片可以更短。`fragment_interval` 为 0–65535 毫秒，`"0"` 不等待。分片越小、间隔越大，握手耗时越长。
- TCP TLS 支持 1–65535 字节。只开启分片时按 ClientHello 中的 SNI 或握手中点拆成两次写入，等待时间按往返时间估算，回退值默认 `500ms`。指定长度时默认不等待。可用 `--fragment-fallback-delay 50ms`（`fragment_fallback_delay`）指定自适应等待的回退值，显式间隔优先。
- TCP 的 `--fragment-packets` 默认使用 `tlshello`。也可指定 1–1000 内的写入序号或范围，如 `1-3`，按 TCP 分段前的非空写入计数。`--record-fragment`（`record_fragment`）独立开启 TLS 记录分片。
- Hysteria2 和 TUIC 仅对 QUIC 的 ClientHello 分片，长度为 8–1024 字节，默认 256 字节，默认间隔为 0。每片单独放入一个 Initial 包，包本身仍会按 QUIC 要求填充。TCP 专属参数只应用到同时选择的 TCP TLS 节点。

混合大小写 SNI 和握手填充默认关闭，可以独立使用，无需开启分片。安装时加 `--mixed-sni-case --padding-size 1-1500`，或在客户端出站的 `tls` 中设置 `"mixed_sni_case": true` 和 `"padding_size": "1-1500"`。省略对应字段即可关闭。

- 只随机改变握手中域名的字母大小写，IP 地址保持原样。启用 ECH 时，外层仍使用 ECH 配置指定的公开域名。
- 填充大小可填 1–1500 字节内的单值或范围，范围值在每次新握手时随机选取。TCP 使用 TLS 填充扩展，Hysteria2 和 TUIC 使用 QUIC 保留传输参数。这里指定的是填充数据长度，不含扩展头，也不代表最终网络包大小。开启后会改变握手长度和指纹。

### 卸载脚本安装的服务

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/zatxm/proxysail-core/main/scripts/install-server.sh) --uninstall
```

输入 `yes` 后，脚本停止服务、取消开机启动，删除 systemd 单元和自启链接，清空并移除 `/etc/proxysail-core/` 与 `/usr/local/lib/proxysail-core/`。这两个目录里的配置、凭据、证书和备份将永久删除。另存的客户端文件、系统包、手动设置的防火墙规则和系统日志保留。

### 手动运行

[基础服务端示例](../examples/independent-server.json)与客户端示例可以配对使用。修改以下内容：

1. `listen`：远程服务使用实际网卡IP或`0.0.0.0`。
2. `listen_port`：服务监听端口，确保防火墙允许连接。
3. `password`及协议参数：客户端和服务端保持一致。
4. `outbounds`：服务端通常使用`direct`访问目标。

```bash
proxysail-core check -c server.json
proxysail-core server -c server.json
```

使用UDP协议时同时放行UDP。普通代理监听不需要管理员权限，使用小于1024的端口或TUN时按系统要求授权。

## 同时启用多个入站

一个服务端可以在`inbounds`数组中同时启用不同协议、不同端口，例如：

```json
{
  "inbounds": [
    {"type": "shadowsocks", "tag": "ss", "listen": "127.0.0.1", "listen_port": 8388, "method": "aes-256-gcm", "password": "replace-with-your-password"},
    {"type": "socks", "tag": "socks", "listen": "127.0.0.1", "listen_port": 1081, "users": [{"username": "client", "password": "replace-with-your-password"}]},
    {"type": "http", "tag": "http", "listen": "127.0.0.1", "listen_port": 8080, "users": [{"username": "client", "password": "replace-with-your-password"}]}
  ],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"final": "direct"}
}
```

每个入站使用独立tag，监听地址和端口不能与其他监听冲突。远程访问时修改`listen`并放行对应端口。[完整多入站示例](../examples/multiple-inbounds-server.json)可直接复制后修改。

## Trojan 网站回落

在普通 Trojan 入站中可指定固定的网站后端。以下字段放在入站对象内，后端接收的是解密后的明文，请使用可信的本地服务。

```json
{
  "fallback": {"server": "127.0.0.1", "server_port": 8080},
  "fallback_for_alpn": {
    "http/1.1": {"server": "127.0.0.1", "server_port": 8081}
  }
}
```

未配置回落时，认证失败的连接会被关闭。只配置 `fallback` 时，普通网站请求交给默认后端。配置 `fallback_for_alpn` 后，已协商的 ALPN 必须命中列表，未协商 ALPN 时才使用默认后端。回落不能与额外传输层、插件或二次 Shadowsocks 加密同时使用。

## Hysteria2

使用[客户端示例](../examples/independent-hysteria2-client.json)和[服务端示例](../examples/independent-hysteria2-server.json)。

服务端填写`users[].password`、`tls.certificate_path`、`tls.key_path`，并放行监听端口的UDP。客户端填写`server`、`server_port`、`password`和`tls.server_name`。

有受信任证书时，客户端通常使用系统证书校验。使用自己的CA或自签名证书时，在客户端`tls.certificate_path`指定相应证书；示例中的`./server.crt`就是此用途。`server_name`应与证书中的名称匹配。

### Hysteria2 网站伪装

在 Hysteria2 入站内添加 `masquerade`，让普通 HTTP/3 请求和认证失败的访问获得网站响应。正确认证的客户端仍可代理 TCP 和 UDP。不配置时，普通请求返回 404。

```json
{
  "masquerade": {
    "type": "proxy",
    "proxy": {"url": "https://bing.com", "rewriteHost": true}
  }
}
```

安装脚本默认使用上例。输入其他域名时，证书、客户端 `tls.server_name`（SNI）和伪装网址同时更新。客户端 `server` 仍为实际服务器地址。自签名证书不会因此获得浏览器信任。

- `proxy` 反向代理 HTTP 或 HTTPS 网站。`rewriteHost` 将 Host 改为目标主机。`xForwarded` 默认关闭，`insecure` 默认关闭并校验目标证书。
- `file` 通过 `file.dir` 指定公开网站目录。请勿把私钥或配置放在该目录内。
- `string` 通过 `string.content` 返回固定内容，可设置 `string.headers` 和 `string.statusCode`。

需要额外的 TCP 监听时，在 `masquerade` 内设置 `listenHTTP` 和 `listenHTTPS`（如 `:80`、`:443`）。两者都配置后可用 `forceHTTPS: true` 将 HTTP 重定向至 HTTPS。默认不额外监听 TCP 端口。

### QUIC接收窗口

Hysteria、Hysteria2、TUIC、Juicity、Naive HTTP/3等基于QUIC的入站和出站可设置接收窗口，数值为字节数或`"2MB"`这类字符串：

```json
{"type": "hysteria2", "tag": "proxy", "stream_receive_window": "2MB", "connection_receive_window": "8MB"}
```

- `stream_receive_window`：单个连接（流）未读取数据的上限，默认1MB，可设16KB-64MB。单连接吞吐约为“窗口÷往返延迟”，高延迟线路上调大可提高下载速度。
- `connection_receive_window`：同一QUIC连接所有流的总上限，默认4MB，可设64KB-64MB，且不能小于`stream_receive_window`。

窗口只在读取方处理不过来时才占用内存，每个QUIC连接最多占用约`connection_receive_window`大小。出站设置影响下载方向，入站设置影响上传方向；内存受限的设备不建议设得过大。

## TLS和密钥

- 服务端证书及私钥由`certificate_path`、`key_path`指定。
- 客户端的`server_name`用于证书名称校验和SNI。
- Reality、ECH、WireGuard等使用各自的密钥字段，参照对应示例。
- 使用`proxysail-core generate reality-keypair`或`generate ech-keypair public.example.com`生成对应密钥；生成结果需要妥善保存。

程序不会替换示例中的演示密码，也不会自动把本地监听改为公网监听。
