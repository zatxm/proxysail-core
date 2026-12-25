#!/usr/bin/env bash
# bash <(curl -fsSL https://raw.githubusercontent.com/zatxm/proxysail-core/main/scripts/install-server.sh)
# Parse the whole installer before running it. A process-substitution path
# such as /dev/fd/63 cannot be reopened after sudo closes inherited FDs.
install_server() {
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
name=proxysail-core
unit=$name.service
unit_file=/etc/systemd/system/$unit
config=/etc/$name
program=/usr/local/lib/$name
host='' binary='' output='' show_client=0 uninstall=0
fragment=0 record=0 length='' interval='' packets='' fallback=''
mixed_sni=0 padding=''
args=("$@")

die() { echo "$*" >&2; exit 1; }
download() {
  local arch base file sha tool
  for tool in curl tar sha256sum; do
    command -v "$tool" >/dev/null || die "自动下载需要先安装 $tool"
  done
  case $(uname -m) in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "此架构请使用 --binary 指定本地 Core" ;;
  esac
  base=https://github.com/zatxm/proxysail-core/releases
  local -a curl_cmd=(curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 2 --max-time 180)
  echo '正在下载并校验 ProxySail Core…' >&2
  "${curl_cmd[@]}" "$base/latest/download/SHA256SUMS" -o "$work/sums"
  read -r sha file < <(awk -v suffix="-linux-$arch.tar.gz" 'index($2,suffix) {print $1,$2;exit}' "$work/sums") ||
    die "未找到适用于 linux/$arch 的正式版，请使用 --binary 指定本地 Core"
  [[ $sha =~ ^[a-f0-9]{64}$ && $file =~ ^proxysail-core-([0-9]+\.[0-9]+\.[0-9]+)-linux-$arch\.tar\.gz$ ]] ||
    die "发布包名或校验值不正确"
  echo "从 GitHub Releases 下载 $file" >&2
  "${curl_cmd[@]}" "$base/download/v${BASH_REMATCH[1]}/$file" -o "$work/core.tar.gz"
  printf '%s  %s\n' "$sha" "$work/core.tar.gz" | sha256sum -c - >&2
  tar -xOzf "$work/core.tar.gz" "${file%.tar.gz}/bin/$name" > "$work/$name"
  chmod 700 "$work/$name"
  binary=$work/$name
}

supports_masquerade() {
  "$binary" protocols | python3 -I -c 'import json,sys
sys.exit(not any(p.get("type") == "hysteria2" and "proxy" in p.get("masquerade", []) for p in json.load(sys.stdin)))'
}

usage() {
  cat >&2 <<'HELP'
用法：bash install-server.sh [--host 公网IP或域名] [--binary 本地程序]
      bash install-server.sh --output 新目录 [--host 地址] [--binary 本地程序]
      bash install-server.sh --client
      bash install-server.sh --uninstall
选择协议（多选用空格或逗号），逐项填写端口或回车采用随机空闲端口。
TLS 协议共用一套证书，客户端 TLS 名称与证书域名一致。
默认自动识别服务器地址，优先使用已安装的 Core，缺少时下载并校验正式版。
--output 只生成和验证配置，不安装或启动服务。--client 重新输出已安装的客户端配置。
--tls-fragment 为客户端启用 TLS 分片，支持 TCP TLS、Hysteria2 和 TUIC。
  --fragment-length 字节范围  --fragment-interval 毫秒范围（如 0 或 1-3）
  --fragment-packets tlshello或序号范围  --fragment-fallback-delay 时长（仅 TCP）
--record-fragment 为 TCP TLS 客户端启用记录分片。
--mixed-sni-case 随机混合客户端 SNI 的大小写。
--padding-size 字节数或范围  填充客户端握手，支持 1–1500，如 64 或 128-256。
--uninstall 确认后停止服务、取消自启并永久删除安装目录、配置、证书及密钥。
HELP
}
while (($#)); do
  case $1 in
    --host|--binary|--output|--fragment-length|--fragment-interval|--fragment-packets|--fragment-fallback-delay|--padding-size)
      [[ -n ${2:-} ]] || die "$1 需要参数"
      case $1 in
        --host) host=$2 ;;
        --binary) binary=$2 ;;
        --output) output=$2 ;;
        --fragment-length) length=$2 ;;
        --fragment-interval) interval=$2 ;;
        --fragment-packets) packets=$2 ;;
        --fragment-fallback-delay) fallback=$2 ;;
        --padding-size) padding=$2 ;;
      esac
      shift 2 ;;
    --client) show_client=1; shift ;;
    --uninstall) uninstall=1; shift ;;
    --tls-fragment) fragment=1; shift ;;
    --record-fragment) record=1; shift ;;
    --mixed-sni-case) mixed_sni=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done
[[ $(uname -s) == Linux ]] || die "仅适用于 Linux"
if (( (uninstall || show_client) && ${#args[@]} != 1 )); then
  die "--uninstall 和 --client 必须单独使用"
fi
if [[ $fragment == 0 && -n $length$interval$packets$fallback ]]; then
  die "设置分片参数需要同时指定 --tls-fragment"
fi
if ((show_client)); then
  if ((EUID != 0)); then exec sudo -- cat "$config/client.json"; fi
  exec cat "$config/client.json"
fi
if [[ -z $output ]] && ((EUID != 0)); then
  command -v sudo >/dev/null || die "管理服务需要 root 权限"
  [[ -t 0 ]] || die "自动提权需要终端，请在交互终端运行或使用 root"
  echo "管理服务需要管理员权限，将通过 sudo 继续。" >&2
  # Pass the downloaded function over stdin exactly once. Reattach the
  # terminal for prompts, and pass arguments separately from the script.
  { declare -f install_server; echo 'install_server "$@" </dev/tty'; } |
    sudo -- bash -s -- "${args[@]}"
  return
fi
if ((uninstall)); then
  [[ -d /run/systemd/system ]] || die "需要正在运行的 systemd"
  link=/etc/systemd/system/multi-user.target.wants/$unit
  for dir in "$config" "$program"; do
    [[ ! -L $dir && ( ! -e $dir || -d $dir ) ]] || die "目录异常，已取消卸载：$dir"
    # --one-file-system alone cannot protect bind mounts on the same device.
    awk -v dir="$dir" '$5 == dir || index($5, dir "/") == 1 { exit 1 }' /proc/self/mountinfo ||
      die "目录含挂载点或无法检查挂载状态，已取消卸载：$dir"
  done
  path=$(systemctl show -p FragmentPath --value "$unit")
  [[ -z $path || $path == "$unit_file" ]] || die "同名服务来自其他位置，未删除：$path"
  if [[ -e $unit_file || -L $unit_file ]]; then
    [[ -f $unit_file && ! -L $unit_file ]] &&
      grep -Fxq "ExecStart=$program/$name server -c server.json" "$unit_file" &&
      grep -Fxq "LoadCredential=server.json:$config/server.json" "$unit_file" ||
      die "同名服务并非由此脚本安装，未删除"
  else
    [[ ! -d $program || -f $program/$name ]] || die "未能识别程序目录，未删除"
    [[ ! -d $config || -f $config/server.json || -f $config/client.json ]] || die "未能识别配置目录，未删除"
    if [[ ! -d $config && ! -d $program && ! -L $link && -z $path ]]; then
      echo "未安装 ProxySail Core 服务。"
      return 0
    fi
  fi
  if [[ -L $link && $(realpath -m -- "$link") != "$unit_file" ]]; then
    die "同名自启链接指向其他服务，未删除"
  fi
  echo "将停止 $unit、取消自启，永久删除 $unit_file、$config 和 $program 下的全部数据（含密钥和备份）。" >&2
  read -r -p "确认卸载？输入 yes 继续：" answer || return 1
  if [[ $answer != yes ]]; then echo "已取消卸载。" >&2; return 0; fi
  if [[ -n $path || -f $unit_file ]]; then
    if [[ -z $path ]]; then systemctl daemon-reload; fi
    systemctl stop "$unit"
    if systemctl is-failed --quiet "$unit"; then systemctl reset-failed "$unit"; fi
    if [[ -f $unit_file ]]; then systemctl disable "$unit"; fi
  fi
  if [[ -L $link ]]; then rm -f -- "$link"; fi
  rm -rf --one-file-system -- "$config" "$program"
  rm -f -- "$unit_file"
  systemctl daemon-reload
  echo "ProxySail Core 服务和安装数据已删除。"
  return 0
fi
python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null ||
  die "请先安装 Python 3.8 或更高版本"
if [[ -z $output ]]; then
  [[ -d /run/systemd/system ]] || die "需要正在运行的 systemd"
  version=$(systemctl --version | awk 'NR==1 {print $2}')
  [[ $version =~ ^[0-9]+$ && $version -ge 247 ]] || die "需要 systemd 247 或更高版本"
  [[ $(systemctl show -p LoadState --value "$unit") == not-found &&
     ! -e $unit_file && ! -L $unit_file && ! -e $config && ! -e $program ]] ||
    die "发现已有服务或文件，未覆盖。使用 --client 查看已安装的客户端配置。"
else
  [[ ! -e $output && ! -L $output ]] || die "输出目录已存在，未覆盖"
fi

work=$(mktemp -d /tmp/proxysail-install.XXXXXXXX)
created_program=0 created_config=0 created_unit=0
cleanup() {
  set +e
  if ((created_unit)); then
    systemctl disable --now "$unit" >&2
    rm -f -- "$unit_file"
    systemctl daemon-reload
  fi
  if ((created_config)); then
    rm -f -- "$config"/{server.json,server.crt,server.key,client.json}
    rmdir -- "$config"
  fi
  if ((created_program)); then
    rm -f -- "$program/$name"
    rmdir -- "$program"
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

if [[ -n $binary ]]; then
  source=local
  echo "使用指定的 Core：$binary" >&2
elif binary=$(type -P "$name"); then
  source=installed
  echo "使用已安装的 Core：$binary" >&2
else
  source=download
  download
fi
[[ -f $binary && -x $binary ]] || die "Core 程序不可执行：$binary"
binary=$(realpath -- "$binary")

# Keep the script self-contained. Python's standard library handles JSON,
# IP addresses, random credentials and independent TCP/UDP bind checks.
python3 -I - "$work" "$host" "$fragment" "$record" "$length" "$interval" "$packets" "$fallback" "$mixed_sni" "$padding" 3<&0 <<'PY'
import base64, hashlib, ipaddress, json, os, re, secrets, socket, ssl, subprocess, sys, uuid
from pathlib import Path

root, host, fragment, record, length, interval, packets, fallback, mixed_sni, padding = sys.argv[1:]
os.chdir(root)
answers = os.fdopen(3)
def say(text):
    print(text, file=sys.stderr, flush=True)

def ask(prompt):
    print(prompt, end="", file=sys.stderr, flush=True)
    line = answers.readline()
    if not line:
        sys.exit("输入结束，已取消安装")
    return line.strip()

# Type, display name, listening sockets.
protocols = [
    ("shadowsocks", "Shadowsocks", "TCP/UDP"),
    ("hysteria2", "Hysteria2", "UDP"),
    ("trojan", "Trojan + TLS", "TCP"),
    ("vless", "VLESS + TLS", "TCP"),
    ("vmess", "VMess + TLS", "TCP"),
    ("tuic", "TUIC v5", "UDP"),
    ("anytls", "AnyTLS", "TCP"),
    ("snell", "Snell v6", "TCP"),
    ("brook", "Brook", "TCP/UDP"),
    ("juicity", "Juicity", "UDP"),
    ("http", "HTTPS", "TCP"),
    ("socks", "SOCKS5 + TLS", "TCP"),
    ("naive", "NaiveProxy (HTTP/2)", "TCP"),
    ("trusttunnel", "TrustTunnel (HTTP/2)", "TCP"),
    ("mieru", "Mieru", "TCP"),
]
for i, (_, label, net) in enumerate(protocols, 1):
    say(f"{i:2}. {label:<22} {net}")
while True:
    items = re.split(r"[,，\s]+", ask("启用协议（编号，可多选，例如 1,2,3，全部输入 all）："))
    if items == ["all"]:
        chosen = protocols
        break
    if all(x in {str(i) for i in range(1, len(protocols)+1)} for x in items):
        chosen = [protocols[int(x)-1] for x in dict.fromkeys(items)]
        break
    say("请输入列表中的协议编号。")

def detect_host():
    # A UDP connect selects a route without sending any data.
    for family, dest in [(socket.AF_INET, "1.1.1.1"), (socket.AF_INET6, "2606:4700:4700::1111")]:
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((dest, 443))
                ip = ipaddress.ip_address(s.getsockname()[0])
            if ip.is_global:
                return str(ip)
        except OSError:
            pass
    say("未找到本机公网地址，尝试通过 api64.ipify.org 查询出口 IP。")
    try:
        result = subprocess.check_output(["curl", "-q", "-fsS", "--noproxy", "*", "--max-time", "8",
                                          "https://api64.ipify.org"], text=True)
        ip = ipaddress.ip_address(result.strip())
        if ip.is_global:
            say("如服务器位于 NAT 后，请确认端口已映射到本机。")
            return str(ip)
    except (OSError, ValueError, subprocess.CalledProcessError):
        pass
    sys.exit("未能识别公网地址，请用 --host 指定客户端可访问的 IP 或域名。")

def subject_alt_name(value):
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        if (len(value) <= 253 and not re.fullmatch(r"[0-9.]+", value) and
            all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", x) for x in value.split("."))):
            return "DNS:" + value
    else:
        if not (addr.is_unspecified or addr.is_multicast or "%" in value):
            return "IP:" + value
    return None

host = host or detect_host()
if not subject_alt_name(host):
    sys.exit("--host 只接受 IP 或域名，不含协议、端口或路径")
listen = "::" if socket.has_dualstack_ipv6() else "0.0.0.0"
if ":" in host and listen != "::":
    listen = "::"
ports = set()
def available(port, net):
    for n in net.split("/"):
        if (n, port) in ports:
            return False
        family = socket.AF_INET6 if listen == "::" else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_STREAM if n == "TCP" else socket.SOCK_DGRAM) as s:
                if family == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                s.bind((listen, port))
        except OSError:
            return False
    return True

def choose_port(label, net):
    for _ in range(128):
        default = 10000 + secrets.randbelow(20000)
        if available(default, net) and all(p != default for _, p in ports):
            break
    else:
        sys.exit(f"未找到可用的 {net} 端口，请检查监听地址 {listen}")
    while True:
        raw = ask(f"{label} {net} 端口 [{default}]：") or str(default)
        if not re.fullmatch(r"[0-9]{1,5}", raw) or not 1 <= int(raw) <= 65535:
            say("请输入 1–65535 之间的整数。")
            continue
        port = int(raw)
        if not available(port, net):
            say(f"{port}/{net} 不可用或已占用，请换一个端口。")
            continue
        ports.update((n, port) for n in net.split("/"))
        return port

selected = [(kind, choose_port(label, net)) for kind, label, net in chosen]
non_tls = {"shadowsocks", "brook", "snell", "mieru"}
quic_tls = {"hysteria2", "tuic", "juicity"}
tls_kinds = {kind for kind, _ in selected} - non_tls
if (fragment == "1" or mixed_sni == "1" or padding) and not tls_kinds - {"juicity"}:
    sys.exit("已选协议不支持指定的 TLS 握手设置")
if (record == "1" or fallback or packets not in ("", "tlshello")) and not tls_kinds - quic_tls:
    sys.exit("记录分片、回退延迟和数据包序号需要 TCP TLS 协议")
if any(kind not in non_tls for kind, _ in selected):
    hy2 = any(kind == "hysteria2" for kind, _ in selected)
    default_name = "bing.com" if hy2 else host
    if hy2:
        say("Hysteria2 伪装网址使用 https://证书域名，自动改写 Host。")
    while True:
        server_name = (ask(f"共用证书域名 [{default_name}]：") or default_name).lower()
        san = subject_alt_name(server_name)
        if san and (not hy2 or san.startswith("DNS:")):
            break
        say("请输入有效域名，不含协议、端口或路径。")
    while True:
        days = ask("证书有效期（天，1–3650）[365]：") or "365"
        if re.fullmatch(r"[0-9]{1,4}", days) and 1 <= int(days) <= 3650:
            break
        say("有效期须为 1–3650 天。")
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-sha256", "-days", str(int(days)), "-subj", "/CN="+server_name[:64],
                        "-addext", "subjectAltName="+san, "-keyout", "server.key", "-out", "server.crt"],
                       check=True, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        sys.exit("证书生成失败，请检查 OpenSSL（需要 1.1.1 或更高版本）")
    der = ssl.PEM_cert_to_DER_cert(Path("server.crt").read_text())
    pin = base64.b64encode(hashlib.sha256(der).digest()).decode()

say(f"客户端连接地址：{host}")
ins, outs = [], []
for kind, port in selected:
    incoming = dict(type=kind, tag=kind, listen=listen, listen_port=port)
    outgoing = dict(type=kind, tag=f"{kind}-{host}", server=host, server_port=port)
    if kind not in non_tls:
        incoming["tls"] = dict(enabled=True, certificate_path="server.crt", key_path="server.key")
        outgoing["tls"] = dict(enabled=True, server_name=server_name, certificate_sha256=[pin])
        tls = outgoing["tls"]
        if mixed_sni == "1" and kind != "juicity":
            tls["mixed_sni_case"] = True
        if padding and kind != "juicity":
            tls["padding_size"] = padding
        if fragment == "1" and kind != "juicity":
            tls["fragment"] = True
            if length:
                tls["fragment_length"] = length
            if interval:
                tls["fragment_interval"] = interval
            if kind not in quic_tls:
                if packets:
                    tls["fragment_packets"] = packets
                if fallback:
                    tls["fragment_fallback_delay"] = fallback
        if record == "1" and kind not in quic_tls:
            tls["record_fragment"] = True
    auth = {}
    if kind in ("vmess", "vless", "tuic", "juicity"):
        auth["uuid"] = str(uuid.uuid4())
    if kind not in ("vmess", "vless"):
        auth["password"] = secrets.token_urlsafe(32)
    if kind in ("http", "socks", "naive", "trusttunnel", "mieru"):
        auth["username"] = "client"
    if kind in ("shadowsocks", "brook", "snell"):
        incoming.update(auth)
    else:
        incoming["users"] = [auth]
    outgoing.update(auth)
    if kind == "shadowsocks":
        # Core binds TCP and UDP together for a native Shadowsocks inbound.
        incoming["method"] = outgoing["method"] = "xchacha20-ietf-poly1305"
    elif kind == "snell":
        incoming["version"] = outgoing["version"] = "6"
        outgoing["multiplex"] = {"enabled": True}
    elif kind == "tuic":
        outgoing["udp_relay_mode"] = "native"
    elif kind == "hysteria2":
        website = "https://" + server_name
        incoming["masquerade"] = dict(type="proxy", proxy=dict(url=website, rewriteHost=True))
        say(f"Hysteria2 伪装网址：{website}")
    elif kind == "naive":
        incoming["network"] = "tcp"
    elif kind == "trusttunnel":
        incoming["http_version"] = outgoing["http_version"] = 2
    ins.append(incoming)
    outs.append(outgoing)

server = dict(inbounds=ins, outbounds=[dict(type="direct", tag="direct")], route=dict(final="direct"))
client = dict(inbounds=[dict(type="mixed", tag="local", listen="127.0.0.1", listen_port=1080)],
              outbounds=outs, route=dict(final=outs[0]["tag"]))
for name, data in [("server", server), ("client", client)]:
    Path(name+".json").write_text(json.dumps(data, indent=2)+"\n")
Path("ports").write_text(" ".join(f"{port}/{net}" for net, port in sorted(ports)))
PY

if grep -q '"masquerade"' "$work/server.json" && ! supports_masquerade; then
  if [[ $source == installed ]]; then
    echo "已安装的 Core 不支持 Hysteria2 网站伪装，尝试获取最新版。" >&2
    download
  fi
  supports_masquerade || die "此 Core 版本不支持 Hysteria2 网站伪装，请用 --binary 指定新版程序。"
fi
(cd "$work" && "$binary" check -c server.json && "$binary" check -c client.json) >&2
files=(server.json client.json)
if [[ -f $work/server.crt ]]; then files+=(server.crt server.key); fi

if [[ -n $output ]]; then
  config=$output
else
  [[ -d /usr/local/lib ]] || mkdir -p -m755 /usr/local/lib
  mkdir -m755 "$program"
  created_program=1
  install -m755 "$binary" "$program/$name"
fi
mkdir -m700 -- "$config"
created_config=1
for file in "${files[@]}"; do install -m600 -- "$work/$file" "$config/$file"; done

if [[ -z $output ]]; then
  {
    cat <<EOF
[Unit]
Description=ProxySail Core server
After=network.target

[Service]
Type=exec
DynamicUser=yes
LoadCredential=server.json:$config/server.json
EOF
    if [[ -f $config/server.crt ]]; then
      echo "LoadCredential=server.crt:$config/server.crt"
      echo "LoadCredential=server.key:$config/server.key"
    fi
    cat <<EOF
WorkingDirectory=%d
ExecStart=$program/$name server -c server.json
Restart=on-failure
RestartSec=3s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
  } > "$work/$unit"
  install -m644 "$work/$unit" "$unit_file"
  created_unit=1
  systemctl daemon-reload
  systemctl start "$unit" >&2
  sleep 1
  systemctl is-active --quiet "$unit" || die "服务启动失败，请检查 journalctl -u $unit"
  systemctl enable "$unit" >&2
  echo "服务已启动并设为开机启动。管理命令：systemctl {status|restart|stop} $unit" >&2
fi
created_program=0 created_config=0 created_unit=0
echo "请在防火墙和安全组放行：$(cat "$work/ports")" >&2
echo "客户端配置：$config/client.json（含凭据，请妥善保管）。默认使用第一个协议。" >&2
cat -- "$config/client.json"
}

install_server "$@"
