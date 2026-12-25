#!/usr/bin/env bash
set -euo pipefail

arch=${1:?architecture}
version=${2:?version}
packages=$(cd "${3:?installer directory}" && pwd)
case "$arch" in
  amd64) machine=x86_64; arch_image=archlinux:base ;;
  arm64) machine=aarch64; arch_image=ghcr.io/menci/archlinuxarm:base ;;
  *) exit 2 ;;
esac
[[ $(uname -m) == "$machine" ]]
cd "$(dirname "$0")/.."

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
# Minimal images can omit installed documentation. Verify each package's payload directly.
example=usr/share/doc/proxysail-core/independent-client.json
deb="$packages/proxysail-core_${version}_$arch.deb"
[[ $(dpkg-deb -f "$deb" Architecture) == "$arch" && $(dpkg-deb -f "$deb" Version) == "$version" ]]
dpkg-deb -x "$deb" "$stage"
cmp examples/independent-client.json "$stage/$example"
python3 tests/check-release.py "$stage/usr/bin/proxysail-core" "$version"
# Exercise the same process substitution as the curl one-liner without a live download.
printf '1,2,3\n\n\n\nsite.example\n30\n' | bash <(cat scripts/install-server.sh) \
  --tls-fragment --fragment-length 128-256 --fragment-interval 1-3 --record-fragment \
  --mixed-sni-case --padding-size 1-1500 \
  --binary "$stage/usr/bin/proxysail-core" --host 127.0.0.1 --output "$stage/profiles" > "$stage/client.json"
cmp "$stage/client.json" "$stage/profiles/client.json"
python3 - "$stage/profiles" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
ss, hy, trojan = json.loads((root / 'server.json').read_text())['inbounds']
profile = json.loads((root / 'client.json').read_text())
assert [o['tag'] for o in profile['outbounds']] == [
    'shadowsocks-127.0.0.1', 'hysteria2-127.0.0.1', 'trojan-127.0.0.1',
]
assert profile['route']['final'] == profile['outbounds'][0]['tag']
client = profile['outbounds'][1]
assert ss['method'] == 'xchacha20-ietf-poly1305'
assert hy['tls'] == trojan['tls']
assert 'mixed_sni_case' not in hy['tls'] and 'padding_size' not in hy['tls']
for node in profile['outbounds'][1:]:
    assert node['tls']['mixed_sni_case'] and node['tls']['padding_size'] == '1-1500'
assert 'fragment' not in hy['tls'] and 'tls' not in profile['outbounds'][0]
assert client['tls']['fragment'] and client['tls']['fragment_length'] == '128-256'
assert client['tls']['fragment_interval'] == '1-3' and 'record_fragment' not in client['tls']
assert profile['outbounds'][2]['tls']['record_fragment']
assert hy['masquerade'] == {'type': 'proxy', 'proxy': {'url': 'https://site.example', 'rewriteHost': True}}
assert client['server'] == '127.0.0.1' and client['tls']['server_name'] == 'site.example'
assert client['password'] == hy['users'][0]['password'] and client['tls']['certificate_sha256']
PY
portable="proxysail-core-$version-linux-$arch"
tar -xzf "$packages/$portable.tar.gz" -C "$stage"
cmp "$stage/$portable/bin/proxysail-core" "$stage/usr/bin/proxysail-core"
cmp examples/independent-client.json "$stage/$portable/${example#usr/}"
tar --zstd -xOf "$packages/proxysail-core-$version-1-$machine.pkg.tar.zst" "$example" | cmp examples/independent-client.json -

for image in ubuntu:24.04 fedora:44 opensuse/tumbleweed:latest "$arch_image"; do
  echo "Testing $image/$arch"
  docker run --rm -i --platform "linux/$arch" --mount "type=bind,src=$packages,dst=/packages,readonly" \
    --mount "type=bind,src=$PWD/scripts/install-server.sh,dst=/install-server.sh,readonly" \
    "$image" bash -euo pipefail -s -- "$image" "$arch" "$machine" "$version" "$example" <<'TEST'
image=$1 arch=$2 machine=$3 version=$4 example=$5
trap 'echo "Installer test failed in $image at line $LINENO: $BASH_COMMAND" >&2' ERR
[[ $(uname -m) == "$machine" ]]
case "$image" in
  ubuntu:*) dpkg -i "/packages/proxysail-core_${version}_$arch.deb" ;;
  fedora:*|opensuse/*)
    package="/packages/proxysail-core-$version-1.$machine.rpm"
    files=$(rpm -qlp --dump "$package")
    example_size=0
    while read -r path size _; do
      if [[ $path == "/$example" ]]; then
        example_size=$size
        break
      fi
    done <<< "$files"
    ((example_size > 0))
    rpm -i "$package"
    ;;
  *)
    flags=(--noconfirm)
    # Docker on the ARM runner does not allow pacman's nested Landlock sandbox.
    if [[ $arch == arm64 ]]; then flags+=(--disable-sandbox-filesystem); fi
    pacman -U "${flags[@]}" "/packages/proxysail-core-$version-1-$machine.pkg.tar.zst"
    ;;
esac
[[ $(proxysail-core version) == "proxysail-core $version" ]]
if [[ $image == ubuntu:* ]]; then
  # Exercise the real removal paths inside the disposable container, without PID 1.
  unit=/etc/systemd/system/proxysail-core.service
  link=/etc/systemd/system/multi-user.target.wants/proxysail-core.service
  mkdir -p /run/systemd/system /etc/proxysail-core /usr/local/lib/proxysail-core "$(dirname "$link")"
  echo 'ExecStart=/usr/local/lib/proxysail-core/proxysail-core server -c server.json' > "$unit"
  echo 'LoadCredential=server.json:/etc/proxysail-core/server.json' >> "$unit"
  touch /etc/proxysail-core/server.key /usr/local/lib/proxysail-core/proxysail-core
  ln -s "$unit" "$link"
  systemctl() {
    case $1 in
      show) if [[ -e $unit_file ]]; then echo "$unit_file"; fi ;;
      is-failed) return 1 ;;
      stop|disable|daemon-reload) echo "$1" >> /run/actions ;;
      *) return 1 ;;
    esac
  }
  export -f systemctl
  bash /install-server.sh --uninstall <<<no
  [[ -e /etc/proxysail-core/server.key && ! -e /run/actions ]]
  bash /install-server.sh --uninstall <<<yes
  [[ $(cat /run/actions) == $'stop\ndisable\ndaemon-reload' && ! -L $link && ! -e $unit ]]
  [[ ! -e /etc/proxysail-core && ! -e /usr/local/lib/proxysail-core && -x /usr/bin/proxysail-core ]]
  bash /install-server.sh --uninstall </dev/null
fi
case "$image" in
  ubuntu:*) dpkg --purge proxysail-core ;;
  fedora:*|opensuse/*) rpm -e proxysail-core ;;
  *) pacman -R --noconfirm proxysail-core ;;
esac
test ! -e /usr/bin/proxysail-core
TEST
done
