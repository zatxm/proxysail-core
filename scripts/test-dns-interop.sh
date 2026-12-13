#!/usr/bin/env bash
# Explicit Linux-only checks. The reference programs never enter the release build.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -s) == Linux ]] || { echo "DHCP and mDNS checks require Linux" >&2; exit 1; }
for tool in go unshare nsenter mount ip dnsmasq avahi-daemon; do
  command -v "$tool" >/dev/null || { echo "Missing test tool: $tool" >&2; exit 1; }
done
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
export TMPDIR="$stage" GOWORK=off CGO_ENABLED=0
# Reuse existing verified archives, but keep new downloads and builds temporary.
export GOPROXY="file://$(go env GOMODCACHE)/cache/download,$(go env GOPROXY)"
export GOMODCACHE="$stage/modules" GOCACHE="$stage/cache"
if [[ -z ${PROXYSAIL_TEST_SINGBOX15:-} ]]; then
  version=1.15.0-alpha.13
  arch=$(go env GOARCH)
  case "$arch" in
    amd64) digest=bfc39f643a5ecc1b702c5723ff662e61dde813f12b3af0d0cfce4f629ff74047 ;;
    arm64) digest=6347b1405ec7e1b02fbed77f3b9ae12ba494cc3eb9f47c4adb6877c807a64bf5 ;;
    *) echo 'Set PROXYSAIL_TEST_SINGBOX15 for this architecture' >&2; exit 1 ;;
  esac
  name="sing-box-$version-linux-$arch"
  curl -fsSL --retry 2 --connect-timeout 15 --max-time 180 \
    "https://github.com/SagerNet/sing-box/releases/download/v$version/$name.tar.gz" -o "$stage/reference.tar.gz"
  echo "$digest  $stage/reference.tar.gz" | sha256sum -c -
  export PROXYSAIL_TEST_SINGBOX15="$stage/sing-box"
  tar -xOzf "$stage/reference.tar.gz" "$name/sing-box" > "$PROXYSAIL_TEST_SINGBOX15"
  chmod 700 "$PROXYSAIL_TEST_SINGBOX15"
fi
if [[ -z ${PROXYSAIL_TEST_TAILSCALE:-} ]]; then
  export PROXYSAIL_TEST_TAILSCALE="$stage/tailscale-reference"
  go build -C tests/tailscale-reference -mod=readonly -modcacherw -trimpath -o "$PROXYSAIL_TEST_TAILSCALE" .
fi
checks='TestDHCPDNSMasq|TestMDNSAvahi|TestModernSRSCompilerOfficial15|TestTailscaleDNSExitReference|TestTailscaleDNSReference'
go test -mod=readonly -modcacherw -count=1 -timeout=3m -v ./native -run "^($checks)$" | tee "$stage/results"
# A skipped or renamed reference check should not appear as a successful run.
for test in ${checks//|/ }; do
  grep -q "^--- PASS: $test " "$stage/results" || { echo "Did not pass: $test" >&2; exit 1; }
done
