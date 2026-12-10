#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o build/proxysail-core ./cmd/proxysail-core

# Check the linked package graph, rather than assuming unused go.mod entries are linked.
go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./cmd/proxysail-core > build/dependencies.txt
if grep -Ev '^(github.com/zatxm/proxysail-core/v26/(native|internal/nativecmd|cmd/proxysail-core)|go.uber.org/(zap|multierr)(/.*)?|github.com/andybalholm/brotli(/matchfinder)?|github.com/klauspost/compress(/(zstd(/internal/xxhash)?|fse|huff0|internal/(cpuinfo|le|raceinfo|snapref|regmask)))?)?$' build/dependencies.txt; then
  echo 'Independent build unexpectedly imports an unapproved third-party package' >&2
  exit 1
fi
sha256sum build/proxysail-core > build/SHA256SUMS
