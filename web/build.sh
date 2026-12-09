#!/bin/sh
# Builds the browser version into web/: the engine compiled to WebAssembly
# and the Go runtime support file from the same toolchain. Serve web/ with
# any static server (for example: python3 -m http.server -d web 8000).
#   VERSION=0.9.0 web/build.sh   stamps the version shown on the page
set -eu
cd "$(dirname "$0")/.."
ldflags="-s -w"
if [ -n "${VERSION:-}" ]; then
  ldflags="$ldflags -X github.com/debugactiveprocess/MaldocTrace.Version=$VERSION"
  sed -i.bak "s/^const VERSION = '.*';/const VERSION = '$VERSION';/" web/sw.js && rm -f web/sw.js.bak
fi
GOOS=js GOARCH=wasm go build -trimpath -ldflags "$ldflags" -o web/maldoctrace.wasm ./cmd/maldoctrace-wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/
ls -l web/maldoctrace.wasm
