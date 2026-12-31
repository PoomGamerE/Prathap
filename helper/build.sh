#!/bin/sh
# Build the helper for Windows and Linux (x86-64) from any machine. Needs Go, pkg-config and
# Zig, whose C compiler targets an old glibc so that the program runs on older systems too.
#
#   VERSION=0.1.0 ./build.sh [output folder]
set -eu
cd "$(dirname "$0")"
out=$(mkdir -p "${1:-bin}" && cd "${1:-bin}" && pwd)
temp=$(mktemp -d)
trap 'rm -r "$temp"' EXIT
flags="-s -w -X main.version=${VERSION:-dev}"
target=x86_64-linux-gnu.2.28

CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
	go build -trimpath -ldflags "$flags" -o "$out/prathap-key-windows-amd64.exe" .

zig cc -target "$target" -shared -Wl,-soname,libpcsclite.so.1 -o "$temp/libpcsclite.so" pcsc/stub.c
cat > "$temp/libpcsclite.pc" <<EOF
Name: PCSC Lite
Description: headers and a stand-in library for linking
Version: 2.0.3
Libs: -L$temp -lpcsclite
Cflags: -I$PWD/pcsc/include -I$PWD/pcsc/include/PCSC
EOF
printf '#!/bin/sh\nexec zig cc -target %s "$@"\n' "$target" > "$temp/cc"
chmod +x "$temp/cc"
CC="$temp/cc" PKG_CONFIG_LIBDIR="$temp" CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
	go build -trimpath -ldflags "$flags" -o "$out/prathap-key-linux-amd64" .
