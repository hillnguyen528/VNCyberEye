#!/bin/sh
# Biên dịch cybereye-aiguard cho Windows / macOS / Linux (amd64 + arm64) vào dist/
#   ./build.sh [PUBKEY_BASE64]   — nhúng khoá công khai để agent luôn kiểm chữ ký chính sách
set -eu
cd "$(dirname "$0")/agent"
PUB=${1:-}
VER=$(git describe --tags --always 2>/dev/null || echo dev)
LDFLAGS="-s -w -X main.embeddedPubKey=$PUB"
mkdir -p ../dist
rm -f ../dist/aiguard-*   # tên cũ (trước khi đổi sang cybereye-aiguard)
for t in windows/amd64 windows/arm64 darwin/arm64 darwin/amd64 linux/amd64 linux/arm64; do
  os=${t%/*}; arch=${t#*/}; ext=; [ "$os" = windows ] && ext=.exe
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "$LDFLAGS" -o "../dist/cybereye-aiguard-$os-$arch$ext" .
  echo "dist/cybereye-aiguard-$os-$arch$ext"
done
