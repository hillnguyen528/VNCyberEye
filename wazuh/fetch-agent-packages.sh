#!/bin/sh
# Tải bộ cài Wazuh agent về MÁY CHỦ VNCyberEye (một lần, máy chủ cần Internet) để máy trong mạng nội bộ cài mà không cần Internet.
#   sh wazuh/fetch-agent-packages.sh [thư-mục]     (mặc định data/agent-packages; chạy lại chỉ tải tệp còn thiếu / sai)
# Mỗi tệp được kiểm SHA-512 với mã do Wazuh công bố (packages.wazuh.com/4.x/checksums) TRƯỚC khi nhận; sai là xoá, dừng.
# Ghi manifest.json {tệp: {sha256, size, os, arch}}: dashboard đọc để phát tệp (/api/vncybereye/tai/<tệp>)
# và đưa SHA-256 vào lệnh cài — máy cài tự kiểm lại, nên tải qua chứng chỉ tự ký vẫn an toàn.
set -eu
V=4.14.11
D=${1:-data/agent-packages}
B=https://packages.wazuh.com/4.x
mkdir -p "$D"
sha512() { if command -v sha512sum >/dev/null 2>&1; then sha512sum "$1" | cut -d' ' -f1; else shasum -a 512 "$1" | cut -d' ' -f1; fi; }
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
size() { wc -c < "$1" | tr -d ' '; }
LIST="apt/pool/main/w/wazuh-agent/wazuh-agent_${V}-1_amd64.deb linux amd64
apt/pool/main/w/wazuh-agent/wazuh-agent_${V}-1_arm64.deb linux arm64
yum/wazuh-agent-${V}-1.x86_64.rpm linux amd64
yum/wazuh-agent-${V}-1.aarch64.rpm linux arm64
windows/wazuh-agent-${V}-1.msi windows amd64
macos/wazuh-agent-${V}-1.intel64.pkg macos amd64
macos/wazuh-agent-${V}-1.arm64.pkg macos arm64"
M="{\"version\": \"$V\", \"files\": {"; SEP=
echo "$LIST" | { while read -r u os arch; do
  f=${u##*/}
  want=$(curl -fsSL "$B/checksums/wazuh/$V/$f.sha512" | awk '{print $1}')
  [ ${#want} = 128 ] || { echo "không lấy được mã kiểm của $f"; exit 1; }
  if [ ! -f "$D/$f" ] || [ "$(sha512 "$D/$f")" != "$want" ]; then
    echo "tải ${f}…"; curl -fsSL "$B/$u" -o "$D/$f.part"
    [ "$(sha512 "$D/$f.part")" = "$want" ] || { rm -f "$D/$f.part"; echo "SAI mã kiểm: $f — không nhận tệp"; exit 1; }
    mv "$D/$f.part" "$D/$f"
  fi
  M="$M$SEP\"$f\": {\"sha256\": \"$(sha256 "$D/$f")\", \"size\": $(size "$D/$f"), \"os\": \"$os\", \"arch\": \"$arch\"}"; SEP=", "
done
echo "$M}}" > "$D/manifest.json.part" && mv "$D/manifest.json.part" "$D/manifest.json"; }
chmod -R a+rX "$D"
echo "Xong: $(ls "$D" | grep -vc manifest) bộ cài Wazuh agent $V trong $D (đã kiểm SHA-512)."
