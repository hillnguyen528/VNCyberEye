#!/bin/sh
# CyberEye-aiguard — cài trên macOS 13+ (chạy bằng sudo)
#   sudo ./install.sh cybereye-aiguard-darwin-arm64 [PUBKEY_BASE64]
# Sau khi cài: cấp Full Disk Access cho /Library/VNCyberEye/aiguard/cybereye-aiguard qua MDM (PPPC profile)
# để đọc được dòng lệnh/đường dẫn của mọi tiến trình và thư mục người dùng.
set -eu
BIN=${1:?Cần đường dẫn binary cybereye-aiguard}
PUB=${2:-}
DIR=/Library/VNCyberEye/aiguard
LOGS=/Library/Logs/VNCyberEye
PLIST=/Library/LaunchDaemons/vn.vncybereye.aiguard.plist
HERE=$(cd "$(dirname "$0")" && pwd)


install -d -o root -g wheel -m 755 /Library/VNCyberEye "$DIR"
install -d -o root -g wheel -m 750 "$LOGS"
install -o root -g wheel -m 755 "$BIN" "$DIR/cybereye-aiguard"
xattr -d com.apple.quarantine "$DIR/cybereye-aiguard" 2>/dev/null || true

cp "$HERE/vn.vncybereye.aiguard.plist" "$PLIST"
if [ -n "$PUB" ]; then
  /usr/libexec/PlistBuddy -c "Add :ProgramArguments: string -pubkey" -c "Add :ProgramArguments: string $PUB" "$PLIST"
fi
chown root:wheel "$PLIST"; chmod 644 "$PLIST"
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"
echo "Đã cài CyberEye-aiguard. Sự kiện: $LOGS/aiguard-events.json"
