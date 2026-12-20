#!/bin/sh
# Cài thử CyberEye-aiguard trên MỘT máy Mac và nối về VNCyberEye. Chạy bằng sudo:
#   sudo sh ai-guard/deploy/mac-pilot.sh <địa chỉ manager>
# Địa chỉ manager: 127.0.0.1 nếu dùng đường hầm SSH (xem README), hoặc IP/tên miền nếu máy chủ đã mở cổng 1514/1515.
# Chính sách pilot: chỉ giám sát (mode audit, on_access alert) — KHÔNG kết thúc tiến trình nào.
set -eu
MGR=${1:?Cần địa chỉ Wazuh manager}
HERE=$(cd "$(dirname "$0")" && pwd)
ARCH=$(uname -m); [ "$ARCH" = arm64 ] || ARCH=intel64
WVER=4.14.11
NAME=$(scutil --get LocalHostName)

if [ ! -x /Library/Ossec/bin/wazuh-control ]; then
  PKG=/tmp/wazuh-agent-$WVER.pkg
  curl -fL -o "$PKG" "https://packages.wazuh.com/4.x/macos/wazuh-agent-$WVER-1.$ARCH.pkg"
  printf "WAZUH_MANAGER='%s' && WAZUH_AGENT_GROUP='ai-guard' && WAZUH_AGENT_NAME='%s'\n" "$MGR" "$NAME" > /tmp/wazuh_envs
  installer -pkg "$PKG" -target /
  rm -f "$PKG" /tmp/wazuh_envs
fi
# chính sách tạm cho tới khi manager đồng bộ bản của nhóm ai-guard
# KHÔNG dùng install -d: sẽ đổi quyền thư mục shared (mặc định root:wazuh 770) → agent không ghi được merged.mg
[ -f /Library/Ossec/etc/shared/aiguard-policy.yml ] || install -m 660 -o wazuh -g wazuh "$HERE/aiguard-policy.pilot.yml" /Library/Ossec/etc/shared/aiguard-policy.yml
chown root:wazuh /Library/Ossec/etc/shared && chmod 770 /Library/Ossec/etc/shared
/Library/Ossec/bin/wazuh-control restart

BIN="$HERE/../dist/cybereye-aiguard-darwin-$( [ "$(uname -m)" = arm64 ] && echo arm64 || echo amd64 )"
sh "$HERE/../platform/macos/install.sh" "$BIN"
sleep 5
echo "--- 3 sự kiện gần nhất:"; tail -3 /Library/Logs/VNCyberEye/aiguard-events.json | cut -c1-220
echo "--- Kết nối Wazuh:"; grep -E "Connected to|Unable|ERROR" /Library/Ossec/logs/ossec.log | tail -3
