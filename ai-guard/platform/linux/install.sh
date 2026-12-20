#!/bin/sh
# CyberEye-aiguard — cài trên Ubuntu/Debian/RHEL (chạy bằng sudo)
#   sudo ./install.sh cybereye-aiguard-linux-amd64 [PUBKEY_BASE64] [--auditd]
set -eu
BIN=${1:?Cần đường dẫn binary cybereye-aiguard}
PUB=${2:-}
HERE=$(cd "$(dirname "$0")" && pwd)
UNIT=/etc/systemd/system/cybereye-aiguard.service


install -d -m 755 /opt/vncybereye/aiguard
install -d -m 750 /var/log/vncybereye-aiguard
install -m 755 "$BIN" /opt/vncybereye/aiguard/cybereye-aiguard
install -m 644 "$HERE/cybereye-aiguard.service" "$UNIT"
if [ -n "$PUB" ] && [ "$PUB" != "--auditd" ]; then
  sed -i "s#^ExecStart=.*#ExecStart=/opt/vncybereye/aiguard/cybereye-aiguard run -pubkey $PUB#" "$UNIT"
fi
systemctl daemon-reload
systemctl enable --now cybereye-aiguard
echo "Đã cài CyberEye-aiguard. Sự kiện: /var/log/vncybereye-aiguard/events.json"

case " $* " in *" --auditd "*)
  command -v auditctl >/dev/null || { echo "Chưa cài auditd (apt install auditd)"; exit 1; }
  "$HERE/gen-auditd-rules.sh" > /etc/audit/rules.d/90-cybereye-aiguard.rules
  augenrules --load
  echo "Đã nạp rule auditd: /etc/audit/rules.d/90-cybereye-aiguard.rules"
;; esac
