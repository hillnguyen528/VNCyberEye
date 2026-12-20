#!/bin/sh
# Đường hầm SSH Mac → Wazuh manager trong Docker trên máy chủ (không cần mở cổng 1514/1515).
#   sh ai-guard/deploy/tunnel.sh <user>@<dia-chi-may-chu> [-i ~/.ssh/khoa]
# Giữ cửa sổ này mở trong lúc thử. Wazuh agent trên Mac trỏ về 127.0.0.1.
set -eu
H=${1:?Cần <user>@<dia-chi-may-chu>}; shift
# Tự kết nối lại khi mạng chập chờn (lấy lại IP mỗi lần: container có thể đổi IP khi được tạo lại)
while :; do
  IP=$(ssh -o ConnectTimeout=15 "$@" "$H" "cd /opt/vncybereye && docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' \$(docker compose ps -q wazuh.manager)" | awk '{print $1}') || IP=""
  if [ -n "$IP" ]; then
    echo "$(date '+%F %T') Manager: $IP — chuyển 127.0.0.1:1514/1515 → $IP (Ctrl-C để đóng)"
    ssh "$@" -N -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes -L 1514:"$IP":1514 -L 1515:"$IP":1515 "$H" && rc=0 || rc=$?   # không để set -e thoát vòng lặp
    echo "$(date '+%F %T') đường hầm bị ngắt (mã $rc) — nối lại sau 10 giây"
  else
    echo "$(date '+%F %T') không lấy được IP manager — thử lại sau 10 giây"
  fi
  sleep 10
done
