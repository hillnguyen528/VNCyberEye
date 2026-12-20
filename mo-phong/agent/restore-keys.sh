#!/bin/sh
# Khôi phục client.keys cho agent mô phỏng từ manager khi agent mất khoá (container tạo lại, lần đầu chuyển sang volume agent_*_etc).
# Giữ nguyên mã máy (003, 005…) → lịch sử cảnh báo không bị tách. Chỉ đụng agent có client.keys RỖNG; chạy lại bao nhiêu lần cũng được.
# Dùng: ./mo-phong/agent/restore-keys.sh   (trong thư mục cài VNCyberEye, cùng COMPOSE_PROJECT_NAME/COMPOSE_FILE với stack)
set -eu
keys=$(docker compose exec -T wazuh.manager cat /var/ossec/etc/client.keys 2>/dev/null) || { echo "manager chưa chạy"; exit 1; }
fixed=""
for pair in agent-web01:WEB01 agent-ssh01:SRV-SSH01 agent-dns01:DNS01 agent-ktpc07:KT-PC07; do
  svc=${pair%%:*}; name=${pair#*:}
  docker compose ps -q "$svc" | grep -q . || continue
  if docker compose exec -T "$svc" test -s /var/ossec/etc/client.keys; then continue; fi
  line=$(printf '%s\n' "$keys" | awk -v n="$name" '$2==n && $3!~/^!/' | tail -1)
  [ -n "$line" ] || { echo "$name: manager chưa có khoá — agent sẽ tự đăng ký"; continue; }
  printf '%s\n' "$line" | docker compose exec -T "$svc" sh -c 'cat > /var/ossec/etc/client.keys && chown root:wazuh /var/ossec/etc/client.keys && chmod 640 /var/ossec/etc/client.keys'
  fixed="$fixed $svc"
  echo "$name: khôi phục khoá agent $(printf '%s' "$line" | cut -d' ' -f1)"
done
[ -z "$fixed" ] || docker compose restart $fixed >/dev/null 2>&1
