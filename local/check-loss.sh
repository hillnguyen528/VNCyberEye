#!/usr/bin/env bash
# Tái hiện mất sự kiện khi Zeek xoay log (file biến mất rồi được tạo lại, như mỗi giờ trên máy chủ):
# restart Zeek (xoay log), [--manager-restart: recreate manager], chạy kịch bản 02, so ssh.log với cảnh báo theo uid.
set -euo pipefail
cd "$(dirname "$0")/.."; . local/env.sh
# Zeek xoay log khi dừng → restart = một lần xoay log thật (ssh.log bị dời đi).
docker compose restart zeek >/dev/null 2>&1; sleep 15
echo "  sau xoay log: $( [ -e logs/zeek/ssh.log ] && echo "ssh.log CÓ ($(wc -c < logs/zeek/ssh.log) byte)" || echo 'ssh.log KHÔNG có')"
if [ "${1:-}" = --manager-restart ]; then  # manager khởi động lại lúc đó (như deploy --force-recreate)
  docker compose up -d --force-recreate wazuh.manager >/dev/null 2>&1; echo "đợi manager khởi động (90 giây)..."; sleep 90
fi
./mo-phong.sh run 2 >/dev/null 2>&1 || true
echo "chờ 100 giây cho logcollector + analysisd..."; sleep 100
docker compose exec -T wazuh.manager cat /var/ossec/logs/alerts/alerts.json > /tmp/soc-alerts.$$.json
python3 - logs/zeek/ssh.log /tmp/soc-alerts.$$.json <<'P'
import json, sys
seen = {}; count = {}
for l in open(sys.argv[2]):
    a = json.loads(l); d = a.get('data', {}); u = d.get('uid')
    if u and d.get('zeek_log') == 'ssh':
        seen[u] = a['rule']['id'] + '/' + str(a['rule']['level']); count[u] = count.get(u, 0) + 1
rows = [json.loads(l) for l in open(sys.argv[1])]
lost = 0
for d in rows:
    r = seen.get(d['uid']); lost += r is None
    print(f"  phiên cổng {d['id_orig_p']}: attempts={d.get('auth_attempts')} success={d.get('auth_success')} → {r or 'MẤT (không có cảnh báo)'}")
dup = sum(count.get(d["uid"], 0) > 1 for d in rows)
print(f"ssh.log mới: {len(rows)} phiên, mất {lost}, cảnh báo trùng {dup}")
P
rm -f /tmp/soc-alerts.$$.json
