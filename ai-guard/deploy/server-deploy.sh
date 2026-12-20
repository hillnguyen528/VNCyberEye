#!/bin/sh
# Triển khai CyberEye-aiguard lên VNCyberEye. Chạy trên máy chủ với quyền docker:
#   cd /opt/vncybereye && DASH_PASS='<mật khẩu admin dashboard>' sh ai-guard/deploy/server-deploy.sh
# Cần ổ đĩa còn chỗ trống: manager restart lỗi nếu đĩa đầy (kiểm tra df -h / trước).
# Làm: (1) nạp rule 100300–100409 vào wazuh.manager (kiểm tra cú pháp trước khi restart),
#      (2) tạo nhóm agent "ai-guard" + agent.conf + chính sách pilot (chỉ giám sát),
#      (3) import dashboard "CyberEye-aiguard". KHÔNG sửa compose.yml, KHÔNG nạp dữ liệu mẫu.
set -eu
cd "$(dirname "$0")/../.."
M=$(docker compose ps -q wazuh.manager); D=$(docker compose ps -q wazuh.dashboard)
[ -n "$M" ] && [ -n "$D" ] || { echo "Không thấy container wazuh.manager / wazuh.dashboard"; exit 1; }

AVAIL=$(df --output=avail -BM / | tail -1 | tr -dc 0-9)
[ "$AVAIL" -gt 2048 ] || { echo "Ổ đĩa chỉ còn ${AVAIL} MB — dừng (manager có thể không khởi động lại được)"; exit 1; }
echo "== 1. Rule"
docker exec "$M" sh -c 'test -f /var/ossec/etc/rules/cybereye_aiguard_rules.xml && cp /var/ossec/etc/rules/cybereye_aiguard_rules.xml /var/ossec/etc/rules/cybereye_aiguard_rules.xml.bak || true'
docker cp ai-guard/wazuh/cybereye_aiguard_rules.xml "$M":/var/ossec/etc/rules/cybereye_aiguard_rules.xml
docker exec "$M" chown wazuh:wazuh /var/ossec/etc/rules/cybereye_aiguard_rules.xml
if ! docker exec "$M" /var/ossec/bin/wazuh-analysisd -t; then
  echo "Rule lỗi — khôi phục bản cũ, KHÔNG restart"
  docker exec "$M" sh -c 'if [ -f /var/ossec/etc/rules/cybereye_aiguard_rules.xml.bak ]; then mv /var/ossec/etc/rules/cybereye_aiguard_rules.xml.bak /var/ossec/etc/rules/cybereye_aiguard_rules.xml; else rm /var/ossec/etc/rules/cybereye_aiguard_rules.xml; fi'
  exit 1
fi

echo "== 2. Nhóm agent ai-guard"
docker exec "$M" sh -c '/var/ossec/bin/agent_groups -l | grep -q "^  ai-guard" || /var/ossec/bin/agent_groups -a -g ai-guard -q'
docker cp ai-guard/deploy/agent.conf.pilot.xml "$M":/var/ossec/etc/shared/ai-guard/agent.conf
docker cp ai-guard/deploy/aiguard-policy.pilot.yml "$M":/var/ossec/etc/shared/ai-guard/aiguard-policy.yml
docker exec "$M" chown -R wazuh:wazuh /var/ossec/etc/shared/ai-guard
docker exec "$M" /var/ossec/bin/wazuh-control restart >/dev/null
echo "manager đã restart"

echo "== 3. Dashboard"
: "${DASH_PASS:?Đặt DASH_PASS (mật khẩu admin dashboard, xem .env)}"
# 3a. Mapping cố định cho data.aiguard.* (Wazuh lưu mọi giá trị dạng chuỗi → số phải khai báo long; trường chưa có dữ liệu vẫn tồn tại)
I=$(docker compose ps -q wazuh.indexer)
docker cp ai-guard/wazuh/cybereye-aiguard-template.json "$I":/tmp/t.json
docker exec -e P="$DASH_PASS" "$I" sh -c 'curl -sk -u "admin:$P" -XPUT https://localhost:9200/_template/cybereye-aiguard -H Content-Type:application/json -d @/tmp/t.json; echo'
python3 -c 'import json,sys;print(json.dumps(json.load(open(sys.argv[1]))["mappings"]))' ai-guard/wazuh/cybereye-aiguard-template.json > /tmp/cybereye-m.json
docker cp /tmp/cybereye-m.json "$I":/tmp/m.json; rm -f /tmp/cybereye-m.json
docker exec -e P="$DASH_PASS" "$I" sh -c 'curl -sk -u "admin:$P" -XPUT "https://localhost:9200/wazuh-alerts-4.x-*/_mapping" -H Content-Type:application/json -d @/tmp/m.json; echo'
docker exec -u 0 "$I" rm -f /tmp/t.json /tmp/m.json
# 3b. Thêm trường mới vào index pattern wazuh-alerts-* (giữ nguyên trường cũ)
T=$(mktemp -d)
docker exec -e P="$DASH_PASS" "$D" sh -c 'curl -s -u "admin:$P" "http://localhost:5601/api/saved_objects/index-pattern/wazuh-alerts-*"' > "$T/ip.json"
docker exec -e P="$DASH_PASS" "$D" sh -c 'curl -s -u "admin:$P" "http://localhost:5601/api/index_patterns/_fields_for_wildcard?pattern=wazuh-alerts-*&meta_fields=_source&meta_fields=_id&meta_fields=_type&meta_fields=_index&meta_fields=_score"' > "$T/f.json"
python3 - "$T" <<'PY'
import json,sys
T=sys.argv[1]; ip=json.load(open(T+"/ip.json")); cur=json.loads(ip["attributes"]["fields"]); have={f["name"] for f in cur}
new=[dict(f,count=0) for f in json.load(open(T+"/f.json"))["fields"] if f["name"] not in have]
json.dump({"attributes":{"fields":json.dumps(cur+new,ensure_ascii=False)}},open(T+"/upd.json","w"),ensure_ascii=False)
print("index pattern: thêm", len(new), "trường")
PY
docker cp "$T/upd.json" "$D":/tmp/upd.json
docker exec -e P="$DASH_PASS" "$D" sh -c 'curl -s -o /dev/null -w "index pattern HTTP %{http_code}\n" -u "admin:$P" -XPUT -H osd-xsrf:true -H Content-Type:application/json "http://localhost:5601/api/saved_objects/index-pattern/wazuh-alerts-*" -d @/tmp/upd.json'
docker exec -u 0 "$D" rm -f /tmp/upd.json; rm -rf "$T"
docker cp ai-guard/wazuh/cybereye-aiguard-dashboard.ndjson "$D":/tmp/cybereye-aiguard.ndjson
docker exec -e P="$DASH_PASS" "$D" sh -c 'curl -s -u "admin:$P" -XPOST "http://localhost:5601/api/saved_objects/_import?overwrite=true" -H "osd-xsrf: true" --form file=@/tmp/cybereye-aiguard.ndjson'
docker exec -u 0 "$D" rm -f /tmp/cybereye-aiguard.ndjson
echo
echo "Xong. Dashboard: https://soc.example.com → Dashboards → 'CyberEye-aiguard — Giám sát sử dụng AI'"
