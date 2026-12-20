#!/bin/bash
# Phân quyền CHỈ XEM cho tài khoản người xem (viewer) và tài khoản đăng nhập qua SSO (backend role SSO_BACKEND_ROLE).
# Chạy lại được nhiều lần (idempotent): cd /opt/vncybereye && ./security-init.sh
set -euo pipefail
cd "$(dirname "$0")"
set -a; . ./.env; set +a
SSO_ROLE=${SSO_BACKEND_ROLE:-sso_viewer}

idx() { docker compose exec -T wazuh.indexer curl -sk -u "admin:$INDEXER_ADMIN_PASSWORD" -H "Content-Type: application/json" "$@"; echo; }
U=https://localhost:9200/_plugins/_security/api

# 1. Role soc_viewer: đọc dữ liệu (kể cả trạng thái xử lý cảnh báo vncybereye-xu-ly) + đọc saved objects (.kibana), KHÔNG ghi gì.
idx -X PUT $U/roles/soc_viewer -d '{
  "description": "VNCyberEye - chỉ xem (đọc dữ liệu + quyền đọc của các plugin Alerting, AD, Reports, Notifications...)",
  "cluster_permissions": [
    "cluster_composite_ops_ro", "cluster_monitor",
    "cluster:admin/opendistro/alerting/alerts/get", "cluster:admin/opendistro/alerting/destination/get",
    "cluster:admin/opendistro/alerting/monitor/get", "cluster:admin/opendistro/alerting/monitor/search",
    "cluster:admin/opensearch/alerting/findings/get", "cluster:admin/opensearch/alerting/workflow/get",
    "cluster:admin/opensearch/alerting/workflow_alerts/get",
    "cluster:admin/opendistro/ad/detector/info", "cluster:admin/opendistro/ad/detector/search",
    "cluster:admin/opendistro/ad/detectors/get", "cluster:admin/opendistro/ad/result/search",
    "cluster:admin/opendistro/ad/tasks/search", "cluster:admin/opendistro/ad/result/topAnomalies",
    "cluster:admin/opensearch/notifications/configs/get", "cluster:admin/opensearch/notifications/features",
    "cluster:admin/opensearch/notifications/channels/get",
    "cluster:admin/opendistro/reports/definition/get", "cluster:admin/opendistro/reports/definition/list",
    "cluster:admin/opendistro/reports/instance/list", "cluster:admin/opendistro/reports/instance/get",
    "cluster:admin/opendistro/reports/menu/download",
    "cluster:admin/opensearch/observability/get", "cluster:admin/opendistro/notebooks/list", "cluster:admin/opendistro/notebooks/get",
    "cluster:admin/opensearch/snapshot_management/policy/get", "cluster:admin/opensearch/snapshot_management/policy/search",
    "cluster:admin/opensearch/snapshot_management/policy/explain", "cluster:admin/repository/get", "cluster:admin/snapshot/get",
    "cluster:admin/opendistro/asynchronous_search/get",
    "cluster:admin/opendistro/ism/policy/get", "cluster:admin/opendistro/ism/policy/search", "cluster:admin/opendistro/ism/managedindex/explain"
  ],
  "index_permissions": [
    {"index_patterns": ["wazuh-*", "vncybereye-*", ".opendistro-alerting-alert*", ".opendistro-anomaly-results*"], "allowed_actions": ["read", "indices_monitor", "indices:admin/mappings/get", "indices:admin/resolve/index", "indices:admin/get", "indices:admin/aliases/get"]},
    {"index_patterns": ["*"], "allowed_actions": ["indices_monitor", "indices:admin/resolve/index", "indices:admin/get", "indices:admin/aliases/get", "indices:admin/mappings/get"]},
    {"index_patterns": [".kibana", ".kibana_*", ".opensearch_dashboards", ".opensearch_dashboards_*"], "allowed_actions": ["read"]}
  ],
  "tenant_permissions": [{"tenant_patterns": ["global_tenant"], "allowed_actions": ["kibana_all_read"]}]
}'
idx -X PUT $U/rolesmapping/soc_viewer -d "{\"backend_roles\": [\"soc_viewer\", \"$SSO_ROLE\"], \"users\": [\"viewer\"]}"

# 2. viewer: chỉ còn backend role soc_viewer.
idx -X PATCH $U/internalusers/viewer -d '[{"op":"replace","path":"/backend_roles","value":["soc_viewer"]}]'

# 3. Wazuh API: viewer và mọi user có backend role SSO → role readonly.
docker compose exec -T -e P="$API_PASSWORD" -e SSO_ROLE="$SSO_ROLE" wazuh.manager bash -s <<'S'
A=https://localhost:55000
T=$(curl -sk -u "wazuh-wui:$P" -X POST "$A/security/user/authenticate?raw=true"); H="Authorization: Bearer $T"
ensure() { # tên, rule JSON
  id=$(curl -sk -H "$H" "$A/security/rules?search=$1" | python3 -c "import sys,json;a=[r['id'] for r in json.load(sys.stdin)['data']['affected_items'] if r['name']=='$1'];print(a[0] if a else '')")
  if [ -z "$id" ]; then id=$(curl -sk -H "$H" -H "Content-Type: application/json" -X POST "$A/security/rules" -d "{\"name\":\"$1\",\"rule\":$2}" | python3 -c "import sys,json;print(json.load(sys.stdin)['data']['affected_items'][0]['id'])"); fi
  curl -sk -H "$H" -X POST "$A/security/roles/2/rules?rule_ids=$id" >/dev/null; echo "Wazuh API rule $1 (#$id) → readonly"
}
ensure viewer_readonly '{"FIND":{"user_name":"viewer"}}'
ensure "${SSO_ROLE}_readonly" "{\"MATCH\":{\"backend_roles\":[\"$SSO_ROLE\"]}}"
S

# 4. Index pattern của Wazuh (bình thường app tạo khi admin mở lần đầu; user chỉ đọc thì không tạo được).
# Dashboard có thể chạy HTTPS (bản local) hoặc HTTP sau Traefik: đọc cấu hình để chọn.
DURL=$(docker compose exec -T wazuh.dashboard sh -c 'grep -qE "^server[.]ssl[.]enabled:[[:space:]]*true" /usr/share/wazuh-dashboard/config/opensearch_dashboards.yml && echo https || echo http' 2>/dev/null | tr -d '\r')://localhost:5601
for p in wazuh-alerts-* wazuh-monitoring-* wazuh-statistics-* wazuh-states-vulnerabilities-* wazuh-states-fim-* wazuh-states-fim-files-* wazuh-states-fim-registries-* \
  wazuh-states-inventory-* wazuh-states-inventory-{browser-extensions,groups,hardware,hotfixes,interfaces,networks,packages,ports,processes,protocols,services,system,users}-*; do
  case $p in wazuh-alerts-*|wazuh-monitoring-*|wazuh-statistics-*) tf=',"timeFieldName":"timestamp"';; *) tf='';; esac
  code=$(docker compose exec -T wazuh.dashboard curl -s --cacert /usr/share/wazuh-dashboard/certs/root-ca.pem -o /dev/null -w "%{http_code}" -u "admin:$INDEXER_ADMIN_PASSWORD" -H "osd-xsrf: true" -H "Content-Type: application/json" \
    -X POST "$DURL/api/saved_objects/index-pattern/$p" -d "{\"attributes\":{\"title\":\"$p\"$tf}}")
  echo "index pattern $p: $code"   # 200 = tạo mới, 409 = đã có
done
docker compose exec -T wazuh.dashboard curl -s --cacert /usr/share/wazuh-dashboard/certs/root-ca.pem -o /dev/null -u "admin:$INDEXER_ADMIN_PASSWORD" -H "osd-xsrf: true" -H "Content-Type: application/json" \
  -X POST $DURL/api/opensearch-dashboards/settings -d '{"changes":{"defaultIndex":"wazuh-alerts-*"}}'

# 5. Lưu trữ alert: nén mạnh + 1 shard cho chỉ mục alert MỚI (template "wazuh" của Filebeat: 3 shard, codec mặc định).
#    Đo trên bản dùng thử local (102.733 alert): best_compression nhỏ hơn ~30% (20,7 → 14,5 MB). 1 shard/ngày thay vì 3 → ít heap hơn khi giữ lâu.
#    Template order 1 > 0 nên chỉ ghi đè 2 tham số này, mapping của Wazuh giữ nguyên. Chỉ mục đã có không bị đụng.
idx -X PUT "https://localhost:9200/_template/vncybereye-alerts-storage" -d @- < wazuh/alerts-storage-template.json   # setup.sh áp trước khi manager chạy

# 6. Thời hạn giữ alert (TUỲ CHỌN — mặc định giữ mãi). Đặt ALERT_RETENTION_DAYS=<số ngày> trong .env rồi chạy lại script.
#    Xoá CẢ chỉ mục alert cũ hơn N ngày (ISM). Đây là quyết định chính sách lưu trữ, không bật ngầm.
if [ -n "${ALERT_RETENTION_DAYS:-}" ]; then
  idx -X DELETE "https://localhost:9200/_plugins/_ism/policies/vncybereye-retention" >/dev/null 2>&1 || true
  idx -X PUT "https://localhost:9200/_plugins/_ism/policies/vncybereye-retention" -d "{\"policy\":{\"description\":\"VNCyberEye: xoá chỉ mục alert/monitoring/statistics cũ hơn ${ALERT_RETENTION_DAYS} ngày\",
    \"default_state\":\"hot\",\"states\":[
      {\"name\":\"hot\",\"actions\":[],\"transitions\":[{\"state_name\":\"delete\",\"conditions\":{\"min_index_age\":\"${ALERT_RETENTION_DAYS}d\"}}]},
      {\"name\":\"delete\",\"actions\":[{\"delete\":{}}],\"transitions\":[]}],
    \"ism_template\":[{\"index_patterns\":[\"wazuh-alerts-4.x-*\",\"wazuh-archives-4.x-*\",\"wazuh-monitoring-*\",\"wazuh-statistics-*\"],\"priority\":100}]}}"
  for p in wazuh-alerts-4.x-* wazuh-monitoring-* wazuh-statistics-*; do   # áp cho cả chỉ mục đã có
    idx -X POST "https://localhost:9200/_plugins/_ism/add/$p" -d '{"policy_id":"vncybereye-retention"}' >/dev/null
  done
  echo "giữ alert ${ALERT_RETENTION_DAYS} ngày"
fi

