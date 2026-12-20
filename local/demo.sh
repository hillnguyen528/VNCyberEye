#!/usr/bin/env bash
# Xem thử 2 cải tiến trên bản local: 100220 (hydra nhiều phiên) và 100212 không phân biệt hoa/thường.
set -euo pipefail
cd "$(dirname "$0")/.."; . local/env.sh; set -a; . ./.env; set +a
since=${SINCE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
[ "${1:-}" = --query ] && { since=$(date -u -v-15M +%Y-%m-%dT%H:%M:%SZ); }
if [ "${1:-}" != --query ]; then
echo "== Kịch bản 02: hydra dò mật khẩu SSH"; ./mo-phong.sh run 2 | tail -3
echo "== DNS tunneling viết HOA (trước đây lọt rule Zeek 100212)"
docker compose exec -T mophong-nhanvien sh -c 'for i in 1 2 3; do dig +short @10.66.0.20 "$i.IFAXSICDIFAQFIQKJAUQSDJIMAUWRSRCFAUDFGIQOQQCYTEST.exfil.badcorp.test" >/dev/null 2>&1; sleep 1; done'
echo "== chờ Zeek ghi log + Wazuh index (60 giây)"; sleep 60
fi
docker compose exec -T wazuh.indexer curl -sk -u "admin:$INDEXER_ADMIN_PASSWORD" -H 'Content-Type: application/json' \
  "https://localhost:9200/wazuh-alerts-*/_search" -d "{\"size\":0,\"query\":{\"bool\":{\"filter\":[{\"range\":{\"timestamp\":{\"gte\":\"$since\"}}},{\"terms\":{\"rule.id\":[\"100204\",\"100211\",\"100212\",\"100218\",\"100219\",\"100220\",\"5710\",\"5760\",\"5763\",\"5715\"]}}]}},\"aggs\":{\"r\":{\"terms\":{\"field\":\"rule.id\",\"size\":20},\"aggs\":{\"d\":{\"top_hits\":{\"size\":1,\"_source\":[\"rule.description\",\"rule.level\"]}}}}}}" > /tmp/soc-demo.$$.json
python3 - /tmp/soc-demo.$$.json <<'P'
import json, sys
for b in json.load(open(sys.argv[1]))["aggregations"]["r"]["buckets"]:
    r = b["d"]["hits"]["hits"][0]["_source"]["rule"]
    print(f'{b["key"]:>7} x{b["doc_count"]:<4} level {r["level"]:<3} {r["description"][:110]}')
P
rm -f /tmp/soc-demo.$$.json
