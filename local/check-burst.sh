#!/bin/bash
# Đo độ tin cậy của đường log → alert khi sự kiện đến DỒN (không cần môi trường mô phỏng, ghi thẳng vào ./logs/ai-gateway/events.json):
#   1) mất dòng: ghi N sự kiện một lần, đếm alert + số dòng logcollector đã vứt (drops)
#   2) tương quan: 10 đợt × 8 lần sai khoá (luật 100407, frequency=8) — mỗi đợt phải bật đúng một 100407
# Dùng: source local/env.sh; ./local/check-burst.sh [N=20000]
set -euo pipefail
cd "$(dirname "$0")/.."
N=${1:-20000}
tag=$(( 100 + RANDOM % 150 ))
mgr() { docker compose exec -T wazuh.manager sh -c "$1"; }
gen() {  # gen <tag> <số đợt> <mỗi đợt>
  python3 - "$@" <<'P'
import json, sys, datetime
tag, bursts, each = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
base = next(json.loads(l)['log'] for l in open('tests/detection/fixtures/aiguard_gateway.jsonl') if json.loads(l)['tag'] == 'api-auth-failed')
ts = datetime.datetime.now().astimezone().isoformat()
out = []
for k in range(bursts):
    for i in range(each):
        base['timestamp'] = ts
        base['aiguard']['gateway']['client_ip'] = f'10.{tag}.{k // 250}.{k % 250}' if each > 1 else f'10.{tag}.{i // 250}.{i % 250}'
        out.append(json.dumps(base, ensure_ascii=False))
open('logs/ai-gateway/events.json', 'a').write('\n'.join(out) + '\n')
P
}
count() { mgr "grep -c '\"client_ip\":\"10\.$1\.' /var/ossec/logs/alerts/alerts.json || true"; }
echo "cấu hình: $(mgr 'grep -hE "^(analysisd.rule_matching_threads|logcollector.queue_size)" /var/ossec/etc/internal_options.conf /var/ossec/etc/local_internal_options.conf | tr "\n" " "')"
drops0=$(mgr 'cat /var/ossec/var/run/wazuh-logcollector.state 2>/dev/null || true' | python3 -c 'import json,sys
try: print(sum(t["drops"] for f in json.load(sys.stdin)["global"]["files"] for t in f["targets"]))
except Exception: print(0)')

gen "$tag" 1 "$N"; t0=$(date +%s)
while n=$(count "$tag"); [ "$n" -lt "$N" ] && [ $(( $(date +%s) - t0 )) -lt 300 ]; do sleep 1; done
dt=$(( $(date +%s) - t0 ))
echo "1) $N sự kiện ghi một lần → $n alert trong ${dt}s$([ "$n" -lt "$N" ] && echo "  — MẤT $(( N - n ))")"

t2=$(( tag + 1 )); gen "$t2" 10 8
t0=$(date +%s); while [ "$(count "$t2")" -lt 80 ] && [ $(( $(date +%s) - t0 )) -lt 120 ]; do sleep 2; done
c=$(mgr "grep '\"id\":\"100407\"' /var/ossec/logs/alerts/alerts.json | grep -c '\"client_ip\":\"10\.$t2\.' || true")
echo "2) tương quan 100407: $c/10 đợt bật"
sleep 12   # state của logcollector ghi định kỳ
drops1=$(mgr 'cat /var/ossec/var/run/wazuh-logcollector.state 2>/dev/null || true' | python3 -c 'import json,sys
try: print(sum(t["drops"] for f in json.load(sys.stdin)["global"]["files"] for t in f["targets"]))
except Exception: print(0)')
echo "   logcollector drops trong lần đo: $(( drops1 - drops0 ))  (bộ đếm reset khi khởi động lại manager)"
[ "$n" -ge "$N" ] && [ "$c" = 10 ]
