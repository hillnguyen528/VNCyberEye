#!/usr/bin/env bash
# Đẩy bản sửa lên máy chủ, kiểm tra trước, tự khôi phục nếu lỗi.
#   ./deploy-update.sh root@<dia-chi-may-chu> -i ~/.ssh/<khoa-ssh> -o IdentitiesOnly=yes
#   ./deploy-update.sh root@<dia-chi-may-chu> -i ~/.ssh/<khoa-ssh> -o IdentitiesOnly=yes --rollback
# Đụng tới: các tệp trong FILES + thư mục tests/. KHÔNG sửa dữ liệu; .env chỉ THÊM AGENT_ENROLL_PASSWORD nếu chưa có, config/authd.pass ghi lại theo .env
# (mật khẩu đăng ký agent: máy mới phải có mật khẩu); data/agent-packages: bộ cài agent tải từ packages.wazuh.com (kiểm SHA-512).
# Môi trường mô phỏng (COMPOSE_PROFILES=mo-phong trong .env của máy chủ): cập nhật thêm CyberEye-aiguard Gateway mẫu, máy và agent mô phỏng.
# Tham số Wazuh chống mất log khi dồn (wazuh/local_internal_options.conf). config/wazuh_cluster/wazuh_manager.conf (chỉ có trên
# máy chủ) được sao lưu rồi áp wazuh/manager_conf.py: thêm <localfile> còn thiếu, quét lỗ hổng theo VULN_DETECTION, bỏ alerts.log trùng,
# bộ nhận syslog thiết bị mạng theo SYSLOG_ALLOWED_IPS trong .env (trống = không bật).
# Thứ tự áp dụng: zeek (+ ai-gateway mô phỏng) → wazuh.manager → sso. Zeek phải lên trước để tạo sẵn file log (zeek/run.sh);
# manager khởi động lúc file log chưa có sẽ bỏ qua cả loạt sự kiện đầu (xem local/check-loss.sh).
set -eu
H=${1:?Cần root@<dia-chi-may-chu>}; shift
RB=0; for a in "$@"; do [ "$a" = --rollback ] && RB=1; done
SSHOPT=(); for a in "$@"; do [ "$a" = --rollback ] || SSHOPT+=("$a"); done
cd "$(dirname "$0")"
# Máy chủ thường giới hạn tần suất SSH (ví dụ ufw LIMIT 22/tcp) → mọi lệnh dùng chung một kết nối SSH (ControlMaster)
CM=(-o ControlMaster=auto -o ControlPath="$HOME/.ssh/cm-%C" -o ControlPersist=600 -o ConnectTimeout=15)
r() { ssh "${CM[@]}" "${SSHOPT[@]}" "$H" "$@"; }
R=${VCE_DIR:-/opt/vncybereye}   # thư mục cài trên máy chủ (đổi bằng biến VCE_DIR)
AGENT_SRC=$(ls ai-guard/agent/*.go | grep -v '_test\.go$' | tr '\n' ' ')
FILES="wazuh/vncybereye_rules.xml wazuh/vncybereye_audit_rules.xml wazuh/vncybereye_packs_rules.xml sso/server.js $(find vncybereye -type f ! -name '*.pyc' | sort | tr '\n' ' ') zeek/run.sh compose.yml mo-phong.sh
  mo-phong/agent/00-clear-stale-lock mo-phong/agent/restore-keys.sh
  setup.sh security-init.sh wazuh/alerts-storage-template.json
  wazuh/local_internal_options.conf wazuh/localfile.xml wazuh/manager_conf.py wazuh/fetch-agent-packages.sh ai-guard/wazuh/cybereye_aiguard_rules.xml ai-guard/policy/aiguard-policy.yml ai-guard/deploy/agent.conf.pilot.xml
  mo-phong/ai-gateway/gateway.yml mo-phong/ai-gateway/tai-lieu-mat/KeHoach-Luong-2027.txt mo-phong/ai-mock/server.js mo-phong/kich-ban/09-ro-ri-du-lieu-qua-ai.sh
  $(ls i18n/bundles/*/* | tr '\n' ' ') i18n/dashboard-overrides.yml i18n/login_brand.py brand/logo-login.svg
  i18n/dashboard-core/package.json i18n/dashboard-core/legacy_light_theme.css brand/login-bg.svg $(ls brand/dashboard/*/* | tr '\n' ' ')
  $AGENT_SRC ai-guard/agent/go.mod ai-guard/agent/go.sum ai-guard/agent/Dockerfile ai-guard/agent/.dockerignore"
FILES=$(echo $FILES)
MGRCONF=config/wazuh_cluster/wazuh_manager.conf   # chỉ có trên máy chủ: sao lưu + khôi phục, không so với git
DASHCONF=config/wazuh_dashboard/opensearch_dashboards.yml   # như trên (khoá trang đăng nhập do login_brand.py ghi)
SIM=$(r "cd $R && grep -qE '^COMPOSE_PROFILES=.*mo-phong' .env && echo 1 || echo 0")   # máy chủ có bật môi trường mô phỏng?
if [ "$SIM" = 1 ]; then AGENTS="agent-web01 agent-ssh01 agent-dns01 agent-ktpc07"; FIRST="zeek ai-gateway mophong-ai"; else AGENTS=""; FIRST="zeek"; fi
SERVICES="$FIRST wazuh.manager wazuh.dashboard sso $AGENTS"
restore() {  # $1 = thư mục sao lưu trên server; tệp chưa từng có thì xoá đi
  echo "cp -p \"$1/$MGRCONF\" $MGRCONF 2>/dev/null; cp -p \"$1/$DASHCONF\" $DASHCONF 2>/dev/null; [ -e \"$1/vncybereye.cron\" ] && cp -p \"$1/vncybereye.cron\" /etc/cron.d/vncybereye; for f in $FILES; do if [ -e \"$1/\$f.MISSING\" ]; then rm -f \"\$f\"; else cp -p \"$1/\$f\" \"\$f\"; fi; done"
}

if [ $RB = 1 ]; then
  r "set -e; cd $R; B=\$(ls -d .deploy-bak/* | tail -1); echo \"khôi phục từ \$B\"; $(restore '$B'); docker compose up -d --force-recreate $SERVICES"
  exit 0
fi

echo "== 0. Kiểm thử cục bộ"; tests/run.sh quick >/dev/null && python3 tests/detection/run.py | tail -2

echo "== 1. So bản trên máy chủ với bản gốc trong git (không ghi đè sửa tay trên server)"
remote=$(r "cd $R && for f in $FILES; do if [ -f \$f ]; then sha256sum \$f; else echo MISSING \$f; fi; done; hostname")
echo "  máy: $(echo "$remote" | tail -1)"
for f in $FILES; do
  rs=$(echo "$remote" | awk -v f="$f" '$2==f{print $1}')
  new=$(shasum -a 256 "$f" | cut -d' ' -f1)
  orig=$(git show ":$f" 2>/dev/null | shasum -a 256 | cut -d' ' -f1); git cat-file -e ":$f" 2>/dev/null || orig=MISSING
  if [ "$rs" = "$new" ]; then echo "  $f: đã là bản mới"
  elif [ "$rs" = "$orig" ] || { [ "$rs" = MISSING ] && [ "$orig" = MISSING ]; }; then echo "  $f: sẽ cập nhật"
  else echo "  $f trên máy chủ KHÁC bản gốc lẫn bản mới — dừng để không ghi đè sửa tay. So sánh:"
       r "cat $R/$f" | diff - "$f" | head -40 || true; exit 1; fi
done

echo "== 2. Sao lưu + chép tệp"
TS=$(date +%Y%m%d-%H%M%S); B=.deploy-bak/$TS
r "set -e; cd $R; a=\$(df -BM --output=avail / | tail -1 | tr -dc 0-9); [ \$a -gt 1024 ] || { echo \"đĩa còn \${a}MB — dừng\"; exit 1; }
  cp -p /etc/cron.d/vncybereye $B/vncybereye.cron 2>/dev/null || true; for f in $FILES $MGRCONF $DASHCONF; do mkdir -p $B/\$(dirname \$f); if [ -e \$f ]; then cp -p \$f $B/\$f; else touch $B/\$f.MISSING; fi; done; echo \"  sao lưu: $R/$B\""
rsync -a --relative $FILES tests "$H:$R/" -e "ssh ${CM[*]} ${SSHOPT[*]}"
r "set -e; cd $R; mkdir -p logs/ai-gateway logs/vncybereye; chmod 1777 logs/ai-gateway; [ -e logs/vncybereye/audit.json ] || : > logs/vncybereye/audit.json; chown -R 1000:1000 logs/vncybereye
  [ -e logs/ai-gateway/events.json ] || { : > logs/ai-gateway/events.json; chmod 666 logs/ai-gateway/events.json; }   # có sẵn TRƯỚC khi manager khởi động
  grep -q '^AGENT_ENROLL_PASSWORD=' .env || echo \"AGENT_ENROLL_PASSWORD=\$(LC_ALL=C tr -dc A-Za-z0-9 </dev/urandom | head -c 24)\" >> .env
  (umask 077; sed -n 's/^AGENT_ENROLL_PASSWORD=//p' .env | head -n 1 > config/authd.pass); [ -s config/authd.pass ] && echo '  mật khẩu đăng ký agent: có (config/authd.pass)'
  sh wazuh/fetch-agent-packages.sh data/agent-packages | tail -1 | sed 's/^/  /'
  n=\$(docker run --rm -v \$PWD:/w -w /w python:3-alpine python3 wazuh/manager_conf.py $MGRCONF); echo \"  $MGRCONF: \$n thay đổi\"
  docker run --rm -v \$PWD:/w -w /w python:3-alpine python3 i18n/login_brand.py $DASHCONF | sed 's/^/  /'"

echo "== 3. Kiểm tra trước khi áp dụng (container tạm, dịch vụ đang chạy không bị đụng)"
r "cd $R; IMG=\$(grep -o 'wazuh/wazuh-manager:[^ ]*' compose.yml | head -1)
  { docker compose config -q && echo '  compose.yml: hợp lệ'; } &&
  docker run --rm --network none --entrypoint bash -v \$PWD/wazuh/vncybereye_rules.xml:/var/ossec/etc/rules/vncybereye_rules.xml:ro \
    -v \$PWD/ai-guard/wazuh/cybereye_aiguard_rules.xml:/var/ossec/etc/rules/cybereye_aiguard_rules.xml:ro \
    -v \$PWD/wazuh/vi_overwrite_rules.xml:/var/ossec/etc/rules/vi_overwrite_rules.xml:ro \
    -v \$PWD/wazuh/vncybereye_audit_rules.xml:/var/ossec/etc/rules/vncybereye_audit_rules.xml:ro \
    -v \$PWD/wazuh/vncybereye_packs_rules.xml:/var/ossec/etc/rules/vncybereye_packs_rules.xml:ro \$IMG -c \
    'cd /var/ossec && cp -p data_tmp/exclusion/var/ossec/etc/internal_options.conf etc/ && bin/wazuh-analysisd -t' >/dev/null &&
  echo '  rule: wazuh-analysisd -t đạt' &&
  docker run --rm -v \$PWD/sso:/app:ro node:22-alpine node --check /app/server.js && echo '  sso: cú pháp đạt' &&
  docker run --rm -v \$PWD/vncybereye:/p:ro node:22-alpine sh -c 'for f in server/index.js server/api.js server/audit.js server/aipolicy.js server/groupform.js server/packs.js server/download.js public/vi.js public/app.js target/public/vncybereye.plugin.js; do node --check /p/\$f || exit 1; done' && echo '  plugin VNCyberEye: cú pháp đạt' &&
  sh -n mo-phong/agent/restore-keys.sh && sh -n mo-phong/agent/00-clear-stale-lock &&
  sh -n zeek/run.sh && bash -n mo-phong.sh && sh -n mo-phong/kich-ban/09-ro-ri-du-lieu-qua-ai.sh && echo '  zeek/run.sh, mo-phong.sh, kịch bản 09: cú pháp đạt' &&
  { [ $SIM = 0 ] || {
  docker run --rm -v \$PWD/mo-phong/ai-mock:/app:ro node:22-alpine node --check /app/server.js && echo '  mophong-ai: cú pháp đạt' &&
  docker compose build -q ai-gateway && echo '  ai-gateway: build đạt' &&
  docker run --rm --entrypoint /usr/local/bin/cybereye-aiguard -v \$PWD/mo-phong/ai-gateway/gateway.yml:/g.yml:ro -v \$PWD/mo-phong/ai-gateway/tai-lieu-mat:/etc/cybereye-aiguard-gateway/tai-lieu-mat:ro vncybereye/cybereye-aiguard-gateway:1 gateway-check -config /g.yml && echo '  ai-gateway: cấu hình hợp lệ'; }; } \
  || { echo '  LỖI — khôi phục, không áp dụng'; $(restore $B); exit 1; }"

echo "== 4. Áp dụng (zeek trước, rồi manager + sso + dashboard)"
# Chính sách AI: thư mục nhóm ai-guard chuyển từ volume của manager ra data/ai-guard-group (gắn chung với dashboard).
# Lần đầu: chép NGUYÊN các tệp đang có của nhóm (nếu có) ra trước khi gắn, để không che mất cấu hình đang chạy; chưa có thì dùng agent.conf pilot.
r "set -e; cd $R; G=data/ai-guard-group; mkdir -p \$G
  if [ ! -e \$G/agent.conf ]; then
    if docker compose exec -T wazuh.manager test -f /var/ossec/etc/shared/ai-guard/agent.conf 2>/dev/null; then
      docker compose exec -T wazuh.manager tar -C /var/ossec/etc/shared/ai-guard --exclude=merged.mg -cf - . | tar -C \$G -xf - && echo '  nhóm ai-guard: đã chép cấu hình đang chạy ra '\$G
    else cp ai-guard/deploy/agent.conf.pilot.xml \$G/agent.conf && echo '  nhóm ai-guard: tạo mới với agent.conf pilot'; fi
  fi
  chown -R 999:1000 \$G; chmod 2775 \$G; find \$G -type f -exec chmod 0664 {} +   # wazuh (999) + dashboard (1000) cùng ghi; chỉ trong thư mục này
  grep -q '^AIGUARD_PUBKEY=.' .env && echo '  khoá công khai chính sách AI: có' || echo '  CHÚ Ý: .env chưa có AIGUARD_PUBKEY — trang Chính sách AI chỉ xem, chưa nhận chính sách mới'"

r "set -e; cd $R; docker compose up -d --force-recreate $FIRST; sleep 10
  docker compose up -d --force-recreate wazuh.manager sso wazuh.dashboard   # dashboard: nạp bundle Việt hoá mới
  # agent chuyển sang volume agent_*_etc (giữ client.keys): lần đầu volume rỗng → lấy lại khoá cũ từ manager, giữ nguyên mã máy
  rm -rf sso/console sso/console.js   # giao diện riêng cũ: đã chuyển vào Wazuh dashboard (plugin vncybereye)
  if [ $SIM = 1 ]; then sleep 20; docker compose up -d $AGENTS; sleep 5; ./mo-phong/agent/restore-keys.sh; fi
  ./security-init.sh >/dev/null && echo '  security-init: phân quyền + template nén lưu trữ'
  grep -E '^(17 \\* |23 3 )' setup.sh | sed \"s#@DIR@#\$PWD#g\" > /etc/cron.d/vncybereye && echo '  cron: đã cập nhật (dọn log Zeek/Suricata, alert phía manager > 7 ngày)'"

echo "== 5. Kiểm tra sau deploy"
r "cd $R; ok=1
  for i in \$(seq 1 40); do docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-control status 2>/dev/null | grep -q 'wazuh-analysisd is running' && break; sleep 3; done
  docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-control status 2>/dev/null | grep -q 'wazuh-analysisd is running' && echo '  analysisd: đang chạy' || { echo '  analysisd: KHÔNG chạy'; ok=0; }
  n=\$(docker compose exec -T wazuh.manager grep -c 'id=\"100220\"' /var/ossec/etc/rules/vncybereye_rules.xml); echo \"  rule 100220 trong manager: \$n\"; [ \"\$n\" = 1 ] || ok=0
  for l in conn dns http ssh ssl notice; do [ -e logs/zeek/\$l.log ] || { echo \"  thiếu logs/zeek/\$l.log\"; ok=0; }; done; [ \$ok = 1 ] && echo '  file log Zeek: đủ 6'
  docker compose exec -T zeek sh -c 'kill -0 1 && grep -qx zeek /proc/1/comm' && echo '  zeek: đang chạy' || { echo '  zeek: KHÔNG chạy'; ok=0; }
  n=\$(docker compose exec -T wazuh.manager grep -c 'id=\"1004[01][0-9]\"' /var/ossec/etc/rules/cybereye_aiguard_rules.xml); echo \"  luật CyberEye-aiguard Gateway (API+web) trong manager: \$n\"; [ \"\$n\" = 20 ] || ok=0
  docker compose exec -T wazuh.manager grep -q '^analysisd.rule_matching_threads=1' /var/ossec/etc/local_internal_options.conf && echo '  tham số chống mất log: đã áp dụng' || { echo '  local_internal_options: CHƯA áp dụng'; ok=0; }
  if [ $SIM = 1 ]; then docker compose exec -T wazuh.manager grep -q \"Analyzing file: '/vce-logs/ai-gateway/events.json'\" /var/ossec/logs/ossec.log && echo '  manager đọc log ai-gateway: có' || { echo '  manager KHÔNG đọc log ai-gateway'; ok=0; }; fi
  docker compose exec -T wazuh.manager grep -q \"Analyzing file: '/vce-logs/vncybereye/audit.json'\" /var/ossec/logs/ossec.log && echo '  manager đọc nhật ký hoạt động: có' || { echo '  manager KHÔNG đọc nhật ký hoạt động (logs/vncybereye/audit.json)'; ok=0; }
  docker compose exec -T wazuh.dashboard test -f /usr/share/wazuh-dashboard/data/vncybereye/ai-guard-group/agent.conf && docker compose exec -T wazuh.manager test -f /var/ossec/etc/shared/ai-guard/agent.conf && echo '  nhóm ai-guard: manager + dashboard cùng thư mục' || { echo '  nhóm ai-guard: thư mục chưa gắn đúng'; ok=0; }
  n=\$(docker compose exec -T wazuh.manager grep -c '<rule id=\"1006[0-4][0-9]\"' /var/ossec/etc/rules/vncybereye_audit_rules.xml); echo \"  luật nhật ký hoạt động trong manager: \$n\"; [ \"\$n\" = 11 ] || ok=0
  n=\$(docker compose exec -T wazuh.manager grep -c '<rule id=\"1007[0-9][0-9]\"' /var/ossec/etc/rules/vncybereye_packs_rules.xml); echo \"  luật gói bảo vệ trong manager: \$n\"; [ \"\$n\" = 50 ] || ok=0
  docker compose exec -T wazuh.manager sh -c 'grep -q \"<use_password>yes</use_password>\" /var/ossec/etc/ossec.conf && test -s /var/ossec/etc/authd.pass' && echo '  đăng ký agent: cần mật khẩu' || { echo '  đăng ký agent: CHƯA bật mật khẩu'; ok=0; }
  docker compose exec -T wazuh.manager grep -q '<connection>syslog</connection>' /var/ossec/etc/ossec.conf && echo '  bộ nhận syslog thiết bị mạng: bật (514/udp, SYSLOG_ALLOWED_IPS)' || echo '  bộ nhận syslog thiết bị mạng: tắt (SYSLOG_ALLOWED_IPS trống)'
  t=\$(docker compose exec -T wazuh.dashboard curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5601/api/vncybereye/tai/manifest.json); echo \"  bộ cài agent cho mạng nội bộ (không đăng nhập → 200): \$t\"; [ \"\$t\" = 200 ] || ok=0
  docker compose exec -T wazuh.dashboard test -f /usr/share/wazuh-dashboard/plugins/vncybereye/packs/host-setup.sh && echo '  gói bảo vệ: dashboard đọc được vncybereye/packs' || { echo '  gói bảo vệ: thiếu vncybereye/packs trong dashboard'; ok=0; }
  if [ $SIM = 1 ]; then
  h=\$(docker compose exec -T ai-gateway wget -qO- http://127.0.0.1:8443/healthz); echo \"  ai-gateway (mô phỏng) health: \$h\"; [ \"\$h\" = ok ] || ok=0
  for i in \$(seq 1 20); do [ \$(docker compose exec -T wazuh.manager /var/ossec/bin/agent_control -l | grep -c 'Active\$') -ge 4 ] && break; sleep 3; done
  n=\$(docker compose exec -T wazuh.manager /var/ossec/bin/agent_control -l | grep -c 'Active\$'); echo "  agent mô phỏng đang hoạt động: \$n/4"; [ "\$n" -ge 4 ] || ok=0
  fi
  for i in \$(seq 1 40); do docker compose exec -T wazuh.dashboard curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5601/app/login 2>/dev/null | grep -q 200 && break; sleep 4; done
  d=\$(docker compose exec -T wazuh.dashboard curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5601/app/login); echo \"  dashboard trang đăng nhập: \$d\"; [ \"\$d\" = 200 ] || ok=0
  v=\$(docker compose exec -T wazuh.dashboard curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:5601/api/vncybereye/me); echo \"  plugin VNCyberEye (chưa đăng nhập → 401, chưa nạp → 404): \$v\"; [ \"\$v\" = 401 ] || ok=0
  h=\$(docker compose exec -T sso wget -qO- http://127.0.0.1:8080/sso/health); echo \"  sso health: \$h\"; [ \"\$h\" = ok ] || ok=0
  docker compose ps --format '  {{.Service}} {{.Status}}' $SERVICES
  [ \$ok = 1 ] || { echo '  → LỖI, khôi phục bản cũ'; $(restore $B); docker compose up -d --force-recreate $SERVICES; exit 1; }"
[ "$SIM" = 1 ] && echo "Thử: ./mo-phong.sh run 9   (kiểm soát AI qua API + chat web; alert 100402/100404/100412–100417 trên dashboard)"
echo "Xong. Khôi phục: ./deploy-update.sh $H ${SSHOPT[*]} --rollback"
