#!/usr/bin/env bash
# VNCyberEye — cài bằng MỘT lệnh, chạy lại bao nhiêu lần cũng được (không ghi đè mật khẩu, chứng chỉ, user đã có).
#   ./setup.sh               # máy chủ Linux (ví dụ /opt/vncybereye), dashboard qua Traefik
#   ./setup.sh --mo-phong    # như trên, kèm môi trường tấn công mô phỏng (trình diễn, kiểm tra phát hiện)
#   ./setup.sh --local       # Docker Desktop (Mac/Windows) để dùng thử: https://vncybereye.localhost (kèm mô phỏng)
# Cảm biến mạng: SENSOR_IFACE / HOME_NET trong .env (mặc định: giao diện có default route, dải mạng riêng RFC 1918).
# Gỡ bản local: local/down.sh (-v: xoá cả dữ liệu).
set -euo pipefail
cd "$(dirname "$0")"
LOCAL=0; SIM=0
for a in "$@"; do case $a in --local) LOCAL=1; SIM=1 ;; --mo-phong) SIM=1 ;; *) echo "Dùng: $0 [--mo-phong] [--local]"; exit 1 ;; esac; done
if [ $LOCAL = 1 ]; then export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-vncybereye-local} COMPOSE_FILE=compose.yml:local/compose.local.yml; fi
WD=wazuh-docker/single-node
say() { printf '== %s\n' "$*"; }

say "1. Kiểm tra môi trường"
for c in docker git python3; do command -v $c >/dev/null || { echo "thiếu $c"; exit 1; }; done
docker compose version >/dev/null || { echo "thiếu docker compose v2"; exit 1; }
if [ $LOCAL = 0 ]; then
  sysctl -w vm.max_map_count=262144 >/dev/null   # OpenSearch
  grep -q max_map_count /etc/sysctl.d/99-vncybereye.conf 2>/dev/null || echo "vm.max_map_count=262144" > /etc/sysctl.d/99-vncybereye.conf
fi

say "2. Cấu hình gốc Wazuh 4.14.11 + thư mục log"
[ -d $WD ] || git clone -q --depth 1 --branch v4.14.11 https://github.com/wazuh/wazuh-docker.git wazuh-docker
[ -d config ] || cp -r $WD/config ./config
mkdir -p logs/suricata logs/zeek logs/hosts/web01 logs/hosts/srv-ssh01 logs/ai-gateway data/web01-html
# nhật ký hoạt động: dashboard (uid 1000) ghi; audit.json có sẵn TRƯỚC khi manager khởi động để được đọc từ đầu
mkdir -p logs/vncybereye; [ -e logs/vncybereye/audit.json ] || : > logs/vncybereye/audit.json
chown -R 1000:1000 logs/vncybereye 2>/dev/null || chmod -R a+rwX logs/vncybereye
# nhóm máy ai-guard (chính sách AI): manager (wazuh 999) và dashboard (1000) cùng ghi, chỉ trong thư mục này
mkdir -p data/ai-guard-group; [ -e data/ai-guard-group/agent.conf ] || cp ai-guard/deploy/agent.conf.pilot.xml data/ai-guard-group/agent.conf
chown -R 999:1000 data/ai-guard-group 2>/dev/null || true; chmod 2775 data/ai-guard-group 2>/dev/null || chmod 775 data/ai-guard-group; chmod 0664 data/ai-guard-group/agent.conf
# gateway chạy uid 10001; file log có sẵn TRƯỚC khi manager khởi động (file xuất hiện muộn bị đọc từ cuối, xem zeek/run.sh)
chmod 1777 logs/ai-gateway; [ -e logs/ai-gateway/events.json ] || { : > logs/ai-gateway/events.json; chmod 666 logs/ai-gateway/events.json; }

say "3. Mật khẩu (.env, chỉ tạo khi chưa có)"
r() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1"; }
if [ ! -f .env ]; then
  { echo "INDEXER_ADMIN_PASSWORD=$(r 20)Aa1."; echo "KIBANASERVER_PASSWORD=$(r 20)Aa1."; echo "API_PASSWORD=$(r 20)Aa1.*"
    echo "VIEWER_PASSWORD=Viewer.$(r 6)"
    echo "# ALERT_RETENTION_DAYS=180   # bỏ # để tự xoá alert cũ hơn N ngày (mặc định giữ mãi), rồi chạy lại ./security-init.sh"
    [ $LOCAL = 1 ] && echo "# LOCAL ONLY — bản dùng thử, không phải máy chủ thật"; } > .env
  chmod 600 .env
fi
# Môi trường mô phỏng: bật bằng --mo-phong / --local (ghi COMPOSE_PROFILES để mọi lệnh docker compose sau đều thấy)
[ $SIM = 1 ] && ! grep -q '^COMPOSE_PROFILES=' .env && echo "COMPOSE_PROFILES=mo-phong" >> .env
# Cảm biến mạng Suricata/Zeek: giao diện cần nghe + dải mạng nội bộ. Sửa trong .env cho đúng mạng của đơn vị.
if ! grep -q '^SENSOR_IFACE=' .env; then
  if [ $SIM = 1 ]; then echo "SENSOR_IFACE=br-mophong" >> .env; echo "HOME_NET=[10.66.0.0/25]" >> .env
  else
    IF=$(ip route show default 2>/dev/null | awk '{print $5; exit}')
    echo "SENSOR_IFACE=${IF:-eth0}   # giao diện nhận lưu lượng (nên là cổng SPAN/mirror của switch)" >> .env
    echo "HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]   # dải mạng nội bộ của đơn vị" >> .env
  fi
fi
[ $LOCAL = 1 ] && ! grep -q '^AGENT_BIND=' .env && echo "AGENT_BIND=127.0.0.1" >> .env   # bản thử: cổng agent chỉ mở trên máy này
[ $LOCAL = 1 ] && ! grep -q '^VULN_DETECTION=' .env && echo "VULN_DETECTION=no   # bản thử: không tải feed CVE ~13 GB về laptop" >> .env
grep -q '^SSO_SECRET=' .env || echo "SSO_SECRET=$(r 48)" >> .env   # cổng đăng nhập bên ngoài ký token SSO bằng khoá này
grep -q '^AGENT_ENROLL_PASSWORD=' .env || echo "AGENT_ENROLL_PASSWORD=$(r 24)" >> .env   # mật khẩu đăng ký agent (trang Thêm máy, chỉ quản trị viên thấy)
set -a; . ./.env; set +a
(umask 077; printf '%s\n' "$AGENT_ENROLL_PASSWORD" > config/authd.pass)   # manager đọc (etc/authd.pass); luôn khớp .env

say "4. Chứng chỉ nội bộ"
[ -f config/wazuh_indexer_ssl_certs/root-ca.pem ] ||
  docker compose -f $WD/generate-indexer-certs.yml --project-directory . -p vncybereye-certs run --rm generator
[ $LOCAL = 1 ] && sh local/tls.sh   # bản local: https://vncybereye.localhost (Traefik local, CA chỉ ký cho localhost)

say "5. Người dùng indexer (bỏ user demo) — chỉ lần đầu"
if ! grep -q viewer config/wazuh_indexer/internal_users.yml; then
  hash() { docker run --rm wazuh/wazuh-indexer:4.14.11 bash -c "JAVA_HOME=/usr/share/wazuh-indexer/jdk /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p '$1'" 2>/dev/null | tail -1; }
  cat > config/wazuh_indexer/internal_users.yml <<E
---
_meta:
  type: "internalusers"
  config_version: 2
admin:
  hash: "$(hash "$INDEXER_ADMIN_PASSWORD")"
  reserved: true
  backend_roles: ["admin"]
  description: "Quản trị viên"
kibanaserver:
  hash: "$(hash "$KIBANASERVER_PASSWORD")"
  reserved: true
  description: "Tài khoản nội bộ của dashboard"
viewer:
  hash: "$(hash "$VIEWER_PASSWORD")"
  reserved: false
  backend_roles: ["kibanauser", "readall"]
  description: "Tài khoản người xem (chỉ đọc)"
E
fi

say "6. Dashboard + manager"
python3 - "$API_PASSWORD" <<'P'
import re, sys
p = 'config/wazuh_dashboard/wazuh.yml'; s = open(p).read()
open(p, 'w').write(re.sub(r'(\n\s*password:).*', lambda m: m.group(1) + ' "' + sys.argv[1] + '"', s, count=1))
p = 'config/wazuh_dashboard/opensearch_dashboards.yml'; s = open(p).read()   # TLS do Traefik đảm nhận
s = re.sub(r'(?m)^server\.ssl\.enabled: true', 'server.ssl.enabled: false', s)
if 'i18n.locale' not in s:   # Việt hoá + múi giờ + thiết lập cố định cho tài khoản chỉ đọc (trước đây phải chèn tay trên máy chủ)
    s = s.rstrip('\n') + '\n' + open('i18n/dashboard-overrides.yml').read()
open(p, 'w').write(s)
P
python3 i18n/login_brand.py config/wazuh_dashboard/opensearch_dashboards.yml >/dev/null   # trang đăng nhập gọn: logo VNCyberEye
echo "   ossec.conf: $(python3 wazuh/manager_conf.py config/wazuh_cluster/wazuh_manager.conf) thay đổi (localfile, quét lỗ hổng theo VULN_DETECTION, bỏ alerts.log trùng, syslog thiết bị mạng theo SYSLOG_ALLOWED_IPS)"
docker network inspect traefik_proxy >/dev/null 2>&1 || docker network create traefik_proxy >/dev/null
# bộ cài agent để máy trong mạng nội bộ cài không cần Internet (kiểm SHA-512 với Wazuh); lỗi mạng không chặn cài đặt
sh wazuh/fetch-agent-packages.sh data/agent-packages | tail -1 || echo "   CHÚ Ý: chưa tải được bộ cài agent — chạy lại: sh wazuh/fetch-agent-packages.sh"

if [ $LOCAL = 0 ]; then
  say "7. Dọn log định kỳ (cron)"
  # Zeek: giữ 2 ngày file đã xoay. eve.json > 500 MB: xoá nội dung (logcollector đã đọc; Wazuh tự phát hiện file bị cắt).
  # Alert phía manager (logs/alerts/*): chỉ là bản sao của indexer → giữ 7 ngày. Indexer: ALERT_RETENTION_DAYS (security-init.sh).
  D=$(pwd)
  sed "s#@DIR@#$D#g" > /etc/cron.d/vncybereye <<'E'
17 * * * * root find @DIR@/logs/zeek -name '*.20*.log' -mmin +2880 -delete; f=@DIR@/logs/suricata/eve.json; [ -f $f ] && [ $(stat -c\%s $f) -gt 524288000 ] && truncate -s 0 $f
23 3 * * * root cd @DIR@ && docker compose exec -T wazuh.manager find /var/ossec/logs/alerts /var/ossec/logs/archives -type f -name 'ossec-*' -mtime +7 -delete
E
fi

say "8. Khởi động"
docker compose build -q
# Indexer trước: template lưu trữ phải có TRƯỚC alert đầu tiên (nếu không, chỉ mục ngày đầu tạo theo mặc định 3 shard, không nén)
docker compose up -d wazuh.indexer
for i in $(seq 1 60); do
  docker compose exec -T wazuh.indexer curl -sk -o /dev/null -w '%{http_code}' -u "admin:$INDEXER_ADMIN_PASSWORD" https://localhost:9200/_cluster/health 2>/dev/null | grep -q 200 && break; sleep 5
done
docker compose exec -T wazuh.indexer curl -sk -u "admin:$INDEXER_ADMIN_PASSWORD" -H 'Content-Type: application/json' \
  -X PUT https://localhost:9200/_template/vncybereye-alerts-storage -d @- < wazuh/alerts-storage-template.json | grep -q acknowledged &&
  echo "   template lưu trữ (nén, 1 shard): đã áp" || { echo "   KHÔNG áp được template lưu trữ"; exit 1; }
docker compose up -d
echo "   chờ indexer + dashboard (lần đầu ~2–3 phút)..."
for i in $(seq 1 90); do
  docker compose exec -T wazuh.dashboard curl -sk -o /dev/null -w '%{http_code}' -u "admin:$INDEXER_ADMIN_PASSWORD" http://localhost:5601/api/status 2>/dev/null | grep -q 200 && break
  docker compose exec -T wazuh.dashboard curl -sk -o /dev/null -w '%{http_code}' -u "admin:$INDEXER_ADMIN_PASSWORD" https://localhost:5601/api/status 2>/dev/null | grep -q 200 && break; sleep 5
done
./security-init.sh >/dev/null && echo "   phân quyền chỉ xem, index pattern, nén lưu trữ: xong"
[ $SIM = 1 ] && ./mo-phong/agent/restore-keys.sh   # máy mô phỏng cài lại: agent mất khoá thì lấy lại từ manager (không đổi mã máy)

say "Xong"
docker compose ps --format '   {{.Service}}: {{.Status}}' | sort
if [ $LOCAL = 1 ]; then echo "VNCyberEye (Wazuh tiếng Việt, một địa chỉ): https://vncybereye.localhost  (tin CA local một lần: security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db local/tls/ca.pem)"
else echo "VNCyberEye: https://<tên-miền-của-bạn> (Traefik định tuyến tới vncybereye-dashboard:5601 và vncybereye-sso:8080 trên mạng traefik_proxy)"; fi
echo "Tài khoản: admin (quản trị viên), viewer (người xem, chỉ đọc) — mật khẩu trong .env."
echo "Cảm biến mạng: $(grep '^SENSOR_IFACE=' .env | cut -d' ' -f1) — kiểm tra lại SENSOR_IFACE / HOME_NET trong .env cho đúng mạng của đơn vị."
[ $SIM = 1 ] && echo "Môi trường mô phỏng: ./mo-phong.sh list | run <số> (tạo tấn công có kiểm soát để kiểm tra phát hiện)"
