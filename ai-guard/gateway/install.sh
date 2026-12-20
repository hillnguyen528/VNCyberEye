#!/bin/sh
# Cài CyberEye-aiguard Gateway trên máy chủ Linux (chạy bằng root). Dùng: ./install.sh ./cybereye-aiguard-linux-amd64
set -eu
BIN=${1:?đường dẫn binary cybereye-aiguard-linux-*}
ETC=/etc/cybereye-aiguard-gateway
id cybereye-aigw >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin cybereye-aigw


install -m 0755 "$BIN" /usr/local/bin/cybereye-aiguard
install -d -m 0750 -o root -g cybereye-aigw $ETC $ETC/tai-lieu-mat
chgrp -R cybereye-aigw $ETC
[ -f $ETC/gateway.yml ] || install -m 0640 -o root -g cybereye-aigw "$(dirname "$0")/gateway.yml" $ETC/gateway.yml
[ -f $ETC/keys.env ] || { install -m 0600 -o root /dev/null $ETC/keys.env; echo "→ điền khoá API thật vào $ETC/keys.env"; }
install -m 0644 "$(dirname "$0")/cybereye-aiguard-gateway.service" /etc/systemd/system/
systemctl daemon-reload
echo "→ sửa $ETC/gateway.yml (tls_cert/tls_key, users), rồi: systemctl enable --now cybereye-aiguard-gateway"
echo "→ Wazuh agent trên máy này: thêm localfile /var/log/cybereye-aiguard-gateway/events.json (log_format json)"
