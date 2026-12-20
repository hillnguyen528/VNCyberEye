#!/bin/sh
# Cảm biến mạng Suricata: tải luật ET Open (mỗi lần khởi động) + gộp luật tiếng Việt của VNCyberEye.
#   SENSOR_IFACE: giao diện mạng cần nghe (cổng SPAN/mirror hoặc giao diện của máy chủ), đặt trong .env
#   HOME_NET    : dải mạng nội bộ của đơn vị, ví dụ [192.168.1.0/24,10.0.0.0/8]
IFACE=${SENSOR_IFACE:?Đặt SENSOR_IFACE trong .env (giao diện mạng cần giám sát)}
NET=${HOME_NET:-[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]}
suricata-update update-sources -q || true
suricata-update -q --no-test --local /cfg/vncybereye.rules || echo "suricata-update lỗi, dùng luật cũ"
# Chờ giao diện xuất hiện (giao diện bridge của môi trường mô phỏng được tạo sau)
while [ ! -e "/sys/class/net/$IFACE" ]; do echo "chờ giao diện $IFACE..."; sleep 3; done
exec suricata -i "$IFACE" -k none \
  --set "vars.address-groups.HOME_NET=$NET" \
  --set "vars.address-groups.EXTERNAL_NET=!\$HOME_NET" \
  --set "stats.interval=3600"
