#!/bin/sh
# Khởi động Zeek và giữ cho các file log mà Wazuh theo dõi (wazuh/localfile.xml) LUÔN tồn tại.
# Lý do: Wazuh logcollector mở một file chưa có lúc manager khởi động thì bắt đầu đọc từ CUỐI file,
# nên cả loạt sự kiện đầu tiên bị mất (đã tái hiện: mất 6/6 phiên SSH, kể cả phiên dò trúng mật khẩu).
# Zeek chỉ tạo file khi có sự kiện đầu tiên, và xoay log mỗi giờ + mỗi lần dừng → file thường xuyên vắng mặt.
# Tạo sẵn file rỗng (cùng đường dẫn; Zeek ghi tiếp vào đó) thì manager lúc nào cũng thấy file và đọc từ đầu.
# Kiểm chứng: local/check-loss.sh --manager-restart
LOGS="conn dns http ssh ssl notice"   # phải khớp các <location>/vce-logs/zeek/*.log trong wazuh/localfile.xml
ensure() { for l in $LOGS; do [ -e "$l.log" ] || : > "$l.log"; done; }
ensure
( while sleep 5; do ensure; done ) &
IFACE=${SENSOR_IFACE:?Đặt SENSOR_IFACE trong .env (giao diện mạng cần giám sát)}
while [ ! -e "/sys/class/net/$IFACE" ]; do echo "chờ giao diện $IFACE..."; sleep 3; done
exec zeek -C -i "$IFACE" /cfg/vncybereye.zeek "$@"
