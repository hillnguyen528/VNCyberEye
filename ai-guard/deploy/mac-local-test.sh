#!/bin/sh
# Thử CyberEye-aiguard trên CHÍNH máy Mac này với bản dùng thử local (docker, ./setup.sh --local). Chạy bằng sudo:
#   sudo sh ai-guard/deploy/mac-local-test.sh          # nối Wazuh agent về bản dùng thử local (nhóm default + ai-guard), cài CyberEye-aiguard mới
#   sudo sh ai-guard/deploy/mac-local-test.sh --back   # trả Wazuh agent về cấu hình trước đó (ví dụ máy chủ qua đường hầm)
# Cần: bản dùng thử local mở 127.0.0.1:1514/1515 (local/compose.local.yml), ai-guard/dist/ đã dựng với khoá công khai của đơn vị
# (./ai-guard/build.sh "$(cat ~/.cybereye-aiguard/aiguard-policy.pub)").
# Chính sách do quản trị viên đặt ở VNCyberEye › Chính sách AI; agent tự kéo về, CyberEye-aiguard kiểm chữ ký bằng khoá nhúng sẵn.
set -eu
[ "$(id -u)" = 0 ] || { echo "Cần chạy bằng sudo."; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
O=/Library/Ossec
MGR=127.0.0.1
NAME=$(scutil --get LocalHostName)
[ -x $O/bin/wazuh-control ] || { echo "Chưa cài Wazuh agent (xem mac-pilot.sh)."; exit 1; }

if [ "${1:-}" = --back ]; then
  [ -f $O/etc/client.keys.truoc-thu-local ] || { echo "Không có bản sao lưu để trả về."; exit 1; }
  $O/bin/wazuh-control stop >/dev/null || true
  cp -p $O/etc/client.keys.truoc-thu-local $O/etc/client.keys
  cp -p $O/etc/ossec.conf.truoc-thu-local $O/etc/ossec.conf
  $O/bin/wazuh-control start >/dev/null
  echo "Đã trả Wazuh agent về cấu hình trước khi nối bản dùng thử local."; exit 0
fi

BIN="$HERE/../dist/cybereye-aiguard-darwin-$( [ "$(uname -m)" = arm64 ] && echo arm64 || echo amd64 )"
[ -x "$BIN" ] || { echo "Thiếu $BIN — dựng bằng ai-guard/build.sh <khoá công khai>."; exit 1; }
# bản dùng thử local có nghe không (trước khi đụng vào agent)
nc -z -G 3 $MGR 1515 || { echo "Không tới được $MGR:1515 — bản dùng thử local chưa chạy hoặc chưa mở cổng agent."; exit 1; }

MARK=$(mktemp); trap 'rm -f "$MARK"' EXIT
# 1. Wazuh agent: sao lưu cấu hình đang dùng (một lần), trỏ về bản dùng thử local, đăng ký lại vào nhóm default + ai-guard
[ -f $O/etc/client.keys.truoc-thu-local ] || cp -p $O/etc/client.keys $O/etc/client.keys.truoc-thu-local
[ -f $O/etc/ossec.conf.truoc-thu-local ] || cp -p $O/etc/ossec.conf $O/etc/ossec.conf.truoc-thu-local
$O/bin/wazuh-control stop >/dev/null || true
sed -i '' "s#<address>[^<]*</address>#<address>$MGR</address>#" $O/etc/ossec.conf
AUTH=$($O/bin/agent-auth -m $MGR -A "$NAME" -G default,ai-guard 2>&1 || true)
$O/bin/wazuh-control start >/dev/null
case "$AUTH" in
  *"Valid key"*) echo "Wazuh agent: đã đăng ký $NAME vào bản dùng thử local (nhóm default, ai-guard).";;
  *"Duplicate agent name"*)
    # agent trỏ 127.0.0.1 có thể đã TỰ đăng ký khi bản dùng thử mở cổng 1515 → giữ khoá đang có; thêm nhóm ở Máy giám sát nếu thiếu
    echo "Wazuh agent: bản dùng thử local đã có máy tên $NAME (agent đã tự đăng ký trước đó) — giữ khoá hiện tại."
    echo "  Nếu máy chưa ở nhóm ai-guard: VNCyberEye › Máy giám sát › chọn máy › Đưa vào nhóm ai-guard.";;
  *) echo "Wazuh agent: đăng ký KHÔNG thành công:"; echo "$AUTH" | grep -E "ERROR|WARN" | head -3; exit 1;;
esac

# 2. CyberEye-aiguard bản mới (khoá công khai của đơn vị nhúng sẵn)
sh "$HERE/../platform/macos/install.sh" "$BIN"

echo "--- chờ agent nhận chính sách của nhóm ai-guard (tối đa ~2 phút)"
for i in $(seq 1 24); do [ $O/etc/shared/aiguard-policy.yml.sig -nt "$MARK" ] && break; sleep 5; done
echo "Kết nối:"; grep -E "Connected to|Unable|ERROR" $O/logs/ossec.log | tail -2
echo "Chính sách trên máy:"; grep -m1 "^version" $O/etc/shared/aiguard-policy.yml || echo "  (chưa có)"
sleep 5
echo "CyberEye-aiguard (3 sự kiện gần nhất):"; tail -3 /Library/Logs/VNCyberEye/aiguard-events.json | cut -c1-220
