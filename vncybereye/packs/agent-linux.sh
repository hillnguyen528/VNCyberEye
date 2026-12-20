#!/bin/sh
# VNCyberEye — cài Wazuh agent lên máy Linux TỪ MÁY CHỦ VNCyberEye (không cần Internet), rồi bật gói bảo vệ nếu có.
# Trang "Thêm máy giám sát" đưa sẵn lệnh tải script này (đã kiểm SHA-256) và chạy:
#   sudo sh vce-agent.sh --url https://<dashboard> --manager <địa chỉ manager> --pass <mật khẩu đăng ký> \
#        --groups default[,nhóm…] --manifest <sha256 của manifest.json> [--name <tên máy>] [--packs may-chu-linux,… --setup <sha256 host-setup.sh>]
# Việc làm (chạy lại nhiều lần không sao):
#   1. tải manifest.json từ máy chủ, kiểm SHA-256 với giá trị trong lệnh → lấy mã kiểm của bộ cài đúng loại máy (deb/rpm, x86_64/arm64)
#   2. tải bộ cài, kiểm SHA-256; cài và đăng ký bằng mật khẩu (máy đã có agent thì KHÔNG cài lại)
#   3. bật dịch vụ, chờ agent kết nối; lỗi thường gặp (sai mật khẩu, chặn cổng 1514/1515, trùng tên) được giải thích
#   4. --packs: chờ agent nhận cấu hình nhóm rồi chạy host-setup.sh (đã kiểm SHA-256) — xem vncybereye/packs/host-setup.sh
# Tải qua HTTPS bỏ kiểm chứng chỉ (-k: máy chủ nội bộ thường dùng chứng chỉ tự ký) nhưng MỌI tệp đều kiểm SHA-256 với giá trị
# nằm trong lệnh do quản trị viên chép từ trang đã đăng nhập → tệp bị tráo trên đường truyền sẽ bị từ chối.
set -u
URL= MGR= PASS= AGRP=default MAN= NAME= PACKS= SETUP=
while [ $# -gt 0 ]; do
  case "$1" in
    --url) URL=$2; shift 2 ;; --manager) MGR=$2; shift 2 ;; --pass) PASS=$2; shift 2 ;; --groups) AGRP=$2; shift 2 ;;
    --manifest) MAN=$2; shift 2 ;; --name) NAME=$2; shift 2 ;; --packs) PACKS=$2; shift 2 ;; --setup) SETUP=$2; shift 2 ;;
    *) echo "Tham số lạ: $1"; exit 2 ;;
  esac
done
say() { printf '%s\n' "$*"; }
die() { say "LỖI: $*"; exit 1; }
[ "$(id -u)" = 0 ] || die "cần chạy bằng root (sudo)."
[ "$(uname -s)" = Linux ] || die "script này dành cho Linux."
# GROUPS là biến đặc biệt của bash (/bin/sh trên RHEL/Rocky) → dùng tên AGRP. wazuh-control cần ps (gói procps / procps-ng)
command -v ps >/dev/null 2>&1 || die "máy thiếu lệnh ps (gói procps-ng / procps): Wazuh agent cần lệnh này để chạy. Cài gói đó trước rồi chạy lại lệnh."
[ -n "$URL" ] && [ -n "$MGR" ] && [ -n "$MAN" ] || die "thiếu --url / --manager / --manifest (chép lại lệnh từ trang Thêm máy giám sát)."
printf '%s' "$AGRP$NAME$PACKS" | grep -q '[^A-Za-z0-9,._-]' && die "tên nhóm / tên máy / gói chỉ gồm chữ, số, dấu . _ - ,"
T=$(mktemp -d /tmp/vce-agent.XXXXXX) || die "không tạo được thư mục tạm."
trap 'rm -rf "$T"' EXIT
get() {   # get <tên tệp> <đích>
  if command -v curl >/dev/null 2>&1; then curl -fsSk --retry 2 -o "$2" "$URL/api/vncybereye/tai/$1"
  elif command -v wget >/dev/null 2>&1; then wget -q --no-check-certificate -O "$2" "$URL/api/vncybereye/tai/$1"
  else die "máy không có curl hay wget."; fi
}
sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else openssl dgst -sha256 "$1" | sed 's/.*= //'; fi; }
fetch() {   # fetch <tên tệp> <sha256> <đích>: tải + kiểm, sai là dừng
  get "$1" "$3" || die "không tải được $1 từ $URL (máy này có tới được máy chủ VNCyberEye qua cổng 443 không?)."
  [ "$(sum "$3")" = "$2" ] || die "mã kiểm SHA-256 của $1 KHÔNG khớp — tệp bị thay đổi trên đường truyền hoặc máy chủ đã đổi bộ cài. Không cài. Lấy lại lệnh mới từ trang."
}

# 1. danh mục bộ cài
fetch manifest.json "$MAN" "$T/manifest.json"
case "$(uname -m)" in x86_64|amd64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; *) die "kiến trúc $(uname -m) chưa hỗ trợ (chỉ x86_64, aarch64)." ;; esac
if [ -f /etc/debian_version ] && command -v dpkg >/dev/null 2>&1; then KIND=deb
elif command -v rpm >/dev/null 2>&1; then KIND=rpm
elif command -v dpkg >/dev/null 2>&1; then KIND=deb
else die "không nhận ra loại máy (cần dpkg hoặc rpm)."; fi
VER=$(sed -n 's/.*"version": "\([0-9.]*\)".*/\1/p' "$T/manifest.json")
if [ $KIND = deb ]; then F=wazuh-agent_${VER}-1_${ARCH}.deb; else F=wazuh-agent-${VER}-1.$( [ $ARCH = amd64 ] && echo x86_64 || echo aarch64 ).rpm; fi
FSHA=$(sed -n "s/.*\"$F\": {\"sha256\": \"\([0-9a-f]*\)\".*/\1/p" "$T/manifest.json")
[ ${#FSHA} = 64 ] || die "máy chủ chưa có bộ cài $F (quản trị viên chạy wazuh/fetch-agent-packages.sh trên máy chủ)."

# 2. cài (bỏ qua nếu đã có agent)
OSS=/var/ossec
if [ -x $OSS/bin/wazuh-control ]; then
  say "Máy đã có Wazuh agent ($( $OSS/bin/wazuh-control info -v 2>/dev/null || echo 'không rõ phiên bản')): không cài lại."
  NEW=0
else
  say "Tải bộ cài $F từ máy chủ VNCyberEye…"
  fetch "$F" "$FSHA" "$T/$F"
  export WAZUH_MANAGER="$MGR" WAZUH_REGISTRATION_SERVER="$MGR" WAZUH_REGISTRATION_PASSWORD="$PASS" WAZUH_AGENT_GROUP="$AGRP"
  [ -n "$NAME" ] && export WAZUH_AGENT_NAME="$NAME"
  say "Cài Wazuh agent $VER (nhóm: $AGRP)…"
  if [ $KIND = deb ]; then
    MISS=; for p in lsb-release procps adduser debconf; do dpkg -s $p >/dev/null 2>&1 || MISS="$MISS $p"; done
    if [ -n "$MISS" ]; then
      say "Thiếu gói phụ thuộc:$MISS — thử cài qua kho apt của máy…"
      DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$T/$F" >/dev/null 2>&1 ||
        die "không cài được gói phụ thuộc:$MISS. Cài các gói này trước (từ kho apt nội bộ hoặc đĩa cài) rồi chạy lại lệnh."
    else
      DEBIAN_FRONTEND=noninteractive dpkg -i "$T/$F" >/dev/null 2>&1 || die "dpkg -i $F thất bại (xem /var/log/dpkg.log)."
    fi
  else
    rpm -ihv "$T/$F" >/dev/null 2>&1 || die "rpm -i $F thất bại (chạy tay: rpm -ihv để xem lý do)."
  fi
  unset WAZUH_REGISTRATION_PASSWORD
  NEW=1
fi

# 3. dịch vụ + kết nối
if [ -d /run/systemd/system ]; then systemctl daemon-reload; systemctl enable wazuh-agent >/dev/null 2>&1; systemctl restart wazuh-agent
else $OSS/bin/wazuh-control restart >/dev/null 2>&1; fi
ST=$OSS/var/run/wazuh-agentd.state; LOG=$OSS/logs/ossec.log
i=0; while [ $i -lt 45 ] && ! grep -q "^status='connected'" $ST 2>/dev/null; do sleep 2; i=$((i + 1)); done
if ! grep -q "^status='connected'" $ST 2>/dev/null; then
  tail -n 80 $LOG 2>/dev/null > "$T/log"
  if grep -qi "invalid password\|password.*invalid\|Invalid request for new agent" "$T/log"; then die "máy chủ từ chối mật khẩu đăng ký. Lấy lại lệnh mới từ trang (mật khẩu có thể đã đổi)."
  elif grep -qi "duplicate\|already exists\|Duplicate agent name" "$T/log"; then die "tên máy '${NAME:-$(uname -n)}' đã có trên máy chủ. Xoá máy cũ ở trang Máy giám sát hoặc chạy lại với --name <tên khác>."
  elif grep -qi "1515\|enrollment" "$T/log" && grep -qi "unable to connect\|connection refused\|timed out" "$T/log"; then die "không tới được $MGR cổng 1515 (đăng ký). Mở tường lửa từ máy này tới máy chủ: TCP 1514 và 1515."
  else die "agent chưa kết nối được tới $MGR (cổng TCP 1514). Xem $LOG."; fi
fi
say "Agent đã kết nối tới máy chủ $MGR."

# 4. gói bảo vệ
if [ -n "$PACKS" ]; then
  [ ${#SETUP} = 64 ] || die "thiếu --setup (mã kiểm của host-setup.sh); chép lại lệnh từ trang."
  say "Chờ agent nhận cấu hình gói bảo vệ…"
  i=0; while [ $i -lt 60 ] && ! grep -q '/var/log/audit/audit.log' $OSS/etc/shared/agent.conf 2>/dev/null; do sleep 2; i=$((i + 1)); done
  grep -q '/var/log/audit/audit.log' $OSS/etc/shared/agent.conf 2>/dev/null ||
    say "Lưu ý: agent chưa nhận cấu hình gói sau 2 phút (máy đã vào nhóm gói chưa?). Vẫn cài phần trên máy; chạy lại lệnh sau vài phút."
  fetch host-setup.sh "$SETUP" "$T/host-setup.sh"
  sh "$T/host-setup.sh" $(printf '%s' "$PACKS" | tr ',' ' ') || exit 1
fi
[ $NEW = 1 ] && say "Xong: máy '${NAME:-$(uname -n)}' đã cài Wazuh agent và đang gửi dữ liệu. Xem ở trang Máy giám sát." || say "Xong."
