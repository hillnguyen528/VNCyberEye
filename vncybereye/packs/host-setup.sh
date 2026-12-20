#!/bin/sh
# VNCyberEye — phần chạy TRÊN MÁY của các gói bảo vệ Linux. Chạy bằng root, sau khi máy đã có Wazuh agent:
#   sudo sh vncybereye-setup.sh may-chu-linux              # gói Máy chủ Linux
#   sudo sh vncybereye-setup.sh may-chu-linux may-chu-web  # thêm gói Máy chủ web
#   sudo sh vncybereye-setup.sh --go                       # gỡ luật auditd của VNCyberEye
# Việc làm (chạy lại nhiều lần không sao; gói đã cài trước đó được giữ):
#   1. cài auditd nếu máy chưa có (apt / dnf / yum / zypper)
#   2. ghi /etc/audit/rules.d/60-vncybereye.rules (khoá vce_*) rồi nạp; KHÔNG đụng luật auditd khác trên máy
#   3. ghi 1 dòng xác nhận vào nhật ký auditd (auditctl -m) → máy chủ thấy "đã cài" ở trang Bảo vệ hệ thống
# Không gửi dữ liệu đi đâu, không sửa cấu hình Wazuh agent (agent nhận cấu hình theo nhóm từ máy chủ).
# Nguồn: vncybereye/packs/host-setup.sh — luật phát hiện tương ứng: wazuh/vncybereye_packs_rules.xml (1007xx).
set -u
VER=1
RULES=/etc/audit/rules.d/60-vncybereye.rules
say() { printf '%s\n' "$*"; }
# lỗi: ghi syslog (auditd có thể chưa chạy) → luật 100792 trên máy chủ
fail() { say "LỖI: $2"; logger -t vncybereye-pack "pack=$1 version=$VER result=loi why=$3" 2>/dev/null || true; exit 1; }

[ "$(uname -s)" = Linux ] || { say "Script này dành cho máy Linux."; exit 1; }
[ "$(id -u)" = 0 ] || { say "Cần chạy bằng quyền root: sudo sh $0 $*"; exit 1; }

WANT=""; GO=0
for a in "$@"; do
  case "$a" in
    may-chu-linux|may-chu-web) WANT="$WANT $a" ;;
    --go) GO=1 ;;
    *) say "Không biết gói '$a'. Có: may-chu-linux, may-chu-web (hoặc --go để gỡ)."; exit 1 ;;
  esac
done
[ -n "$WANT" ] || [ "$GO" = 1 ] || { say "Cách dùng: sudo sh $0 may-chu-linux [may-chu-web] | --go"; exit 1; }

load() {   # nạp lại toàn bộ luật auditd của máy (gồm tệp của VNCyberEye)
  if command -v augenrules >/dev/null 2>&1; then augenrules --load >/dev/null 2>&1; else auditctl -R "$RULES" >/dev/null 2>&1; fi
}

if [ "$GO" = 1 ]; then
  rm -f "$RULES"; load
  say "Đã gỡ luật auditd của VNCyberEye ($RULES). Gỡ máy khỏi nhóm trên trang Bảo vệ hệ thống để agent thôi đọc thêm nhật ký."
  exit 0
fi

# gói đã cài lần trước (dòng "## goi:" trong tệp luật) + gói lần này
OLD=""; [ -f "$RULES" ] && OLD=$(sed -n 's/^## goi: //p' "$RULES" | head -n 1)
PACKS=""; for p in $OLD $WANT; do case " $PACKS " in *" $p "*) ;; *) PACKS="$PACKS $p" ;; esac; done
PACKS=${PACKS# }
FIRST=${WANT# }; FIRST=${FIRST%% *}

[ -x /var/ossec/bin/wazuh-control ] || say "Lưu ý: máy chưa có Wazuh agent (/var/ossec). Thêm máy ở trang Máy giám sát trước, nếu không nhật ký sẽ không về máy chủ."
# Wazuh agent chỉ đọc dòng MỚI của tệp kể từ lúc mở; tệp chưa có lúc agent khởi động thì chỉ được dò lại theo chu kỳ (64 giây).
# Đo trên Debian 12: dòng xác nhận + mọi sự kiện auditd trong khoảng đó bị mất → audit.log mới sinh thì khởi động lại agent (bước 3).
FRESH=1; [ -s /var/log/audit/audit.log ] && FRESH=0

# 1. auditd
if ! command -v auditctl >/dev/null 2>&1; then
  say "Đang cài auditd…"
  if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y -q auditd >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q audit >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then yum install -y -q audit >/dev/null 2>&1
  elif command -v zypper >/dev/null 2>&1; then zypper -n -q install audit >/dev/null 2>&1
  fi
  command -v auditctl >/dev/null 2>&1 || fail "$FIRST" "không cài được auditd. Cài tay gói auditd (Debian/Ubuntu) hoặc audit (RHEL/SUSE) rồi chạy lại." khong-cai-duoc-auditd
fi
# systemctl chỉ khi systemd thật sự đang chạy: có lệnh systemctl mà không có systemd thì lệnh bị bỏ qua và auditd KHÔNG chạy
# (đo trên Debian 12 trong container: auditctl -s vẫn trả 0 vì nhân bật audit, nhưng không có tệp nhật ký nào)
apid() { auditctl -s 2>/dev/null | awk '$1 == "pid" { print $2 }'; }
if [ "$(apid)" = "" ] || [ "$(apid)" = 0 ]; then
  if [ -d /run/systemd/system ]; then systemctl enable auditd >/dev/null 2>&1; systemctl start auditd >/dev/null 2>&1
  elif command -v service >/dev/null 2>&1; then service auditd start >/dev/null 2>&1
  else auditd >/dev/null 2>&1; fi
  i=0; while [ $i -lt 10 ] && { [ "$(apid)" = "" ] || [ "$(apid)" = 0 ]; }; do sleep 1; i=$((i + 1)); done
fi
P=$(apid); [ -n "$P" ] && [ "$P" != 0 ] || fail "$FIRST" "dịch vụ auditd không chạy (nhân không hỗ trợ audit, hoặc máy là container?). Kiểm tra: auditctl -s; systemctl status auditd." auditd-khong-chay
LOGF=$(sed -n 's/^[[:space:]]*log_file[[:space:]]*=[[:space:]]*//p' /etc/audit/auditd.conf 2>/dev/null | head -n 1)
[ -z "$LOGF" ] || [ "$LOGF" = /var/log/audit/audit.log ] || say "Lưu ý: auditd ghi vào $LOGF, nhưng gói đọc /var/log/audit/audit.log. Đặt log_file = /var/log/audit/audit.log trong /etc/audit/auditd.conf."

# 2. tệp luật. -w chỉ cho đường dẫn CÓ THẬT (auditctl dừng ở dòng lỗi → các luật sau không được nạp)
ARCH="b64"; [ "$(uname -m)" = x86_64 ] && ARCH="b64 b32"
w() { [ -e "$1" ] && say "-w $1 -p wa -k $2"; return 0; }
WEBUIDS=""
TMP="$RULES.tmp.$$"
{
  say "## VNCyberEye v$VER — sinh bởi host-setup.sh lúc $(date -u +%Y-%m-%dT%H:%M:%SZ). Chạy lại script để cập nhật; đừng sửa tay."
  say "## goi: $PACKS"
  for p in $PACKS; do
    case "$p" in
      may-chu-linux)
        say "# Máy chủ Linux: tài khoản, sudo, SSH, lịch chạy tự động, module nhân, lệnh quyền root của người đã đăng nhập"
        for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do w $f vce_identity; done
        w /etc/sudoers vce_priv; w /etc/sudoers.d/ vce_priv
        w /etc/ssh/sshd_config vce_sshd; w /etc/ssh/sshd_config.d/ vce_sshd
        w /etc/crontab vce_persist; w /etc/cron.d/ vce_persist; w /var/spool/cron/ vce_persist; w /etc/systemd/system/ vce_persist
        for A in $ARCH; do
          say "-a always,exit -F arch=$A -S init_module,finit_module,delete_module -k vce_kmod"
          say "-a always,exit -F arch=$A -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k vce_rootcmd"
        done ;;
      may-chu-web)
        say "# Máy chủ web: mọi chương trình do tài khoản chạy máy chủ web khởi chạy (webshell)"
        for u in www-data nginx apache httpd wwwrun; do
          id -u "$u" >/dev/null 2>&1 || continue
          n=$(id -u "$u"); case " $WEBUIDS " in *" $n "*) continue ;; esac; WEBUIDS="$WEBUIDS $n"
          for A in $ARCH; do say "-a always,exit -F arch=$A -S execve -F uid=$n -k vce_webexec"; done
        done ;;
    esac
  done
} > "$TMP"
case " $PACKS " in *" may-chu-web "*) [ -n "$WEBUIDS" ] || { rm -f "$TMP"; fail may-chu-web "không thấy tài khoản máy chủ web (www-data / nginx / apache). Máy này có chạy nginx/apache không?" khong-thay-tai-khoan-web; } ;; esac
chmod 0640 "$TMP" && mv "$TMP" "$RULES"

# luật đang ở chế độ khoá (-e 2): chỉ nạp được sau khi khởi động lại
if auditctl -s 2>/dev/null | grep -q 'enabled 2'; then
  fail "$FIRST" "auditd đang khoá luật (-e 2). Đã ghi $RULES; luật có hiệu lực sau khi khởi động lại máy, rồi chạy lại script này để xác nhận." auditd-dang-khoa
fi
load
N=$(auditctl -l 2>/dev/null | grep -c 'vce_')
[ "$N" -gt 0 ] || fail "$FIRST" "đã ghi $RULES nhưng auditd chưa nạp được luật nào (xem: augenrules --check; auditctl -R $RULES)." khong-nap-duoc-luat

# 3. xác nhận qua chính nhật ký auditd (cần quyền root) → luật 100790 / 100791
OPEN=1; CONF=0; grep -q '/var/log/audit/audit.log' /var/ossec/etc/shared/agent.conf 2>/dev/null && CONF=1
if [ "$CONF" = 1 ] && [ "$FRESH" = 1 ]; then
  # dòng "Analyzing file" xuất hiện cả khi KHÔNG mở được tệp → chỉ tin khi không kèm "Could not open file" của chính tệp đó
  say "Khởi động lại Wazuh agent để bắt đầu đọc nhật ký auditd (vài giây)…"
  OSSLOG=/var/ossec/logs/ossec.log; L0=$(wc -l < "$OSSLOG" 2>/dev/null || echo 0)
  # systemctl chỉ khi systemd thật sự đang chạy (có lệnh systemctl mà không có systemd → lệnh bị bỏ qua, đo trong container)
  if [ -d /run/systemd/system ] && systemctl is-active --quiet wazuh-agent 2>/dev/null; then systemctl restart wazuh-agent
  else /var/ossec/bin/wazuh-control restart >/dev/null 2>&1; fi
  i=0; while [ $i -lt 30 ]; do
    NEWL=$(tail -n +$((L0 + 1)) "$OSSLOG" 2>/dev/null)
    if printf '%s\n' "$NEWL" | grep -q "Analyzing file: '/var/log/audit/audit.log'" && ! printf '%s\n' "$NEWL" | grep -q "Could not open file '/var/log/audit/audit.log'"; then break; fi
    sleep 2; i=$((i + 1))
  done
  [ $i -lt 30 ] || { OPEN=0; say "Lưu ý: agent chưa mở được /var/log/audit/audit.log (xem $OSSLOG). Chạy lại script này sau vài phút."; }
  sleep 3
fi
for p in $PACKS; do
  extra="rules=$N"; [ "$p" = may-chu-web ] && extra="webuids=$(echo $WEBUIDS | tr ' ' ',')"
  auditctl -m "vncybereye-pack pack=$p version=$VER result=ok $extra" >/dev/null 2>&1 || true
done

say "Xong: $N luật auditd của VNCyberEye đang chạy (gói: $PACKS)."
if [ "$CONF" = 0 ]; then
  say "Lưu ý: agent CHƯA nhận cấu hình của gói (chưa đọc /var/log/audit/audit.log). Trên trang Bảo vệ hệ thống, thêm máy này vào gói; agent nhận trong vài phút rồi chạy lại script này để gửi xác nhận."
elif [ "$OPEN" = 1 ]; then
  say "Trang Bảo vệ hệ thống sẽ hiện máy này là \"đã cài\" sau khoảng 1 phút."
fi
