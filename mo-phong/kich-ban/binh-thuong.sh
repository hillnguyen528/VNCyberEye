#!/bin/sh
# Traffic nền "bình thường" của nhân viên: duyệt intranet, phân giải DNS.
while true; do
  dig +short @10.66.0.20 intranet.corp.test >/dev/null 2>&1
  curl -s -o /dev/null -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" "http://10.66.0.10/$(shuf -n1 -e index.html tin-tuc bao-cao lich-hop)"
  sleep $(shuf -i 20-90 -n 1)
done
