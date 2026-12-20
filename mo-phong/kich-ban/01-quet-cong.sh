#!/bin/sh
# KỊCH BẢN 1 — Trinh sát: quét ping + quét cổng mạng nội bộ (chạy trên mophong-attacker)
SRC=${SRC:-10.66.0.200}; O="-n -e eth0 -S $SRC"
echo "[*] Ping sweep 10.66.0.0/25 từ $SRC"; nmap -sn $O 10.66.0.0/25
echo "[*] SYN scan top 200 cổng"; nmap -sS -Pn -T4 $O --top-ports 200 10.66.0.10 10.66.0.20 10.66.0.30
echo "[*] Dò phiên bản dịch vụ"; nmap -sV -Pn $O -p 22,53,80 10.66.0.10 10.66.0.30
