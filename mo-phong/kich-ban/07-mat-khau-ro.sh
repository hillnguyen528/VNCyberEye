#!/bin/sh
# KỊCH BẢN 7 — Đăng nhập gửi mật khẩu dạng rõ qua HTTP (chạy trên mophong-nhanvien)
curl -s -o /dev/null -A "Mozilla/5.0" -d "username=ketoan01&password=Ketoan%402026" http://10.66.0.10/login
echo "[+] Đã gửi form đăng nhập qua HTTP"
