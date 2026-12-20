# Đóng góp cho VNCyberEye

Cảm ơn bạn quan tâm! Mọi đóng góp (báo lỗi, bản dịch, luật phát hiện, mã) đều được chào đón.

## Quy trình
1. Fork repo và tạo nhánh từ `main` (`feat/...`, `fix/...`).
2. Sửa mã. Nếu sửa `vncybereye/public/`: chạy `python3 vncybereye/build.py` rồi `python3 i18n/dashboard_core.py`.
3. Chạy kiểm thử: `tests/run.sh` (hoặc `tests/run.sh quick` nếu không có Docker).
4. Commit theo [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`...).
5. Mở Pull Request, mô tả rõ thay đổi và cách kiểm tra.

## Nguyên tắc
- Không commit bí mật: `.env`, `config/`, khoá `*.key`/`*.pem` đã nằm trong `.gitignore`.
- Giao diện viết tiếng Việt lời thường, dành cho quản trị viên không chuyên.
- Luật Wazuh mới: thêm test trong `tests/detection/`.
- Đọc thêm `.claude/skills/vncybereye-dong-gop/` (các bẫy thường gặp của Wazuh).

Khi gửi đóng góp, bạn đồng ý phát hành nó theo [giấy phép MIT](LICENSE) của dự án.
