# Claude Skills cho VNCyberEye

Bộ skill giúp Claude (Claude Code, Claude.ai, Claude Desktop) hiểu và hướng dẫn dùng **VNCyberEye**: sản phẩm giám sát an ninh (SIEM) tiếng Việt mã nguồn mở, có CyberEye-aiguard kiểm soát việc dùng AI. Sản phẩm do **[Hill Nguyen](https://hillnguyen.work)** phát triển, dựa trên các dự án mã nguồn mở gốc Wazuh, OpenSearch, Suricata và Zeek.

| Skill | Giúp gì | Dành cho |
|---|---|---|
| `vncybereye-gioi-thieu` | App là gì, gồm những gì, trang nào làm gì, tệp nào ở đâu | Người mới |
| `vncybereye-cai-dat` | Cài bản thử / máy chủ thật, `.env`, cập nhật, khôi phục, sửa lỗi | Quản trị hệ thống |
| `vncybereye-them-may` | Cài agent Linux/Windows/macOS, cài nhiều máy, router/tường lửa gửi syslog, gói bảo vệ | Quản trị hệ thống |
| `vncybereye-xu-ly-canh-bao` | Ý nghĩa mã luật, mức độ, điều tra, nhận/đóng cảnh báo, giảm nhiễu; công cụ `tra_luat.py` | Người trực SOC |
| `vncybereye-kiem-soat-ai` | Chính sách AI, ký số, Gateway, extension trình duyệt, Data Guard, cảnh báo 100300–100419 | Lãnh đạo CNTT, an toàn thông tin |
| `vncybereye-mo-phong-tan-cong` | Môi trường tấn công mô phỏng đi kèm: trình diễn, kiểm tra phát hiện, diễn tập cho đội vận hành | Người trình diễn, đội vận hành |
| `vncybereye-dong-gop` | Viết luật, ca kiểm thử, sửa plugin, bẫy của Wazuh đã đo | Người đóng góp mã |

## Cài đặt

**Claude Code**: không cần làm gì. Mở Claude Code trong thư mục dự án, các skill trong `.claude/skills/` được nạp tự động. Hỏi bình thường, ví dụ "cảnh báo 100218 là gì?", "cài agent cho 20 máy Ubuntu thế nào?".

**Claude.ai / Claude Desktop**: nén từng thư mục skill thành tệp zip (hoặc dùng tệp `.skill` trong `dist/skills/` nếu có), rồi tải lên ở *Settings › Capabilities › Skills*. Ngoài repo, công cụ `tra_luat.py` không đọc được mã nguồn; skill dùng `references/danh-muc-luat.md` đã sinh sẵn.

## Giữ skill khớp với mã nguồn

- Sau khi thêm hoặc sửa luật: `python3 .claude/skills/vncybereye-xu-ly-canh-bao/scripts/tra_luat.py --markdown > .claude/skills/vncybereye-xu-ly-canh-bao/references/danh-muc-luat.md`.
- Mỗi skill có `evals/`: các tình huống thử và tiêu chí chấm. Chạy bằng Claude Code (bản có `claude plugin eval`): `cd .claude/skills/<skill> && claude plugin eval .`. Đây là lượt chạy mô hình thật, có tính phí.
- Skill không chứa mật khẩu, địa chỉ máy chủ hay tên miền của đơn vị nào. Khi sửa, giữ nguyên nguyên tắc đó.
