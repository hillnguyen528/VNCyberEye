# CyberEye-aiguard Gateway

Proxy đứng giữa người dùng và dịch vụ AI (Anthropic, OpenAI, Gemini, hoặc AI nội bộ tương thích OpenAI).
Gateway quét **nội dung câu hỏi, kết quả công cụ của AI Agent và file đính kèm** trước khi gửi ra ngoài:

| Phát hiện | Xử lý mặc định |
|---|---|
| Dấu độ mật (TUYỆT MẬT / TỐI MẬT / MẬT / "Độ mật: …" / chỉ dẫn lưu hành), nhãn Purview trong file | **chặn** |
| Trích đoạn tài liệu mật đã đăng ký (dấu vân tay, kể cả khi đã xoá dấu độ mật) | **chặn** |
| Khoá riêng tư, mật danh dự án | **chặn** |
| Mật khẩu, khoá API, token, chuỗi kết nối CSDL, CCCD, số điện thoại, số thẻ | **che** rồi gửi tiếp |
| IP nội bộ, ảnh đính kèm | ghi nhận |

Log chỉ ghi người dùng, mô hình và tên luật đã khớp, **không ghi nội dung câu hỏi**.

```bash
cybereye-aiguard gateway-key -user hieu.nd -dept phong-phat-trien   # cấp khoá vce-… cho người dùng, dán dòng in ra vào users:
cybereye-aiguard gateway -config /etc/cybereye-aiguard-gateway/gateway.yml
```

## Cấu hình máy người dùng

| Công cụ | Cấu hình | Đã thử |
|---|---|---|
| Claude Code | `ANTHROPIC_BASE_URL=https://aigw…:8443`, `ANTHROPIC_API_KEY=vce-…`. Ép buộc bằng `cybereye-aiguard protect -format claude -gateway https://aigw…:8443` (managed settings) | ✅ Claude Code thật |
| SDK / ứng dụng OpenAI, Aider | `OPENAI_BASE_URL=https://aigw…:8443/v1`, `OPENAI_API_KEY=vce-…` | ✅ test tự động (upstream giả) |
| Codex CLI | Dùng chế độ API key với `OPENAI_BASE_URL` như trên (đăng nhập ChatGPT không đi qua gateway) | ⏳ |
| Gemini CLI / SDK | `GOOGLE_GEMINI_BASE_URL=https://aigw…:8443`, `GEMINI_API_KEY=vce-…` | ✅ test tự động (upstream giả); ⏳ Gemini CLI thật, tên biến cần kiểm tra theo phiên bản |

**Bắt buộc đi kèm:** chặn truy cập trực tiếp `api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`… từ máy trạm (firewall/DNS, `cybereye-aiguard domains -format rpz`), chỉ cho máy gateway ra ngoài. Không có bước này người dùng chỉ cần bỏ biến môi trường là đi vòng được.

## Giới hạn

- Giao diện **web** (chatgpt.com, claude.ai, gemini…): kiểm soát bằng extension trình duyệt `ai-guard/browser` (ép cài qua chính sách Chrome/Edge) gọi `/web/v1/*` của gateway này, dùng chung luật DLP — mục `web:` trong `gateway.yml`. Gói thuê bao đăng nhập trong CLI (Claude.ai / ChatGPT) và ứng dụng desktop không đi qua gateway → chặn bằng DNS / `cybereye-aiguard protect`.
- Không đọc chữ trong ảnh (chưa có OCR); PDF dạng ảnh không quét được.
- Chỉ quét chiều gửi đi; câu trả lời của AI không bị quét.
- Khi một câu hỏi bị chặn, nội dung vẫn còn trong lịch sử phiên của AI Agent → mọi lượt sau cũng bị chặn cho tới khi người dùng mở phiên mới (`/clear`). Thông báo chặn đã nói rõ điều này.
