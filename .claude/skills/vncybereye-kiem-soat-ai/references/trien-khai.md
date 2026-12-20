# Triển khai CyberEye-aiguard

## Mục lục
1. Máy chủ Wazuh (một lần)
2. Agent trên máy trạm
3. Data Guard: chặn trước khi AI đọc
4. Gateway API
5. Extension trình duyệt
6. Chặn đường vòng

## 1. Máy chủ Wazuh (một lần)
Với VNCyberEye, luật `ai-guard/wazuh/cybereye_aiguard_rules.xml` đã được nạp sẵn. Máy trạm cần nằm trong nhóm Wazuh **`ai-guard`**: *Bảo vệ hệ thống › AI trên máy tính*, hoặc nút "Thêm máy" trên trang *Chính sách AI*. Nhóm này có `agent.conf` đọc nhật ký của CyberEye-aiguard trên cả ba hệ điều hành.

## 2. Agent trên máy trạm
Máy phải có Wazuh agent trước (skill `vncybereye-them-may`). Bộ cài nằm ở `ai-guard/dist/` sau khi chạy `ai-guard/build.sh`.

| Hệ điều hành | Lệnh (chạy với quyền quản trị) | Chạy dưới dạng |
|---|---|---|
| Windows 10/11 | `.\platform\windows\install.ps1 -Binary .\dist\cybereye-aiguard-windows-amd64.exe` | Scheduled Task tài khoản SYSTEM, tự chạy lại sau 1 phút nếu bị dừng; triển khai hàng loạt qua GPO/Intune |
| macOS 13+ | `sudo ./platform/macos/install.sh dist/cybereye-aiguard-darwin-arm64` | LaunchDaemon; cấp Full Disk Access qua MDM (PPPC) |
| Ubuntu/Debian/RHEL | `sudo ./platform/linux/install.sh dist/cybereye-aiguard-linux-amd64 --auditd` | systemd có giới hạn tài nguyên; `--auditd` thêm theo dõi thời gian thực |

Tuỳ chọn Windows: Fibratus (ETW) với các luật trong `platform/windows/fibratus/` để bắt cả tiến trình chạy rất ngắn (luật 100370). Chưa thử trên Windows thật.

Agent phải chạy với quyền quản trị: không có quyền thì không kết thúc được tiến trình, và máy chủ báo **100352** sau mỗi nhịp kiểm tra (mặc định 5 phút).

## 3. Data Guard: chặn trước khi AI đọc
Phát hiện rồi kết thúc là chậm nếu AI đọc tệp trong chưa tới 3 giây. Sinh lớp chặn trước từ chính `protected_paths`:
```bash
cybereye-aiguard protect -format claude -os windows > 50-cybereye-aiguard.json   # Claude Code managed settings (cả -os darwin / linux)
cybereye-aiguard protect -format santa -index <data-index.json> > faa.plist     # macOS: Santa File Access Authorization
cybereye-aiguard protect -format fapolicyd > /etc/fapolicyd/rules.d/80-cybereye-aiguard-data.rules   # Linux
```
Managed settings của Claude Code đặt vào `managed-settings.d/` trong: `/Library/Application Support/ClaudeCode/` (macOS), `/etc/claude-code/` (Linux), `C:\Program Files\ClaudeCode\` (Windows). Thử Santa ở chế độ `AuditOnly` trước. Các cấu hình này đã được sinh và kiểm cú pháp nhưng **chưa áp thử trên máy thật**.

## 4. Gateway API
```bash
cybereye-aiguard gateway-key -user an.nguyen -dept phong-ke-toan    # cấp khoá vce-… cho một người, dán dòng in ra vào users: trong gateway.yml
cybereye-aiguard gateway-check -config gateway.yml                  # kiểm cấu hình
cybereye-aiguard gateway -config /etc/cybereye-aiguard-gateway/gateway.yml
```
Mẫu cấu hình: `ai-guard/gateway/gateway.yml`. Phần `dlp:` định nghĩa thứ bị chặn (dấu độ mật, trích đoạn tài liệu mật đã đăng ký, khoá riêng tư, mật danh dự án) và thứ bị che (mật khẩu, khoá API, token, chuỗi kết nối CSDL, CCCD, số điện thoại, số thẻ). `allow_external: false` cho một người dùng = người đó chỉ được dùng AI nội bộ.

Trỏ công cụ của người dùng qua gateway:

| Công cụ | Cấu hình |
|---|---|
| Claude Code | `ANTHROPIC_BASE_URL=https://<gateway>:8443`, `ANTHROPIC_API_KEY=vce-…`. Ép buộc: `cybereye-aiguard protect -format claude -gateway https://<gateway>:8443` (managed settings) |
| OpenAI SDK, Aider, Codex CLI (chế độ API key) | `OPENAI_BASE_URL=https://<gateway>:8443/v1`, `OPENAI_API_KEY=vce-…` |
| Gemini SDK / CLI | `GOOGLE_GEMINI_BASE_URL=https://<gateway>:8443`, `GEMINI_API_KEY=vce-…` (kiểm tên biến theo phiên bản) |

Khi một câu hỏi bị chặn, nội dung vẫn nằm trong lịch sử phiên của AI Agent, nên mọi lượt sau cũng bị chặn. Người dùng cần mở phiên mới (`/clear`). Thông báo chặn đã nói điều này.

## 5. Extension trình duyệt

Mã nguồn: [`ai-guard/browser/`](https://github.com/hillnguyen528/VNCyberEye/tree/main/ai-guard/browser) (Chrome/Edge 116+, Manifest V3), hướng dẫn chi tiết: [`ai-guard/browser/README.md`](https://github.com/hillnguyen528/VNCyberEye/blob/main/ai-guard/browser/README.md). Bản đóng gói sẵn để thử: `cybereye-aiguard-extension-<phiên bản>.zip` trong [Releases](https://github.com/hillnguyen528/VNCyberEye/releases/latest) (giải nén rồi *Tải tiện ích đã giải nén*).

1. Đóng gói `ai-guard/browser` (bỏ thư mục `test/`) thành `.crx` trong `chrome://extensions`. Giữ kín tệp `.pem` và dùng lại cho mọi bản cập nhật để ID không đổi.
2. Ép cài bằng chính sách Chrome/Edge (GPO / Intune / Jamf): `ExtensionSettings` với `installation_mode: force_installed`; cấu hình `3rdparty.extensions.<ID>` gồm `gatewayUrl` và `apiKey` của từng người. Nên tắt chế độ ẩn danh và chế độ nhà phát triển. Mẫu JSON đầy đủ: `ai-guard/browser/README.md`.
3. Trên gateway: `web.allowed_origins: [chrome-extension://<ID>]`.

Thử nhanh trên bản local: gateway mẫu của môi trường mô phỏng ở `http://127.0.0.1:18443`, khoá mẫu `vce-mophong-demo-key`. Tải extension dạng "giải nén", mở chatgpt.com, gõ `password=Abc12345!` hoặc dòng `MẬT` rồi một câu bất kỳ.

## 6. Chặn đường vòng (bắt buộc)
- DNS/tường lửa: chặn tên miền API AI cho mọi máy trừ máy gateway: `cybereye-aiguard domains -format rpz` (thêm `-kind web` cho tên miền chat web).
- Chặn trình duyệt khác và ứng dụng desktop ChatGPT/Claude bằng AppLocker/WDAC (Windows), Santa (macOS), fapolicyd (Linux).
- Chặn DNS-over-HTTPS và VPN cá nhân tại tường lửa.
