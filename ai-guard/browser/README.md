# CyberEye-aiguard — extension trình duyệt (kiểm soát chat AI trên web)

Kiểm soát dữ liệu người dùng đưa lên **giao diện web** của các dịch vụ AI (ChatGPT, Claude, Gemini, Copilot, Perplexity…),
phần mà CyberEye-aiguard Gateway (API) không thấy. Extension không tự quyết: nó hỏi **CyberEye-aiguard Gateway** (`/web/v1/*`), dùng **chung bộ luật DLP**, khoá người dùng
và log với API. Vi phạm qua web và qua API hiện cùng kiểu trên Wazuh (luật 100410–100419).

| Người dùng làm | Extension | Kết quả |
|---|---|---|
| Gõ câu hỏi, Enter / bấm Gửi | kiểm tra trước trong lúc gõ (0,5 s sau lần gõ cuối); lúc gửi đã có kết quả thì không phải chờ | sạch → gửi; có mật khẩu/token → **che ngay trong ô nhập**, người dùng xem rồi gửi lại; có dấu MẬT/TỐI MẬT, trích đoạn tài liệu mật, mật danh dự án → **không gửi** |
| Dán văn bản | giữ lại, kiểm tra, rồi mới chèn (bản đã che nếu cần) | văn bản chưa kiểm tra không vào trang (trang có thể tự lưu nháp lên máy chủ) |
| Chọn / kéo thả / dán file | đọc file, gửi gateway quét (docx, xlsx, pptx, pdf, txt…, ≤ 20 MB) | file mật → trang không nhận file |
| Mở trang AI bị cấm (DeepSeek, Grok…) | thay trang bằng trang chặn | ghi sự kiện `blocked_site` (100417) |
| Gateway không liên lạc được | `fail_closed: true` (mặc định) → **chặn gửi**, giữ nguyên nội dung | ghi `gateway_unreachable` (100418) khi liên lạc lại được |

Log **không chứa nội dung**: chỉ người dùng, trang, loại (câu hỏi/dán/file), luật DLP đã khớp, kết luận. Đường dẫn URL bỏ query/fragment.

## Cài đặt bắt buộc cho toàn đơn vị (Chrome / Edge, chính sách doanh nghiệp)

1. **Đóng gói** (một lần): `chrome://extensions` → Chế độ nhà phát triển → *Đóng gói tiện ích* thư mục `ai-guard/browser`
   (bỏ thư mục `test/`) → được `.crx` + khoá `.pem` (giữ kín, dùng lại cho mọi bản cập nhật để ID không đổi). Ghi lại **ID** extension.
   Đặt `.crx` và file `update.xml` trên máy chủ nội bộ (https), hoặc đưa lên Chrome Web Store / Edge Add-ons dạng *riêng tư*.
2. **Ép cài + cấu hình** (GPO / Intune / Jamf / `/etc/opt/chrome/policies/managed/*.json`):
   ```json
   {
     "ExtensionSettings": {
       "<ID>": { "installation_mode": "force_installed", "update_url": "https://aigw.example.com/ext/update.xml",
                 "toolbar_pin": "force_pinned" }
     },
     "3rdparty": { "extensions": { "<ID>": {
       "gatewayUrl": "https://aigw.example.com:8443",
       "apiKey": "vce-…"                       // khoá của người dùng: cybereye-aiguard gateway-key -user TÊN -dept PHÒNG
     } } },
     "DeveloperToolsAvailability": 1,            // tuỳ chọn: chặn DevTools trên extension
     "ExtensionDevelopmentModeAllowed": false,
     "IncognitoModeAvailability": 1              // tắt ẩn danh (extension không chạy trong ẩn danh nếu không cho phép)
   }
   ```
   Edge: cùng tên chính sách (`ExtensionSettings`, `3rdparty`) dưới `Software\Policies\Microsoft\Edge`.
   Windows registry: `HKLM\Software\Policies\Google\Chrome\3rdparty\extensions\<ID>\policy` → `gatewayUrl`, `apiKey` (REG_SZ).
3. Trên gateway: `web.allowed_origins: [chrome-extension://<ID>]` để chỉ extension này gọi được `/web/v1/*`.
4. **Chặn các đường vòng** — không có bước này, người dùng chỉ cần đổi trình duyệt:
   - DNS/firewall: chỉ cho trình duyệt được quản lý (Chrome/Edge có extension) ra Internet qua proxy, hoặc chặn tên miền AI web
     với mọi thiết bị không được quản lý: `cybereye-aiguard domains -kind web -format rpz` (17 tên miền, trùng danh sách trong `manifest.json`).
   - Chặn Firefox/trình duyệt khác bằng AppLocker / Santa / fapolicyd (CyberEye-aiguard có sẵn mẫu: `cybereye-aiguard protect`).
   - Chặn ứng dụng desktop của ChatGPT/Claude (chúng không chạy extension).

Thêm trang AI: thêm tên miền vào `ai-guard/policy/aiguard-policy.yml` (`kind: web`), `web.sites` trong `gateway.yml`, rồi sinh lại `manifest.json`
(lệnh trong `test/core.test.js` mô tả bất biến; `node --test ai-guard/browser/test/` báo lỗi nếu manifest thiếu trang nào).

## Thử nhanh trên bản dùng thử local
`./setup.sh --local` mở gateway mô phỏng ở `http://127.0.0.1:18443`. Chrome → `chrome://extensions` → *Tải tiện ích đã giải nén* → chọn `ai-guard/browser`
→ *Tuỳ chọn*: địa chỉ `http://127.0.0.1:18443`, khoá `vce-mophong-demo-key` (khoá mẫu của môi trường mô phỏng). Mở chatgpt.com, gõ `password=Abc12345!` hoặc dòng `MẬT`
rồi một câu bất kỳ → xem extension che/chặn; alert hiện trên dashboard (`rule.groups: ai_web`).

## Kiểm thử
- `node --test ai-guard/browser/test/` — logic (khớp trang giống hệt gateway, quyết định gửi, fail-closed, phím Enter khi đang gõ Telex/IME,
  nhận nút gửi), và bất biến: manifest phủ **mọi** tên miền web trong cả hai chính sách và trong `web.sites`, chỉ xin quyền `storage`.
- `cd ai-guard/browser/test/e2e && npm i && node e2e.mjs` — **Chromium thật + gateway thật** (binary Go), trang chat giả lập:
  11 bước (gửi sạch, gửi ngay khi đã kiểm tra trước, chặn TỐI MẬT, che mật khẩu, dán tài liệu mật đã xoá dấu, file mật/file thường,
  trang bị cấm, log không lộ nội dung, gateway ngừng → chặn).

## Giới hạn (nói thẳng)
- Extension chạy trong trang: nó chặn các đường gửi thông thường (Enter, nút Gửi, submit form, dán, chọn/kéo thả file).
  Trang AI đổi giao diện có thể làm nút Gửi không được nhận ra (nhận theo `aria-label`/`data-testid` chứa *send/submit/gửi*);
  Enter, dán và file vẫn được kiểm soát. Nên kiểm thử lại trên từng trang sau mỗi đợt trang đổi giao diện.
- Khi kiểm tra xong ở lần gửi đầu, extension phát lại phím Enter/cú bấm: một số trang bỏ qua sự kiện không do người thật tạo ra —
  khi đó extension báo *"Đã kiểm tra nội dung. Nhấn Gửi để gửi."* và lần bấm sau đi thẳng.
- Không đọc chữ trong ảnh dán vào (giống gateway API: `images: alert`).
- Người có quyền quản trị máy gỡ được chính sách trình duyệt → cần CyberEye-aiguard / EDR giám sát việc đó.
