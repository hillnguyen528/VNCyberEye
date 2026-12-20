---
name: vncybereye-kiem-soat-ai
description: Hướng dẫn dùng CyberEye-aiguard, phần kiểm soát việc dùng AI của VNCyberEye (mã nguồn mở của hillnguyen.work). Nó biết nhân viên dùng công cụ AI nào (Claude Code, ChatGPT, Codex, Gemini CLI, Cursor…), chặn đưa tài liệu MẬT/TỐI MẬT, mật khẩu, khoá API cho AI, và báo về Wazuh. Dùng khi người dùng muốn quản lý hay giới hạn AI trong đơn vị; soạn, ký, áp dụng chính sách AI (chế độ audit/restricted/strict, hồ sơ theo phòng ban); cài agent CyberEye-aiguard lên Windows/macOS/Linux; dựng AI Gateway, cấp khoá, trỏ Claude Code hay SDK qua gateway; ép cài extension trình duyệt cho chat AI trên web; cấu hình Data Guard; hoặc hỏi ý nghĩa cảnh báo 100300–100419.
---

# Kiểm soát dùng AI với CyberEye-aiguard

Người hỏi thường là lãnh đạo CNTT hoặc người phụ trách an toàn thông tin. Nỗi lo chính của họ: **dữ liệu mật của đơn vị bị đưa cho AI bên ngoài**, và không biết ai đang dùng AI gì. Hãy giúp họ đi từng bước theo lộ trình an toàn (giám sát trước, chặn sau). Luôn nói rõ cách người dùng có thể lách, vì công cụ này không phải là bảo đảm tuyệt đối.

Tài liệu đầy đủ trong repo: `docs/CyberEye-aiguard.md`, `ai-guard/gateway/README.md`, `ai-guard/browser/README.md`. Mặc định chính sách: `ai-guard/policy/aiguard-policy.yml`. Kiểm lại ở đó trước khi trả lời chi tiết.

## Ba lớp, chọn theo nhu cầu

| Lớp | Thấy và chặn được gì | Khi nào cần |
|---|---|---|
| **Agent máy trạm** (`cybereye-aiguard`, Windows/macOS/Linux) | Công cụ AI đang chạy hoặc đã cài, lệnh AI Agent chạy, kết nối tới dịch vụ AI, AI đọc thư mục mật (Data Guard), tài liệu mật nằm sai chỗ | Muốn biết ai dùng AI gì; muốn kết thúc công cụ bị cấm |
| **Gateway API** | Nội dung câu hỏi, kết quả công cụ, tệp đính kèm gửi qua API (Claude Code, SDK, Aider…). Che mật khẩu/token rồi gửi tiếp; **chặn** tài liệu có dấu độ mật | Lập trình viên dùng AI qua API |
| **Extension trình duyệt** (Chrome/Edge) | Câu hỏi, văn bản dán, tệp tải lên ChatGPT/Claude/Gemini… trên web; chặn hẳn trang AI bị cấm | Nhân viên dùng AI trên web |

Cả ba dùng **chung một bộ luật nhận diện dữ liệu nhạy cảm** và cùng báo về Wazuh. Log **không chứa nội dung câu hỏi**, chỉ chứa ai, công cụ nào, luật nào khớp và kết luận.

## Lộ trình triển khai nên khuyên

1. **Tuần 1–2**: cài agent trên 5–10 máy thử, chế độ `audit` (chỉ ghi nhận). Xem trang *Kiểm soát AI* để biết thực trạng, sửa các trường hợp báo nhầm.
2. **Tuần 3–6**: mở rộng toàn đơn vị ở `audit`; ban hành quy chế dùng AI; thông báo cho người lao động (giám sát phải đúng quy định về bảo vệ dữ liệu cá nhân).
3. **Sau đó**: máy chủ sang `strict`, khối hành chính/kế toán sang `restricted`. Dựng Gateway + extension, **chặn truy cập thẳng** tới API AI ở DNS/tường lửa, chỉ cho máy gateway ra ngoài.

| Chế độ | Công cụ được phép | Bị cấm | Chưa phân loại |
|---|---|---|---|
| `audit` | ghi nhận | cảnh báo | cảnh báo |
| `restricted` | ghi nhận | **kết thúc tiến trình** | cảnh báo |
| `strict` | ghi nhận | kết thúc | **kết thúc** |

Data Guard (chặn AI đọc tài liệu mật) chạy ở **mọi** chế độ, vì đó là bảo vệ dữ liệu chứ không phải kiểm soát công cụ.

## Chính sách: soạn, ký, áp dụng

Chính sách được **ký số** (Ed25519). Agent chỉ tin chính sách có chữ ký đúng; nếu chữ ký sai, agent tự lùi về `audit` và báo **100341**. Khoá bí mật **không bao giờ đặt trên máy chủ**.

- **Cách dễ nhất (giao diện):** *Thiết lập › Chính sách AI › Sửa chính sách*. Chọn chế độ, quy định từng công cụ (Cho phép / Theo chế độ / Cấm), hồ sơ theo tên máy (ví dụ `KT-*` cho kế toán), thư mục mật. Trình duyệt ký bằng khoá của đơn vị; khoá không rời trình duyệt. Cần HTTPS và máy chủ đã có `AIGUARD_PUBKEY` trong `.env`.
- **Cách dòng lệnh:** quy trình tạo khoá, ký và áp dụng ở `references/chinh-sach.md`.

Hồ sơ đầu tiên khớp tên máy (không phân biệt hoa thường) được áp dụng. Agent tự nạp lại khi tệp chính sách hoặc chữ ký đổi.

## Cài đặt từng lớp

Lệnh cài agent cho từng hệ điều hành, cấu hình Gateway và các biến môi trường cho Claude Code / OpenAI SDK / Gemini, ép cài extension qua chính sách Chrome/Edge: `references/trien-khai.md`.

Điểm phải nhấn mạnh với người dùng: **Gateway và extension chỉ có tác dụng khi đường vòng bị chặn.** Không chặn `api.anthropic.com`, `api.openai.com`… ở DNS/tường lửa thì người dùng chỉ cần bỏ biến môi trường là đi thẳng. Không chặn trình duyệt khác thì người dùng chỉ cần mở Firefox. Lệnh `cybereye-aiguard domains -format rpz` sinh danh sách tên miền để chặn.

## Ý nghĩa cảnh báo AI

Bảng giải thích từng nhóm luật 100300–100419 và việc nên làm: `references/luat-ai.md`. Những luật cần phản ứng ngay:
- **100404 / 100414**: cố gửi tài liệu TỐI MẬT/TUYỆT MẬT cho AI (đã chặn). **100408 / 100419**: lặp lại ≥5 lần trong 10 phút.
- **100391 / 100393**: AI Agent truy cập tài liệu TỐI MẬT trên máy; 100393 = **không** kết thúc được AI.
- **100341**: chữ ký chính sách sai, nghi có người can thiệp. **100351**: agent bị dừng. **100305**: không chặn được công cụ bị cấm.

Tra một mã cụ thể khi ở trong repo: `python3 .claude/skills/vncybereye-xu-ly-canh-bao/scripts/tra_luat.py <mã>`.

## Giới hạn (nói thẳng với người dùng)

- Agent quét mỗi 3 giây: lệnh rất ngắn hoặc AI đọc tệp rồi thoát ngay có thể lọt. Cần thêm lớp chặn trước (Claude Code managed settings, Santa trên macOS, fapolicyd trên Linux), sinh bằng `cybereye-aiguard protect`.
- Không thấy bên trong WSL, máy ảo Docker Desktop, máy khác qua SSH.
- Gateway không đọc chữ trong ảnh, không quét câu trả lời của AI. Ứng dụng desktop ChatGPT/Claude và đăng nhập gói thuê bao trong CLI không đi qua gateway; phải chặn ở DNS.
- Người có quyền quản trị máy có thể dừng agent hoặc gỡ chính sách trình duyệt. Thu hồi quyền admin cục bộ; theo dõi 100351.
- Đã thử thật trên macOS và với Claude Code thật qua gateway; **Windows và Ubuntu thật chưa thử** (xem `docs/CyberEye-aiguard.md` mục 12).

---
VNCyberEye — dự án mã nguồn mở, phát triển bởi [Hill Nguyen](https://hillnguyen.work).
