---
name: vncybereye-dong-gop
description: Hướng dẫn đóng góp mã cho VNCyberEye (sản phẩm SIEM tiếng Việt mã nguồn mở của hillnguyen.work, dựa trên Wazuh, OpenSearch, Suricata, Zeek). Dùng khi người dùng muốn viết hoặc sửa luật phát hiện Wazuh (XML), thêm ca kiểm thử trong tests/detection/cases.json, chạy tests/run.sh, sửa giao diện hoặc API của plugin vncybereye, thêm gói bảo vệ mới, sửa CyberEye-aiguard (Go), Việt hoá thêm chuỗi, hoặc gặp kiểm thử báo lỗi (logtest, E2E "100% tiếng Việt", build number, đếm số luật). Cũng dùng khi được nhờ "thêm luật phát hiện X", "sao luật tương quan không kích hoạt", "sửa trang Y".
---

# Đóng góp cho VNCyberEye

Dự án có một nguyên tắc xuyên suốt: **mọi thay đổi về phát hiện phải được chứng minh trên engine Wazuh thật**, không đoán. Luật trông đúng trên giấy vẫn có thể không bao giờ kích hoạt (đã xảy ra nhiều lần, xem `references/bay-wazuh.md`). Vì vậy quy trình luôn là: viết ca kiểm thử (cả ca phải báo lẫn ca **không** được báo) → sửa → chạy kiểm thử → báo kết quả thật, kể cả khi trượt.

Kiến trúc và bản đồ thư mục: README.md, docs/TAI-LIEU-KY-THUAT.md và skill `vncybereye-gioi-thieu`.

## Kiểm thử

```bash
tests/run.sh                         # toàn bộ (cần Docker; E2E cần Chromium từ npm i trong tests/vncybereye và ai-guard/browser/test/e2e)
tests/run.sh quick                   # bỏ phần cần Docker/trình duyệt
python3 tests/detection/run.py -k <từ>   # ca phát hiện trên wazuh-logtest thật, lọc theo tên ca
python3 -m unittest tests.test_static     # kiểm tĩnh: bundle, mount, số luật, cấu hình
node --test tests/vncybereye/vncybereye.test.js   # máy chủ plugin
node tests/vncybereye/e2e.mjs        # Chromium thật + bundle plugin thật
cd ai-guard/agent && go test ./...   # CyberEye-aiguard
```

Báo kết quả trung thực: số ca đạt/trượt và lỗi thật. Không sửa ca kiểm thử cho "khớp" với luật sai.

## Viết hoặc sửa luật

1. **Chọn tệp và khoảng mã** (không trùng):
   | Tệp | Khoảng |
   |---|---|
   | `wazuh/vncybereye_rules.xml` | 100100–100299 (mạng: Suricata, Zeek, tương quan) |
   | `ai-guard/wazuh/cybereye_aiguard_rules.xml` | 100300–100419 |
   | `wazuh/vncybereye_audit_rules.xml` | 100600–100649 |
   | `wazuh/vncybereye_packs_rules.xml` | 100700–100799 |
   | `local_rules.xml` (trên máy chủ, sửa qua giao diện) | luật riêng của từng đơn vị, không đưa vào repo |

   Tra luật hiện có: `python3 .claude/skills/vncybereye-xu-ly-canh-bao/scripts/tra_luat.py <khoảng>`.
2. **Mô tả bằng tiếng Việt, nói được chuyện gì xảy ra** và dùng `$(trường)` để chèn giá trị thật. Có MITRE nếu phù hợp. Mức theo thang: 12+ là hành vi đã xảy ra / chắc chắn nguy hiểm; 7–11 cần xem trong ngày; dưới 7 là thông tin.
3. **Thêm ca vào `tests/detection/cases.json`**: định dạng ở `references/kiem-thu.md`. Lấy log mẫu từ nguồn thật (script trong `mo-phong/kich-ban/`, sự kiện do agent sinh), không tự bịa định dạng. Mỗi luật nên có ít nhất một ca không được báo nhầm.
4. Chạy `python3 tests/detection/run.py -k <tên>`, rồi `tests/run.sh`.
5. Thêm hoặc bớt luật thì cập nhật **số luật mà `deploy-update.sh` kiểm sau triển khai** (grep `luật gói bảo vệ trong manager` và các dòng đếm tương tự). `tests/test_static.py` sẽ báo nếu quên.
6. Áp vào bản chạy thử local: `docker compose up -d --force-recreate wazuh.manager`. Lệnh `restart` không nạp lại tệp luật được mount.

Trước khi viết luật tương quan, luật cho Windows, luật toàn vẹn tệp hay dùng regex: đọc `references/bay-wazuh.md`. Đó là những điều đã đo được trên Wazuh 4.14.11 và ngược với trực giác.

## Sửa plugin `vncybereye` (giao diện)

- Máy chủ: `vncybereye/server/*.js`. Giao diện: `vncybereye/public/*.js` (JS thuần, không framework, CSS chỉ trong `.vce`).
- Sau khi sửa `public/`: `python3 vncybereye/build.py` rồi `python3 i18n/dashboard_core.py` (đổi build number để trình duyệt nhận bản mới; kiểm thử sẽ báo nếu quên).
- **Mọi chữ hiển thị phải là tiếng Việt.** E2E kiểm 100% và báo những từ lạ. Tên riêng, lệnh, đường dẫn thì đặt trong `code` (hoặc `pre`, dữ liệu gốc); từ thật sự cần giữ thì thêm vào danh sách `ALLOW` trong `tests/vncybereye/e2e.mjs`, và chỉ làm vậy khi có lý do.
- Quy ước an toàn đã có, giữ nguyên khi sửa: dữ liệu log luôn hiện dạng chữ (không `innerHTML`); ô nhập dùng danh sách ký tự cho phép; thao tác ghi chỉ cho `all_access`/`admin` và cần header `osd-xsrf`; indexer đọc bằng quyền người đang đăng nhập (`asCurrentUser`), Wazuh API bằng token `run_as` của chính người đó; mọi thay đổi ghi lịch sử (`vncybereye-cau-hinh`) và nhật ký hoạt động.
- Thêm API mới: thêm ca trong `tests/vncybereye/vncybereye.test.js` (phân quyền + kiểm đầu vào) và dữ liệu giả trong `tests/vncybereye/fake-*.mjs` nếu cần.

## Thêm gói bảo vệ

Một gói gồm: mục trong `CATALOG` (`vncybereye/server/packs.js`), `vncybereye/packs/<id>/agent.conf`, luật trong khoảng 100700–100799 có **luật xác nhận "Đã cài"** (máy phải chứng minh đường dữ liệu thông suốt, không chỉ "đã vào nhóm"), script trên máy nếu cần, ca kiểm thử, và một dòng trong README. Kiểm `agent.conf` bằng `verify-agent-conf` trong container manager. Nói rõ trong README phần nào **chưa thử trên máy thật**.

## CyberEye-aiguard (Go)

Sự kiện mẫu cho kiểm thử luật AI được **sinh từ chính mã Go** (`TestWazuhFixture` cho gateway, `TestWazuhEndpointFixture` cho máy trạm) → `tests/detection/fixtures/*.jsonl`. Đổi định dạng sự kiện thì test Go báo hỏng. Sau khi kiểm lại luật, sinh lại: `cd ai-guard/agent && UPDATE_FIXTURES=1 go test -run 'TestWazuhFixture$|TestWazuhEndpointFixture'`.

---
VNCyberEye — dự án mã nguồn mở, phát triển bởi [Hill Nguyen](https://hillnguyen.work).
