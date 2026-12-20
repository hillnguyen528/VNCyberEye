# Kiến trúc VNCyberEye

## Mục lục
1. Dịch vụ (Docker Compose)
2. Cổng mạng
3. Dữ liệu nằm ở đâu
4. Bản đồ mã nguồn
5. Luồng của một cảnh báo

## 1. Dịch vụ (Docker Compose, `compose.yml`)

| Dịch vụ | Vai trò |
|---|---|
| `wazuh.manager` | Nhận log (agent, syslog, tệp log của Suricata/Zeek/gateway), chạy luật, sinh cảnh báo. Agent `000` chính là manager |
| `wazuh.indexer` | OpenSearch: lưu cảnh báo và trạng thái |
| `wazuh.dashboard` | Giao diện web; plugin `vncybereye` chạy bên trong |
| `suricata`, `zeek` | Cảm biến mạng, ghi vào `logs/suricata`, `logs/zeek` |
| `sso` | Đăng nhập một lần từ cổng đăng nhập bên ngoài (tuỳ chọn) |
| `ai-gateway`, `mophong-ai` | CyberEye-aiguard Gateway mẫu và "dịch vụ AI bên ngoài" giả lập (môi trường mô phỏng) |
| `mophong-*`, `agent-*` | **Môi trường mô phỏng (tuỳ chọn)**: máy giả lập (web, DNS, SSH, máy nhân viên, kẻ tấn công, C2) và agent của chúng, để trình diễn và kiểm thử; không phải phần lõi của sản phẩm |

Bản local (`./setup.sh --local`) dùng thêm `local/compose.local.yml`, tên dự án `vncybereye-local`, mở tại `https://vncybereye.localhost`. Trước khi gõ lệnh `docker compose` cho bản local, chạy `source local/env.sh`.

## 2. Cổng mạng

| Cổng | Dùng cho |
|---|---|
| 443/tcp (qua Traefik) | Dashboard; tải bộ cài agent (`/api/vncybereye/tai/…`) |
| 1514/tcp | Agent gửi sự kiện cho manager |
| 1515/tcp | Agent đăng ký (cần `AGENT_ENROLL_PASSWORD`) |
| 514/udp | Syslog từ thiết bị mạng: chỉ mở khi dùng gói Thiết bị mạng và chỉ cho mạng nội bộ |

Máy được giám sát **không cần Internet**, chỉ cần tới được máy chủ qua các cổng trên.

## 3. Dữ liệu nằm ở đâu

| Nơi | Nội dung |
|---|---|
| `wazuh-alerts-4.x-YYYY.MM.DD` | Cảnh báo (index của Wazuh, không bị VNCyberEye sửa) |
| `vncybereye-xu-ly` | Trạng thái xử lý cảnh báo: người nhận, kết luận, ghi chú, lịch sử |
| `vncybereye-cau-hinh` | Lịch sử mọi lần sửa cấu hình (khôi phục được) |
| `vncybereye-cai-dat` | Cài đặt chung (`_doc/chung`) |
| `wazuh-states-vulnerabilities-mophong` | Lỗ hổng mẫu cho môi trường mô phỏng (`vuln_seed.py`) |
| `logs/vncybereye/audit.json` | Nhật ký hoạt động của người dùng dashboard (manager đọc → luật 100600–100610) |
| `.env` | Mật khẩu và tham số (không đưa lên git) |
| `data/agent-packages` | Bộ cài Wazuh agent cho mạng không có Internet (đã kiểm SHA-512) |
| `data/ai-guard-group` | Thư mục nhóm `ai-guard`: chính sách AI + chữ ký |

## 4. Bản đồ mã nguồn

| Đường dẫn | Nội dung |
|---|---|
| `setup.sh` | Cài một lệnh, chạy lại được |
| `deploy-update.sh` | Đưa bản sửa lên máy chủ đang chạy: kiểm trước, sao lưu, tự khôi phục |
| `security-init.sh` | Phân quyền (vai trò chỉ đọc), template nén, thời hạn lưu |
| `mo-phong.sh`, `mo-phong/kich-ban/` | Điều khiển 9 kịch bản tấn công mô phỏng |
| `vncybereye/server/` | API của plugin: `api.js` (truy vấn), `packs.js` (gói bảo vệ), `aipolicy.js`, `groupform.js`, `audit.js`, `download.js` |
| `vncybereye/public/` | Giao diện (JS thuần). Sửa xong: `python3 vncybereye/build.py` rồi `python3 i18n/dashboard_core.py` |
| `vncybereye/packs/` | `agent.conf` của từng gói + script cài trên máy (`host-setup.sh`, `host-setup-windows.ps1`, `agent-linux.sh`) |
| `wazuh/vncybereye_rules.xml` | Luật mạng 100100–100220 (Suricata, Zeek, tương quan); tên tệp giữ từ thời đầu dự án |
| `wazuh/vncybereye_packs_rules.xml` | Luật gói bảo vệ 100700–100799 |
| `wazuh/vncybereye_audit_rules.xml` | Luật nhật ký hoạt động 100600–100649 |
| `wazuh/vi_overwrite_rules.xml` | Mô tả tiếng Việt cho luật gốc của Wazuh |
| `wazuh/manager_conf.py` | Tự sửa cấu hình manager (localfile, syslog theo `SYSLOG_ALLOWED_IPS`…) |
| `ai-guard/` | CyberEye-aiguard: `agent/` (Go), `policy/`, `gateway/`, `browser/` (extension), `wazuh/` (luật 100300–100419) |
| `i18n/` | Việt hoá Wazuh dashboard |
| `tests/` | `tests/run.sh` chạy toàn bộ kiểm thử |
| `docs/` | Hướng dẫn sử dụng, tài liệu kỹ thuật, tài liệu CyberEye-aiguard |

## 5. Luồng của một cảnh báo

1. Nguồn ghi sự kiện: agent đọc nhật ký hệ thống, auditd, Event Log của Windows, tệp toàn vẹn; thiết bị mạng gửi syslog; Suricata/Zeek/gateway ghi tệp JSON.
2. `wazuh.manager` giải mã rồi chạy cây luật. Luật khớp sâu nhất quyết định mã luật và mức.
3. Cảnh báo vào `wazuh-alerts-*`. Trang *Cảnh báo* mặc định chỉ hiện mức Trung bình (7) trở lên; mức thấp hơn vẫn tìm được.
4. Người xử lý nhận cảnh báo, điều tra, đóng với kết luận (Sự cố thật / Báo nhầm / Vô hại); trạng thái lưu ở `vncybereye-xu-ly`.
