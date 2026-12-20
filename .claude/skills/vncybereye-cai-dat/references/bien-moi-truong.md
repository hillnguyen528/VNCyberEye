# Biến trong `.env`

`setup.sh` tạo các biến bí mật nếu chưa có, và không bao giờ ghi đè. Khi đổi một biến, cũng đổi theo đúng cách ghi ở cột cuối.

| Biến | Ý nghĩa | Đổi thế nào |
|---|---|---|
| `INDEXER_ADMIN_PASSWORD` | Mật khẩu tài khoản `admin` (đăng nhập dashboard với quyền quản trị) | Không sửa tay trong `.env`: mật khẩu đã được băm vào cấu hình bảo mật OpenSearch. Đổi qua *Wazuh nâng cao › Bảo mật › Người dùng nội bộ*, rồi cập nhật `.env` cho khớp (script khác dùng nó) |
| `KIBANASERVER_PASSWORD` | Tài khoản nội bộ dashboard ↔ indexer | Không đổi, trừ khi bị lộ |
| `API_PASSWORD` | Tài khoản Wazuh API `wazuh-wui` | Không đổi, trừ khi bị lộ |
| `VIEWER_PASSWORD` | Mật khẩu ban đầu của tài khoản chỉ đọc `viewer` | Chỉ dùng lúc cài lần đầu (băm vào `config/wazuh_indexer/internal_users.yml`). Đổi về sau: đăng nhập `admin` → *Wazuh nâng cao › Bảo mật › Người dùng nội bộ* → `viewer`; rồi cập nhật `.env` cho khớp |
| `AGENT_ENROLL_PASSWORD` | Mật khẩu đăng ký agent mới; được ghi ra `config/authd.pass` | Sửa rồi chạy lại `./setup.sh`. Máy đã đăng ký không bị ảnh hưởng; lệnh cài cũ hết dùng được |
| `MANAGER_PUBLIC_ADDR` | Địa chỉ agent dùng để kết nối (IP nội bộ của máy chủ) | Sửa rồi tạo lại dashboard (`docker compose up -d --force-recreate wazuh.dashboard`). Đặt trên *Cài đặt chung* thì được ưu tiên hơn |
| `SYSLOG_ALLOWED_IPS` | Dải mạng được gửi syslog (ví dụ `192.168.1.0/24,10.0.0.1`). Trống = tắt. Không nhận `0.0.0.0/0` | `python3 wazuh/manager_conf.py config/wazuh_cluster/wazuh_manager.conf` rồi tạo lại `wazuh.manager`. Dòng sau trong `.env` thắng dòng trước; chú thích `# …` cuối dòng được bỏ qua |
| `SENSOR_IFACE` | Giao diện mạng Suricata/Zeek nghe (`setup.sh` tự chọn giao diện có default route; nên là cổng SPAN/mirror) | Sửa rồi `docker compose up -d --force-recreate suricata zeek` |
| `HOME_NET` | Dải mạng nội bộ của đơn vị, ví dụ `[192.168.1.0/24,10.0.0.0/8]` | Như trên (chỉ Suricata dùng) |
| `VULN_DETECTION` | `yes` (mặc định) / `no`: quét lỗ hổng phần mềm, feed CVE ~13 GB | `python3 wazuh/manager_conf.py config/wazuh_cluster/wazuh_manager.conf` rồi tạo lại `wazuh.manager` |
| `AGENT_BIND` | Địa chỉ mở cổng agent 1514/1515 (mặc định `0.0.0.0`) | `docker compose up -d wazuh.manager` |
| `COMPOSE_PROFILES` | `mo-phong` = chạy kèm môi trường tấn công mô phỏng | `docker compose up -d` (thêm) hoặc xoá dòng rồi `docker compose --profile mo-phong down` cho các dịch vụ mô phỏng |
| `ALERT_RETENTION_DAYS` | Tự xoá cảnh báo cũ hơn N ngày (mặc định giữ mãi) | Bỏ dấu `#`, đặt số ngày, chạy `./security-init.sh` |
| `AIGUARD_PUBKEY` | Khoá **công khai** dùng để kiểm chữ ký chính sách AI (`aiguard-policy.pub`). Khoá bí mật không bao giờ đặt trên máy chủ | Sửa rồi tạo lại dashboard. Trống thì trang Chính sách AI chỉ xem |
| `SSO_SECRET` | Khoá ký token đăng nhập một lần từ cổng đăng nhập bên ngoài (cổng nội bộ của đơn vị) | Phải giống hệt bên hệ thống kia. Không dùng SSO thì bỏ qua |

Không bao giờ dán nội dung `.env` vào chat, issue hay ảnh chụp màn hình. Khi cần hỗ trợ, chỉ nói tên biến.
