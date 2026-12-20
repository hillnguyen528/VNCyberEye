# Xử lý sự cố máy chủ

Trước khi đoán nguyên nhân, xem nhật ký:
```bash
docker compose ps
docker compose logs --tail 100 <dịch vụ>          # wazuh.manager, wazuh.indexer, wazuh.dashboard
docker compose exec wazuh.manager tail -50 /var/ossec/logs/ossec.log
```
(Bản local: `source local/env.sh` trước.)

| Triệu chứng | Nguyên nhân hay gặp | Cách sửa |
|---|---|---|
| `wazuh.indexer` khởi động rồi thoát; log có `max virtual memory areas vm.max_map_count` | Nhân Linux chưa đặt `vm.max_map_count` | `sysctl -w vm.max_map_count=262144` (`setup.sh` tự làm khi chạy bằng root) |
| Dashboard báo "Wazuh dashboard server is not ready yet" | Indexer chưa lên xong; lần đầu mất 2–3 phút | Chờ; nếu lâu hơn 10 phút thì xem log indexer (thiếu RAM, thiếu đĩa) |
| Trang trắng hoặc lỗi JavaScript sau khi cập nhật | Trình duyệt giữ bundle cũ; hoặc bundle Việt hoá không khớp phiên bản image | Xoá cache. Nếu vừa đổi phiên bản Wazuh: không dùng lại bundle cũ (xem README, mục "Khi nâng cấp Wazuh") |
| Sửa `vncybereye/public/*` mà giao diện không đổi | Chưa đóng gói lại | `python3 vncybereye/build.py && python3 i18n/dashboard_core.py`, rồi tạo lại dashboard |
| Sửa luật / `ossec.conf` không có tác dụng | `restart` không nạp lại cấu hình mount | `docker compose up -d --force-recreate wazuh.manager` |
| Agent "Never connected" / "Disconnected" | Cổng 1514/1515 bị chặn; sai `MANAGER_PUBLIC_ADDR`; sai mật khẩu đăng ký | Từ máy agent: `nc -vz <máy chủ> 1514` và `1515`. Xem `ossec.log` của manager: `Invalid password` = sai mật khẩu |
| Agent cài lại bị từ chối "has not been disconnected long enough" | Trùng tên với agent cũ còn trong danh sách | Xoá agent cũ ở *Máy giám sát*, hoặc chờ; agent mô phỏng có sẵn `mo-phong/agent/restore-keys.sh` |
| Lệnh cài agent cảnh báo "trỏ về chính máy cài agent" | Địa chỉ máy chủ là `127.0.0.1`/`localhost` | Đặt địa chỉ nội bộ thật ở *Cài đặt chung* hoặc `MANAGER_PUBLIC_ADDR` |
| Đĩa đầy nhanh | Feed CVE (~12 GB) nếu đã bật quét lỗ hổng; cảnh báo giữ mãi | Giữ quét lỗ hổng tắt nếu không cần; đặt `ALERT_RETENTION_DAYS` |
| Không thấy sự kiện Zeek/gateway sau khi tạo lại manager | Tệp log chưa có lúc manager khởi động → Wazuh đọc từ cuối | `zeek/run.sh` và `setup.sh` tạo sẵn tệp; chạy lại `./setup.sh` |
| Mất log khi có đợt dồn lớn | Hàng đợi logcollector nhỏ | Đã chỉnh trong `wazuh/local_internal_options.conf`; kiểm bằng `local/check-burst.sh` |
| Quên mật khẩu `admin` | | Mật khẩu ban đầu nằm trong `.env` (`INDEXER_ADMIN_PASSWORD`). Nếu đã đổi rồi quên: cần đặt lại qua công cụ `securityadmin` của OpenSearch. Hướng dẫn từng bước, không đoán |
| Tài khoản người xem báo 403 khi xem trang | Bình thường với thao tác ghi; tài khoản chỉ đọc | Dùng `admin` cho việc quản trị |
| Lệnh `deploy-update.sh` dừng: "KHÁC bản gốc lẫn bản mới" | Có người sửa tay tệp trên máy chủ | Xem khác biệt script in ra; đưa sửa tay vào repo rồi chạy lại. Không ép ghi đè |
| Không SSH được tới máy chủ khi chạy deploy nhiều lần | Tường lửa giới hạn số kết nối SSH (ví dụ `ufw limit`) | Script đã dùng chung một kết nối (ControlMaster); chờ 30 giây rồi chạy lại |
