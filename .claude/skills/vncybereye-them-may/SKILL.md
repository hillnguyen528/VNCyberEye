---
name: vncybereye-them-may
description: Hướng dẫn đưa máy vào giám sát VNCyberEye (SIEM tiếng Việt trên Wazuh, mã nguồn mở của hillnguyen.work) và bật gói bảo vệ. Dùng khi người dùng muốn cài agent cho máy chủ hay máy tính Linux, Windows, macOS, cài cho nhiều máy cùng lúc, cho router/switch/tường lửa (Cisco, MikroTik, FortiGate, Huawei, DrayTek…) gửi syslog; hỏi về trang Thêm máy, Bảo vệ hệ thống, nhóm máy, gói Máy chủ Linux / Máy chủ web / Máy tính Windows / Thiết bị mạng; hoặc khi máy không hiện, vẫn "Chờ chạy lệnh trên máy", cài agent báo lỗi, thiết bị mạng không thấy nhật ký.
---

# Đưa máy vào giám sát và bật gói bảo vệ

Người hỏi thường là quản trị viên phải tự đi cài cho từng máy trong đơn vị. Điều họ cần là **cách nhanh nhất cho đúng loại máy của họ**, và biết chắc máy đã được bảo vệ thật. Hãy hỏi (hoặc suy ra) ba điều nếu chưa rõ: loại máy (Linux / Windows / macOS / thiết bị mạng), bao nhiêu máy, và máy có tới được máy chủ không.

Kiểm lại chi tiết trong repo khi có thể: `vncybereye/server/packs.js` (danh mục gói), `vncybereye/packs/` (cấu hình và script), README.md mục "Thêm máy giám sát" và "Bảo vệ hệ thống".

## Nguyên tắc nên nói cho người dùng

- **Không cần Internet trên máy được cài.** Bộ cài Wazuh agent nằm sẵn trên máy chủ VNCyberEye (đã kiểm SHA-512). Máy chỉ cần tới được máy chủ qua cổng `443` (tải bộ cài), `1514` và `1515`.
- **Lệnh lấy từ giao diện, không tự gõ.** Trang *Thêm máy* sinh lệnh có sẵn mật khẩu đăng ký và mã kiểm SHA-256 của từng tệp; máy cài kiểm mã trước khi chạy, nên tải qua chứng chỉ tự ký vẫn an toàn. Chỉ quản trị viên thấy lệnh (vì lệnh chứa mật khẩu).
- **"Đã cài" nghĩa là đã kiểm chứng.** Trang *Bảo vệ hệ thống* chỉ hiện "Đã cài" khi máy thật sự gửi dòng xác nhận về máy chủ. Vào nhóm rồi mà chưa có xác nhận thì hiện "Chờ chạy lệnh trên máy".
- **Chạy lại không sao.** Script tự bỏ qua phần đã cài.

## Theo loại máy

| Loại | Cách làm trên trang *Thêm máy* (từ *Máy giám sát*) |
|---|---|
| 1 máy Linux (Ubuntu/Debian, RHEL/Rocky/Amazon Linux) | Chọn "Máy Linux", đặt tên, chọn nhóm và gói bảo vệ, sao chép **một lệnh**, dán vào máy với quyền `sudo` |
| Nhiều máy Linux | Chọn "Nhiều máy Linux (SSH)", nhập danh sách `tai-khoan@dia-chi`, tải `vncybereye-cai-nhieu-may.sh`, chạy trên máy quản trị SSH được tới các máy; cuối cùng script in máy xong / máy lỗi |
| Máy tính Windows | Tải `cai-vncybereye-agent.cmd`, chép sang máy (USB hoặc thư mục chia sẻ), bấm đúp, chọn Yes. Một tệp dùng cho mọi máy; tên máy lấy theo tên máy tính |
| macOS | Dán một lệnh vào Terminal |
| Router / switch / tường lửa | Không cài gì: thiết bị gửi syslog về máy chủ (xem dưới) |

Muốn cài kèm gói bảo vệ cho Windows: vào *Bảo vệ hệ thống*, thẻ **Máy tính Windows**, bấm **Tệp cài cho Windows**. Trang Thêm máy sẽ mở với Windows và gói đã chọn sẵn.

Lưu ý thật thà: phần Windows (`.cmd`, `host-setup-windows.ps1`) và macOS mới được kiểm cú pháp và kiểm tải, **chưa chạy trên máy thật**. Khuyên người dùng thử trước trên 1–2 máy.

## Gói bảo vệ

Một gói = một nhóm máy có cấu hình thu thập đóng sẵn + luật phát hiện + (nếu cần) script chạy trên máy. Ba bước trên trang *Bảo vệ hệ thống*: chọn gói → thêm máy vào gói → chạy lệnh trên máy nếu gói cần.

| Gói | Phát hiện chính | Trên máy cần |
|---|---|---|
| Máy chủ Linux | lệnh quyền root (kèm người đăng nhập thật), tắt auditd/agent/tường lửa, sửa tài khoản/sudoers/SSH, khoá SSH, cron, dịch vụ systemd, mô-đun nhân, SUID, công cụ dò quét | `auditd` (script tự cài nếu có kho apt/yum) |
| Máy chủ web | tấn công trong nhật ký truy cập nginx/Apache, dò mật khẩu trang đăng nhập, webshell mới (mức 13 nếu trong thư mục tải lên), máy chủ web chạy lệnh hệ thống | như trên |
| Máy tính Windows | Defender phát hiện mã độc / bị tắt / bị thêm ngoại lệ, mã độc tống tiền, PowerShell độc hại, tự khởi động, xoá nhật ký, gắn USB | chạy `host-setup-windows.ps1` (tệp `.cmd` tự chạy) |
| AI trên máy tính | xem skill `vncybereye-kiem-soat-ai` | cài CyberEye-aiguard |
| Thiết bị mạng / tường lửa | đăng nhập quản trị, dò mật khẩu, đổi cấu hình, thêm tài khoản, xoá cấu hình/nhật ký, khởi động lại | gửi syslog |

Chi tiết từng gói (mã luật, dòng xác nhận, giới hạn): `references/goi-bao-ve.md`.

Vài điều dễ vướng:
- Gói Máy chủ Linux dùng auditd theo dõi tệp. auditd **không theo dõi được trên ổ overlay của container**, nên gói dành cho máy chủ/máy ảo thật.
- Cài thêm phần mềm về sau (sudo, SSH, cron…) thì chạy lại lệnh cài: script chỉ theo dõi đường dẫn đang có.
- Bật gói chỉ ghi đúng cấu hình trong mã nguồn. Nếu nhóm đã bị sửa tay, trang hỏi lại trước khi thay; bản cũ vào lịch sử.
- Lệnh cài luôn đưa máy vào nhóm `default` kèm nhóm gói. Chỉ một nhóm thì máy mất cấu hình chung.

## Thiết bị mạng (syslog)

1. **Bật bộ nhận trên máy chủ (một lần):** ghi dải mạng của thiết bị vào `.env`, áp dụng, mở cổng `514/udp` chỉ cho mạng nội bộ:
   ```bash
   echo 'SYSLOG_ALLOWED_IPS=192.168.1.0/24' >> .env      # sửa thành dải thật; nhiều dải cách nhau dấu phẩy
   python3 wazuh/manager_conf.py config/wazuh_cluster/wazuh_manager.conf
   docker compose up -d --force-recreate wazuh.manager
   ```
   Đồng thời thêm `ports: ["514:514/udp"]` cho `wazuh.manager`. Tuyệt đối không mở cổng này ra Internet.
2. **Cấu hình thiết bị:** lệnh cho từng hãng nằm ở `references/thiet-bi-mang.md`. Trên giao diện, thẻ Thiết bị mạng có nút **Cách bật** sinh sẵn lệnh với đúng địa chỉ máy chủ.
3. **Kiểm tra:** gửi một dòng chứa `vncybereye-test` từ thiết bị (hoặc đăng nhập quản trị một lần). Sau ít phút thiết bị hiện trong bảng "Thiết bị mạng gửi nhật ký".

Thiết bị phải gửi **thẳng** về máy chủ, vì Wazuh nhận diện thiết bị theo IP nguồn. Nhật ký đi qua máy chủ syslog trung gian sẽ mang địa chỉ của máy trung gian.

## Khi máy không hiện hoặc không "Đã cài"

Đi theo thứ tự, dừng ở bước đầu tiên hỏng:
1. Máy có trong *Máy giám sát* và trạng thái "Đang hoạt động" chưa? Chưa thì xem lỗi kết nối agent (cổng 1514/1515, mật khẩu đăng ký, địa chỉ máy chủ khác `127.0.0.1`). Bảng chẩn đoán ở `references/goi-bao-ve.md`, mục "Chẩn đoán".
2. Máy đã vào đúng nhóm của gói chưa (cột Nhóm)? Chưa thì *Đưa vào nhóm*.
3. Đã chạy lệnh trên máy chưa, và lệnh có báo lỗi không? Lỗi cài gói Linux sinh cảnh báo **100792**, Windows sinh **100771**: tìm trong *Cảnh báo*, mô tả có lý do.
4. Linux: `auditd` có đang chạy không (`systemctl status auditd`)? Dòng xác nhận đi qua chính auditd, nên auditd hỏng thì không bao giờ "Đã cài".

---
VNCyberEye — dự án mã nguồn mở, phát triển bởi [Hill Nguyen](https://hillnguyen.work).
