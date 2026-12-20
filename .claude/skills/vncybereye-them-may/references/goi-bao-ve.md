# Gói bảo vệ: chi tiết

Nguồn: `vncybereye/server/packs.js`, `vncybereye/packs/<gói>/agent.conf`, `wazuh/vncybereye_packs_rules.xml`. Tra một mã luật: `python3 .claude/skills/vncybereye-xu-ly-canh-bao/scripts/tra_luat.py <mã>`.

| Gói | Nhóm Wazuh | Luật | Xác nhận "Đã cài" | Lỗi cài |
|---|---|---|---|---|
| Máy chủ Linux | `may-chu-linux` | 100700–100717 | 100790 (dòng `auditctl -m`) | 100792 |
| Máy chủ web | `may-chu-web` | 100720–100741 | 100791 | 100792 |
| Máy tính Windows | `may-tinh-windows` | 100770–100784 + luật Windows gốc của Wazuh | 100770 (sự kiện Application, nguồn `VNCyberEye`) | 100771 |
| Thiết bị mạng | (không có nhóm, theo IP nguồn) | 100750–100761 | 100793 (dòng có `vncybereye-test`) | — |
| AI trên máy tính | `ai-guard` | 100300–100419 | sự kiện sức khoẻ của CyberEye-aiguard | — |

Chưa làm (trang ghi "Sắp có"): Máy chủ Windows, Máy tính macOS, Trang web nhìn từ bên ngoài.

## Máy chủ Linux
- Script `vncybereye/packs/host-setup.sh`: cài auditd nếu thiếu, ghi `/etc/audit/rules.d/60-vncybereye.rules` (khoá `vce_*`) rồi nạp, **không đụng luật auditd khác**, ghi dòng xác nhận. Gỡ: `sudo sh vncybereye-setup.sh --go`.
- Đối số lệnh có dấu cách bị auditd ghi dạng hex. Ngăn chi tiết cảnh báo giải ra cho người đọc.
- Không có Internet: máy phải có `auditd` sẵn hoặc có kho apt/yum nội bộ. Debian/Ubuntu còn cần `lsb-release`, `procps`, `adduser`, `debconf` cho gói Wazuh.

## Máy chủ web
- Đọc nhật ký truy cập nginx (`/var/log/nginx/`), Apache (`/var/log/apache2/`, `/var/log/httpd/`). Đường dẫn khác thì thêm qua *Thiết lập › Cấu hình giám sát*.
- Webshell: tệp `.php/.jsp/.aspx` mới trong thư mục web (mức 13 nếu ở thư mục tải lên); máy chủ web chạy lệnh hệ thống (theo tài khoản của máy chủ web).

## Máy tính Windows
- `host-setup-windows.ps1`: bật chính sách ghi nhận (auditpol theo GUID nên chạy được trên Windows mọi ngôn ngữ), ghi khối lệnh PowerShell, tăng nhật ký Security lên 256 MB, ghi xác nhận bằng `eventcreate`. Gỡ phần ghi khối lệnh: chạy script với `-Go`.
- Theo dõi tài liệu trong Documents/Desktop/Pictures/Downloads để phát hiện mã độc tống tiền (>40 tệp bị sửa trong 1 phút), **không gửi nội dung tài liệu**.
- Chuột, bàn phím khi gắn vào bị hạ xuống mức 3 để đỡ nhiễu; ổ USB lưu trữ là mức 6.
- Chưa thử trên Windows thật: tệp `.cmd`, script PowerShell, đường dẫn đại diện `C:\Users\*`.

## Thiết bị mạng
- Dòng chưa có luật riêng (mức 2) không lưu vào kho. Cứ 100 dòng như vậy trên một thiết bị trong một ngày, có một cảnh báo mức 3 (100761) để biết thiết bị vẫn đang gửi.
- Hãng nào cũng được (luật so theo nội dung). Cisco, FortiGate, pfSense… giữ luật sẵn có của Wazuh.
- Dò mật khẩu: ≥5 lần đăng nhập sai trên cùng thiết bị trong 2 phút → 100752 (mức 10).

## Chẩn đoán kết nối agent

| Dấu hiệu | Ý nghĩa | Làm gì |
|---|---|---|
| Cài xong nhưng máy không hiện trong danh sách | Đăng ký thất bại | Máy agent: `nc -vz <máy chủ> 1515`. Máy chủ: `ossec.log` có `Invalid password` = sai mật khẩu đăng ký (lệnh cũ sau khi đổi `AGENT_ENROLL_PASSWORD`) |
| Hiện nhưng "Never connected" / "Disconnected" | Đăng ký được nhưng không gửi được | Cổng `1514/tcp`; tường lửa của chính máy agent |
| Lệnh cài báo "trỏ về chính máy cài agent" | Địa chỉ máy chủ là 127.0.0.1/localhost | Đặt địa chỉ nội bộ thật ở *Cài đặt chung* |
| Debian báo thiếu gói | Thiếu phụ thuộc của gói Wazuh, không có Internet | Cài `lsb-release procps adduser debconf` từ kho nội bộ |
| "has not been disconnected long enough" | Trùng tên với agent cũ | Xoá agent cũ trong *Máy giám sát* |
| Windows: không có gì xảy ra sau khi bấm đúp | Không chọn Yes ở hộp thoại quyền quản trị, hoặc bị chính sách chặn chạy tệp | Chuột phải → Run as administrator; xem cửa sổ lệnh còn mở để đọc lỗi |
