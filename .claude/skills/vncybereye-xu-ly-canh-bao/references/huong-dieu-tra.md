# Hướng điều tra theo loại cảnh báo

## Mục lục
1. Truy vấn tìm kiếm (DQL) cơ bản
2. Dò mật khẩu và đăng nhập
3. Tấn công web và webshell
4. Máy tính Windows
5. Máy chủ Linux
6. Thiết bị mạng
7. Kiểm soát AI
8. Nhật ký hoạt động dashboard
9. Cảm biến mạng (Suricata, Zeek)
10. Luật gốc Wazuh hay gặp

## 1. Truy vấn tìm kiếm (DQL) cơ bản

Ô tìm kiếm trên *Cảnh báo* nhận từ khoá thường. Truy vấn có cấu trúc gõ ở *Wazuh nâng cao › Khám phá* (cú pháp DQL):

```
rule.id: 100218                                  # một luật
rule.level >= 12                                 # từ mức Cao
rule.groups: ai_violation                        # theo nhóm luật
agent.name: "KETOAN-PC01"                        # theo máy (agent)
data.srcip: "203.0.113.7"                        # IP nguồn (nhật ký hệ thống, web)
data.src_ip: "10.66.0.200"                       # IP nguồn (Suricata)
data.id_orig_h: "10.66.0.200"                    # IP nguồn (Zeek)
location: "192.168.1.1"                          # thiết bị mạng gửi syslog (theo IP thiết bị)
data.aiguard.gateway.user: "an.nguyen"           # người dùng AI Gateway
data.win.eventdata.targetUserName: "ketoan"      # tài khoản trên Windows
```
Kết hợp bằng `and`, `or`, `not`. Thêm cột `rule.description`, `agent.name`, `data.srcip` để đọc nhanh.

Nguyên tắc chung khi điều tra: đi từ **một cảnh báo** sang **mọi thứ quanh nó** trong cùng khoảng thời gian: cùng IP nguồn, cùng máy, cùng tài khoản. Lập dòng thời gian: điều gì xảy ra trước, điều gì sau.

## 2. Dò mật khẩu và đăng nhập

Luật: 5710/5712/5716/5720 (sshd), 100211/100219/100220 (Zeek SSH), **100218** (đăng nhập SSH thành công sau nhiều lần thử, mức 13), 60122/60115 (Windows), 100751/100752 (thiết bị mạng), 100603/100604 (dashboard).

- Câu hỏi quan trọng nhất: **có lần nào thành công không?** Tìm đăng nhập thành công (5715, 100218, 100750, 92653 RDP) từ cùng IP sau loạt thất bại.
- Nếu không có lần thành công: thường là dò tự động từ Internet. Chặn IP ở tường lửa và kiểm tra dịch vụ có cần mở ra ngoài không.
- Nếu có lần thành công: coi như **tài khoản đã bị chiếm**. Đổi mật khẩu, xem tài khoản đó đã làm gì sau khi vào (lệnh root 100700, cron 100713, khoá SSH 100717, sudoers 100711…), cân nhắc cô lập máy.

## 3. Tấn công web và webshell

Luật: 100213/100214 (Zeek SQLi/path traversal), Suricata 100100–100103, 31151 (nhiều lỗi 400), gói web 100720–100741: **100732** (webshell trong thư mục tải lên, mức 13), 100730/100731/100733, 100722 (máy chủ web chạy lệnh hệ thống).

- Thấy dò quét (SQLi, traversal) mà mã trả về 4xx: thường chỉ là thử; kiểm xem có yêu cầu nào trả 200 với nội dung bất thường không.
- **Tệp script mới trong thư mục web** (100730–100733) hoặc **máy chủ web chạy lệnh** (100720–100722): coi là đã bị xâm nhập. Cách ly tệp (đừng xoá ngay, để giữ bằng chứng), xem nhật ký truy cập tới đường dẫn đó, xem tài khoản máy chủ web đã chạy gì.

## 4. Máy tính Windows

Luật: 62123 (Defender phát hiện mã độc, mức 12), 100773/100774 (Defender bị tắt), 100775 (thêm ngoại lệ Defender), 100772 (PowerShell độc hại), **100782/100784** (mã độc tống tiền), 100781 (tự khởi động), 100779 (dịch vụ chạy từ thư mục người dùng), 100780 (xoá nhật ký Security), 60154 (thêm vào nhóm Administrators), 100777 (gắn ổ USB).

- **Mã độc tống tiền (100784: >40 tài liệu bị sửa trong 1 phút; 100782: tệp đòi tiền chuộc):** việc đầu tiên là **rút mạng máy đó**, trước cả khi điều tra, để không lan sang thư mục chia sẻ. Sau đó xác định tiến trình gây ra.
- Defender bị tắt hoặc thêm ngoại lệ mà không phải quản trị viên làm: thường là bước chuẩn bị của mã độc. Xem cảnh báo PowerShell và tiến trình xung quanh thời điểm đó.
- Xoá nhật ký Security: kẻ tấn công xoá dấu vết. Coi là nghiêm trọng.

## 5. Máy chủ Linux

Luật gói Máy chủ Linux 100700–100717: 100700 (lệnh quyền root, mức 3, dùng để tra), 100701 (công cụ dò quét), **100702** (tắt auditd/agent/tường lửa), 100703 (SUID), 100710–100712 (tệp tài khoản, sudoers, cấu hình SSH), 100717 (khoá SSH, có thể là cửa hậu), 100713 (cron, dịch vụ), 100715 (mô-đun nhân).

- Cảnh báo có **người đăng nhập thật** (auid) kể cả khi đã `sudo`: dùng để biết ai làm.
- Tắt bảo vệ (100702) ngoài giờ bảo trì: nghi ngờ cao. Hỏi người quản trị máy trước khi kết luận.
- Đối số lệnh dạng hex là do auditd ghi; ngăn chi tiết cảnh báo đã giải ra.

## 6. Thiết bị mạng

Luật: 100750 (đăng nhập quản trị), 100751/100752 (thất bại, dò mật khẩu), 100753 (đổi cấu hình), 100755 (xoá cấu hình / firmware / xoá nhật ký, mức 10), 100756 (thêm tài khoản / đổi mật khẩu), 100757 (khởi động lại), 100758 (cổng bị ngắt).

- Lọc theo thiết bị bằng `location: "<IP thiết bị>"`.
- Đổi cấu hình hoặc thêm tài khoản: đối chiếu với lịch thay đổi của bộ phận mạng. Không có trong lịch thì hỏi ngay.
- Xoá nhật ký trên thiết bị: nghi ngờ cao.

## 7. Kiểm soát AI

Chi tiết từng luật: skill `vncybereye-kiem-soat-ai`. Tóm tắt khi điều tra:
- **100404 / 100414** (cố gửi tài liệu TỐI MẬT cho AI, đã chặn): dữ liệu **chưa** ra ngoài, nhưng cần làm việc với người dùng. **100408 / 100419**: lặp lại nhiều lần trong 10 phút.
- **100390–100393** (AI Agent truy cập dữ liệu mật trên máy): xem đường dẫn tài liệu và AI đó đã bị kết thúc chưa (100392 = đã chặn, 100393 = **không** chặn được).
- **100341** (chữ ký chính sách AI sai): có thể có người sửa chính sách trái phép trên máy.
- **100351** (CyberEye-aiguard bị dừng): mất giám sát AI trên máy đó.

## 8. Nhật ký hoạt động dashboard

Luật 100600–100610 ghi việc người dùng làm trên chính VNCyberEye. Đáng chú ý: **100609** (đổi tài khoản / phân quyền, mức 12), 100606 (thay đổi nhạy cảm: sửa luật, cấu hình nhóm, Dev Tools), 100604 (dò mật khẩu dashboard), 100608 (liên tục bị từ chối quyền). Xem chi tiết ở *Hệ thống › Nhật ký hoạt động* (chỉ quản trị viên).

## 9. Cảm biến mạng (Suricata, Zeek)

- **100210** quét cổng (≥25 kết nối thất bại trong 60 giây): xem IP nguồn là trong hay ngoài mạng. Máy nội bộ đi quét là dấu hiệu máy đã bị chiếm.
- **100212** DNS tunneling: tên miền dài bất thường; ghép các truy vấn theo thứ tự để xem dữ liệu gì bị gửi đi.
- **100216** User-Agent lạ, **100217** beacon C2 (mức 12): kết nối đều đặn tới cùng một đích. Tính chu kỳ từ thời gian các sự kiện.
- Suricata 100100–100103: cảnh báo theo chữ ký; mức 12 là chữ ký tiếng Việt của dự án (tiền tố `[VCE]`, dùng cho các kịch bản mô phỏng) hoặc ET mức nghiêm trọng 1.

## 10. Luật gốc Wazuh hay gặp

| Mã | Mức | Ý nghĩa |
|---|---|---|
| 550 / 553 / 554 | 7 / 7 / 5 | Tệp được theo dõi bị sửa / xoá / thêm mới |
| 5710 | 5 | SSH: đăng nhập bằng tài khoản không tồn tại |
| 5712 | 10 | SSH: dò mật khẩu bằng tài khoản không tồn tại (8 lần / 2 phút) |
| 5715 / 5716 | 3 / 5 | SSH: đăng nhập thành công / thất bại |
| 5720 | 10 | SSH: nhiều lần đăng nhập thất bại |
| 31151 | 10 | Nhiều lỗi 400 từ máy chủ web (dò quét) |
| 60109 | 8 | Windows: tài khoản được tạo hoặc bật |
| 60115 | 9 | Windows: tài khoản bị khoá do sai mật khẩu nhiều lần |
| 60122 | 5 | Windows: đăng nhập thất bại |
| 60154 | 12 | Windows: thay đổi nhóm Administrators |
| 62123 | 12 | Windows Defender phát hiện phần mềm độc hại |
| 92653 | 3 | Windows: đăng nhập từ xa (RDP) |

Mô tả tiếng Việt của nhiều luật gốc nằm trong `wazuh/vi_overwrite_rules.xml`.
