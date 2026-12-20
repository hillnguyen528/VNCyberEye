---
name: vncybereye-gioi-thieu
description: Giới thiệu VNCyberEye, sản phẩm giám sát an ninh (SIEM) tiếng Việt mã nguồn mở do hillnguyen.work phát triển dựa trên các dự án mã nguồn mở gốc Wazuh, OpenSearch, Suricata và Zeek, có CyberEye-aiguard kiểm soát việc dùng AI. Dùng khi người dùng hỏi VNCyberEye là gì, gồm những thành phần nào, trang nào để làm gì, dữ liệu nằm ở đâu, tệp nào trong mã nguồn lo việc gì, hoặc chưa rõ nên bắt đầu từ đâu. Cũng dùng khi câu hỏi về app chung chung ("app này làm được gì", "giải thích kiến trúc", "Wazuh với VNCyberEye khác gì", "mở trang nào để xem…"), kể cả khi không nhắc tên VNCyberEye mà đang ở trong repo của dự án.
---

# VNCyberEye: tổng quan và định hướng

VNCyberEye là **sản phẩm mã nguồn mở** do **Hill Nguyen** ([hillnguyen.work](https://hillnguyen.work)) phát triển, dựa trên các dự án mã nguồn mở gốc (Wazuh, OpenSearch, Suricata, Zeek). Sản phẩm đưa vào vận hành thật trong cơ quan, doanh nghiệp: một SIEM **tiếng Việt, dễ dùng cho quản trị viên không chuyên**, thêm các gói bảo vệ đóng sẵn và phần kiểm soát dùng AI. Đây là sản phẩm, không phải bài thực hành: môi trường tấn công mô phỏng là phần tuỳ chọn (`./setup.sh --mo-phong`) để trình diễn, kiểm thử luật và diễn tập. Mục tiêu của skill này: giúp người dùng hiểu nhanh app làm gì, tìm đúng trang hoặc đúng tệp, rồi chuyển sang skill chuyên sâu phù hợp.

## Trả lời thế nào

Người hỏi thường là quản trị viên CNTT hoặc người trực an ninh của cơ quan, doanh nghiệp đang dùng sản phẩm, ít khi là lập trình viên. Vì vậy:

- Trả lời bằng tiếng Việt, câu ngắn. Gọi tên trang đúng như trên giao diện (ví dụ **Bảo vệ hệ thống**, **Thêm máy**), vì đó là thứ người dùng nhìn thấy.
- Nói "làm gì ở đâu" trước, "bên trong chạy thế nào" sau, và chỉ nói khi người ta cần.
- Khi đang ở trong repo, kiểm lại tệp hoặc mã trước khi khẳng định chi tiết. Dự án thay đổi nhanh; README.md ở gốc repo là nguồn đúng nhất về tình trạng hiện tại.
- Phần nào dự án ghi là **chưa thử trên máy thật** (ví dụ gói Windows, auditd/Fibratus của CyberEye-aiguard) thì nói rõ là chưa thử, đừng hứa.

## Bức tranh một phút

| Lớp | Thành phần | Vai trò |
|---|---|---|
| Cảm biến mạng | Suricata 7 (ET Open + luật tiếng Việt), Zeek LTS | Bắt tấn công trong lưu lượng, ghi lại kết nối/DNS/HTTP/SSH |
| Thu thập & phân tích | Wazuh 4.14.11 (manager, indexer/OpenSearch, dashboard) | Nhận log từ agent và thiết bị, chạy luật, sinh cảnh báo |
| Giao diện | Plugin `vncybereye` chạy **bên trong** Wazuh dashboard | Các trang quản trị tiếng Việt, dùng chung phiên đăng nhập với Wazuh |
| Bảo vệ theo loại máy | "Gói bảo vệ": máy chủ Linux, máy chủ web, máy tính Windows, thiết bị mạng | Cấu hình thu thập + luật phát hiện đóng sẵn |
| Kiểm soát AI | CyberEye-aiguard: agent máy trạm, Gateway API, extension trình duyệt | Biết ai dùng AI gì, chặn đưa tài liệu mật cho AI |
| Mô phỏng tấn công (tuỳ chọn) | Mạng Docker cô lập `10.66.0.0/24`, 9 kịch bản | Trình diễn, kiểm tra phát hiện, diễn tập |

### Dựa trên mã nguồn mở gốc
VNCyberEye không viết lại SIEM: nó dùng nguyên bản các dự án gốc và xây thêm lớp tiếng Việt, luật phát hiện, gói bảo vệ, giao diện và CyberEye-aiguard. Khi giới thiệu, ghi công các dự án này:

| Dự án gốc | Dùng cho | Giấy phép |
|---|---|---|
| Wazuh (manager, agent, dashboard) | Thu thập, phân tích, giao diện nền | GPLv2 |
| OpenSearch / OpenSearch Dashboards (qua Wazuh indexer/dashboard) | Lưu trữ, tìm kiếm, nền giao diện | Apache 2.0 |
| Suricata | Phát hiện xâm nhập mạng | GPLv2 |
| Zeek | Ghi nhận hoạt động mạng | BSD |
| Emerging Threats Open | Bộ chữ ký Suricata | Giấy phép riêng của ET Open |

Câu hỏi "VNCyberEye khác Wazuh thế nào" nên trả lời: Wazuh là nền, VNCyberEye là sản phẩm hoàn chỉnh trên nền đó (tiếng Việt, đóng gói sẵn cho đơn vị Việt Nam, thêm luật và tính năng); khi Wazuh gốc có bản vá bảo mật thì cập nhật theo.

Chi tiết kiến trúc, cổng mạng, các index dữ liệu và bản đồ thư mục mã nguồn: đọc `references/kien-truc.md` khi người dùng hỏi sâu hoặc khi cần tìm tệp.

## Các trang trong nhóm VNCyberEye (menu trái)

- **Giám sát**: *Tổng quan* (tình trạng chung, việc cần làm theo 4 mức: Thấp 0–6, Trung bình 7–11, Cao 12–14, Nghiêm trọng 15+); *Cảnh báo* (hàng đợi xử lý: Chưa xử lý / Đang xử lý / Đã đóng).
- **Tài sản**: *Máy giám sát* (bấm một máy để xem chi tiết; nút *Thêm máy* ở đây), *Bảo vệ hệ thống* (gói bảo vệ), *Lỗ hổng*, *Cấu hình an toàn* (CIS/SCA), *Toàn vẹn tệp*.
- **Kiểm soát**: *Kiểm soát AI*.
- **Thiết lập** (quản trị viên sửa, người khác chỉ xem): *Quy tắc phát hiện*, *Cấu hình giám sát* theo nhóm máy, *Chính sách AI*, *Cài đặt chung*.
- **Hệ thống**: *Nhật ký hoạt động* (chỉ quản trị viên), *Tình trạng hệ thống*, *Hướng dẫn*.
- Nút **Wazuh nâng cao** mở các công cụ gốc của Wazuh (Khám phá, Dev Tools…) trong cùng phiên.

Hai vai trò chính: **quản trị viên** (`admin`, quyền `all_access`) làm được mọi việc; **người xem** (`viewer`, tài khoản đăng nhập qua SSO) chỉ đọc. Nếu người dùng không thấy một nút nào đó, nguyên nhân hay gặp nhất là họ đang dùng tài khoản chỉ đọc.

## Chuyển sang skill chuyên sâu

| Người dùng muốn… | Skill |
|---|---|
| Cài lần đầu, nâng cấp, đưa bản sửa lên máy chủ, sửa lỗi máy chủ | `vncybereye-cai-dat` |
| Đưa máy Linux/Windows/macOS hoặc router/tường lửa vào giám sát; bật gói bảo vệ | `vncybereye-them-may` |
| Hiểu một cảnh báo, điều tra, đóng cảnh báo, tra mã luật | `vncybereye-xu-ly-canh-bao` |
| Kiểm soát việc nhân viên dùng ChatGPT/Claude…, chính sách AI, Gateway, Data Guard | `vncybereye-kiem-soat-ai` |
| Chạy kịch bản tấn công mô phỏng để trình diễn, kiểm thử, diễn tập | `vncybereye-mo-phong-tan-cong` |
| Sửa mã, viết luật mới, chạy kiểm thử, đóng góp cho dự án | `vncybereye-dong-gop` |

Nếu skill kia chưa được cài, cứ trả lời dựa trên README.md, docs/HUONG-DAN-SU-DUNG.md và `references/kien-truc.md`.

## Thuật ngữ

Người dùng hay hỏi nghĩa của các từ trên giao diện. Bảng giải thích bằng lời thường nằm ở `references/tu-dien.md`.

---
VNCyberEye — dự án mã nguồn mở, phát triển bởi [Hill Nguyen](https://hillnguyen.work).
