# VNCyberEye — Hướng dẫn sử dụng

Tài liệu này dành cho **quản trị viên** và **người trực cảnh báo**: những người dùng VNCyberEye hằng ngày để giám sát và xử lý sự cố. Cách cài đặt có trong [README](../README.md); cấu hình chi tiết có trong [Tài liệu kỹ thuật](TAI-LIEU-KY-THUAT.md).

## Mục lục
1. [Đăng nhập và vai trò](#1-đăng-nhập-và-vai-trò)
2. [Bắt đầu trong 5 phút](#2-bắt-đầu-trong-5-phút)
3. [Mức độ cảnh báo](#3-mức-độ-cảnh-báo)
4. [Tổng quan](#4-tổng-quan)
5. [Cảnh báo: hàng đợi xử lý](#5-cảnh-báo-hàng-đợi-xử-lý)
6. [Máy giám sát](#6-máy-giám-sát)
7. [Thêm máy vào giám sát](#7-thêm-máy-vào-giám-sát)
8. [Bảo vệ hệ thống (gói bảo vệ)](#8-bảo-vệ-hệ-thống-gói-bảo-vệ)
9. [Lỗ hổng, Cấu hình an toàn, Toàn vẹn tệp](#9-lỗ-hổng-cấu-hình-an-toàn-toàn-vẹn-tệp)
10. [Kiểm soát AI](#10-kiểm-soát-ai)
11. [Thiết lập (quản trị viên)](#11-thiết-lập-quản-trị-viên)
12. [Tình trạng hệ thống](#12-tình-trạng-hệ-thống)
13. [Quy trình xử lý sự cố gợi ý](#13-quy-trình-xử-lý-sự-cố-gợi-ý)
14. [Câu hỏi thường gặp](#14-câu-hỏi-thường-gặp)

---

## 1. Đăng nhập và vai trò

Mở địa chỉ VNCyberEye của đơn vị (bản dùng thử: `https://vncybereye.localhost`) và đăng nhập bằng tài khoản được cấp. Sau khi đăng nhập, trang đầu tiên là **VNCyberEye › Tổng quan**.

| Vai trò | Tài khoản mặc định | Làm được gì |
|---|---|---|
| **Quản trị viên** | `admin` (vai trò `all_access`/`admin`) | Mọi việc: xử lý cảnh báo, thêm máy, bật gói bảo vệ, sửa quy tắc, cấu hình nhóm, chính sách AI, cài đặt chung, xem nhật ký hoạt động |
| **Người xem** | `viewer`, hoặc tài khoản đăng nhập qua SSO | Xem mọi trang, trạng thái và lịch sử xử lý; không thay đổi được gì |

Mật khẩu ban đầu nằm trong tệp `.env` trên máy chủ. Hãy đổi mật khẩu sau lần đăng nhập đầu tiên (*Wazuh nâng cao › Bảo mật › Người dùng nội bộ*).

Menu bên trái chia thành các nhóm:
- **Giám sát**: Tổng quan, Cảnh báo
- **Tài sản**: Máy giám sát (có nút Thêm máy), Bảo vệ hệ thống, Lỗ hổng, Cấu hình an toàn, Toàn vẹn tệp
- **Kiểm soát**: Kiểm soát AI
- **Thiết lập** (quản trị viên): Quy tắc phát hiện, Cấu hình giám sát, Chính sách AI, Cài đặt chung
- **Hệ thống**: Nhật ký hoạt động, Tình trạng hệ thống, Hướng dẫn

Nút **Wazuh nâng cao** mở các công cụ gốc của Wazuh (Khám phá, Threat Hunting, Quản lý agent…) trong cùng phiên đăng nhập. Từ đó, nút **← Về VNCyberEye** đưa bạn quay lại.

## 2. Bắt đầu trong 5 phút

1. **Xem Tổng quan.** Dải màu trên cùng cho biết có việc cần làm hay không. Bốn ô màu là số cảnh báo theo mức độ; bấm vào một ô để xem danh sách.
2. **Mở một cảnh báo.** Trong mục Cảnh báo, bấm vào một dòng. Hệ thống giải thích sự việc bằng lời dễ hiểu và liệt kê các bước nên làm.
3. **Lần theo nguồn.** Bấm *"Mọi cảnh báo từ nguồn này"* để xem toàn bộ hành vi của một địa chỉ IP hay một người dùng.
4. **Kiểm tra máy.** Mục Máy giám sát cho biết máy nào còn gửi dữ liệu. Máy mất kết nối là máy không được bảo vệ.

## 3. Mức độ cảnh báo

VNCyberEye dùng đúng thang mức của Wazuh, nên số liệu khớp với trang gốc của Wazuh.

| Mức | Thang Wazuh | Ý nghĩa | Nên làm |
|---|---|---|---|
| **Nghiêm trọng** | 15 | Sự cố nghiêm trọng nhất | Xử lý ngay |
| **Cao** | 12–14 | Sự cố có thể đã xảy ra: đăng nhập trái phép thành công, cố đưa tài liệu tối mật ra ngoài… | Xử lý trong ngày |
| **Trung bình** | 7–11 | Tấn công đang diễn ra hoặc hành vi đáng ngờ (ví dụ dò mật khẩu ở mức 10) | Theo dõi, lần theo nguồn |
| **Thấp** | 0–6 | Thông tin ghi nhận | Dùng làm ngữ cảnh khi điều tra |

## 4. Tổng quan

Trang Tổng quan trả lời câu hỏi *"Hôm nay hệ thống có ổn không?"*:

- **Dải tình trạng**: số máy đang hoạt động, dữ liệu mới nhất cách đây bao lâu, số lỗ hổng nghiêm trọng, hệ thống có vấn đề hay không.
- **Cần xử lý trước**: các cảnh báo vượt ngưỡng do quản trị viên đặt (xem *Cài đặt chung*).
- **Biểu đồ** theo mức độ, nguồn, máy và giai đoạn tấn công MITRE ATT&CK. Biểu đồ nào cũng có chú giải, chú thích khi rê chuột và nút **Bảng số liệu** để xem dạng bảng.

Bấm vào bất kỳ con số hay cột biểu đồ nào để mở danh sách cảnh báo tương ứng.

## 5. Cảnh báo: hàng đợi xử lý

Trang Cảnh báo là nơi đội vận hành làm việc chính.

**Các tab:** *Chưa xử lý*, *Đang xử lý*, *Đã đóng*, *Tất cả*, mỗi tab kèm số đếm. Mặc định chỉ hiện cảnh báo từ mức Trung bình trở lên.

**Chi tiết cảnh báo** gồm:
- **Điều này nghĩa là gì?** Giải thích bằng lời thường.
- **Nên làm gì?** Các bước xử lý gợi ý.
- Kỹ thuật **MITRE ATT&CK** (tiếng Việt), máy bị ảnh hưởng, IP nguồn.
- Nút lần theo: *mọi cảnh báo từ nguồn này*, *cùng loại*, *trên máy này*.
- **Bản ghi gốc** (dành cho kỹ thuật viên), giữ nguyên làm bằng chứng.

**Xử lý (quản trị viên):**
1. **Nhận xử lý**: cảnh báo chuyển sang *Đang xử lý* và ghi tên người phụ trách.
2. Ghi **ghi chú điều tra** trong quá trình xác minh.
3. **Đóng** cảnh báo. Khi đóng phải chọn kết luận: *Sự cố thật*, *Báo nhầm* hoặc *Vô hại*.
4. Có thể chọn nhiều dòng để nhận, đóng hoặc mở lại hàng loạt.

Mọi thao tác đều có nhật ký: ai làm gì, lúc nào. Hai người sửa cùng lúc cũng không ghi đè mất thay đổi của nhau.

**Phím tắt:** `/` tìm kiếm · `j` / `k` lên, xuống · `x` chọn dòng · `Enter` mở chi tiết.

## 6. Máy giám sát

- Danh sách máy có cài Wazuh agent, kèm trạng thái trực tiếp: *đang hoạt động*, *mất kết nối*, *chưa từng kết nối*. Lọc được theo nhóm.
- Bấm vào một máy để mở **Chi tiết máy**: cảnh báo 7 ngày, lỗ hổng theo mức độ, điểm CIS và các mục chưa đạt kèm cách sửa, thông tin phần cứng và hệ điều hành.
- Quản trị viên có thể:
  - **Khởi động lại agent**;
  - **Đổi nhóm** cho một máy;
  - chọn nhiều máy rồi **Đưa vào nhóm** / **Gỡ khỏi nhóm**.

## 7. Thêm máy vào giám sát

Trang **Thêm máy** đưa sẵn cách cài cho từng loại máy. Máy cài **không cần Internet**, chỉ cần tới được máy chủ VNCyberEye qua TCP 443, 1514 và 1515.

| Loại máy | Cách làm |
|---|---|
| Một máy Linux | Sao chép một lệnh và chạy bằng `sudo`; lệnh tự nhận deb/rpm và x86_64/aarch64 |
| Nhiều máy Linux | Nhập danh sách `tai-khoan@dia-chi`, tải tệp cài nhiều máy, chạy trên máy quản trị SSH được tới các máy; cuối cùng có báo cáo máy cài xong và máy lỗi |
| Windows | Tải tệp `.cmd`, chép sang máy (USB hoặc thư mục chia sẻ), bấm đúp và chọn *Yes*; một tệp dùng được cho nhiều máy |
| macOS | Sao chép một lệnh vào Terminal |

Các bước:
1. Chọn hệ điều hành, **nhóm** máy và (tuỳ chọn) **gói bảo vệ**.
2. Đặt tên máy (chỉ nhận chữ, số và `. _ -`).
3. Sao chép lệnh hoặc tải tệp, rồi chạy trên máy cần giám sát.
4. Sau khoảng 1 phút, máy xuất hiện trong **Máy giám sát**.

An toàn:
- Lệnh cài kèm mã kiểm tra (SHA-256/SHA-512) của mọi tệp, nên tệp bị tráo sẽ bị từ chối.
- Máy lạ không tự đăng ký được vì cần **mật khẩu đăng ký**, và chỉ quản trị viên mới thấy lệnh chứa mật khẩu này.

## 8. Bảo vệ hệ thống (gói bảo vệ)

Gói bảo vệ là bộ cấu hình và luật phát hiện đóng sẵn theo loại máy. Bật gói qua 3 bước: **chọn gói → thêm máy vào gói → chạy lệnh trên máy** (nếu gói cần).

| Gói | Phát hiện tiêu biểu |
|---|---|
| **Máy chủ Linux** | Lệnh quyền root kèm người đăng nhập thật; tắt auditd, agent hoặc tường lửa; sửa tài khoản, sudoers, SSH; thêm khoá SSH, cron, dịch vụ; nạp mô-đun nhân; công cụ dò quét |
| **Máy chủ web** | Tấn công trong nhật ký truy cập; dò mật khẩu trang đăng nhập; webshell mới trong thư mục web; máy chủ web chạy lệnh hệ thống |
| **Máy tính Windows** | Defender phát hiện mã độc, bị tắt hoặc bị thêm mục bỏ qua; mã độc tống tiền; PowerShell đáng ngờ, Mimikatz; chương trình tự khởi động; xoá nhật ký bảo mật; cắm USB |
| **Thiết bị mạng / tường lửa** | Đăng nhập quản trị (thành công, thất bại, dò mật khẩu); đổi cấu hình; thêm tài khoản; xoá nhật ký; khởi động lại. Dùng được với Cisco, MikroTik, FortiGate, Huawei, pfSense… |
| **AI trên máy tính** | Cài CyberEye-aiguard (xem mục 10) |

Trạng thái **"Đã cài"** chỉ hiện khi máy thật sự gửi xác nhận về. Trước đó trang hiện *"Chờ chạy lệnh trên máy"*.

**Thiết bị mạng:** nút **Cách bật** có sẵn lệnh cấu hình syslog cho từng hãng. Quản trị viên cần khai báo dải IP thiết bị trong `SYSLOG_ALLOWED_IPS` (tệp `.env`) và mở cổng `514/udp` cho mạng nội bộ; xem [Tài liệu kỹ thuật](TAI-LIEU-KY-THUAT.md#bảo-vệ-hệ-thống-gói-bảo-vệ).

## 9. Lỗ hổng, Cấu hình an toàn, Toàn vẹn tệp

- **Lỗ hổng**: phần mềm có CVE đã biết trên từng máy, xếp theo mức độ, kèm mô tả tiếng Việt. Ưu tiên vá lỗ hổng *Nghiêm trọng* và *Cao* trên máy chủ quan trọng.
- **Cấu hình an toàn (CIS/SCA)**: điểm tuân thủ chuẩn CIS của từng máy, các mục chưa đạt và cách sửa.
- **Toàn vẹn tệp**: tệp quan trọng bị thêm, sửa hoặc xoá; ghi rõ ai sửa (nếu bật) và lúc nào. Thư mục theo dõi được cấu hình trong *Thiết lập › Cấu hình giám sát*.

## 10. Kiểm soát AI

**CyberEye-aiguard** giúp đơn vị biết và kiểm soát việc nhân viên dùng AI:

| Lớp | Kiểm soát |
|---|---|
| **Máy trạm** (agent) | Nhận diện công cụ AI đang chạy (Claude Code, Codex, Gemini CLI, OpenCode…), áp chính sách cho phép/cấm, phát hiện AI truy cập thư mục mật (Data Guard) |
| **API** (Gateway) | SDK và công cụ AI gọi qua Gateway; dữ liệu nhạy cảm (mật khẩu, khoá API, CCCD, số điện thoại, tài liệu MẬT) được **che** hoặc **chặn** trước khi gửi ra ngoài |
| **Chat web** ([tiện ích Chrome/Edge](../ai-guard/browser/README.md)) | Kiểm tra câu hỏi, văn bản dán và tệp tải lên ChatGPT, Gemini, Claude…; chặn trang AI không được phép |

Trang **Kiểm soát AI** hiện: máy đang dùng AI, vi phạm chính sách, câu hỏi bị chặn hoặc bị che, người dùng và phòng ban, xu hướng theo thời gian.

**Chính sách AI** (*Thiết lập › Chính sách AI*, chỉ quản trị viên):
1. Chọn chế độ chung, quy định từng công cụ (*Cho phép* / *Theo chế độ* / *Cấm*), hồ sơ riêng theo tên máy, thư mục mật.
2. Hệ thống hiển thị danh sách thay đổi bằng lời để kiểm tra lại.
3. Ký chính sách bằng **khoá ký của đơn vị** ngay trong trình duyệt. Khoá này không bao giờ gửi lên máy chủ.
4. Chính sách tự đồng bộ tới mọi máy trong nhóm `ai-guard`. Cột *"máy đã nhận bản nào"* cho biết tiến độ.

Chi tiết triển khai: [CyberEye-aiguard](CyberEye-aiguard.md).

## 11. Thiết lập (quản trị viên)

| Mục | Dùng để |
|---|---|
| **Quy tắc phát hiện** | Xem và lọc toàn bộ quy tắc, xem điều kiện khớp, mở cảnh báo của từng quy tắc. Sửa `local_rules.xml` ngay trên giao diện: hệ thống kiểm tra cú pháp và chạy thử trước khi áp dụng, nếu lỗi thì giữ nguyên bản đang chạy |
| **Cấu hình giám sát** | Theo từng nhóm máy: nhật ký thu thập, thư mục theo dõi toàn vẹn tệp, kênh sự kiện Windows. Sửa bằng biểu mẫu hoặc XML (nâng cao) |
| **Chính sách AI** | Xem mục 10 |
| **Cài đặt chung** | Địa chỉ máy chủ cho agent mới, khoảng thời gian mặc định, mức tối thiểu của hàng đợi cảnh báo, ngưỡng "Cần xử lý trước", chu kỳ tự làm mới, thông báo chung ở đầu mọi trang |
| **Nhật ký hoạt động** | Ai làm gì, lúc nào, từ IP nào, kết quả ra sao, cho mọi thao tác trên dashboard. Lọc được và tải CSV. Đăng nhập sai nhiều lần hoặc bị từ chối quyền nhiều lần sẽ sinh cảnh báo |

Mọi thay đổi cấu hình đều có **lịch sử phiên bản** và có thể **khôi phục** bản cũ.

## 12. Tình trạng hệ thống

Trang này cho biết bản thân VNCyberEye có khoẻ không:
- các tiến trình Wazuh, mô tả bằng tiếng Việt (phân biệt tiến trình bắt buộc và tiến trình không dùng);
- kho dữ liệu và dung lượng ổ đĩa (cảnh báo từ 85%);
- lượng cảnh báo mỗi phút trong 1 giờ qua.

Nếu *"dữ liệu mới nhất"* ở Tổng quan cách đây quá lâu, hãy kiểm tra trang này trước.

## 13. Quy trình xử lý sự cố gợi ý

1. **Phân loại**: mở cảnh báo mức cao nhất trong tab *Chưa xử lý* và bấm *Nhận xử lý*.
2. **Hiểu chuyện gì xảy ra**: đọc *"Điều này nghĩa là gì?"* và kỹ thuật MITRE ATT&CK.
3. **Xác định phạm vi**: dùng *mọi cảnh báo từ nguồn này* và *trên máy này* để biết kẻ tấn công đã làm gì, ở đâu, từ khi nào.
4. **Ngăn chặn**: làm theo *"Nên làm gì?"*, ví dụ chặn IP ở tường lửa, khoá tài khoản, cô lập máy.
5. **Ghi chép**: ghi chú điều tra (thời điểm, bằng chứng, hành động đã làm).
6. **Đóng** với kết luận đúng (*Sự cố thật* / *Báo nhầm* / *Vô hại*). Báo nhầm lặp lại nhiều lần thì cân nhắc điều chỉnh quy tắc.

Khung báo cáo sự cố: tóm tắt → dòng thời gian → dấu hiệu nhận biết (IP, tên miền, tệp, tài khoản) → kỹ thuật MITRE → ảnh hưởng → khuyến nghị → truy vấn đã dùng.

## 14. Câu hỏi thường gặp

**Tài khoản `viewer` báo lỗi 403 khi bấm một nút?**
Đây là hành vi đúng: tài khoản chỉ xem không được thay đổi gì. Hãy dùng tài khoản quản trị.

**Máy mới cài không hiện trong Máy giám sát?**
Kiểm tra máy tới được máy chủ qua cổng 1514/1515, mật khẩu đăng ký đúng và tên máy không trùng. Xem nhật ký agent: `/var/ossec/logs/ossec.log` (Linux) hoặc `C:\Program Files (x86)\ossec-agent\ossec.log` (Windows).

**Quá nhiều cảnh báo mức thấp?**
Tăng *mức tối thiểu của hàng đợi* trong *Cài đặt chung*. Cảnh báo mức thấp vẫn được lưu và tra cứu được khi điều tra.

**Có thể thử tính năng phát hiện mà không cần tấn công thật không?**
Có. Cài kèm môi trường tấn công mô phỏng (`./setup.sh --mo-phong`, chạy trong mạng Docker cô lập, không ảnh hưởng mạng thật), rồi chạy `./mo-phong.sh list` và `./mo-phong.sh run <số>`. Trang *Hướng dẫn* có nút *Tìm dấu vết* cho từng kịch bản.

**Trang Cảnh báo không có cảnh báo mạng (Suricata/Zeek)?**
Kiểm tra `SENSOR_IFACE` trong `.env` là giao diện thật sự nhận lưu lượng (tốt nhất là cổng SPAN/mirror của switch) và `HOME_NET` đúng dải mạng nội bộ, rồi chạy `docker compose up -d --force-recreate suricata zeek`.

**Trang Lỗ hổng trống?**
Lần đầu Wazuh cần tải feed CVE (khoảng 13 GB) và quét các máy, có thể mất vài giờ. Kiểm tra `VULN_DETECTION` trong `.env` không đặt `no`.

**Dữ liệu được giữ bao lâu?**
Mặc định giữ mãi. Đặt `ALERT_RETENTION_DAYS=<số ngày>` trong `.env` rồi chạy `./security-init.sh` để giới hạn.

---
VNCyberEye: mã nguồn mở, phát triển bởi [Hill Nguyen](https://hillnguyen.work).
