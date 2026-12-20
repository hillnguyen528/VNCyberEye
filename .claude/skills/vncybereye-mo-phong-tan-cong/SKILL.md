---
name: vncybereye-mo-phong-tan-cong
description: Hướng dẫn dùng môi trường tấn công mô phỏng đi kèm VNCyberEye (sản phẩm SIEM tiếng Việt mã nguồn mở của hillnguyen.work, dựa trên Wazuh, Suricata, Zeek). Môi trường gồm mạng Docker cô lập 10.66.0.0/24 và 9 kịch bản (quét cổng, dò mật khẩu SSH, SQL injection, path traversal, DNS tunneling, beacon C2, mật khẩu dạng rõ, webshell, rò rỉ dữ liệu qua AI). Dùng khi người dùng muốn trình diễn sản phẩm cho khách hàng, kiểm tra luật phát hiện có thật sự bắt được tấn công, diễn tập cho đội vận hành, chạy mo-phong.sh, hoặc hỏi "tạo dữ liệu tấn công để demo", "kịch bản 3 sinh cảnh báo gì".
---

# Môi trường tấn công mô phỏng của VNCyberEye

VNCyberEye là sản phẩm giám sát an ninh dùng thật; môi trường này là **phần phụ đi kèm**, không phải bản thân sản phẩm. Nó tạo ra tấn công có kiểm soát trong một mạng cô lập để:

- **Trình diễn** sản phẩm: khách hàng thấy cảnh báo tiếng Việt xuất hiện ngay khi có tấn công.
- **Kiểm tra phát hiện** sau khi sửa luật hoặc cập nhật: kịch bản nào chạy mà không có cảnh báo là có vấn đề.
- **Diễn tập** cho đội vận hành của đơn vị: luyện điều tra trên dữ liệu tấn công thật.

Môi trường này **mặc định không chạy**. Bật bằng `./setup.sh --mo-phong` (hoặc `COMPOSE_PROFILES=mo-phong` trong `.env`, kèm `SENSOR_IFACE=br-mophong` và `HOME_NET=[10.66.0.0/25]` để Suricata/Zeek nghe mạng mô phỏng). Bản dùng thử `./setup.sh --local` đã bật sẵn. Trên máy chủ đang giám sát mạng thật, Suricata/Zeek chỉ nghe một giao diện: bật mô phỏng sẽ làm cảm biến chuyển sang mạng mô phỏng, nên nên dựng một máy riêng để trình diễn.

## Môi trường gồm gì

| IP | Máy | Vai trò |
|---|---|---|
| 10.66.0.10 | WEB01 (nginx) | Web nội bộ: bị SQLi, path traversal, webshell |
| 10.66.0.20 | DNS01 (dnsmasq) | DNS nội bộ |
| 10.66.0.30 | SRV-SSH01 (SSH cổng 22) | Bị dò mật khẩu |
| 10.66.0.40 | AIGW01 | CyberEye-aiguard Gateway |
| 10.66.0.50 | KT-PC07 | Máy nhân viên kế toán: nguồn DNS tunneling, beacon, rò rỉ qua AI |
| 10.66.0.128/25 | "Internet" | Kẻ tấn công (mặc định .200), máy chủ C2 (.201), "dịch vụ AI bên ngoài" (.210) |

Mạng `internal: true`: không có đường ra Internet, nên chạy kịch bản không gây hại ra ngoài. Suricata và Zeek nghe toàn bộ lưu lượng; Wazuh thu log của cả hai và của các agent.

## Điều khiển kịch bản

```bash
./mo-phong.sh list              # danh sách kịch bản
./mo-phong.sh run 3             # chạy kịch bản 3 từ IP mặc định 10.66.0.200
./mo-phong.sh run 3 10.66.0.177 # đổi IP kẻ tấn công (trong 10.66.0.128/25), để mỗi lần trình diễn có dữ liệu khác nhau
./mo-phong.sh all               # chạy cả 9, cách nhau 20 giây
./mo-phong.sh auto              # cho cron: mỗi lần 40% khả năng có một cuộc tấn công ngẫu nhiên (diễn tập "săn mù")
```
Bản local: `source local/env.sh` trước. Cảnh báo hiện sau khoảng 1 phút. Muốn có dữ liệu 14 ngày để phân tích xu hướng: `backfill.py` (cách chạy ghi ở đầu tệp).

## Tìm bằng chứng ở đâu

- Đăng nhập tài khoản chỉ đọc (mặc định tên `viewer`). Trang *Cảnh báo* để bắt đầu; *Wazuh nâng cao › Khám phá* (hoặc Threat Hunting › Events) để truy vấn chi tiết.
- Truy vấn mẫu (DQL) và các trường hay dùng: `references/truy-van.md`.
- Ba nguồn bổ sung cho nhau: **Suricata** (khớp chữ ký trong gói tin: *có phải tấn công đã biết không*), **Zeek** (ghi lại mọi kết nối, DNS, HTTP, SSH: *chuyện gì thực sự đã diễn ra*), **agent trên máy** (máy bị tác động ra sao: tệp mới, đăng nhập).

## Báo cáo sự cố

Khung báo cáo cho sự cố thật hoặc diễn tập. Mỗi mục cần **bằng chứng** (truy vấn, thời điểm, giá trị trường) chứ không chỉ kết luận:

1. **Tóm tắt**: chuyện gì, máy nào, mức độ.
2. **Dòng thời gian**: từng bước theo giờ phút giây, mỗi bước kèm nguồn (luật / log).
3. **IOC**: IP, tên miền, User-Agent, đường dẫn tệp, tài khoản.
4. **Kỹ thuật MITRE ATT&CK**: mã + tên (có sẵn trong cảnh báo).
5. **Ảnh hưởng**: dữ liệu nào lộ, tài khoản nào bị chiếm.
6. **Khuyến nghị**: ngăn chặn ngay, khắc phục, phòng ngừa.
7. **Truy vấn đã dùng**: để người khác kiểm lại được.

---
VNCyberEye — dự án mã nguồn mở, phát triển bởi [Hill Nguyen](https://hillnguyen.work).
