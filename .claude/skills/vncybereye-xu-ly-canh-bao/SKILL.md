---
name: vncybereye-xu-ly-canh-bao
description: Giúp đọc hiểu, điều tra và xử lý cảnh báo an ninh trong VNCyberEye (SIEM tiếng Việt trên Wazuh, mã nguồn mở của hillnguyen.work). Dùng khi người dùng hỏi một cảnh báo hay một mã luật (ví dụ 100404, 100218, 60154) nghĩa là gì, có nguy hiểm không, nên làm gì; muốn điều tra một IP, một máy, một tài khoản; cần câu truy vấn tìm kiếm (DQL) trên dashboard; muốn biết cách nhận, đóng cảnh báo, chọn kết luận "Sự cố thật / Báo nhầm / Vô hại"; hỏi mức độ Thấp/Trung bình/Cao/Nghiêm trọng; hoặc thấy quá nhiều cảnh báo và muốn giảm nhiễu. Có công cụ tra mã luật đọc thẳng từ mã nguồn.
---

# Đọc và xử lý cảnh báo

Người hỏi đang trực cảnh báo: có thể là quản trị viên kiêm nhiệm, có thể là nhân viên vận hành. Họ cần ba câu trả lời theo đúng thứ tự: **chuyện gì đã xảy ra**, **nguy hiểm đến đâu**, **làm gì ngay bây giờ**. Viết ngắn, theo thứ tự đó, rồi mới giải thích kỹ thuật nếu họ muốn.

Đừng kết luận "đây là tấn công" hay "đây là báo nhầm" chỉ từ mô tả luật. Hãy chỉ cho người dùng **bằng chứng cần xem** để tự kết luận, vì họ có dữ liệu còn bạn thì không.

## Tra mã luật

Trong repo, dùng công cụ đi kèm. Nó đọc thẳng các tệp luật nên luôn đúng với phiên bản đang dùng:

```bash
python3 .claude/skills/vncybereye-xu-ly-canh-bao/scripts/tra_luat.py 100404          # một luật: mức, mô tả, luật cha, tương quan, MITRE
python3 .claude/skills/vncybereye-xu-ly-canh-bao/scripts/tra_luat.py 100300-100419   # một khoảng
python3 .claude/skills/vncybereye-xu-ly-canh-bao/scripts/tra_luat.py "dò mật khẩu"    # tìm theo từ
```

Ngoài repo (ví dụ trên Claude.ai), dùng danh mục đã sinh sẵn: `references/danh-muc-luat.md`. Mã không thuộc VNCyberEye (ví dụ 5710, 60122, 31151) là **luật gốc của Wazuh**. Một số mã hay gặp có trong `references/huong-dieu-tra.md`; ngoài ra xem trên dashboard ở *Thiết lập › Quy tắc phát hiện*.

| Khoảng mã | Nguồn |
|---|---|
| 100100–100220 | Mạng: Suricata (100100–100199), Zeek và luật tương quan (100200–100220) |
| 100300–100419 | CyberEye-aiguard: kiểm soát AI (chi tiết: skill `vncybereye-kiem-soat-ai`) |
| 100600–100649 | Nhật ký hoạt động: hành động của người dùng trên chính dashboard |
| 100700–100799 | Gói bảo vệ: Linux 1007[01]x, web 1007[234]x, thiết bị mạng 10075x–100761, Windows 100770–100784, xác nhận cài 10079x |

Mô tả luật có các chỗ `$(trường)`. Trên giao diện chúng được thay bằng giá trị thật (IP, tên người dùng…).

## Mức độ

Thang của Wazuh, giao diện dùng đúng thang này:

| Mức | Nhãn | Nên làm |
|---|---|---|
| 0–6 | Thấp | Thông tin. Không vào hàng đợi mặc định; dùng khi điều tra |
| 7–11 | Trung bình | Xem trong ngày |
| 12–14 | Cao | Xem ngay; thường là hành vi đã xảy ra (đăng nhập thành công sau dò mật khẩu, webshell, tài liệu TỐI MẬT gửi đi bị chặn…) |
| 15+ | Nghiêm trọng | Xử lý ngay, báo người phụ trách |

Luật **tương quan** (có "≥N lần trong T giây") thường quan trọng hơn từng sự kiện lẻ: nó cho thấy một chiến dịch chứ không phải một lần lỡ tay.

## Quy trình trên trang Cảnh báo

Trang *Cảnh báo* là **hàng đợi xử lý**, với các tab Chưa xử lý / Đang xử lý / Đã đóng / Tất cả. Mặc định trang chỉ hiện mức Trung bình trở lên.

1. **Nhận** cảnh báo (chọn một hoặc nhiều dòng), để người khác biết đã có người lo.
2. Mở cảnh báo. Đọc mục **"Điều này nghĩa là gì? / Nên làm gì?"**. Dùng nút **"mọi cảnh báo từ nguồn này / cùng loại / trên máy này"** để xem bối cảnh: một lần hay nhiều lần, chỉ một máy hay nhiều máy.
3. Ghi chú điều tra ngay trong cảnh báo: đã xem gì, thấy gì.
4. **Đóng** với kết luận: *Sự cố thật*, *Báo nhầm* hoặc *Vô hại* (đúng là hành vi đó nhưng được phép, ví dụ quản trị viên chạy công cụ quét). Kết luận giúp sau này biết luật nào cần chỉnh.

Phím tắt: `/` tìm, `j`/`k` lên xuống, `x` chọn, `Enter` mở. Người xem (tài khoản chỉ đọc) xem được trạng thái và lịch sử nhưng không đổi được.

## Điều tra theo loại cảnh báo

Cách điều tra từng nhóm cảnh báo hay gặp, kèm truy vấn tìm kiếm mẫu: `references/huong-dieu-tra.md`. Đọc mục tương ứng khi người dùng hỏi về một cảnh báo cụ thể. Các nhóm: dò mật khẩu và đăng nhập, tấn công web và webshell, máy Windows (Defender, mã độc tống tiền, PowerShell), máy chủ Linux (lệnh root, tắt bảo vệ), thiết bị mạng, kiểm soát AI, nhật ký hoạt động dashboard, cảm biến mạng (quét cổng, DNS tunneling, C2).

## Quá nhiều cảnh báo (giảm nhiễu)

Trước khi đề xuất tắt một luật, hãy xác định nguồn nhiễu: luật nào, máy nào, giờ nào (*Tổng quan* và bộ lọc trên *Cảnh báo*). Rồi chọn cách nhẹ nhất:
1. Nếu đó là hoạt động được phép, đóng với kết luận *Vô hại* và ghi lý do.
2. Hạ mức hoặc loại trừ có điều kiện bằng luật con trong `local_rules.xml` (*Thiết lập › Quy tắc phát hiện*; Wazuh kiểm cú pháp và chạy thử trước khi nhận). Ví dụ: hạ mức cho một tài khoản dịch vụ cụ thể, không hạ cho mọi người.
3. Nếu luật của VNCyberEye báo sai trên diện rộng, đó là lỗi của dự án: báo lại cho nhóm phát triển, hoặc sửa theo skill `vncybereye-dong-gop`.

Đừng khuyên tắt luật mức Cao chỉ vì nó báo nhiều. Hãy tìm hiểu vì sao trước.

---
VNCyberEye — dự án mã nguồn mở, phát triển bởi [Hill Nguyen](https://hillnguyen.work).
