# Bẫy của Wazuh 4.14.11 (đã đo, không phải đoán)

Mỗi mục dưới đây từng làm luật của dự án sai mà không ai biết, cho tới khi có ca kiểm thử.

## Luật tương quan (frequency)
- **`if_matched_sid X` chỉ đếm sự kiện có luật cuối là X.** Sự kiện đi tiếp xuống luật con của X không được đếm. Ví dụ đã gặp: 100408 đếm 100403 (chặn tài liệu MẬT) nên bỏ sót mọi lần chặn TỐI MẬT (100404, con của 100403), tức là bỏ sót đúng trường hợp nặng nhất.
- **`if_matched_group G`** đếm sự kiện theo nhóm của luật đã khớp, nhưng kết quả **không nhất quán** khi cả luật cha lẫn luật con cùng mang G: với 100303 → 100304 mỗi sự kiện bị đếm hai lần (cảnh báo ra sau 2 lần thay vì 3), còn với 100403 → 100404 thì đếm đúng. Đừng suy luận: viết ca kiểm thử trộn các nhánh (ví dụ 2 lần MẬT + 2 lần TỐI MẬT + 1 lần → phải báo ở lần thứ 5, không sớm hơn) và đọc kết quả từng lần. Nếu đếm sai, tách bộ đếm riêng cho từng luật cuối (cách 100360 + 100362 đang làm).
- Luật tương quan đặt `if_sid` = các luật cuối, kèm `if_matched_group`, để nó được xét cho mọi nhánh.
- `if_matched_sid` không theo dõi được luật cha mức 0; luật cha phải có mức ≥1.
- Luôn có ca "N−1 lần chưa báo" (`expect_all`) và ca "lần thứ N báo", và ca trộn các biến thể.

## `ignore`
- `ignore="N"` tính cho **cả luật**, không theo từng nguồn: thiết bị thứ hai bị nuốt cảnh báo vì thiết bị thứ nhất vừa kích hoạt. Không dùng để chống lặp theo nguồn.
- `wazuh-logtest` không áp `ignore`, nên kiểm thử không thấy được lỗi này.

## Thứ tự luật
- Luật anh em được xét theo thứ tự xuất hiện; luật đầu tiên khớp thắng. Luật cụ thể phải đứng **trước** luật chung.
- Luật gốc tuỳ biến (không có `if_sid`) nạp **sau** ruleset của Wazuh. Luật xác nhận phải định nghĩa **sau** luật cha của nó.

## Syslog từ thiết bị mạng
- `location` là IP nguồn; phần PRI `<NN>` bị bỏ. `<location type="pcre2">` dùng được trong luật.

## Windows
- Tên trường: `win.system.*`, `win.eventdata.*`, chữ đầu viết thường (`targetUserName`).
- Nhiều thứ đã có luật gốc tốt: 60154 (nhóm Administrators, mức 12), 62123 (Defender phát hiện mã độc), 60122/60115 (đăng nhập thất bại / khoá tài khoản). Kiểm trước khi viết luật trùng.

## Toàn vẹn tệp (syscheck)
- Luật con của 550/553/554 phải tự khai lại nhóm `ossec,syscheck,syscheck_*`, nếu không sẽ mất nhóm.
- Đường dẫn Windows được viết thường.
- `OS_Regex` (khi không ghi `type="pcre2"`): `\.` là **mọi ký tự**, dấu chấm thường là dấu chấm thật, `\\` là gạch ngược, `\$` là ký tự `$`; không có nhóm `(a|b)` và `(?i)`. Muốn regex quen thuộc thì ghi `type="pcre2"`.

## Nạp cấu hình
- `docker compose restart wazuh.manager` **không** nạp lại tệp luật/`ossec.conf` được mount; dùng `up -d --force-recreate`.
- Tệp log chưa tồn tại lúc manager khởi động sẽ được đọc **từ cuối** khi xuất hiện, nên mất loạt sự kiện đầu. Tạo sẵn tệp trước (xem `zeek/run.sh`).
- `analysisd.rule_matching_threads` mặc định 0 (tự chọn nhiều luồng) làm luật tương quan trượt khi log dồn (đo: 4/10 lần đạt); dự án đặt bằng 1 trong `wazuh/local_internal_options.conf` (10/10).
