---
name: vncybereye-cai-dat
description: Hướng dẫn cài đặt, cấu hình, nâng cấp và sửa lỗi máy chủ VNCyberEye (SIEM tiếng Việt trên Wazuh, mã nguồn mở của hillnguyen.work). Dùng khi người dùng muốn cài thử trên laptop (Docker Desktop) hoặc cài lên máy chủ Linux; hỏi về setup.sh, deploy-update.sh, tệp .env, mật khẩu, tên miền, HTTPS/Traefik, mở cổng; đưa bản sửa lên máy chủ đang chạy hoặc khôi phục bản cũ; hay gặp sự cố như dashboard không vào được, trắng trang, agent không kết nối, đầy ổ đĩa, luật sửa rồi mà không có tác dụng, quên mật khẩu admin.
---

# Cài đặt và vận hành máy chủ VNCyberEye

Người hỏi thường là quản trị viên hệ thống, biết dùng dòng lệnh cơ bản nhưng không rành Wazuh/OpenSearch. Hãy đưa **lệnh cụ thể, chạy được ngay**, nói trước lệnh đó làm gì, và cảnh báo trước những bước khó quay lại (xoá dữ liệu, tạo lại container).

Khi đang ở trong repo, đọc `setup.sh`, `compose.yml`, README.md và docs/TAI-LIEU-KY-THUAT.md để kiểm lại trước khi trả lời: dự án thay đổi nhanh, chi tiết dưới đây có thể đã cũ.

## Chọn cách cài

| Mục đích | Lệnh | Địa chỉ |
|---|---|---|
| Chạy thật trên máy chủ Linux | `./setup.sh` | tên miền riêng, qua reverse proxy |
| Máy chủ + môi trường tấn công mô phỏng (trình diễn, kiểm tra phát hiện) | `./setup.sh --mo-phong` | như trên |
| Dùng thử trên laptop (Mac/Windows có Docker Desktop), kèm mô phỏng | `./setup.sh --local` | `https://vncybereye.localhost` |

Cả hai đều **chạy lại được nhiều lần**: không ghi đè mật khẩu, chứng chỉ hay người dùng đã có. Vì vậy khi hỏng giữa chừng, cách sửa thường là sửa nguyên nhân rồi chạy lại đúng lệnh đó.

### Yêu cầu

- Docker + Docker Compose v2, git, python3.
- RAM: bản local đặt heap OpenSearch 512 MB; cả hệ thống cần khoảng 4 GB trống. Máy chủ thật nên có từ 8 GB.
- Đĩa: từ 50 GB; dữ liệu cảnh báo tăng theo số máy. Quét lỗ hổng (mặc định bật) cần thêm khoảng 13 GB feed CVE; máy ít đĩa đặt `VULN_DETECTION=no`.
- Máy chủ Linux: `setup.sh` tự đặt `vm.max_map_count=262144` (OpenSearch cần), nên phải chạy bằng root.

### Bản local (thử nghiệm)

```bash
git clone <repo VNCyberEye> && cd <thư mục repo>
./setup.sh --local                 # lần đầu 5–10 phút: tải image, tạo mật khẩu, chứng chỉ, người dùng
# tin CA local một lần (macOS):
security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db local/tls/ca.pem
```
Mở `https://vncybereye.localhost`. Tài khoản `admin` (quản trị) và `viewer` (chỉ đọc), mật khẩu nằm trong `.env`. Trước mọi lệnh `docker compose` của bản local, chạy `source local/env.sh` (đặt tên dự án `vncybereye-local` và tệp compose phụ). Gỡ: `local/down.sh` (thêm `-v` để xoá cả dữ liệu; hỏi người dùng trước).

### Máy chủ Linux

`./setup.sh` (không có `--local`) giả định:
1. **Có sẵn reverse proxy Traefik** trên mạng Docker `traefik_proxy`. Dashboard không mở cổng trực tiếp. Hãy tạo route HTTPS từ tên miền của đơn vị tới `http://vncybereye-dashboard:5601`. Mẫu cấu hình nằm ở `local/traefik/dynamic.yml`: thay `vncybereye.localhost` bằng tên miền thật và dùng chứng chỉ thật. Route `/sso` chỉ cần khi dùng đăng nhập một lần từ hệ thống khác.
2. **Cổng cho agent**: `wazuh.manager` mở `1514/tcp` và `1515/tcp` (giới hạn địa chỉ bằng `AGENT_BIND`). Lưu ý cổng Docker đi vòng qua ufw; hãy chặn ở tường lửa biên để chỉ mạng nội bộ tới được.
3. **Cảm biến mạng**: kiểm tra `SENSOR_IFACE` (giao diện Suricata/Zeek nghe; tốt nhất là cổng SPAN/mirror của switch lõi) và `HOME_NET` (dải mạng nội bộ) trong `.env`, rồi `docker compose up -d --force-recreate suricata zeek`.
4. Đặt `MANAGER_PUBLIC_ADDR=<IP hoặc tên máy chủ mà agent nhìn thấy>` trong `.env`, hoặc đặt sau trên giao diện (*Thiết lập › Cài đặt chung*). Nếu để trống, lệnh cài agent dùng tên miền đang truy cập dashboard.

Giải thích các điểm 1–3 cho người dùng, vì đây là chỗ hay vướng nhất khi rời bản dùng thử.

## Tệp `.env`

Mọi bí mật và tham số nằm ở `.env` (không đưa lên git). Danh sách đầy đủ và cách đổi từng biến: `references/bien-moi-truong.md`. Những biến hay cần:

- `AGENT_ENROLL_PASSWORD`: mật khẩu đăng ký agent. Máy lạ không có mật khẩu thì không đăng ký được.
- `MANAGER_PUBLIC_ADDR`: địa chỉ agent dùng để kết nối.
- `SYSLOG_ALLOWED_IPS`: bật bộ nhận syslog cho router/tường lửa (xem skill `vncybereye-them-may`).
- `ALERT_RETENTION_DAYS`: tự xoá cảnh báo cũ hơn N ngày. Mặc định giữ mãi; đổi xong chạy `./security-init.sh`.
- `SENSOR_IFACE`, `HOME_NET`: cảm biến mạng Suricata/Zeek.
- `VULN_DETECTION`: `no` để tắt quét lỗ hổng.
- `COMPOSE_PROFILES=mo-phong`: chạy kèm môi trường tấn công mô phỏng.

## Cập nhật máy chủ đang chạy

`deploy-update.sh` đưa bản mới từ máy quản trị lên máy chủ qua SSH:

```bash
./deploy-update.sh root@<máy chủ> -i <khoá ssh>              # kiểm thử cục bộ → so tệp → sao lưu → kiểm tra trước → áp dụng → kiểm tra sau
./deploy-update.sh root@<máy chủ> -i <khoá ssh> --rollback   # quay về bản sao lưu gần nhất
```

Nói rõ với người dùng những gì script làm:
- Chạy kiểm thử nhanh trước; hỏng thì dừng.
- **Không ghi đè sửa tay**: tệp trên máy chủ khác cả bản gốc trong git lẫn bản mới thì script dừng và in khác biệt. Vì vậy repo trên máy quản trị cần có commit (hoặc staged) cho bản đang chạy trên máy chủ.
- Sao lưu vào `.deploy-bak/<thời điểm>` trên máy chủ. Nếu bước kiểm tra sau triển khai lỗi, script tự khôi phục.
- Có tạo lại container `wazuh.manager` và dashboard, nên có vài phút gián đoạn. Báo người dùng chọn giờ vắng.

Đây là thao tác lên hệ thống đang chạy. Hỏi xác nhận người dùng trước khi tự chạy nó.

## Sửa lỗi

Danh sách triệu chứng → nguyên nhân → cách sửa: `references/xu-ly-su-co.md`. Đọc khi người dùng báo lỗi. Ba điều hay gặp nhất:

1. **Sửa luật hoặc `ossec.conf` mà không có tác dụng**: `docker compose restart` không nạp lại cấu hình. Phải chạy `docker compose up -d --force-recreate wazuh.manager`. Riêng `local_rules.xml` sửa trên giao diện (*Thiết lập › Quy tắc phát hiện*) thì được nạp ngay.
2. **Dashboard vẫn hiện giao diện cũ hoặc trắng trang sau khi cập nhật**: trình duyệt giữ bundle 1 năm. Xoá cache hoặc mở cửa sổ ẩn danh. Nếu vừa sửa `vncybereye/public` hay `i18n/bundles`, phải chạy `python3 vncybereye/build.py` rồi `python3 i18n/dashboard_core.py`.
3. **Agent không kết nối**: kiểm cổng 1514/1515 từ máy agent (`nc -vz <máy chủ> 1515`), mật khẩu đăng ký, và địa chỉ máy chủ trong lệnh cài **không được** là `127.0.0.1`/`localhost` (đó là chính máy agent).

## Kiểm tra sau khi cài

```bash
docker compose ps                                     # mọi dịch vụ "Up"/"healthy"
docker compose exec wazuh.manager /var/ossec/bin/wazuh-control status | grep -E "analysisd|remoted"
./mo-phong.sh run 2                                        # nếu chạy kèm môi trường mô phỏng: sinh cảnh báo thử (dò mật khẩu SSH), xem ở trang Cảnh báo sau ~1 phút
```
Trang *Tình trạng hệ thống* cũng cho biết tiến trình nào lỗi, đĩa còn bao nhiêu và lượng cảnh báo mỗi phút.

---
VNCyberEye — dự án mã nguồn mở, phát triển bởi [Hill Nguyen](https://hillnguyen.work).
