# Chạy VNCyberEye trên máy cá nhân bằng Docker

Hướng dẫn này dựng một bản VNCyberEye đầy đủ trên laptop hoặc máy bàn để **dùng thử, trình diễn hoặc phát triển**. Bản này có sẵn môi trường tấn công mô phỏng để thấy cảnh báo ngay. Nó chỉ mở trên `127.0.0.1` và **không dùng để giám sát hệ thống thật**. Cài lên máy chủ: xem [README](../README.md#cài-đặt-lên-máy-chủ) và [Tài liệu kỹ thuật](TAI-LIEU-KY-THUAT.md).

Kết quả: mở `https://vncybereye.localhost` trên trình duyệt, đăng nhập và thấy giao diện tiếng Việt cùng dữ liệu của các máy mô phỏng.

## 1. Chuẩn bị

| | Yêu cầu |
|---|---|
| Hệ điều hành | macOS 13 trở lên (Apple Silicon hoặc Intel), Windows 10/11 có WSL 2, hoặc Linux |
| Docker | [Docker Desktop](https://www.docker.com/products/docker-desktop/) (macOS, Windows) hoặc Docker Engine + Compose v2 (Linux) |
| Tài nguyên cấp cho Docker | Tối thiểu 6 GB RAM (nên 8 GB), 4 CPU, 30 GB đĩa trống |
| Công cụ | `git`, `python3`, `openssl` (macOS có sẵn; WSL/Linux: `sudo apt install git python3 openssl`) |
| Cổng | `80` và `443` trên máy chưa bị chương trình khác chiếm |

Chỉnh RAM cho Docker Desktop: *Settings › Resources › Memory*.

**Windows:** chạy mọi lệnh trong cửa sổ WSL (Ubuntu), không chạy trong PowerShell. Bật *Settings › Resources › WSL integration* cho bản Ubuntu đang dùng. Nên clone mã nguồn vào thư mục của WSL (ví dụ `~/VNCyberEye`), không vào `/mnt/c/...`, để chạy nhanh và giữ đúng quyền tệp.

**Linux:** OpenSearch cần tham số nhân sau (một lần):
```bash
sudo sysctl -w vm.max_map_count=262144
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-vncybereye.conf
```

## 2. Tải mã nguồn và cài đặt

```bash
git clone https://github.com/hillnguyen528/VNCyberEye.git
cd VNCyberEye
./setup.sh --local
```

Lần đầu mất khoảng 10–20 phút, chủ yếu để tải image Docker (khoảng 6 GB). `setup.sh --local` tự làm:

- tạo mật khẩu ngẫu nhiên vào tệp `.env`;
- tạo chứng chỉ nội bộ cho Wazuh và chứng chỉ HTTPS cho `vncybereye.localhost`;
- dựng các container: Wazuh (manager, indexer, dashboard + plugin VNCyberEye), Zeek, SSO, Traefik và các máy mô phỏng có cài Wazuh agent;
- cấu hình phân quyền, tài khoản `admin` và `viewer`.

Khi xong, cuối màn hình in ra `== Xong`, trạng thái từng dịch vụ và địa chỉ truy cập. Lệnh chạy lại bao nhiêu lần cũng được; nó không ghi đè mật khẩu hay dữ liệu đã có.

## 3. Tin chứng chỉ HTTPS (tuỳ chọn, một lần)

Chứng chỉ của bản local do một CA riêng ký (`local/tls/ca.pem`). CA này **chỉ ký được cho `localhost`**, nên tin nó không làm giảm an toàn khi duyệt các trang khác. Nếu bỏ qua bước này, trình duyệt sẽ cảnh báo "kết nối không riêng tư"; bấm *Nâng cao › Tiếp tục* vẫn dùng được.

- **macOS:**
  ```bash
  security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db local/tls/ca.pem
  ```
- **Windows (WSL):** chép CA ra Windows rồi thêm vào kho chứng chỉ của người dùng:
  ```bash
  cp local/tls/ca.pem /mnt/c/Users/Public/vncybereye-ca.pem
  powershell.exe -Command "Import-Certificate -FilePath C:\Users\Public\vncybereye-ca.pem -CertStoreLocation Cert:\CurrentUser\Root"
  ```
- **Linux (Chrome/Chromium):** *Cài đặt › Quyền riêng tư và bảo mật › Bảo mật › Quản lý chứng chỉ › Tổ chức phát hành › Nhập* `local/tls/ca.pem`.
- **Firefox (mọi hệ điều hành):** *Cài đặt › Quyền riêng tư & Bảo mật › Xem chứng chỉ › Nhà cung cấp › Nhập*.

Khởi động lại trình duyệt sau khi thêm.

## 4. Đăng nhập

Mở **https://vncybereye.localhost**.

| Tài khoản | Quyền | Mật khẩu |
|---|---|---|
| `admin` | Quản trị viên | dòng `INDEXER_ADMIN_PASSWORD` trong `.env` |
| `viewer` | Người xem (chỉ đọc) | dòng `VIEWER_PASSWORD` trong `.env` |

Xem mật khẩu:
```bash
grep -E '^(INDEXER_ADMIN|VIEWER)_PASSWORD' .env
```

Lần đầu dashboard cần thêm 1–2 phút sau khi `setup.sh` xong mới hiện đủ dữ liệu. Trang **Máy giám sát** sẽ có 4 máy mô phỏng: WEB01, SRV-SSH01, DNS01, KT-PC07.

## 5. Tạo tấn công mô phỏng để xem cảnh báo

Mọi lệnh `docker compose` và `./mo-phong.sh` của bản local cần chạy `source local/env.sh` trước trong cùng cửa sổ terminal (đặt tên dự án `vncybereye-local` và tệp cấu hình riêng của bản local):

```bash
source local/env.sh
./mo-phong.sh list        # 9 kịch bản: quét cổng, dò mật khẩu SSH, SQL injection, webshell, rò rỉ dữ liệu qua AI…
./mo-phong.sh run 2       # dò mật khẩu SSH
./mo-phong.sh all         # chạy lần lượt cả 9 kịch bản (khoảng 4 phút)
```

Sau khoảng một phút, mở trang **Cảnh báo** để xem cảnh báo tiếng Việt. Trang **Hướng dẫn** có nút *Tìm dấu vết* cho từng kịch bản. Mọi tấn công chạy trong một mạng Docker cô lập (`10.66.0.0/24`, không ra Internet).

## 6. Lệnh thường dùng

Chạy `source local/env.sh` trước, như ở mục 5.

| Việc | Lệnh |
|---|---|
| Xem trạng thái các dịch vụ | `docker compose ps` |
| Xem log một dịch vụ | `docker compose logs -f --tail 100 wazuh.manager` |
| Tạm dừng (giữ dữ liệu, giải phóng RAM) | `docker compose stop` |
| Chạy lại sau khi tạm dừng hoặc khởi động lại máy | `docker compose up -d` |
| Cập nhật lên bản mới | `git pull && ./setup.sh --local` |
| Bật quét lỗ hổng thật (tắt sẵn ở bản local; tải khoảng 13 GB dữ liệu CVE) | đổi `VULN_DETECTION=no` thành `yes` trong `.env`, chạy lại `./setup.sh --local` |
| Bật thêm Suricata (tắt sẵn ở bản local cho nhẹ) | thêm `,suricata` vào dòng `COMPOSE_PROFILES=` trong `.env`, rồi `docker compose up -d` |

## 7. Gỡ cài đặt

```bash
local/down.sh        # xoá container, GIỮ dữ liệu (chạy lại ./setup.sh --local là dùng tiếp)
local/down.sh -v     # xoá container VÀ toàn bộ dữ liệu
```

Muốn xoá sạch hẳn: sau `local/down.sh -v`, xoá thư mục mã nguồn (gồm `.env`, `config/`, `data/`, `logs/`). Trên macOS, gỡ CA trong *Keychain Access* (tìm "VNCyberEye Local CA").

## 8. Xử lý sự cố

| Triệu chứng | Cách xử lý |
|---|---|
| `permission denied: ./setup.sh` | Chạy `bash setup.sh --local`, hoặc `chmod +x *.sh` rồi chạy lại |
| `Bind for 127.0.0.1:443 failed: port is already allocated` | Một chương trình khác đang dùng cổng 80/443 (web server, VPN, bản VNCyberEye cũ). Tắt nó, hoặc xem bằng `docker ps` / `lsof -i :443` |
| `curl: (35) ... Connection reset by peer` hoặc trình duyệt báo kết nối bị đặt lại, trong khi `docker compose ps` thấy `traefik` đang chạy | Docker Desktop kẹt đường chuyển tiếp cổng 443 (hay gặp sau khi gỡ một bản cũ). Chạy `docker compose up -d --force-recreate traefik` |
| `Pool overlaps with other one on this address space` | Một mạng Docker khác đang dùng dải `10.66.0.0/24` (thường là bản cài cũ). Tìm bằng `docker network ls`, gỡ bản cũ (ví dụ `local/down.sh` trong thư mục cũ) hoặc `docker network rm <tên mạng>` khi không còn container nào dùng, rồi chạy lại `./setup.sh --local` |
| `wazuh.indexer` khởi động lại liên tục, log có `max virtual memory areas` | Linux: làm bước `vm.max_map_count` ở mục 1 |
| Container bị dừng với mã 137 | Docker hết RAM. Tăng RAM cho Docker Desktop lên 8 GB, hoặc tắt bớt ứng dụng khác |
| Trình duyệt không mở được `vncybereye.localhost` | Chrome, Edge, Firefox tự hiểu `*.localhost`. Trình duyệt khác: thêm dòng `127.0.0.1 vncybereye.localhost` vào `/etc/hosts` (Windows: `C:\Windows\System32\drivers\etc\hosts`) |
| Trang trắng hoặc "Wazuh dashboard server is not ready yet" | Dashboard chưa khởi động xong, đợi 1–2 phút rồi tải lại. Vẫn lỗi: `docker compose logs --tail 50 wazuh.dashboard` |
| Đăng nhập báo sai mật khẩu | Lấy đúng mật khẩu bằng lệnh ở mục 4. Nếu `.env` bị xoá sau khi cài, chạy `local/down.sh -v`, xoá thư mục `config/` rồi cài lại |
| Không có cảnh báo sau khi chạy kịch bản | Kiểm tra đã `source local/env.sh`; `docker compose ps` thấy `wazuh.manager` và các `agent-*` đang chạy; đợi thêm 1 phút |

Vẫn gặp khó khăn? Hãy [tạo issue](https://github.com/hillnguyen528/VNCyberEye/issues/new/choose) kèm hệ điều hành, phiên bản Docker và vài dòng log liên quan (không dán nội dung `.env`).
