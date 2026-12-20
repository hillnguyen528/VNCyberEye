<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/logo-dark.png">
    <img src="brand/logo.png" alt="VNCyberEye — See Everything. Defend Smarter." width="520">
  </picture>
</p>

<p align="center"><b>Nền tảng giám sát an ninh (SIEM/SOC) mã nguồn mở, tiếng Việt</b><br>
Wazuh · OpenSearch · Suricata · Zeek: cài bằng một lệnh, dùng bằng lời thường.</p>

<p align="center">
<a href="https://github.com/hillnguyen528/VNCyberEye/releases"><img src="https://img.shields.io/github/v/release/hillnguyen528/VNCyberEye?label=phi%C3%AAn%20b%E1%BA%A3n" alt="Phiên bản"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/gi%E1%BA%A5y%20ph%C3%A9p-MIT-blue" alt="Giấy phép MIT"></a>
<img src="https://img.shields.io/badge/Wazuh-4.14-1f6feb" alt="Wazuh 4.14">
<img src="https://img.shields.io/badge/ng%C3%B4n%20ng%E1%BB%AF-Ti%E1%BA%BFng%20Vi%E1%BB%87t-red" alt="Tiếng Việt">
</p>

---

## Giới thiệu

**VNCyberEye** là nền tảng giám sát an ninh mạng bằng tiếng Việt, dành cho doanh nghiệp vừa và nhỏ, trường học và cơ quan không có đội SOC chuyên trách. Sản phẩm dựa trên các dự án mã nguồn mở đã được kiểm chứng: Wazuh, OpenSearch, Suricata và Zeek. VNCyberEye gói chúng thành một hệ thống thống nhất mà một quản trị viên CNTT có thể tự triển khai và vận hành hằng ngày.

Với VNCyberEye, đơn vị có thể:

- **Biết ngay khi có sự cố.** Cảnh báo được xếp theo 4 mức độ. Mỗi cảnh báo trả lời hai câu hỏi bằng tiếng Việt: *"Điều này nghĩa là gì?"* và *"Nên làm gì?"*.
- **Nắm toàn bộ tài sản.** Xem máy nào đang được giám sát, máy nào mất kết nối, lỗ hổng phần mềm, mức tuân thủ cấu hình an toàn (CIS) và thay đổi trên tệp quan trọng.
- **Kiểm soát việc dùng AI.** CyberEye-aiguard phát hiện và che dữ liệu mật khi nhân viên dùng ChatGPT, Gemini, Claude hay các công cụ AI lập trình.
- **Xử lý có quy trình.** Hàng đợi cảnh báo có người phụ trách, ghi chú điều tra, kết luận và nhật ký kiểm toán.

## Tính năng chính

| Nhóm | Tính năng |
|---|---|
| **Giám sát** | Tổng quan tình trạng an ninh; hàng đợi cảnh báo (nhận, đóng, kết luận, phím tắt); lần theo nguồn tấn công; MITRE ATT&CK tiếng Việt |
| **Tài sản** | Máy giám sát và trang chi tiết từng máy; thêm máy không cần Internet (Linux, Windows, macOS, cài nhiều máy qua SSH); lỗ hổng; CIS/SCA; toàn vẹn tệp |
| **Bảo vệ hệ thống** | Gói bảo vệ đóng sẵn: máy chủ Linux, máy chủ web, máy tính Windows, thiết bị mạng/tường lửa (syslog), AI trên máy tính |
| **Kiểm soát AI** | CyberEye-aiguard: agent máy trạm, Gateway cho API AI, [tiện ích Chrome/Edge](ai-guard/browser) cho chat web; chính sách ký số Ed25519, khoá bí mật không lên máy chủ |
| **Quản trị** | Sửa quy tắc phát hiện (có kiểm tra trước khi áp dụng); cấu hình nhóm máy bằng biểu mẫu; lịch sử phiên bản; nhật ký hoạt động người dùng; phân quyền chỉ xem; SSO |
| **Phát hiện mạng** | Suricata (ET Open và luật tiếng Việt), Zeek (kết nối, DNS, HTTP, SSH, SSL) |
| **Việt hoá** | Toàn bộ giao diện Wazuh/OpenSearch Dashboards, mô tả luật, trang đăng nhập; múi giờ và định dạng ngày Việt Nam |

## Kiến trúc

<p align="center"><img src="docs/kien-truc.svg" alt="Kiến trúc VNCyberEye: nguồn dữ liệu, máy chủ VNCyberEye, người dùng" width="100%"></p>

Plugin `vncybereye` chạy **bên trong** Wazuh dashboard. Nó dùng chung phiên đăng nhập, phân quyền và menu với Wazuh, và chỉ đọc dữ liệu bằng quyền của chính người đang đăng nhập.

## Chạy thử trên máy cá nhân (Docker)

Cách nhanh nhất để xem VNCyberEye: chạy toàn bộ hệ thống trên laptop bằng Docker, kèm các máy và kịch bản tấn công mô phỏng để có cảnh báo ngay.

**Cần:** Docker Desktop (macOS, Windows qua WSL 2) hoặc Docker Engine (Linux), cấp cho Docker ít nhất 6 GB RAM; `git`, `python3`.

```bash
git clone https://github.com/hillnguyen528/VNCyberEye.git
cd VNCyberEye
./setup.sh --local                 # lần đầu 10–20 phút (tải image Docker)
```

Mở **https://vncybereye.localhost** và đăng nhập `admin`; mật khẩu xem bằng `grep INDEXER_ADMIN_PASSWORD .env`.

```bash
source local/env.sh                # trỏ docker compose vào bản local (mỗi cửa sổ terminal mới)
./mo-phong.sh run 2                # tạo một tấn công dò mật khẩu SSH, xem ở trang Cảnh báo sau ~1 phút
docker compose stop                # tạm dừng;  docker compose up -d  để chạy lại
local/down.sh                      # gỡ (thêm -v để xoá cả dữ liệu)
```

Hướng dẫn đầy đủ (Windows/Linux, tin chứng chỉ HTTPS, xử lý sự cố): **[docs/CHAY-LOCAL.md](docs/CHAY-LOCAL.md)**.

## Cài đặt lên máy chủ

**Yêu cầu:** Linux có Docker Engine và Docker Compose v2, tối thiểu 4 vCPU, 8 GB RAM và 50 GB đĩa (thêm khoảng 13 GB nếu bật quét lỗ hổng); Traefik làm reverse proxy HTTPS.

```bash
git clone https://github.com/hillnguyen528/VNCyberEye.git
cd VNCyberEye
sudo ./setup.sh               # máy chủ giám sát mạng thật
sudo ./setup.sh --mo-phong    # tuỳ chọn: kèm môi trường tấn công mô phỏng để trình diễn
```

`setup.sh` tự tạo mật khẩu, chứng chỉ, tài khoản, cấu hình và phân quyền. Chạy lại nhiều lần vẫn an toàn và không ghi đè thứ đã có.

Sau khi cài, kiểm tra trong `.env`:
- `SENSOR_IFACE` và `HOME_NET`: giao diện mạng mà Suricata/Zeek giám sát (nên là cổng SPAN/mirror của switch lõi) và dải mạng nội bộ của đơn vị.
- Cổng **1514/1515** của máy chủ phải mở cho mạng nội bộ để các máy gửi dữ liệu về.

Tài khoản ban đầu:

| Tài khoản | Quyền | Mật khẩu |
|---|---|---|
| `admin` | Quản trị toàn bộ | `INDEXER_ADMIN_PASSWORD` trong `.env` |
| `viewer` | Chỉ xem | `VIEWER_PASSWORD` trong `.env` |

Xem tiếp [Hướng dẫn sử dụng](docs/HUONG-DAN-SU-DUNG.md) để đưa máy đầu tiên vào giám sát.

## Tài liệu

| Tài liệu | Dành cho |
|---|---|
| [Chạy thử trên máy cá nhân](docs/CHAY-LOCAL.md) | Người muốn xem thử, trình diễn hoặc phát triển: chạy bằng Docker trên laptop |
| [Hướng dẫn sử dụng](docs/HUONG-DAN-SU-DUNG.md) | Quản trị viên và người trực cảnh báo: dùng VNCyberEye hằng ngày |
| [Tài liệu kỹ thuật](docs/TAI-LIEU-KY-THUAT.md) | Người triển khai và vận hành: cấu hình, gói bảo vệ, kiểm thử, Việt hoá, nâng cấp |
| [CyberEye-aiguard](docs/CyberEye-aiguard.md) | Kiểm soát việc dùng AI: agent, Gateway, tiện ích trình duyệt, chính sách |
| [Claude Skills](.claude/skills/README.md) | Trợ lý AI hỏi đáp về cài đặt, xử lý cảnh báo, thêm máy |

## Cấu trúc mã nguồn

```
vncybereye/      Plugin giao diện tiếng Việt (chạy trong Wazuh dashboard)
ai-guard/        CyberEye-aiguard: agent (Go), Gateway, tiện ích trình duyệt, luật Wazuh
wazuh/           Luật phát hiện, cấu hình manager và agent
suricata/ zeek/  Luật và cấu hình giám sát mạng
i18n/ brand/     Bản dịch tiếng Việt, thương hiệu VNCyberEye
sso/             Dịch vụ đăng nhập một lần (tuỳ chọn)
mo-phong/        Môi trường tấn công mô phỏng (tuỳ chọn: ./setup.sh --mo-phong) để trình diễn, kiểm tra phát hiện
tests/           Kiểm thử: luật trên engine Wazuh thật, plugin, E2E trình duyệt
```

## Kiểm thử

```bash
tests/run.sh         # đầy đủ (cần Docker)
tests/run.sh quick   # bỏ phần cần Docker hoặc trình duyệt
```

Mọi luật phát hiện được kiểm thử trên engine `wazuh-logtest` của Wazuh 4.14.11, gồm cả ca phải báo và ca không được báo nhầm.

## Hỗ trợ và đóng góp

- **Câu hỏi, lỗi, đề xuất tính năng:** tạo [issue](https://github.com/hillnguyen528/VNCyberEye/issues/new/choose).
- **Lỗ hổng bảo mật:** không tạo issue công khai, hãy [báo cáo riêng](https://github.com/hillnguyen528/VNCyberEye/security/advisories/new) (xem [SECURITY.md](SECURITY.md)).
- **Đóng góp mã, bản dịch, luật phát hiện:** xem [CONTRIBUTING.md](CONTRIBUTING.md).

## Giấy phép

Mã nguồn VNCyberEye phát hành theo [giấy phép MIT](LICENSE): được tự do sử dụng, sửa đổi và phân phối, kể cả cho mục đích thương mại. Các thành phần bên thứ ba giữ giấy phép gốc; xem [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

VNCyberEye là dự án độc lập, không liên kết với Wazuh, OpenSearch, Suricata hay Zeek.

---

<sub>Tác giả: <a href="https://hillnguyen.work">Hill Nguyen</a> · Mọi thắc mắc hoặc khó khăn, vui lòng <a href="https://github.com/hillnguyen528/VNCyberEye/issues/new/choose">tạo issue</a>; lỗ hổng bảo mật xin <a href="https://github.com/hillnguyen528/VNCyberEye/security/advisories/new">báo cáo riêng</a>.</sub>
