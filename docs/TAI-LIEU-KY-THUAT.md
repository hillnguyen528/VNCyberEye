# VNCyberEye — Tài liệu kỹ thuật

Tài liệu cho người triển khai, vận hành và phát triển VNCyberEye: kiến trúc, cấu hình, kiểm thử, Việt hoá. Hướng dẫn dùng hằng ngày: [HUONG-DAN-SU-DUNG.md](HUONG-DAN-SU-DUNG.md).

Thành phần: Wazuh 4.14.11 (single-node, từ github.com/wazuh/wazuh-docker), Suricata 7 (ET Open + luật tiếng Việt tiền tố `[VCE]`), Zeek LTS, plugin `vncybereye` trong Wazuh dashboard, dịch vụ SSO (tuỳ chọn). Môi trường tấn công mô phỏng là phần **tuỳ chọn** (profile `mo-phong`), không cần cho vận hành thật.

## Cài đặt (một lệnh, chạy lại được)
```bash
./setup.sh               # máy chủ Linux, dashboard qua Traefik
./setup.sh --mo-phong    # như trên, kèm môi trường tấn công mô phỏng
./setup.sh --local       # Docker Desktop để dùng thử: https://vncybereye.localhost (kèm mô phỏng; gỡ: local/down.sh)
```
Tạo mật khẩu, chứng chỉ, user, cấu hình manager (`wazuh/manager_conf.py`), phân quyền chỉ xem, nén lưu trữ (`security-init.sh`). Không ghi đè thứ đã có.
Cập nhật máy chủ đang chạy: `deploy-update.sh root@<máy-chủ>` (kiểm tra trước, sao lưu, tự khôi phục; thư mục cài mặc định `/opt/vncybereye`, đổi bằng `VCE_DIR`).

**Mạng và cổng**
| Cổng | Dùng cho | Ghi chú |
|---|---|---|
| 443/tcp (Traefik) | Dashboard, SSO, tải bộ cài agent | Traefik của máy chủ định tuyến tới `vncybereye-dashboard:5601` và `vncybereye-sso:8080` (mạng `traefik_proxy`); ví dụ cấu hình: `local/traefik/dynamic.yml` |
| 1514/tcp, 1515/tcp | Wazuh agent gửi dữ liệu, đăng ký | Mở cho mạng nội bộ; đăng ký cần mật khẩu `AGENT_ENROLL_PASSWORD`. Giới hạn địa chỉ lắng nghe bằng `AGENT_BIND` |
| 514/udp (tuỳ chọn) | Syslog thiết bị mạng | Xem gói "Thiết bị mạng" |

**Biến cấu hình chính (`.env`)**
| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `SENSOR_IFACE` | giao diện có default route | Giao diện Suricata/Zeek nghe. Nên dùng cổng SPAN/mirror của switch lõi để thấy lưu lượng toàn mạng |
| `HOME_NET` | `[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]` | Dải mạng nội bộ của đơn vị (Suricata phân biệt trong/ngoài) |
| `VULN_DETECTION` | `yes` (bản `--local`: `no`) | Quét lỗ hổng phần mềm trên máy được giám sát (feed CVE cần ~13 GB đĩa); `no` để tắt |
| `AGENT_BIND` | `0.0.0.0` | Địa chỉ mở cổng 1514/1515 |
| `SYSLOG_ALLOWED_IPS` | trống | Dải IP thiết bị mạng được gửi syslog |
| `ALERT_RETENTION_DAYS` | trống (giữ mãi) | Tự xoá cảnh báo cũ hơn N ngày |
| `COMPOSE_PROFILES` | trống | `mo-phong` để chạy môi trường tấn công mô phỏng |
| `SSO_*` | | Xem mục SSO |

**Yêu cầu:** 4 vCPU, 8 GB RAM, 50 GB đĩa (thêm ~13 GB nếu bật quét lỗ hổng). Docker Engine + Compose v2, Python 3, git.

## VNCyberEye: Wazuh tiếng Việt cho quản trị viên (một nền tảng)
`https://soc.example.com` (local: **`https://vncybereye.localhost`** — Traefik local giống máy chủ, chứng chỉ từ CA local chỉ ký được cho localhost: `local/tls.sh`). Đăng nhập một lần bằng tài khoản VNCyberEye. Sau khi đăng nhập, trang đầu là **VNCyberEye › Tổng quan**. Người đăng nhập qua SSO cũng tới thẳng trang đó.
- **Một nền tảng.** Các trang quản trị tiếng Việt là **plugin `vncybereye` chạy bên trong Wazuh dashboard**, không phải trang riêng. Chúng nằm thành nhóm **VNCyberEye** ở đầu menu của Wazuh, dùng chung thanh trên, đường dẫn (breadcrumbs), phiên đăng nhập và đăng xuất với Wazuh. Các mục Wazuh gốc (Khám phá, Bảo mật thiết bị đầu cuối, Quản lý agent…) vẫn ở ngay dưới trong cùng menu.
- 10 trang trong nhóm VNCyberEye. **Giám sát**: Tổng quan, Cảnh báo. **Tài sản**: Máy giám sát (bấm một máy → trang chi tiết), Thêm máy, Lỗ hổng, Cấu hình an toàn (CIS/SCA), Toàn vẹn tệp. **Kiểm soát**: Kiểm soát AI. **Hệ thống**: Tình trạng hệ thống, Hướng dẫn.
- **Tổng quan** (có dải tình trạng: máy đang hoạt động, dữ liệu mới nhất cách đây bao lâu, lỗ hổng nghiêm trọng, hệ thống có vấn đề không; có việc cần làm không, 4 mức độ theo **đúng thang của Wazuh**: Thấp 0–6, Trung bình 7–11, Cao 12–14, Nghiêm trọng 15+, nên số liệu khớp trang chủ Wazuh, nguồn/máy/giai đoạn MITRE), **Cảnh báo** (tìm, lọc, lần theo nguồn), **Máy giám sát** (trạng thái trực tiếp), **Kiểm soát AI**, **Hướng dẫn** (5 phút, kịch bản kiểm tra phát hiện 01–09, từ ngữ).
- **Chi tiết máy**: cảnh báo 7 ngày, lỗ hổng theo mức độ, điểm CIS và các mục chưa đạt kèm cách sửa, thông tin máy. Quản trị viên (vai trò `all_access`/`admin`) có nút **Khởi động lại agent**.
- **Thêm máy**: chọn hệ điều hành (Ubuntu/Debian, RHEL/Amazon Linux, Windows), nhóm và tên máy, rồi sao chép lệnh cài chính thức của Wazuh đúng phiên bản máy chủ. Ô nhập chỉ nhận chữ, số và `. _ -`, nên không chèn được lệnh vào shell. Địa chỉ máy chủ lấy từ `MANAGER_PUBLIC_ADDR` trong `.env`; nếu không đặt thì lấy tên miền đang truy cập.
- **Tình trạng hệ thống**: các tiến trình Wazuh mô tả bằng tiếng Việt (phân biệt bắt buộc và không dùng), kho dữ liệu, dung lượng ổ đĩa (cảnh báo từ 85%), lượng cảnh báo mỗi phút trong 1 giờ qua.
- Mỗi cảnh báo có **"Điều này nghĩa là gì? / Nên làm gì?"** bằng lời thường, MITRE ATT&CK tiếng Việt, nút "mọi cảnh báo từ nguồn này / cùng loại / trên máy này". Bản ghi gốc ẩn trong mục cho kỹ thuật viên.
- Cách làm (`vncybereye/`):
  - `server/index.js` đăng ký API `/api/vncybereye/*` trong Wazuh dashboard. `server/api.js` dựng truy vấn từ tham số đã kiểm tra; ô tìm kiếm chỉ đi vào `simple_query_string`.
  - Indexer được đọc bằng **quyền của chính người đang đăng nhập** (`asCurrentUser`), nên viewer vẫn chỉ đọc.
  - Wazuh API được gọi bằng **token run_as của chính người đó**, giữ nguyên RBAC của Wazuh; không bao giờ dùng tài khoản chung `wazuh-wui`.
  - Giao diện ở `public/` (JS thuần, không framework). `python3 vncybereye/build.py` đóng gói thành `target/public/vncybereye.plugin.js` theo đúng giao kèo nạp plugin của OSD, không cần webpack. CSS chỉ áp trong `.vce` nên không đè giao diện Wazuh. Sau khi sửa `public/`: chạy `build.py` rồi `i18n/dashboard_core.py` (đổi build.number để trình duyệt nhận bản mới).
- **Giao diện theo IBM Carbon** (khung "UI Shell" như IBM QRadar): thanh đầu tối và menu bên theo nhóm Giám sát / Tài sản / Kiểm soát / Hệ thống; góc vuông, không đổ bóng. Màu chỉ dùng để mang nghĩa và luôn đi kèm chữ. Bảng màu biểu đồ đã kiểm tra mù màu cho cả nền sáng và tối.
  - Trên các trang VNCyberEye, khung gốc của Wazuh được ẩn (`chromeless`) cho gọn. Nút **Wazuh nâng cao** mở các công cụ gốc trong cùng phiên đăng nhập.
  - Đăng xuất gọi `/auth/logout` của plugin bảo mật và chỉ chuyển tới đường dẫn nội bộ.
  - Các trang có biểu đồ: Tổng quan, Cảnh báo, Lỗ hổng, Toàn vẹn tệp, Kiểm soát AI, Máy giám sát, Chi tiết máy. Biểu đồ nào cũng có chú giải, chú thích khi rê chuột và chế độ **Bảng số liệu**.
- **Thiết lập (quản trị viên)**:
  - **Quy tắc phát hiện**: xem và lọc toàn bộ quy tắc (gốc Wazuh và của VNCyberEye), xem điều kiện khớp, mở cảnh báo của từng quy tắc. Chỉ sửa được `local_rules.xml` trên giao diện. Khi lưu, Wazuh kiểm tra cú pháp và chạy thử bằng logtest; nếu lỗi, bản đang chạy được giữ nguyên. Lưu xong, quy tắc được nạp lại ngay (`PUT /manager/analysisd/reload`), không phải khởi động lại manager.
  - Các tệp của VNCyberEye (`wazuh/vncybereye_rules.xml`, `wazuh/vi_overwrite_rules.xml`, `ai-guard/wazuh/cybereye_aiguard_rules.xml`) chỉ xem được trên giao diện, vì chúng được gắn từ mã nguồn và sẽ bị ghi đè khi tạo lại manager. Sửa trong mã nguồn, chạy test, rồi chạy `deploy-update.sh`.
  - **Cấu hình giám sát**: theo từng nhóm máy, tóm tắt nhật ký đang thu thập và thư mục theo dõi toàn vẹn tệp. Quản trị viên tạo được nhóm, thêm hoặc gỡ máy, và sửa `agent.conf` (Wazuh kiểm tra bằng `verify-agent-conf` trước khi nhận). Nhóm `default` quản lý trong `wazuh/agent.conf`.
  - Mỗi lần sửa đều có lịch sử phiên bản (index `vncybereye-cau-hinh`, khôi phục được) và một dòng `VNCyberEye AUDIT`. Người xem chỉ xem.
- **Chính sách AI (Thiết lập › Chính sách AI)**: xem chính sách CyberEye-aiguard của nhóm máy `ai-guard` (phiên bản, chế độ, chữ ký, công cụ được phép / bị cấm, hồ sơ theo tên máy, xử lý tài liệu mật) và máy nào đã nhận bản nào (theo sự kiện sức khoẻ của CyberEye-aiguard, 7 ngày).
  - Quản trị viên áp dụng bản mới bằng cách tải lên `aiguard-policy.yml` + `aiguard-policy.yml.sig` đã ký trên máy của mình (`cybereye-aiguard sign aiguard-policy.key aiguard-policy.yml`). **Khoá bí mật không bao giờ lên máy chủ**; máy chủ chỉ có khoá công khai `AIGUARD_PUBKEY` trong `.env` (nội dung `aiguard-policy.pub`). Chưa có khoá thì trang chỉ xem.
  - Máy chủ từ chối: chữ ký không khớp, nội dung lỗi (chế độ lạ…), đúng bản đang chạy, và bản **không mới hơn** (trừ khi quản trị viên xác nhận quay về bản cũ). Bản cũ được lưu vào lịch sử (`vncybereye-cau-hinh`, kèm chữ ký) **trước** khi ghi; không lưu được thì không ghi. Có nút "Áp lại bản này".
  - Wazuh API chỉ cho ghi `agent.conf`, nên thư mục nhóm `ai-guard` của manager được gắn chung với dashboard (`data/ai-guard-group`, quyền 999:1000 2775). Dashboard chỉ ghi đúng 2 tệp đó: chữ ký trước, chính sách sau, qua tệp tạm + đổi tên (Wazuh không đồng bộ tệp ghi dở). `deploy-update.sh` lần đầu chép nguyên cấu hình nhóm đang chạy trong volume ra thư mục này rồi mới gắn.
  - CyberEye-aiguard agent nay nạp lại cả khi **tệp chữ ký** đổi (trước đây chỉ theo tệp chính sách: nếu chữ ký về sau, agent kẹt ở chế độ chỉ giám sát). Cần dựng lại bản cài CyberEye-aiguard (`ai-guard/build.sh <khoá công khai>`) để máy trạm có bản sửa này.
- **Chính sách AI bằng biểu mẫu (Thiết lập › Chính sách AI › Sửa chính sách)**:
  - Quản trị viên chọn chế độ chung, quy định từng công cụ AI (Cho phép / Theo chế độ / Cấm, kèm cột "kết quả thực tế"), hồ sơ riêng theo tên máy (`KT-PC07`, `KT-*`, có thứ tự ưu tiên), thông báo người dùng, mạng, thư mục mật.
  - Máy chủ (`aipolicy.applyForm`) kiểm từng giá trị, giữ nguyên phần kỹ thuật (danh mục nhận diện, tên miền AI, chu kỳ quét), tự tăng phiên bản, trả danh sách thay đổi bằng lời và ĐÚNG các byte sẽ ký. **Không ghi gì** ở bước này.
  - Trình duyệt ký Ed25519 bằng khoá của đơn vị (`aiguard-policy.key`): khoá nhập dạng không xuất ra được, kiểm khớp `AIGUARD_PUBKEY` trước khi dùng, có thể "nhớ" trong IndexedDB của trình duyệt quản trị; **không bao giờ gửi lên máy chủ**. Bản ký đi qua đường áp dụng cũ (kiểm chữ ký → lịch sử → ghi), kèm mã băm bản gốc để không đè thay đổi của người khác.
  - Ký trong trình duyệt cần HTTPS (hoặc localhost). Mở qua HTTP thường: tải bản chưa ký, ký bằng `cybereye-aiguard sign`, tải lên ở "Nâng cao".
  - Nhóm chưa có chính sách: biểu mẫu bắt đầu từ `ai-guard/policy/aiguard-policy.yml` (gắn chỉ đọc vào dashboard).
  - "Thêm máy" ngay trên trang: đưa máy vào nhóm `ai-guard` (máy cần đã cài CyberEye-aiguard).
- **Máy và nhóm (không cần viết XML)**:
  - Máy giám sát: tick nhiều máy → "Đưa vào nhóm" / "Gỡ khỏi nhóm" (một lệnh Wazuh `PUT|DELETE /agents/group`, luôn kèm `group_id`; không gỡ khỏi `default`), lọc theo nhóm, cột Nhóm. Chi tiết máy: "Đổi nhóm".
  - Cấu hình giám sát › "Sửa cấu hình": biểu mẫu thư mục theo dõi (tức thời / ghi ai sửa / lưu nội dung đổi, chu kỳ quét), tệp nhật ký (định dạng trong danh sách cho phép, **không** có `command`), kênh sự kiện Windows. Máy chủ (`vncybereye/server/groupform.js`) kiểm từng giá trị rồi tự sinh `agent.conf` (đường dẫn Windows vào khối `os="Windows"`), Wazuh kiểm XML, bản cũ vào lịch sử. Phần biểu mẫu chưa thể hiện được được báo trước khi lưu; XML tay vẫn ở "Sửa XML (nâng cao)".
  - Thêm máy: chọn nhiều nhóm; lệnh cài luôn ghi `WAZUH_AGENT_GROUP='default,…'` (chỉ ghi một nhóm thì máy mất cấu hình chung).
- **Cài đặt chung (Thiết lập › Cài đặt chung)**: quản trị viên đặt, áp cho mọi người dùng:
  - địa chỉ máy chủ cho agent mới (ưu tiên hơn `MANAGER_PUBLIC_ADDR`; chặn 127.x / localhost / ::1);
  - khoảng thời gian mặc định (với người chưa tự chọn), mức tối thiểu của hàng đợi Cảnh báo, ngưỡng "Cần xử lý trước" ở Tổng quan, chu kỳ tự làm mới (tắt / 15 giây … 5 phút);
  - thông báo chung ở đầu mọi trang (chỉ là chữ, tối đa 300 ký tự).
  - Lưu ở `vncybereye-cai-dat/_doc/chung`: máy chủ kiểm từng giá trị theo danh sách cho phép, khoá lạc quan (hai quản trị viên không ghi đè nhau), bản cũ vào lịch sử `vncybereye-cau-hinh` trước khi ghi. Giá trị hỏng trong kho bị bỏ, dùng mặc định. Người xem chỉ xem.
  - Ngưỡng phát hiện (số lần sai, khoảng thời gian) **không** ở đây: chúng là quy tắc Wazuh (Quy tắc phát hiện / `local_rules.xml`).
- **Nhật ký hoạt động (Hệ thống › Nhật ký hoạt động, chỉ quản trị viên)**: ai làm gì, lúc nào, từ IP nào, kết quả ra sao, cho **mọi** yêu cầu tới dashboard (trang VNCyberEye lẫn Wazuh nâng cao, Dev Tools, quản lý tài khoản / phân quyền).
  - Đường đi: plugin ghi ở tầng máy chủ (`registerOnPreResponse`, `vncybereye/server/audit.js`) vào `logs/vncybereye/audit.json`. Manager đọc tệp này, luật `wazuh/vncybereye_audit_rules.xml` (100600–100610) sinh cảnh báo nhóm `vncybereye_audit` trong `wazuh-alerts-*`. Người dùng không sửa hoặc xoá được nhật ký từ giao diện.
  - Mức: xem / đăng nhập thành công = 3; thay đổi = 5; bị từ chối quyền = 6; thay đổi nhạy cảm (sửa quy tắc, cấu hình nhóm, Dev Tools ghi / xoá, Wazuh API chạm `/security` `/manager` `/rules/files`…) = 9; đổi tài khoản / phân quyền = 12; 5 lần đăng nhập sai từ một IP trong 2 phút = 10 (T1110); 10 lần bị từ chối quyền trong 5 phút = 10.
  - Nhật ký dưới mức 7 không vào hàng đợi Cảnh báo và Tổng quan (vẫn lọc được bằng nhóm `vncybereye_audit`).
  - Không ghi mật khẩu, cookie, header, nội dung tệp. Từ thân yêu cầu chỉ đọc `username` (lúc đăng nhập) và `method` / `path` (Wazuh API); có kiểm thử. Lượt xem lặp lại trong 60 giây được gộp thành một dòng có cột "Số lần".
  - IP: sau proxy nội bộ (Traefik) lấy địa chỉ cuối của `X-Forwarded-For`; kết nối thẳng thì dùng địa chỉ socket, không tin header.
  - Tệp xoay vòng mỗi ngày (UTC) thành `audit-YYYY-MM-DD.json`. Bản trong kho dữ liệu theo vòng đời của `wazuh-alerts-*`. Các tệp theo ngày **không tự xoá** (giữ nguyên chính sách xoá là tuỳ chọn). Nếu không ghi được tệp, mỗi sự kiện vẫn in ra nhật ký dashboard (`VNCyberEye AUDIT-EVENT`).
  - Trang có số liệu, biểu đồ theo loại thao tác, xếp hạng tài khoản / IP / thao tác, lọc, và tải CSV (chặn công thức khi mở bằng Excel).
- Trên các trang Wazuh gốc có nút **← Về VNCyberEye** ở thanh đầu. CSS của Wazuh còn lại sau khi quay về được đặt lại trong `.vce`; E2E trên hệ thống thật kiểm tra đúng đường đi này.
- **Cảnh báo = hàng đợi xử lý** (kiểu Sentinel):
  - Có các tab Chưa xử lý / Đang xử lý / Đã đóng / Tất cả, kèm số đếm. Mặc định chỉ hiện mức Trung bình trở lên.
  - Chọn nhiều dòng để nhận xử lý, đóng hoặc mở lại hàng loạt.
  - Khi đóng phải chọn kết luận: Sự cố thật, Báo nhầm hoặc Vô hại.
  - Mỗi cảnh báo có người phụ trách, ghi chú điều tra và nhật ký ai làm gì lúc nào.
  - Phím tắt: `/` tìm, `j` `k` di chuyển, `x` chọn, `Enter` mở.
  - Trạng thái lưu ở index riêng `vncybereye-xu-ly`, không sửa index cảnh báo của Wazuh.
  - Ghi bằng khoá lạc quan (`if_seq_no`), nên hai người sửa cùng lúc cũng không ghi đè mất của nhau.
  - Người xem xem được trạng thái và nhật ký nhờ quyền đọc `vncybereye-*` trong `security-init.sh`.
- Bảo vệ:
  - Lệnh thay đổi chỉ có **Khởi động lại agent** và **Cập nhật xử lý cảnh báo**: chỉ vai trò `all_access`/`admin`; OSD bắt buộc header `osd-xsrf` (chống CSRF); mỗi lần đều ghi dòng `VNCyberEye AUDIT` vào log của `wazuh.dashboard` (không chép nội dung ghi chú).
  - Dữ liệu log luôn hiện dạng chữ (không innerHTML, không XSS). Liên kết tham khảo chỉ nhận `https://`.
  - Ô "Tên máy"/"Nhóm" ở trang Thêm máy chỉ nhận chữ, số và `. _ -`, nên không chèn được lệnh shell.
- Trang đầu sau đăng nhập được đặt bằng `defaultRoute: /app/vce-tong-quan` (do `i18n/login_brand.py` ghi). Địa chỉ máy chủ trong lệnh cài agent lấy từ `MANAGER_PUBLIC_ADDR` trong `.env`; để trống thì dùng tên miền đang truy cập.
- Plugin khai báo `opensearchDashboardsVersion: 2.19.7` (Wazuh 4.14.11). Khi nâng cấp Wazuh, test sẽ nhắc kiểm tra lại.

## Thêm máy giám sát (cài agent không cần Internet)

Trang **Thêm máy giám sát** (`/app/vce-them-may`) đưa sẵn cách cài cho từng loại máy. Máy cài chỉ cần tới được máy chủ VNCyberEye qua các cổng TCP 443 (tải bộ cài), 1514 và 1515; không cần Internet.

| Loại máy | Cách cài |
|---|---|
| Một máy Linux | dán một lệnh; tự nhận deb/rpm, x86_64/aarch64; chọn gói bảo vệ ngay lúc cài |
| Nhiều máy Linux | nhập danh sách `tai-khoan@dia-chi`, tải tệp `vncybereye-cai-nhieu-may.sh`, chạy trên máy quản trị SSH được tới các máy; cuối cùng in máy cài xong / máy lỗi |
| Windows | tải `cai-vncybereye-agent.cmd`, chép sang máy (USB / thư mục chia sẻ), bấm đúp; một tệp dùng cho nhiều máy |
| macOS | dán một lệnh vào Terminal |

- **Bộ cài nằm trên máy chủ.**
  - `wazuh/fetch-agent-packages.sh` (setup.sh và deploy-update.sh tự chạy) tải 7 bộ cài Wazuh agent 4.14.11 vào `data/agent-packages`, khoảng 66 MB.
  - Mỗi tệp được kiểm SHA-512 với mã do Wazuh công bố.
  - Dashboard phát các tệp này qua `/api/vncybereye/tai/<tệp>` mà không cần đăng nhập, nhưng chỉ phát tệp có tên trong danh mục.
- **Chống tráo tệp.** Lệnh cài chứa sẵn SHA-256 của script, của danh mục và của bộ cài. Máy cài kiểm từng tệp trước khi chạy, nên tải qua chứng chỉ tự ký vẫn an toàn.
- **Mật khẩu đăng ký.**
  - Manager bật `use_password`: máy lạ trong mạng không tự đăng ký được.
  - Mật khẩu nằm trong `.env` (`AGENT_ENROLL_PASSWORD`), từ đó ghi ra `config/authd.pass`.
  - Chỉ quản trị viên thấy lệnh có mật khẩu.
  - Đổi mật khẩu: sửa `.env`, chạy lại `./setup.sh`. Máy đã đăng ký không bị ảnh hưởng.
- **Đã thử trong môi trường mô phỏng, không có Internet**, đều bằng đúng lệnh/tệp lấy từ trang:
  - Debian 12 cài qua tệp nhiều máy (SSH) kèm 2 gói bảo vệ: 67 giây, trang Bảo vệ hiện "Đã cài".
  - Rocky 9 (rpm): 22 giây.
  - Chạy lại lần 2: bỏ qua, không cài lại.
  - Sai mật khẩu, thiếu mật khẩu, tệp bị tráo: đều bị từ chối, có thông báo rõ.
  - Tệp Windows: kiểm cú pháp PowerShell (0 lỗi), chưa chạy trên máy Windows thật.
  - Lệnh macOS: thử phần tải + kiểm mã, chưa cài.
- **Máy Debian/Ubuntu** cần sẵn `lsb-release`, `procps`, `adduser`, `debconf` (phụ thuộc của gói Wazuh). Thiếu thì script thử kho apt của máy, không được thì báo đúng gói thiếu.
- **Gói Máy chủ Linux** cần `auditd`. Không có Internet thì máy phải có `auditd` sẵn hoặc có kho apt/yum nội bộ.

## Bảo vệ hệ thống (gói bảo vệ)

Trang **Bảo vệ hệ thống** (`/app/vce-bao-ve`) bật bảo vệ theo loại máy trong 3 bước: chọn gói → thêm máy vào gói → chạy một lệnh trên máy nếu gói cần.

- Một gói gồm:
  - một nhóm Wazuh có `agent.conf` đóng sẵn (`vncybereye/packs/<gói>/agent.conf`);
  - luật phát hiện (`wazuh/vncybereye_packs_rules.xml`, mã 100700–100799);
  - script chạy trên máy (`vncybereye/packs/host-setup.sh`).
- Bật gói chỉ được ghi đúng bản trong mã nguồn. Nếu nhóm đã bị sửa tay, trang hỏi lại trước khi thay. Bản cũ vào lịch sử cấu hình, mọi thao tác vào nhật ký hoạt động.
- "Đã cài" chỉ hiện khi máy **thật sự** gửi dòng xác nhận về. Dòng này được ghi bằng `auditctl -m` (cần quyền root) qua chính nhật ký auditd, nên chứng minh cả đường auditd → agent → máy chủ đã thông. Vào nhóm mà chưa có xác nhận thì trang hiện "Chờ chạy lệnh trên máy".
- Gói hiện có:

| Gói | Phát hiện | Phần trên máy |
|---|---|---|
| Máy chủ Linux | lệnh quyền root kèm người đăng nhập thật; tắt auditd / agent / tường lửa; sửa tài khoản, sudoers, cấu hình SSH; thêm khoá SSH, cron, dịch vụ systemd; nạp mô-đun nhân; SUID; công cụ dò quét | auditd + luật `vce_*` |
| Máy chủ web | tấn công trong nhật ký truy cập; dò mật khẩu trang đăng nhập (kể cả trả mã 200); tệp `.php/.jsp/.aspx` mới trong thư mục web (mức 13 nếu ở thư mục tải lên); máy chủ web chạy lệnh hệ thống; sửa `.htaccess` / `web.config` | luật auditd theo tài khoản máy chủ web |
| AI trên máy tính | CyberEye-aiguard (xem mục riêng) | cài CyberEye-aiguard |
| Máy tính Windows | Defender phát hiện mã độc / bị tắt / bị thêm mục bỏ qua; mã độc tống tiền (>40 tài liệu bị sửa trong 1 phút, tệp đòi tiền chuộc); PowerShell tải mã về chạy, vô hiệu AMSI, Mimikatz; chương trình tự khởi động, dịch vụ chạy từ thư mục người dùng; xoá nhật ký bảo mật; gắn ổ USB (chuột / bàn phím hạ xuống mức 3); thêm cả luật Windows gốc của Wazuh (tạo tài khoản, nhóm Administrators, đăng nhập sai, RDP) | `host-setup-windows.ps1`: auditpol theo GUID, ghi nhận khối lệnh PowerShell, nhật ký Security 256 MB; tệp `.cmd` ở trang Thêm máy tự chạy |
| Thiết bị mạng / tường lửa | đăng nhập quản trị (thành công, thất bại, dò mật khẩu ≥5 lần / 2 phút); đổi cấu hình, lệnh quản trị; thêm tài khoản / đổi mật khẩu; xoá cấu hình, đổi firmware, xoá / tắt nhật ký; khởi động lại, cổng bị ngắt. Hãng nào cũng được (so theo nội dung); Cisco, FortiGate, pfSense… giữ luật sẵn có của Wazuh | không cài gì: thiết bị gửi syslog về máy chủ |

- Chưa làm, trang ghi rõ "Sắp có": máy chủ Windows, máy tính macOS, trang web nhìn từ bên ngoài.
- **Máy tính Windows** (luật 100770–100784; xác nhận 100770 = sự kiện Application nguồn `VNCyberEye` do `eventcreate` ghi):
  - Một tệp `.cmd` vừa cài agent vừa bật gói. Trên trang Bảo vệ hệ thống, nút **Tệp cài cho Windows** mở trang Thêm máy với Windows và gói đã chọn sẵn. Quản trị viên đến từng máy, bấm đúp, chọn Yes. Máy đã có agent thì tệp chỉ bật gói.
  - Tệp tải `host-setup-windows.ps1` từ máy chủ và kiểm SHA-256 trước khi chạy.
  - Không gửi nội dung tài liệu (`report_changes="no"`).
  - Kiểm thử: logtest không giải mã được sự kiện Windows (hàng đợi riêng), nên `tests/detection/decoders/0000-test-windows-eventchannel.xml` dựng lại bộ giải mã `windows_eventchannel` chỉ trong kiểm thử. Cả cây luật Windows gốc và luật gói đều chạy: 20 ca. Luật toàn vẹn tệp (100781–100784) được kiểm bằng biểu thức trên đường dẫn thật.
  - **Chưa thử trên máy Windows thật**: tệp `.cmd`, `host-setup-windows.ps1` (mới qua kiểm cú pháp), ký tự đại diện `C:\Users\*` của toàn vẹn tệp, tên trường thật của sự kiện Defender 5007.
- **Thiết bị mạng** (luật 100750–100761, xác nhận 100793):
  - Bật bộ nhận syslog: thêm `SYSLOG_ALLOWED_IPS=<dải mạng của thiết bị>` vào `.env` (nhiều dải cách nhau bằng dấu phẩy; không nhận `0.0.0.0/0`), chạy `python3 wazuh/manager_conf.py config/wazuh_cluster/wazuh_manager.conf`, rồi tạo lại `wazuh.manager`. Để trống thì khối syslog bị gỡ. `setup.sh` và `deploy-update.sh` tự áp.
  - Thiết bị phải tới được cổng `514/udp` của `wazuh.manager`: thêm `ports: ["514:514/udp"]` (compose hiện không mở cổng nào) và chỉ cho mạng nội bộ đi qua tường lửa. Wazuh bỏ qua gói tin từ IP ngoài danh sách.
  - Thiết bị phải gửi **thẳng** về máy chủ. Wazuh lấy IP nguồn làm `location`; trang nhận ra thiết bị theo đó. Nhật ký đi qua máy chủ syslog trung gian sẽ mang địa chỉ của máy trung gian.
  - Trang có nút **Cách bật**: lệnh cho Cisco IOS, MikroTik, FortiGate, Huawei, Linux/OpenWrt và hướng dẫn cho thiết bị cấu hình qua web. Bảng "Thiết bị mạng gửi nhật ký" liệt kê IP, tên, hãng, lần gửi cuối, số cảnh báo, và lần gửi dòng thử (`vncybereye-test`).
  - Dòng chưa có luật riêng (mức 2) không vào kho. Cứ 100 dòng như vậy trên một thiết bị trong một ngày, trang ghi một cảnh báo mức 3 để biết thiết bị vẫn gửi. Không dùng `ignore` của Wazuh: nó tính cho cả luật, nên thiết bị thứ hai bị nuốt (đo trên manager thật).
- Đã kiểm thử:
  - **Ca kiểm thử phát hiện**: 73 ca (20 ca Windows) trên engine Wazuh 4.14.11, gồm ca phải báo và ca không được báo nhầm (22 ca thiết bị mạng: MikroTik, Huawei, DrayTek, Cisco, FortiGate, dòng của agent không bị coi là thiết bị).
  - **Syslog UDP thật vào bản dùng thử local** (2026-12-14): MikroTik mô phỏng → 100750, 100751, 100752 (dò mật khẩu, mức 10), 100753, 100756, 100793; Cisco → 100793 và luật gốc 4724, nhận đúng hãng `cisco-ios` và tên `sw-core`.
  - **Webshell trên WEB01 (môi trường mô phỏng)**: 100730, 100731, 100732, 100733 đều báo trong khoảng 1 giây.
  - **Máy Debian 12 dùng một lần**, có Wazuh agent thật, chạy đúng lệnh trên trang: nhận đủ xác nhận 100790/100791 và các luật 100701–100703, 100711, 100713, 100717, 100721, 100722.
- Lưu ý vận hành:
  - Đối số lệnh có dấu cách bị auditd ghi dạng hex. Luật không dựa vào chuỗi lệnh dài; ngăn chi tiết cảnh báo giải hex ra cho người đọc.
  - Theo dõi tệp của auditd không chạy trên ổ overlay của container. Gói Máy chủ Linux dành cho máy chủ / máy ảo thật.
  - Cài thêm phần mềm sau này (sudo, SSH, cron) thì chạy lại lệnh cài: script chỉ theo dõi đường dẫn đang có.

## Tài nguyên và tối ưu (đo trên bản dùng thử local, Docker Desktop, 2026-12-13)
| | Wazuh mặc định | VNCyberEye |
|---|---|---|
| Đĩa của manager (`wazuh_queue`) | 13,88 GB khi bật quét lỗ hổng (feed CVE) | như nhau; 369 MB nếu `VULN_DETECTION=no` |
| Bản sao alert phía manager | `alerts.json` + `alerts.log` (trùng nhau), giữ mãi | chỉ `alerts.json`, giữ 7 ngày (cron); indexer là nguồn chính |
| Chỉ mục alert | 3 shard/ngày, nén thường | 1 shard/ngày, `best_compression` (−30% trên 102.733 alert) |
| Mất log khi dồn 20.000 dòng | 65% | 0 |
| RAM manager | 527 MiB | 488 MiB |

RAM còn lại chủ yếu là OpenSearch (~1,1 GiB với heap 512 MB; máy chủ thật nên đặt ≥1 GB) và 5 tiến trình Python của Wazuh API (~380 MB, số tiến trình gắn cứng trong mã Wazuh). Giảm sâu hơn cần thay thành phần của Wazuh, chưa làm.
Giữ alert có thời hạn: `ALERT_RETENTION_DAYS=<ngày>` trong `.env` rồi `./security-init.sh` (mặc định giữ mãi).

## Tệp cấu hình
- `suricata/vncybereye.rules` — rule Suricata tiếng Việt (sid 9000001–9000010)
- `wazuh/vncybereye_rules.xml` — rule Wazuh tiếng Việt (100100–100220); `ai-guard/wazuh/cybereye_aiguard_rules.xml` — kiểm soát AI (100300–100419); `wazuh/vncybereye_audit_rules.xml` — nhật ký hoạt động người dùng dashboard (100600–100649)
- `wazuh/local_internal_options.conf` — 2 tham số nội bộ Wazuh, **đã đo** (`local/check-burst.sh`, bản dùng thử local, Docker Desktop):
  | | mặc định | đã chỉnh |
  |---|---|---|
  | 20.000 dòng log đến một lần (`logcollector.queue_size` 1024 → 131072) | **mất 12.942 (65%)** — chỉ còn dòng WARNING *queue is full* | 0 mất |
  | 10 đợt × 8 lần sai khoá → luật tương quan 100407 (`analysisd.rule_matching_threads` 0 → 1) | bật 4/10 | 10/10 |
  | 10 đợt dò mật khẩu SSH nhiều phiên → 100220 | (trước đây trượt ~2/7 lần chạy thật) | 10/10 |
  | thời gian xử lý hết 20.000 sự kiện | 22,1 s (1 lần đo) | 11,8 s (2 lần đo) |

  Nguyên nhân tương quan trượt: nhiều luồng khớp luật cùng đếm trước khi sự kiện của nhau được ghi nhận. `wazuh-logtest` (một phiên, tuần tự) không tái hiện được — chỉ đo trên pipeline thật mới thấy.
- `mo-phong/ai-gateway/gateway.yml` — gateway mẫu của môi trường mô phỏng (phần `dlp:` giống hệt `ai-guard/gateway/gateway.yml`, có kiểm thử); `mo-phong/ai-mock/` — "dịch vụ AI bên ngoài" giả lập, `GET http://10.66.0.210:8080/_last` cho xem đúng nội dung nó nhận được
- `zeek/vncybereye.zeek` — log JSON; `Log::default_scope_sep="_"` là **bắt buộc**, vì `data.id` dạng object xung đột với template Wazuh
- `zeek/run.sh` — khởi động Zeek và **luôn tạo sẵn** 6 file log mà Wazuh đọc. Wazuh logcollector mở một file chưa có lúc manager khởi động thì đọc từ cuối, nên mất cả loạt sự kiện đầu (tái hiện trên bản dùng thử local: mất 6/6 phiên SSH sau xoay log + recreate manager; có `run.sh` thì mất 0/6). Thêm nguồn log Zeek vào `wazuh/localfile.xml` thì thêm tên vào `LOGS` trong `run.sh` (có kiểm thử).
- Sau khi sửa rule hoặc ossec.conf: `docker compose up -d --force-recreate wazuh.manager` (lệnh restart không nạp lại cấu hình)
- Dọn log: /etc/cron.d/vncybereye

## Kiểm thử
`tests/run.sh` (không đụng tới hệ thống đang chạy, không cần mạng): chạy mọi rule trên **engine Wazuh 4.14.11 thật** (`wazuh-logtest` trong image `wazuh/wazuh-manager`), kiểm tra SSO (chữ ký, hết hạn, dùng lại token, quyền của user tạo ra), bundle Việt hoá và bản dịch ICU, `backfill.py`, agent + gateway CyberEye-aiguard (API và web), extension trình duyệt (logic + E2E trên Chromium thật nếu đã `npm i` trong `ai-guard/browser/test/e2e`). `tests/run.sh quick` bỏ phần cần Docker/trình duyệt.
- Sửa rule hoặc thêm kịch bản → thêm case vào `tests/detection/cases.json` (mẫu log lấy đúng payload của `mo-phong/kich-ban/*.sh`).
- Luật CyberEye-aiguard Gateway được kiểm thử bằng **sự kiện thật do gateway sinh** (`tests/detection/fixtures/aiguard_gateway.jsonl`, do `TestWazuhFixture` trong `ai-guard/agent` sinh; đổi định dạng sự kiện mà quên cập nhật thì test Go hỏng). Cập nhật: `cd ai-guard/agent && UPDATE_FIXTURES=1 go test -run TestWazuhFixture`.
- Luật CyberEye-aiguard trên máy trạm (tiến trình AI, lệnh do AI chạy, kết nối, kiểm kê, chính sách, sức khoẻ agent, Data Guard) dùng cùng cách: `tests/detection/fixtures/aiguard_endpoint.jsonl` do `TestWazuhEndpointFixture` sinh, bằng cách gọi đúng các hàm ghi sự kiện của agent (có kết thúc tiến trình thật). Mọi luật AI có ca kiểm thử, trừ luật gốc mức 0. Ca kiểm thử đã tìm ra hai lỗi:
  - Luật "lặp lại" dùng `if_matched_sid` không đếm được sự kiện dừng ở luật con. Hệ quả: gửi tài liệu TỐI MẬT nhiều lần (100404/100414) không có cảnh báo lặp lại (100408/100419), và AI bị cấm cứ bị kết thúc rồi mở lại cũng không có. Sửa: Gateway/web đếm theo nhóm; tiến trình có thêm 100362.
  - Dữ liệu thật trên laptop: Word/PowerPoint kết nối `m365.cloud.microsoft` (trang AI dạng web) bị báo mức 8 "ứng dụng lạ gọi API AI" (~46 lần/tuần). Sửa: 100322 chỉ cho tên miền API; tên miền web chuyển sang 100325, mức 4.
  - Luật auditd (100380/100381) và Fibratus (100370) kiểm bằng dòng log tự viết, chưa đo trên máy Linux/Windows thật.
- Độ tin cậy pipeline thật (mất log khi dồn, tương quan): `source local/env.sh; ./local/check-burst.sh` trên bản dùng thử local.
- `vi_overwrite_rules.xml` được so với rule gốc: chỉ được khác `<description>`, và chỉ có **một** `<description>` (rule gốc 40112, 31151, 31152 chia mô tả làm 2 thẻ; dịch thẻ đầu thì đuôi tiếng Anh vẫn còn). Nâng cấp Wazuh mà kiểm thử này báo lỗi → sinh lại file overwrite.
- VNCyberEye: `tests/vncybereye/vncybereye.test.js` (máy chủ plugin chạy trong khung giả lập OSD: phân quyền, token run_as, kiểm tra đầu vào, từ điển, bản dựng, CSS chỉ trong `.vce`) và `tests/vncybereye/e2e.mjs` (Chromium thật + đúng bundle plugin + indexer/Wazuh API giả: 21 bước, kể cả **100% chữ giao diện là tiếng Việt** và HTML trong log không chạy). Trên hệ thống đang chạy: `LIVE=https://vncybereye.localhost LIVE_USER=viewer LIVE_PASS=… node tests/vncybereye/e2e.mjs`.

## Đăng nhập một lần (SSO) từ cổng bên ngoài
Tuỳ chọn: cho người dùng của cổng thông tin nội bộ của đơn vị vào VNCyberEye (chỉ xem) không cần mật khẩu riêng.
- Cổng ký một token HMAC-SHA256 `{u, n, exp, j}` (hạn tối đa 120 giây, mỗi `j` chỉ dùng 1 lần) bằng `SSO_SECRET`, rồi mở `https://<tên-miền>/sso?t=<payload>.<chữ-ký>` (base64url).
- Dịch vụ `sso` (`sso/server.js`) kiểm tra token, tạo hoặc cập nhật user indexer `<SSO_USER_PREFIX><username>` với backend role `SSO_BACKEND_ROLE` và mật khẩu ngẫu nhiên mới mỗi lần, đăng nhập hộ rồi chuyển cookie sang trình duyệt.
- Biến trong `.env`: `SSO_SECRET` (≥32 ký tự, `setup.sh` tự tạo), `SSO_USER_PREFIX` (mặc định `sso.`), `SSO_BACKEND_ROLE` (mặc định `sso_viewer`), `SSO_PORTAL_URL` (liên kết "quay lại" trên trang lỗi).
- Phân quyền (`./security-init.sh`, chạy lại được nhiều lần):
  - indexer: role `soc_viewer` chỉ được đọc `wazuh-*` và `.kibana`, không ghi được gì
  - Wazuh API: role `readonly`
  - `viewer` dùng cùng bộ quyền này. Chỉ tài khoản `admin` (đăng nhập trực tiếp) mới có quyền quản trị.
- Traefik: route `vncybereye-sso` (`Host(<tên-miền>) && PathPrefix(/sso)`, priority 100) → `vncybereye-sso:8080`.

## Việt hoá
- Giao diện: locale `vi-VN`, gồm `i18n/vi-VN.json` (5.068 id — toàn bộ chuỗi i18n của Wazuh Dashboard 4.14.11: menu, module Wazuh, Khám phá, thanh truy vấn, bộ lọc, timepicker, khung giao diện). Toàn bộ nhãn điều hướng và phần lớn văn bản giao diện đã Việt hoá: **Bảng điều khiển**, **Khám phá**, **Mẫu chỉ mục**, **Không gian làm việc**, **Trình đơn**, **Dòng thời gian**…; chỉ giữ nguyên tên sản phẩm/thuật ngữ (OpenSearch Dashboards, Agent, Docker, MITRE ATT&CK, NIST 800-53…). File được mount vào `plugins/wazuhCore` và nạp qua `.i18nrc.json`. Muốn dịch thêm: chạy `i18n/extract.js` để lấy id, rồi thêm vào `i18n/vi*.tsv`.
- Thiết lập cố định cho mọi người dùng, nằm trong `uiSettings.overrides` (`i18n/dashboard-overrides.yml`, đã chèn vào `config/wazuh_dashboard/opensearch_dashboards.yml`): múi giờ Asia/Ho_Chi_Minh, ngày `DD/MM/YYYY`, khoảng thời gian nhanh bằng tiếng Việt. Các setting Wazuh hay ghi cũng được cố định, nhờ vậy tài khoản chỉ đọc không còn lỗi "Unable to update UI setting 403".
- Mô tả rule: `wazuh/vncybereye_rules.xml` (luật của VNCyberEye) và `wazuh/vi_overwrite_rules.xml` (ghi đè `overwrite="yes"` mô tả của 58 rule có sẵn hay gặp: sshd, PAM, web, FIM, SCA, lỗ hổng, agent).

## Việt hoá chuỗi viết cứng của Wazuh

Wazuh có ~1.925 chuỗi viết cứng (không qua i18n). Bản dịch ở `i18n/hardcoded-vi.json`; bundle đã vá ở `i18n/bundles/` được mount đè lên `plugins/wazuh{,Core}/target/public`. Chỉ vá các vị trí hiển thị (`title`, `label`, `name`, `displayAsText`, `desc`, `columnHeader`, con của `createElement`…); chuỗi dùng để so sánh/khóa vẫn giữ tiếng Anh để không hỏng logic.
Chỉ thay chuỗi ở vị trí hiển thị (title/label/name/description/children…); chuỗi dùng để so sánh/khóa bị loại (`i18n/src/filter.py`).
**Trang đăng nhập (12/2026, phản hồi "nhìn rối quá").** Trước đây trang chồng 4 lớp chữ: logo và khẩu hiệu tiếng Anh của Wazuh, tiêu đề, phụ đề dài 2 dòng, rồi nút "Log in". Giờ chỉ còn:
- logo VNCyberEye (`brand/logo-login.svg`, chữ trắng cho nền xanh);
- một dòng "Đăng nhập bằng tài khoản VNCyberEye được cấp";
- ô "Tên đăng nhập"/"Mật khẩu" và nút "Đăng nhập". Sai mật khẩu thì báo lỗi tiếng Việt.

Cấu hình do `i18n/login_brand.py` ghi vào `opensearch_dashboards.yml`, logo nhúng dạng data URI, chạy lại được nhiều lần. `setup.sh` và `deploy-update.sh` tự gọi script này. Nút và ô nhập nằm trong `i18n/bundles/securityDashboards/`.

**Thương hiệu VNCyberEye trong dashboard.**
- `brand/build_dashboard.py` + `brand/render_png.mjs` sinh bộ logo và favicon cùng tên tệp với Wazuh. Thư mục được mount đè lên `assets/{logos,favicons}`, nên màn hình chờ ("Đang tải…", có cung radar quay), logo góc trái, icon tab và PWA đều là VNCyberEye. Tên tab là "VNCyberEye" (`opensearchDashboards.branding.applicationTitle`).
- Trang đăng nhập dùng nền xanh đêm và khung trắng bo góc: `i18n/dashboard-core/login.css`.
- **Phá cache:** dashboard cho trình duyệt giữ bundle 1 năm. `i18n/dashboard_core.py` đổi `build.number` theo nội dung bundle, nên mỗi lần vá thì URL bundle đổi và mọi người nhận bản mới khi tải lại. Sau khi sửa bất kỳ tệp nào trong `i18n/bundles`, phải chạy lại script này; test tĩnh sẽ báo nếu quên.

**Trang bên trong Wazuh (vòng 2, 12/2026).** Plugin Wazuh dựng trang React *ngoài* I18nProvider của OpenSearch Dashboards, nên mọi nhãn qua i18n (của chính Wazuh, của thanh lọc/truy vấn nhúng lại và của thư viện giao diện EUI/OUI) đều hiện chữ mặc định tiếng Anh, dù `vi-VN.json` đã có bản dịch. Ba script vá chữ mặc định bằng bản dịch cùng id, giữ nguyên biến `{x}`/ICU, và chạy lại nhiều lần không đổi kết quả:
- `i18n/patch_wazuh_i18n.py`: vá bundle Wazuh. Gồm `defaultMessage`, tiêu đề biểu đồ "Top N …"/IT hygiene/lỗ hổng, nhãn cột và nút (Quản lý tệp luật, Thêm tệp bộ giải mã mới, Tạo báo cáo, Xuất (đã định dạng), Chọn agent…).
- `i18n/patch_osd_data.py`: vá plugin lõi `data` (thanh lọc "Thêm bộ lọc", truy vấn), mount nguyên thư mục `i18n/bundles/osd-data`.
- `i18n/patch_eui.py` + `i18n/eui-vi.json`: vá `osd-ui-shared-deps.@elastic.js` (458 nhãn EUI/OUI: Làm mới, Số dòng mỗi trang, Sắp xếp trường, Toàn màn hình…).

Đo bằng `tests/dashboard/crawl.mjs` (đăng nhập thật, 16 trang Wazuh; `TABS=1` để bấm qua cả tab con):
- Trang chính: 66 lần hiện chuỗi giao diện tiếng Anh (26 chuỗi khác nhau) → **0**.
- Tính cả tab con: còn lại chủ yếu là **dữ liệu chuẩn** chứ không phải giao diện: tên kỹ thuật MITRE ATT&CK (189, giữ nguyên tên chuẩn quốc tế) và nội dung yêu cầu PCI DSS (~40).

`tests/test_static.py` chặn hồi quy. Kiểm tra rằng:
- chuỗi tiếng Anh cũ không quay lại;
- bundle khớp bảng dịch hiện tại (sửa bản dịch mà quên chạy lại script thì test hỏng);
- mount đúng chỗ;
- image vẫn là `wazuh-dashboard:4.14.11`.

**Khi nâng cấp Wazuh:**
- Bỏ các dòng mount `i18n/bundles` trong compose.yml.
- Copy bundle mới ra.
- Chạy lại `extract.py → filter.py → patch.py`, rồi `patch_wazuh_i18n.py`, `patch_osd_data.py <thư mục data/target/public>` và `patch_eui.py <osd-ui-shared-deps.@elastic.js>`. Nén `.br/.gz` được làm tự động.
- **Không** giữ bundle cũ với image mới: dashboard sẽ trắng trang.
Bundle được cache 1 năm (cùng build number) → người đã mở trước đó cần xoá cache trình duyệt.

## Quét lỗ hổng

Mặc định bật (`VULN_DETECTION=yes`): Wazuh đối chiếu phần mềm cài trên từng máy với feed CVE và hiện kết quả ở trang **Lỗ hổng**. Lần đầu Wazuh tải feed (~13 GB, mất một lúc).
Máy chủ ít đĩa: đặt `VULN_DETECTION=no` trong `.env`, chạy `python3 wazuh/manager_conf.py config/wazuh_cluster/wazuh_manager.conf` rồi `docker compose up -d --force-recreate wazuh.manager`; có thể xoá feed cũ ở `/var/ossec/queue/vd` trong container manager.

## CyberEye-aiguard (giám sát dùng AI trên máy trạm)
Ba lớp, cùng một bộ luật DLP và cùng log về Wazuh (rule `ai-guard/wazuh/cybereye_aiguard_rules.xml`, 100300–100419, đã mount vào manager):
- **Máy trạm** — agent `ai-guard/agent` (Go, Windows/macOS/Linux) nhận diện và kiểm soát công cụ AI (Claude Code, Codex, Gemini CLI, OpenCode…). Xem `docs/CyberEye-aiguard.md`.
- **API** — CyberEye-aiguard Gateway (`cybereye-aiguard gateway`, `ai-guard/gateway/README.md`): SDK/CLI/agent AI trỏ vào gateway; gateway che/chặn dữ liệu mật trước khi gửi ra ngoài, giữ khoá thật của đơn vị.
- **Chat web** — extension `ai-guard/browser` (ép cài qua chính sách Chrome/Edge) hỏi gateway `/web/v1/*` trước khi câu hỏi / văn bản dán / file được gửi; chặn hẳn trang AI không được phép. Xem `ai-guard/browser/README.md`.

Trong môi trường mô phỏng: dịch vụ `ai-gateway` + `mophong-ai`, kịch bản 09.

## Môi trường tấn công mô phỏng (tuỳ chọn)

Bật bằng `./setup.sh --mo-phong` (hoặc thêm `COMPOSE_PROFILES=mo-phong` vào `.env`). Gồm mạng Docker cô lập `10.66.0.0/24` (`internal: true`, không ra Internet), các máy giả lập, agent của chúng, CyberEye-aiguard Gateway mẫu và 9 kịch bản tấn công. Dùng để trình diễn, kiểm tra luật phát hiện sau khi cập nhật, và diễn tập cho đội vận hành. Khi bật, đặt `SENSOR_IFACE=br-mophong` và `HOME_NET=[10.66.0.0/25]` để Suricata/Zeek nghe mạng mô phỏng (`setup.sh --mo-phong` tự đặt nếu `.env` chưa có).

### Kịch bản
```bash
cd /opt/vncybereye
./mo-phong.sh list            # danh sách kịch bản
./mo-phong.sh run 3           # chạy kịch bản 3 (SQLi)
./mo-phong.sh all             # chạy cả 9 kịch bản, mỗi kịch bản cách nhau 20 giây
```

| Kịch bản | Máy chạy | Phát hiện chính |
|---|---|---|
| 01 Quét ping/cổng | mophong-attacker | Suricata 9000001/2, ET SCAN; Zeek 100210 |
| 02 Dò mật khẩu SSH | mophong-attacker | Suricata 9000003; Zeek 100219, 100220 (nhiều phiên), **100218 (thành công)** |
| 03 SQL Injection | mophong-attacker | Suricata 9000004/5 + ET; Zeek 100213/100215 |
| 04 Path traversal | mophong-attacker | Suricata 9000006 + ET; Zeek 100214 |
| 05 DNS tunneling | mophong-nhanvien | Suricata 9000007; Zeek 100212 |
| 06 Beacon C2 | mophong-nhanvien | Suricata 9000008/10 + ET gate.php; Zeek 100216/100217 |
| 07 Mật khẩu rõ | mophong-nhanvien | Suricata 9000009 |
| 08 Webshell | mophong-attacker | FIM thời gian thực trên web root WEB01 (agent 001) |
| 09 Rò rỉ dữ liệu qua AI (API + chat web) | mophong-nhanvien | CyberEye-aiguard Gateway: 100402 (che mật khẩu), **100404** (TỐI MẬT / trích đoạn tài liệu mật), 100407 (dò khoá); web: 100412–100415, 100417 (trang AI bị cấm) |

### Máy mô phỏng và agent
| Máy | IP | Agent | Log đưa vào Wazuh |
|---|---|---|---|
| WEB01 (nginx) | 10.66.0.10 | 001 | access/error log, FIM thời gian thực trên web root |
| DNS01 (dnsmasq) | 10.66.0.20 | 003 | inventory, SCA |
| SRV-SSH01 (sshd) | 10.66.0.30 | 002 | auth.log (sshd/PAM) |
| KT-PC07 (nhân viên) | 10.66.0.50 | 004 | inventory, SCA |
| AIGW01 (CyberEye-aiguard Gateway) | 10.66.0.40 | – (manager đọc `logs/ai-gateway/events.json`) | mọi yêu cầu AI qua API + kiểm tra của extension chat web |
| Dịch vụ AI bên ngoài (giả lập) | 10.66.0.210 | – | – |
| Wazuh manager | 10.66.0.5 | 000 | Suricata, Zeek |
| Kẻ tấn công | 10.66.0.128/25 (mặc định .200) | – | – |
| Máy chủ C2 | 10.66.0.201 | – | – |

Mỗi agent dùng chung network namespace với máy của nó (`network_mode: service:...`), nên IP agent trùng IP máy. Mã agent thay đổi mỗi lần cài lại (xem trang Máy giám sát).

Hai lỗi đã sửa (12/2026, có kiểm thử hồi quy `SimAgents`):
- Container agent bị tạo lại thì mất `client.keys` và xin đăng ký lại. Manager từ chối vì trùng tên ("has not been disconnected long enough"), nên máy **mất giám sát** tới 1 giờ. Cách sửa: `/var/ossec/etc` nằm trên volume `agent_*_etc`. `mo-phong/agent/restore-keys.sh` lấy lại khoá cũ từ manager (giữ nguyên mã máy); `setup.sh` và `deploy-update.sh` tự chạy script này.
- Container dừng ngang để lại `start-script-lock`, nên agent không bao giờ chạy lại dù container vẫn "Up". Cách sửa: `mo-phong/agent/00-clear-stale-lock` dọn khoá mỗi lần khởi động.

### Dữ liệu lịch sử để trình diễn
`backfill.py` nhân bản cảnh báo thật của các kịch bản thành 14 ngày dữ liệu: khoảng 26.000 cảnh báo, gồm các đợt tấn công từ nhiều IP, traffic nền, cuối tuần thưa hơn. Cách chạy lại có trong phần đầu file. Bản ghi được nạp thẳng vào `wazuh-alerts-4.x-YYYY.MM.DD`.

### Dữ liệu lỗ hổng mẫu

Máy mô phỏng là image Amazon Linux 2023 mới nên bộ quét Wazuh không ra CVE nào. `vuln_seed.py` nạp ~92 lỗ hổng mẫu (CVE thật, gắn vào gói có thật trong inventory, mô tả tiếng Việt) vào `wazuh-states-vulnerabilities-wazuh.manager`.
Dữ liệu nằm ở index riêng `wazuh-states-vulnerabilities-mophong` (Wazuh tự xoá dữ liệu nạp tay trong index của manager). Chạy lại an toàn (cùng _id, cùng dữ liệu): `cd /opt/vncybereye && python3 vuln_seed.py` — dùng khi Wazuh đồng bộ lại làm mất dữ liệu. Chỉ dùng cho môi trường mô phỏng; xoá: `DELETE wazuh-states-vulnerabilities-mophong`.
