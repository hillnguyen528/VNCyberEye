# Danh mục luật phát hiện VNCyberEye

Sinh tự động bằng `scripts/tra_luat.py --markdown` từ mã nguồn. Mức: Thấp 0–6, Trung bình 7–11, Cao 12–14, Nghiêm trọng 15+. Luật mức 0 là luật gốc (chỉ để nhóm, không thành cảnh báo).


## VNCyberEye: Suricata, Zeek, tương quan

`wazuh/vncybereye_rules.xml`

| Mã | Mức | Mô tả |
|---|---|---|
| 100101 | 12 | Suricata [NGHIÊM TRỌNG]: $(alert.signature) / $(src_ip) → $(dest_ip):$(dest_port) |
| 100102 | 8 | Suricata [TRUNG BÌNH]: $(alert.signature) / $(src_ip) → $(dest_ip):$(dest_port) |
| 100103 | 5 | Suricata [THẤP]: $(alert.signature) / $(src_ip) → $(dest_ip):$(dest_port) |
| 100100 | 12 | Suricata [VCE]: $(alert.signature) / $(src_ip) → $(dest_ip):$(dest_port) |
| 100200 | 0 | Zeek: sự kiện mạng |
| 100201 | 3 | Zeek kết nối: $(id_orig_h) → $(id_resp_h):$(id_resp_p)/$(proto) [$(conn_state)] |
| 100202 | 3 | Zeek DNS: $(id_orig_h) hỏi $(query) ($(qtype_name)) → $(rcode_name) |
| 100203 | 3 | Zeek HTTP: $(id_orig_h) $(method) $(host)$(uri) → $(status_code) |
| 100204 | 3 | Zeek SSH: $(id_orig_h) → $(id_resp_h):$(id_resp_p) client=$(client) |
| 100205 | 3 | Zeek TLS: $(id_orig_h) → $(server_name) $(version) |
| 100206 | 6 | Zeek notice: $(note) - $(msg) |
| 100207 | 3 | Zeek: kết nối thất bại $(id_orig_h) → $(id_resp_h):$(id_resp_p) [$(conn_state)] |
| 100210 | 10 | Zeek: Phát hiện QUÉT CỔNG từ $(id_orig_h) (≥25 kết nối thất bại/60 giây) (≥25 lần / 60 s) |
| 100211 | 10 | Zeek: Nhiều phiên SSH liên tiếp từ $(id_orig_h) - nghi DÒ MẬT KHẨU (≥4 lần / 120 s) |
| 100218 | 13 | Zeek: ĐĂNG NHẬP SSH THÀNH CÔNG sau $(auth_attempts) lần thử từ $(id_orig_h) → $(id_resp_h) - nghi bị dò trúng mật khẩu |
| 100219 | 8 | Zeek: $(auth_attempts) lần thử đăng nhập SSH thất bại trong 1 phiên từ $(id_orig_h) |
| 100220 | 10 | Zeek: $(id_orig_h) mở nhiều phiên SSH, mỗi phiên thử mật khẩu nhiều lần - DÒ MẬT KHẨU (brute force) (≥3 lần / 120 s) |
| 100212 | 10 | Zeek: Nghi DNS TUNNELING - $(id_orig_h) truy vấn tên miền dài bất thường |
| 100213 | 10 | Zeek: SQL INJECTION trong URI từ $(id_orig_h): $(uri) |
| 100214 | 10 | Zeek: PATH TRAVERSAL từ $(id_orig_h): $(uri) |
| 100215 | 8 | Zeek: Công cụ tấn công web từ $(id_orig_h) (UA: $(user_agent)) |
| 100216 | 8 | Zeek: User-Agent lạ $(user_agent) từ $(id_orig_h) → $(host) |
| 100217 | 12 | Zeek: BEACON C2 định kỳ từ $(id_orig_h) → $(host) - máy có thể đã nhiễm mã độc (≥5 lần / 120 s) |

## CyberEye-aiguard (kiểm soát AI)

`ai-guard/wazuh/cybereye_aiguard_rules.xml`

| Mã | Mức | Mô tả |
|---|---|---|
| 100300 | 0 | CyberEye-aiguard: sự kiện |
| 100301 | 3 | AI hợp lệ: $(aiguard.tool.name) chạy trên $(aiguard.host) (người dùng $(aiguard.process.user)) |
| 100302 | 7 | AI chưa phân loại: $(aiguard.tool.name) chạy trên $(aiguard.host) (người dùng $(aiguard.process.user)) |
| 100303 | 10 | Vi phạm chính sách AI: $(aiguard.tool.name) chạy trên $(aiguard.host) (người dùng $(aiguard.process.user)) |
| 100304 | 12 | Đã chặn AI: kết thúc $(aiguard.tool.name) trên $(aiguard.host) (người dùng $(aiguard.process.user)) |
| 100305 | 13 | KHÔNG chặn được AI: $(aiguard.tool.name) trên $(aiguard.host) — cần xử lý thủ công |
| 100310 | 4 | $(aiguard.tool.name) thực thi $(aiguard.process.name) trên $(aiguard.host) |
| 100311 | 10 | AI Agent chạy công cụ rủi ro cao: $(aiguard.tool.name) → $(aiguard.process.name) trên $(aiguard.host) |
| 100320 | 3 | $(aiguard.tool.name) kết nối $(aiguard.network.domain) từ $(aiguard.host) |
| 100321 | 4 | Dùng AI qua trình duyệt: $(aiguard.network.domain) từ $(aiguard.host) (người dùng $(aiguard.process.user)) |
| 100322 | 8 | Ứng dụng chưa nhận diện gọi API AI: $(aiguard.process.name) → $(aiguard.network.domain) trên $(aiguard.host) |
| 100323 | 10 | AI bị cấm đang gửi dữ liệu: $(aiguard.tool.name) → $(aiguard.network.domain) trên $(aiguard.host) |
| 100324 | 6 | AI chưa phân loại kết nối $(aiguard.network.domain) trên $(aiguard.host) |
| 100325 | 4 | $(aiguard.process.name) mở dịch vụ AI dạng web $(aiguard.network.domain) trên $(aiguard.host) |
| 100330 | 3 | Kiểm kê AI: $(aiguard.tool.name) đã cài trên $(aiguard.host) ($(aiguard.inventory.path)) |
| 100331 | 5 | Kiểm kê AI: công cụ bị cấm $(aiguard.tool.name) đã cài trên $(aiguard.host) ($(aiguard.inventory.user)) |
| 100340 | 3 | CyberEye-aiguard nạp chính sách $(aiguard.policy_version) (chế độ $(aiguard.mode_vi)) trên $(aiguard.host) |
| 100341 | 12 | Chữ ký chính sách AI không hợp lệ trên $(aiguard.host) — nghi can thiệp trái phép |
| 100342 | 8 | CyberEye-aiguard không nạp được chính sách trên $(aiguard.host): $(aiguard.policy.error) |
| 100350 | 3 | CyberEye-aiguard hoạt động trên $(aiguard.host) (chế độ $(aiguard.mode_vi)) |
| 100351 | 9 | CyberEye-aiguard bị dừng trên $(aiguard.host) |
| 100352 | 9 | CyberEye-aiguard chạy không đủ quyền trên $(aiguard.host) — không thể chặn tiến trình |
| 100390 | 12 | AI truy cập dữ liệu được bảo vệ: $(aiguard.tool.name) → $(aiguard.data.path) trên $(aiguard.host) ($(aiguard.data.access)) |
| 100391 | 14 | AI truy cập tài liệu $(aiguard.data.level): $(aiguard.tool.name) → $(aiguard.data.path) trên $(aiguard.host) |
| 100392 | 12 | Đã chặn AI truy cập dữ liệu mật: kết thúc $(aiguard.tool.name) trên $(aiguard.host) ($(aiguard.data.path)) |
| 100393 | 14 | KHÔNG chặn được AI truy cập dữ liệu mật trên $(aiguard.host): $(aiguard.data.path) — cần xử lý ngay |
| 100395 | 3 | Tài liệu $(aiguard.data.level) trong vùng bảo vệ: $(aiguard.data.path) trên $(aiguard.host) |
| 100396 | 8 | Tài liệu $(aiguard.data.level) nằm NGOÀI vùng bảo vệ: $(aiguard.data.path) trên $(aiguard.host) ($(aiguard.data.owner)) |
| 100397 | 11 | Tài liệu $(aiguard.data.level) nằm NGOÀI vùng bảo vệ: $(aiguard.data.path) trên $(aiguard.host) ($(aiguard.data.owner)) |
| 100398 | 3 | Quét tài liệu mật trên $(aiguard.host): $(aiguard.scan.files) file, $(aiguard.scan.classified) tài liệu mật ($(aiguard.scan.new) mới) |
| 100400 | 2 | CyberEye-aiguard Gateway: $(aiguard.gateway.user) gửi câu hỏi tới $(aiguard.gateway.provider)/$(aiguard.gateway.model) |
| 100401 | 5 | CyberEye-aiguard Gateway ghi nhận dữ liệu nhạy cảm trong câu hỏi của $(aiguard.gateway.user): $(aiguard.dlp.rules) |
| 100402 | 7 | CyberEye-aiguard Gateway đã che dữ liệu nhạy cảm trước khi gửi $(aiguard.gateway.provider): $(aiguard.dlp.rules) ($(aiguard.gateway.user)) |
| 100403 | 10 | CyberEye-aiguard Gateway CHẶN câu hỏi của $(aiguard.gateway.user) gửi $(aiguard.gateway.provider): $(aiguard.dlp.top_rule) |
| 100404 | 13 | Cố gửi tài liệu $(aiguard.dlp.top_level) cho AI bên ngoài: $(aiguard.gateway.user) ($(aiguard.dlp.top_rule)) — đã chặn |
| 100405 | 6 | CyberEye-aiguard Gateway từ chối yêu cầu của $(aiguard.gateway.user): $(aiguard.result_vi) |
| 100406 | 6 | CyberEye-aiguard Gateway: khoá truy cập không hợp lệ từ $(aiguard.gateway.client_ip) |
| 100407 | 10 | CyberEye-aiguard Gateway: dò khoá truy cập liên tục từ $(aiguard.gateway.client_ip) (≥8 lần / 120 s) |
| 100408 | 12 | $(aiguard.gateway.user) bị chặn gửi dữ liệu nhạy cảm cho AI nhiều lần trong 10 phút — cần làm việc với người dùng (≥5 lần / 600 s) |
| 100409 | 2 | CyberEye-aiguard Gateway: $(aiguard.gateway.user) gửi $(aiguard.gateway.requests) yêu cầu tới $(aiguard.gateway.provider)/$(aiguard.gateway.model) |
| 100410 | 2 | Chat AI web: $(aiguard.gateway.user) gửi $(aiguard.gateway.kind_vi) lên $(aiguard.gateway.site) |
| 100411 | 5 | Chat AI web: dữ liệu nhạy cảm trong nội dung $(aiguard.gateway.user) gửi lên $(aiguard.gateway.site): $(aiguard.dlp.rules) |
| 100412 | 7 | Chat AI web: đã che $(aiguard.dlp.rules) trước khi $(aiguard.gateway.user) gửi lên $(aiguard.gateway.site) |
| 100413 | 10 | Chat AI web: CHẶN $(aiguard.gateway.user) gửi $(aiguard.gateway.kind_vi) lên $(aiguard.gateway.site): $(aiguard.dlp.top_rule) |
| 100414 | 13 | Cố đưa tài liệu $(aiguard.dlp.top_level) lên chat AI $(aiguard.gateway.site): $(aiguard.gateway.user) ($(aiguard.dlp.top_rule)) — đã chặn |
| 100415 | 6 | Chat AI web: từ chối $(aiguard.gateway.user) trên $(aiguard.gateway.site): $(aiguard.result_vi) |
| 100416 | 2 | Chat AI web: $(aiguard.message) |
| 100417 | 7 | $(aiguard.gateway.user) mở trang AI bị cấm $(aiguard.gateway.site) — extension đã chặn |
| 100418 | 8 | Extension của $(aiguard.gateway.user) không liên lạc được CyberEye-aiguard Gateway ($(aiguard.gateway.site)) — kiểm tra mạng / gateway |
| 100419 | 12 | $(aiguard.gateway.user) bị chặn đưa dữ liệu nhạy cảm lên chat AI web nhiều lần trong 10 phút — cần làm việc với người dùng (≥5 lần / 600 s) |
| 100360 | 12 | Vi phạm chính sách AI lặp lại trên $(aiguard.host) (≥3 lần / 10 phút) (≥3 lần / 600 s) |
| 100361 | 12 | AI Agent chạy liên tục công cụ rủi ro cao trên $(aiguard.host) (≥5 lần / 5 phút) (≥5 lần / 300 s) |
| 100362 | 12 | AI bị cấm liên tục được mở lại trên $(aiguard.host) dù đã bị kết thúc (≥3 lần / 10 phút) — cần làm việc với người dùng (≥3 lần / 600 s) |
| 100370 | 10 | Fibratus: $(win.system.message) |
| 100380 | 7 | auditd: thực thi công cụ AI $(audit.exe) trên $(agent.name) (auid $(audit.auid)) |
| 100381 | 6 | auditd: truy cập cấu hình/khoá API của công cụ AI: $(audit.file.name) trên $(agent.name) |

## Nhật ký hoạt động dashboard

`wazuh/vncybereye_audit_rules.xml`

| Mã | Mức | Mô tả |
|---|---|---|
| 100600 | 0 | VNCyberEye: nhật ký hoạt động người dùng |
| 100603 | 5 | VNCyberEye: đăng nhập dashboard thất bại từ $(vce_audit.ip) |
| 100602 | 3 | VNCyberEye: $(vce_audit.user) — $(vce_audit.action) từ $(vce_audit.ip) |
| 100607 | 6 | VNCyberEye: $(vce_audit.user) bị từ chối khi $(vce_audit.action) |
| 100609 | 12 | VNCyberEye: $(vce_audit.user) thay đổi tài khoản / phân quyền ($(vce_audit.target)) |
| 100606 | 9 | VNCyberEye: $(vce_audit.user) — $(vce_audit.action) $(vce_audit.target) |
| 100605 | 5 | VNCyberEye: $(vce_audit.user) — $(vce_audit.action) $(vce_audit.target) |
| 100601 | 3 | VNCyberEye: $(vce_audit.user) — $(vce_audit.action) |
| 100610 | 4 | VNCyberEye: $(vce_audit.user) — $(vce_audit.action) không thành công |
| 100604 | 10 | VNCyberEye: nhiều lần đăng nhập dashboard thất bại từ $(vce_audit.ip) (có thể dò mật khẩu) (≥5 lần / 120 s) |
| 100608 | 10 | VNCyberEye: $(vce_audit.user) liên tục bị từ chối quyền (có thể đang dò quyền) (≥10 lần / 300 s) |

## Gói bảo vệ

`wazuh/vncybereye_packs_rules.xml`

| Mã | Mức | Mô tả |
|---|---|---|
| 100790 | 3 | Đã cài gói bảo vệ Máy chủ Linux: luật auditd đã nạp, nhật ký về tới máy chủ |
| 100791 | 3 | Đã cài gói bảo vệ Máy chủ web: giám sát lệnh do máy chủ web chạy, nhật ký về tới máy chủ |
| 100792 | 8 | Cài gói bảo vệ CHƯA xong trên máy — xem lý do (why=…) trong bản ghi gốc |
| 100700 | 3 | Lệnh quyền root: $(audit.exe) (người đăng nhập auid $(audit.auid), phiên $(audit.session)) |
| 100701 | 10 | Công cụ dò quét / mạng chạy bằng quyền root: $(audit.exe) (auid $(audit.auid)) |
| 100702 | 12 | Tắt bảo vệ / giám sát trên máy: $(audit.execve.a0) $(audit.execve.a1) $(audit.execve.a2) (auid $(audit.auid)) |
| 100703 | 10 | Đặt bit SUID/SGID cho tệp: $(audit.execve.a2) (auid $(audit.auid)) |
| 100710 | 8 | Tệp tài khoản hệ thống bị sửa: $(audit.file.name) bởi $(audit.exe) (auid $(audit.auid)) |
| 100711 | 12 | Cấu hình sudo bị sửa: $(audit.file.name) bởi $(audit.exe) (auid $(audit.auid)) — có thể cấp quyền root trái phép |
| 100712 | 8 | Cấu hình SSH server bị sửa: $(audit.file.name) bởi $(audit.exe) (auid $(audit.auid)) |
| 100713 | 10 | Lịch chạy tự động / dịch vụ bị thêm hoặc sửa: $(audit.file.name) bởi $(audit.exe) (auid $(audit.auid)) |
| 100714 | 4 | Lịch chạy / dịch vụ đổi do trình quản lý gói hoặc systemctl: $(audit.file.name) ($(audit.exe)) |
| 100715 | 12 | Nạp / gỡ module nhân Linux do người dùng: $(audit.exe) (auid $(audit.auid)) — rootkit thường dùng cách này |
| 100716 | 3 | Hệ thống nạp module nhân: $(audit.exe) |
| 100717 | 10 | Khoá đăng nhập SSH bị thêm / sửa: $(file) — có thể là cửa hậu đăng nhập không cần mật khẩu |
| 100720 | 5 | Máy chủ web chạy chương trình $(audit.exe) |
| 100721 | 8 | Máy chủ web mở trình lệnh $(audit.exe) — xem lệnh chạy tiếp theo |
| 100722 | 12 | Máy chủ web chạy lệnh dò thông tin / tải về / kết nối ra ngoài: $(audit.exe) $(audit.execve.a1) — nghi bị chèn webshell |
| 100730 | 12 | Tệp mã chạy được MỚI trong thư mục web: $(file) — nghi webshell |
| 100731 | 8 | Mã nguồn web bị sửa: $(file) — đối chiếu với lịch cập nhật website |
| 100732 | 13 | Tệp mã chạy được MỚI trong thư mục tải lên / ảnh của website: $(file) — gần như chắc chắn là webshell |
| 100733 | 10 | Tệp cấu hình máy chủ web trong thư mục website bị thêm / sửa: $(file) — có thể dùng để chạy mã ẩn trong tệp ảnh |
| 100740 | 3 | Gửi biểu mẫu đăng nhập web $(url) từ $(srcip) (mã $(id)) |
| 100741 | 10 | Dò mật khẩu trang đăng nhập web: $(srcip) gửi ≥12 lần đăng nhập trong 2 phút ($(url)) (≥12 lần / 120 s) |
| 100770 | 3 | Đã cài gói bảo vệ Máy tính Windows: chính sách ghi nhận đã bật, nhật ký về tới máy chủ |
| 100771 | 8 | Cài gói bảo vệ trên máy Windows CHƯA xong — xem lý do (why=…) trong sự kiện gốc |
| 100772 | 12 | PowerShell chạy đoạn lệnh nguy hiểm trên $(win.system.computer): tải mã từ mạng rồi chạy / vô hiệu bảo vệ / đánh cắp mật khẩu |
| 100773 | 12 | Windows Defender bị tắt bảo vệ thời gian thực trên $(win.system.computer) |
| 100774 | 12 | Windows Defender bị tắt quét phần mềm gián điệp / virus trên $(win.system.computer) |
| 100775 | 12 | Windows Defender được thêm mục bỏ qua trên $(win.system.computer): $(win.eventdata.newValue) |
| 100777 | 6 | Gắn ổ lưu trữ ngoài (USB / điện thoại) vào $(win.system.computer): $(win.eventdata.deviceDescription) |
| 100778 | 3 | Thiết bị ngoại vi gắn vào $(win.system.computer): $(win.eventdata.deviceDescription) ($(win.eventdata.className)) |
| 100779 | 12 | Dịch vụ mới chạy từ thư mục người dùng / thư mục tạm hoặc qua trình lệnh trên $(win.system.computer): $(win.eventdata.serviceName) → $(win.eventdata.imagePath) |
| 100780 | 12 | Nhật ký bảo mật Windows bị xoá trên $(win.system.computer) (bởi $(win.eventdata.subjectUserName)) |
| 100781 | 12 | Chương trình mới được đặt vào thư mục Khởi động (tự chạy khi đăng nhập): $(file) |
| 100782 | 13 | Tệp mang dấu hiệu mã độc tống tiền xuất hiện trong thư mục người dùng: $(file) |
| 100783 | 2 | Tài liệu người dùng bị sửa: $(file) |
| 100784 | 12 | Hơn 40 tài liệu người dùng bị sửa trong 1 phút trên cùng một máy — nghi mã độc tống tiền đang mã hoá tệp (≥40 lần / 60 s) |
| 100760 | 2 | Nhật ký từ thiết bị mạng (chưa có luật riêng) |
| 100761 | 3 | Thiết bị mạng đang gửi nhật ký (đã nhận ≥100 dòng chưa có luật riêng) (≥100 lần / 86400 s) |
| 100793 | 3 | Thiết bị mạng gửi dòng thử: nhật ký đã về tới máy chủ VNCyberEye |
| 100750 | 3 | Đăng nhập quản trị thiết bị mạng thành công |
| 100751 | 5 | Đăng nhập thiết bị mạng thất bại |
| 100752 | 10 | Dò mật khẩu thiết bị mạng: ≥5 lần đăng nhập thất bại trong 2 phút (≥5 lần / 120 s) |
| 100753 | 6 | Cấu hình thiết bị mạng bị thay đổi |
| 100754 | 3 | Lệnh quản trị được chạy trên thiết bị mạng |
| 100755 | 10 | Thiết bị mạng bị xoá cấu hình / đổi firmware / xoá hoặc tắt nhật ký |
| 100756 | 8 | Tài khoản / mật khẩu quản trị thiết bị mạng bị thêm hoặc đổi |
| 100757 | 6 | Thiết bị mạng khởi động lại / mất điện |
| 100758 | 4 | Cổng / giao diện mạng của thiết bị bị ngắt |
