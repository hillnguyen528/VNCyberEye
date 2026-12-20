# Changelog

Định dạng theo [Keep a Changelog](https://keepachangelog.com/vi/1.1.0/), phiên bản theo [Semantic Versioning](https://semver.org/lang/vi/).

## [1.0.0] — 2026-12-20

Bản phát hành mã nguồn mở đầu tiên.

### Có trong bản này
- **Nền tảng SOC một lệnh** (`setup.sh`): Wazuh 4.14 single-node, Suricata 7 (ET Open + luật tiếng Việt), Zeek LTS giám sát giao diện mạng của đơn vị (`SENSOR_IFACE`, khuyến nghị cổng SPAN); tự tạo mật khẩu, chứng chỉ, người dùng, phân quyền chỉ xem; quét lỗ hổng bật sẵn.
- **Plugin `vncybereye` trong Wazuh dashboard**: 10 trang tiếng Việt (Tổng quan, Cảnh báo, Máy giám sát, Thêm máy, Lỗ hổng, CIS/SCA, Toàn vẹn tệp, Kiểm soát AI, Tình trạng hệ thống, Hướng dẫn), giao diện theo IBM Carbon, biểu đồ có chế độ bảng số liệu.
- **Giải thích cảnh báo bằng lời thường**: "Điều này nghĩa là gì? / Nên làm gì?", MITRE ATT&CK tiếng Việt.
- **Thiết lập cho quản trị viên**: sửa `local_rules.xml` có kiểm tra logtest, cấu hình nhóm máy (`agent.conf`), lịch sử phiên bản và nhật ký kiểm toán.
- **Gói bảo vệ**: syslog thiết bị mạng, máy trạm Windows (chỉ cảnh báo).
- **Thêm máy không cần Internet**: bộ cài agent tải sẵn, kiểm SHA-512, mật khẩu đăng ký.
- **CyberEye-aiguard**: agent Go + gateway + extension trình duyệt giám sát và che dữ liệu nhạy cảm khi dùng AI; chính sách ký số, khoá bí mật không lên máy chủ.
- **Việt hoá Wazuh/OpenSearch Dashboards** (bản dịch ICU + chuỗi viết cứng).
- **Môi trường tấn công mô phỏng (tuỳ chọn, `./setup.sh --mo-phong`)**: mạng Docker cô lập, 9 kịch bản để trình diễn và kiểm tra phát hiện.
- **Tài liệu**: hướng dẫn sử dụng, tài liệu kỹ thuật, tài liệu CyberEye-aiguard.
- **SSO** từ cổng đăng nhập bên ngoài (tuỳ chọn, cấu hình qua `.env`).
- **Bộ kiểm thử** (`tests/run.sh`): tĩnh, SSO, plugin, extension, agent Go, phát hiện end-to-end.
- **Cập nhật an toàn** (`deploy-update.sh`): kiểm tra trước, sao lưu, tự khôi phục.

[1.0.0]: https://github.com/hillnguyen528/VNCyberEye/releases/tag/v1.0.0
