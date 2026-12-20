# Từ điển (giải thích bằng lời thường)

| Từ | Nghĩa |
|---|---|
| SIEM | Hệ thống gom nhật ký từ nhiều nơi về một chỗ, tự tìm dấu hiệu tấn công và báo cho người trực |
| SOC | Bộ phận (hoặc người) theo dõi cảnh báo an ninh và xử lý sự cố |
| Agent | Phần mềm nhỏ cài trên máy cần giám sát, gửi nhật ký về máy chủ |
| Manager | Máy chủ Wazuh nhận nhật ký và chạy luật |
| Luật (rule) | Điều kiện "nếu thấy X thì báo mức Y". Mỗi luật có một mã số |
| Mức (level) | Độ nghiêm trọng 0–15. Thấp 0–6, Trung bình 7–11, Cao 12–14, Nghiêm trọng 15+ |
| Luật tương quan | Luật chỉ báo khi một việc lặp lại nhiều lần trong một khoảng thời gian (ví dụ 5 lần đăng nhập sai trong 2 phút) |
| Nhóm máy (group) | Tập máy dùng chung một cấu hình thu thập (`agent.conf`) |
| Gói bảo vệ | Một nhóm máy có cấu hình + luật phát hiện đóng sẵn cho một loại máy |
| Toàn vẹn tệp (FIM) | Theo dõi tệp quan trọng bị tạo, sửa, xoá |
| CIS / SCA | Bộ kiểm tra cấu hình an toàn; điểm càng cao càng tốt, mỗi mục chưa đạt có hướng dẫn sửa |
| auditd | Bộ ghi nhật ký của nhân Linux, ghi được ai chạy lệnh gì |
| Syslog | Cách router, tường lửa, switch gửi nhật ký qua mạng |
| IDS (Suricata) | So từng gói tin với mẫu tấn công đã biết |
| NSM (Zeek) | Ghi lại "ai nói chuyện với ai" trên mạng, để điều tra về sau |
| MITRE ATT&CK | Bảng phân loại kỹ thuật tấn công chuẩn quốc tế (mã dạng T1110) |
| DLP | Ngăn dữ liệu mật bị gửi ra ngoài |
| CyberEye-aiguard | Phần kiểm soát dùng AI của VNCyberEye |
| Gateway (AI) | Trạm trung gian: câu hỏi gửi AI đi qua đây để được kiểm tra trước |
| Data Guard | Phần của CyberEye-aiguard chặn AI đọc tài liệu mật trên máy và tìm tài liệu mật nằm sai chỗ |
| Chế độ audit / restricted / strict | Chỉ ghi nhận / kết thúc AI bị cấm / kết thúc cả AI chưa phân loại |
| Báo nhầm | Cảnh báo không phải tấn công thật |
| IOC | Dấu vết nhận diện kẻ tấn công: IP, tên miền, mã băm tệp… |
