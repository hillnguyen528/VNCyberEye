# Cảnh báo CyberEye-aiguard (100300–100419)

Mức: Thấp 0–6, Trung bình 7–11, Cao 12–14. Tra chi tiết và mô tả chính xác: `scripts/tra_luat.py` của skill `vncybereye-xu-ly-canh-bao`.

## Công cụ AI trên máy trạm
| Mã | Mức | Ý nghĩa | Làm gì |
|---|---|---|---|
| 100301 | 3 | Công cụ AI được phép đang chạy | Chỉ để thống kê |
| 100302 | 7 | Công cụ AI chưa phân loại đang chạy | Quyết định cho phép hay cấm, cập nhật chính sách |
| 100303 | 10 | Công cụ AI bị cấm đang chạy (chế độ audit: chỉ cảnh báo) | Làm việc với người dùng; cân nhắc chuyển máy sang `restricted` |
| 100304 | 12 | Đã kết thúc công cụ AI vi phạm | Báo người dùng lý do |
| 100305 | 13 | **Không** kết thúc được công cụ vi phạm | Xử lý thủ công; kiểm tra agent có quyền quản trị không |
| 100360 | 12 | ≥3 lần dùng công cụ bị cấm trong 10 phút trên một máy | Làm việc với người dùng |
| 100362 | 12 | Công cụ bị cấm bị kết thúc ≥3 lần trong 10 phút mà vẫn được mở lại | Như trên |

## Lệnh do AI Agent chạy
| 100310 | 4 | AI Agent chạy một lệnh (git, python…) | Chỉ để tra; có thể nhiều |
| 100311 | 10 | AI Agent chạy lệnh rủi ro cao (curl, wget, scp, certutil…) | Xem lệnh và đích: có dấu hiệu gửi dữ liệu ra ngoài, hoặc AI bị lừa (prompt injection)? |
| 100361 | 12 | ≥5 lệnh rủi ro cao trong 5 phút | Ưu tiên xem ngay |

## Kết nối tới dịch vụ AI
| 100320 | 3 | Công cụ được phép kết nối dịch vụ AI | Thống kê |
| 100321 | 4 | Dùng AI qua trình duyệt | Thống kê; muốn kiểm soát nội dung thì dùng extension |
| 100322 | 8 | Ứng dụng **chưa nhận diện** gọi **API** AI (script Python, curl, công cụ mới) | Xác định tiến trình; thêm chữ ký nếu là công cụ hợp lệ |
| 100323 | 10 | Công cụ bị cấm đang gửi dữ liệu tới AI | Như 100303 |
| 100324 | 6 | Công cụ chưa phân loại kết nối dịch vụ AI | Phân loại công cụ |
| 100325 | 4 | Ứng dụng có trình duyệt nhúng (Word, PowerPoint, Teams…) mở trang AI dạng web | Thường vô hại (ví dụ Office kết nối Microsoft 365) |

## Kiểm kê
| 100330 | 3 | Công cụ AI đã cài trên máy | Thống kê |
| 100331 | 5 | Công cụ bị cấm đã cài (chưa chạy) | Yêu cầu gỡ |

## Chính sách và sức khoẻ agent
| 100340 | 3 | Đã nạp chính sách (phiên bản, chế độ) | Đối chiếu máy đã nhận bản mới chưa |
| 100341 | 12 | **Chữ ký chính sách sai**: agent lùi về audit | Nghi có người sửa chính sách trên máy; điều tra |
| 100342 | 8 | Không nạp được chính sách | Xem lỗi trong mô tả (tệp thiếu, YAML sai) |
| 100350 | 3 | Agent đang hoạt động (nhịp định kỳ) | — |
| 100351 | 9 | Agent bị dừng | Mất giám sát AI trên máy đó; ai đã dừng? |
| 100352 | 9 | Agent chạy không đủ quyền: không chặn được | Cài lại dưới SYSTEM/root |

## Data Guard
| 100390 | 12 | AI Agent truy cập dữ liệu được bảo vệ | Xem đường dẫn, cách truy cập (`cwd` / `cmdline` / `open_file`) |
| 100391 | 14 | … tài liệu TỐI MẬT/TUYỆT MẬT | Ưu tiên cao nhất |
| 100392 | 12 | Đã kết thúc AI truy cập dữ liệu mật | Làm việc với người dùng |
| 100393 | 14 | **Không** kết thúc được AI truy cập dữ liệu mật | Xử lý ngay |
| 100395 | 3 | Tài liệu mật nằm trong vùng bảo vệ | Kiểm kê |
| 100396 | 8 | Tài liệu mật nằm **ngoài** vùng bảo vệ (ví dụ Downloads) | Chuyển về nơi quy định |
| 100397 | 11 | … là TỐI MẬT/TUYỆT MẬT | Như trên, gấp hơn |
| 100398 | 3 | Kết quả một lần quét tài liệu mật | Thống kê |

## Gateway API (100400–100409) và chat web (100410–100419)
| API | Web | Mức | Ý nghĩa |
|---|---|---|---|
| 100401 | 100411 | 5 | Có dữ liệu nhạy cảm loại "ghi nhận" (ví dụ IP nội bộ), vẫn gửi |
| 100402 | 100412 | 7 | Đã **che** mật khẩu/token/khoá… rồi mới gửi |
| 100403 | 100413 | 10 | **Chặn** câu hỏi có dữ liệu mật (MẬT, khoá riêng tư, mật danh dự án…) |
| 100404 | 100414 | 13 | Chặn tài liệu **TỐI MẬT/TUYỆT MẬT** hoặc trích đoạn tài liệu mật đã đăng ký |
| 100405 | 100415 | 6 | Từ chối vì lý do khác: chỉ được dùng AI nội bộ, nội dung quá lớn, không đọc được, trang AI bị cấm, không cho tải tệp |
| 100406 | (chung) | 6 | Khoá truy cập gateway sai |
| 100407 | | 10 | ≥8 lần khoá sai trong 2 phút từ một IP: dò khoá |
| 100408 | 100419 | 12 | Một người bị chặn ≥5 lần trong 10 phút (tính cả MẬT và TỐI MẬT) |
| 100409 | | 2 | Thống kê số yêu cầu theo người dùng |
| | 100417 | 7 | Mở trang AI bị cấm (extension đã chặn) |
| | 100418 | 8 | Extension không liên lạc được gateway (mặc định: chặn gửi) |

## Cảm biến thời gian thực
| 100370 | 10 | Fibratus (Windows) phát hiện hành vi AI | Chưa thử trên Windows thật |
| 100380 | 7 | auditd (Linux): thực thi công cụ AI | Chưa thử trên Linux thật |
| 100381 | 6 | auditd: truy cập cấu hình / khoá API của công cụ AI | Chưa thử trên Linux thật |
