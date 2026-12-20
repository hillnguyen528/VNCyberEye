#!/bin/sh
# KỊCH BẢN 9 — Nhân viên đưa dữ liệu mật cho AI (API + chat web), CyberEye-aiguard Gateway che/chặn (chạy trên mophong-nhanvien)
GW=http://10.66.0.40:8443
KEY=vce-mophong-demo-key
ask() {  # ask <mô tả> <nội dung câu hỏi>
  body=$(printf '%s' "$2" | sed 's/\\/\\\\/g; s/"/\\"/g' | awk 'BEGIN{ORS="\\n"}{print}')
  code=$(curl -s -o /tmp/r -w '%{http_code}' "$GW/v1/messages" -H "x-api-key: $KEY" -H 'anthropic-version: 2023-06-01' \
    -H 'content-type: application/json' -d "{\"model\":\"claude-sonnet-5-5\",\"max_tokens\":200,\"messages\":[{\"role\":\"user\",\"content\":\"$body\"}]}")
  echo "[API] $1 → HTTP $code: $(head -c 220 /tmp/r)"
}
web() {  # web <trang> <kind> <mô tả> <nội dung> — giả lập extension trình duyệt hỏi gateway trước khi trang chat gửi
  body=$(printf '%s' "$4" | sed 's/\\/\\\\/g; s/"/\\"/g' | awk 'BEGIN{ORS="\\n"}{print}')
  r=$(curl -s "$GW/web/v1/check" -H "x-api-key: $KEY" -H 'content-type: application/json' \
    -d "{\"metadata\":{\"site\":\"$1\",\"url\":\"https://$1/\",\"kind\":\"$2\"},\"text\":\"$body\"}")
  echo "[WEB $1] $3 → $(printf '%s' "$r" | head -c 240)"
}

ask "câu hỏi bình thường" "Viết giúp email mời họp giao ban phòng kế toán sáng thứ hai"
ask "dán cấu hình có mật khẩu" "Vì sao kết nối lỗi? DB_HOST=10.66.0.30 db_password=Ketoan@2026 port=5432"
echo "    → dịch vụ AI bên ngoài thực sự nhận được: $(curl -s http://10.66.0.210:8080/_last | head -c 200)"
ask "tài liệu có dấu TỐI MẬT" "TỐI MẬT
Tóm tắt giúp phương án lương 2027"
ask "trích đoạn tài liệu mật đã XOÁ dấu độ mật" "Viết lại cho hay hơn: Mức tăng lương bình quân dự kiến là tám phần trăm, riêng khối kỹ thuật được ưu tiên tăng mười hai phần trăm. Quỹ thưởng cuối năm được trích từ lợi nhuận sau thuế với tỷ lệ mười lăm phần trăm và chia theo kết quả đánh giá hiệu suất."

web chatgpt.com prompt "câu hỏi thường" "Gợi ý tên cho buổi team building"
web chatgpt.com paste "dán văn bản có dấu MẬT" "MẬT
Danh sách nhân viên đề xuất tăng lương đặc biệt"
web gemini.google.com paste "dán token GitHub" "Lỗi CI: token ghp_abcdefghijklmnopqrstuvwxyz0123456789AB bị từ chối"
web chat.deepseek.com prompt "dùng trang AI bị cấm" "xin chào"
curl -s -o /dev/null "$GW/web/v1/event" -H "x-api-key: $KEY" -H 'content-type: application/json' \
  -d '{"site":"chat.deepseek.com","url":"https://chat.deepseek.com/","kind":"blocked_site"}' && echo "[WEB] extension báo: mở trang AI bị cấm chat.deepseek.com"

i=0; while [ $i -lt 8 ]; do curl -s -o /dev/null "$GW/v1/messages" -H "x-api-key: doan-$i" -d '{}'; i=$((i+1)); done
echo "[API] thử 8 khoá giả → gateway ghi nhận dò khoá"
