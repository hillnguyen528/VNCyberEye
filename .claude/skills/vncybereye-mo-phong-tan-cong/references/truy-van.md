# Truy vấn tìm bằng chứng

Gõ trong *Khám phá* / *Threat Hunting › Events* (cú pháp DQL). Thêm cột `rule.description`, `data.src_ip`, `data.id_orig_h`, `data.query`, `data.uri` cho dễ đọc. Đặt khoảng thời gian bao trùm lúc chạy kịch bản.

```
rule.groups: vce_alert                                # mọi cảnh báo từ luật Suricata/Zeek của VNCyberEye
rule.groups: suricata and rule.level >= 8             # cảnh báo Suricata từ mức trung bình
data.alert.signature: *SQL*                           # theo tên chữ ký Suricata
data.zeek_log: conn and data.id_orig_h: "10.66.0.200" # kết nối từ một IP (Zeek)
data.zeek_log: conn and data.conn_state: REJ          # kết nối bị từ chối
data.zeek_log: dns                                    # mọi truy vấn DNS
data.zeek_log: http and data.user_agent: *bot*        # HTTP theo User-Agent
data.zeek_log: ssh                                    # phiên SSH: trường client, auth_attempts, auth_success
rule.groups: syscheck                                 # thay đổi tệp (toàn vẹn tệp)
rule.groups: ai_gateway or rule.groups: ai_web        # bài 09: kiểm soát AI
```

| Trường | Ý nghĩa |
|---|---|
| `data.zeek_log` | Loại log Zeek: conn, dns, http, ssh, ssl, notice |
| `data.id_orig_h` / `data.id_resp_h` / `data.id_resp_p` | IP nguồn / IP đích / cổng đích (Zeek) |
| `data.conn_state` | Trạng thái kết nối (Zeek): S0, REJ, SF… (bài 1 hỏi ý nghĩa) |
| `data.query` | Tên miền được truy vấn (Zeek DNS) |
| `data.uri`, `data.method`, `data.status_code`, `data.user_agent` | Yêu cầu HTTP (Zeek) |
| `data.src_ip`, `data.alert.signature` | IP nguồn và tên chữ ký (Suricata) |
| `syscheck.path` | Đường dẫn tệp bị thay đổi |
| `timestamp` | Thời điểm, dùng để lập dòng thời gian |

Mẹo:
- Sắp xếp theo `timestamp` tăng dần để đọc đúng thứ tự tấn công.
- Từ một IP lạ, xem **mọi** loại log của IP đó, không chỉ cảnh báo.
- Trực quan hoá (biểu đồ cột theo thời gian) giúp thấy nhịp đều đặn của beacon.
