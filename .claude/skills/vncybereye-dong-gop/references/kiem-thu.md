# Định dạng ca kiểm thử phát hiện (`tests/detection/cases.json`)

Mỗi ca là một chuỗi sự kiện chạy trong **một** phiên `wazuh-logtest` của image `wazuh/wazuh-manager:4.14.11`, cùng các tệp luật của dự án.

```json
{
  "name": "pack-linux/sudoers-dropin-created-100711",
  "log_format": "audit",
  "location": "/var/log/audit/audit.log",
  "events": [
    { "log": "type=SYSCALL msg=audit(...): ... key=\"vce_sudoers\" ...",
      "expect": { "rule": "100711", "level": 12, "group": "linux_server_pack" } }
  ]
}
```

| Khoá | Ý nghĩa |
|---|---|
| `name` | `<nhóm>/<mô-tả>-<mã luật>`; `-k` của `run.py` lọc theo chuỗi này |
| `log` | Dòng log (chuỗi) hoặc đối tượng JSON. `{"win": …}` = sự kiện Windows (xem dưới) |
| `log_format`, `location` | Như trong `<localfile>` của agent. Thiết bị mạng: `location` là IP thiết bị |
| `expect` | Kiểm kết quả của lần lặp **cuối**: `rule`, `level`, `group` (phải có trong nhóm), `not_rule` (danh sách mã không được khớp), `desc` (regex trên mô tả) |
| `expect_all` | Kiểm **mọi** lần lặp: dùng cho "chưa đủ ngưỡng thì chưa báo" |
| `repeat` | Gửi lặp N lần (luật tương quan) |
| `fixture` | Thay cho `log`: lấy sự kiện thật theo tag trong `tests/detection/fixtures/aiguard_gateway.jsonl` hoặc `aiguard_endpoint.jsonl` |
| `patch` | Đổi một trường của fixture: `{"aiguard.result": "failed"}`, dùng cho biến thể chưa sinh được thật |
| `differential` | So với ruleset gốc (không luật tuỳ biến): rule/level/groups phải giống hệt; dùng để chứng minh việc Việt hoá không đổi logic |

Mẫu luật tương quan (phải có cả ca "chưa đủ ngưỡng"):
```json
{ "name": "aiguard/api-auth-bruteforce-100407", "events": [
  { "fixture": "api-auth-failed", "repeat": 7, "expect_all": { "rule": "100406" } },
  { "fixture": "api-auth-failed", "expect": { "rule": "100407", "level": 10 } } ] }
```

## Sự kiện Windows
`wazuh-logtest` không giải mã được sự kiện eventchannel (chúng đi hàng đợi riêng). Kiểm thử dùng bộ giải mã dựng lại `tests/detection/decoders/0000-test-windows-eventchannel.xml`, chỉ nạp khi kiểm thử. Ghi log dạng `{"win": {"system": {...}, "eventdata": {...}}}` với tên trường viết thường chữ đầu (`providerName`, `eventID`, `targetUserName`), `log_format: json`, `location: EventChannel`.

## Không kiểm được trong logtest
- Sự kiện toàn vẹn tệp (550/553/554 và luật con): kiểm biểu thức đường dẫn trong `tests/test_static.py` trên đường dẫn thật; liệt kê luật đó trong danh sách FIM của test tĩnh.
- `ignore="N"` của luật: logtest bỏ qua.
- Độ tin cậy khi nhiều luồng (tương quan trượt khi dồn): đo trên pipeline thật bằng `local/check-burst.sh`.

## Sinh lại fixture CyberEye-aiguard
```bash
cd ai-guard/agent
UPDATE_FIXTURES=1 go test -run 'TestWazuhFixture$'           # gateway API + web
UPDATE_FIXTURES=1 go test -run TestWazuhEndpointFixture      # máy trạm (có kết thúc một tiến trình sleep thật)
```
