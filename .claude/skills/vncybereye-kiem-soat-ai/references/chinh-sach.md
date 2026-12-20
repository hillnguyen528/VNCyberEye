# Chính sách AI: tạo khoá, ký, áp dụng bằng dòng lệnh

Tệp mẫu: `ai-guard/policy/aiguard-policy.yml`. Các khối chính:

| Khối | Nội dung |
|---|---|
| `mode` | `audit` / `restricted` / `strict` cho mọi máy không khớp hồ sơ nào |
| `allow`, `deny` | Mã công cụ được phép / bị cấm (ví dụ `claude-code`, `codex-cli`, `opencode`). Công cụ không nằm trong hai danh sách là "chưa phân loại" |
| `profiles` | Hồ sơ theo tên máy (`hosts:` là regex), mỗi hồ sơ có `mode`/`allow`/`deny` riêng. Hồ sơ đầu tiên khớp thắng |
| `response` | `notify_user` (báo cho người dùng), danh sách tiến trình được bảo vệ (không bao giờ bị kết thúc) |
| `network` | `web_ai` (trình duyệt vào trang AI: `log`/`alert`), `unknown_client` (ứng dụng lạ gọi API AI), danh sách trình duyệt |
| `child_watch.high_risk` | Lệnh rủi ro cao khi do AI Agent chạy (curl, wget, scp, certutil…) |
| `data_protection` | Data Guard: `protected_paths`, `on_access` (`alert` / `kill_process` / `kill_agent`), `scan.roots`, `markers`, `auto_protect` |
| `privacy` | Mức rút gọn dòng lệnh (`minimal`, `masked`); prompt không bao giờ được ghi |
| `signatures`, `domains` | Danh mục nhận diện công cụ và tên miền AI (phần kỹ thuật; giao diện giữ nguyên phần này) |

Ví dụ hồ sơ:
```yaml
profiles:
  - name: phong-phat-trien
    hosts: ['^PC-DEV-', '^DEV-']
    mode: audit
    allow: [claude-code, codex-cli]
  - name: may-chu
    hosts: ['^SRV-', '^WEB']
    mode: strict
```

## Tạo khoá (một lần, trên máy quản trị, KHÔNG trên máy chủ)

```bash
cybereye-aiguard keygen khoa-chinh-sach        # → khoa-chinh-sach.key (bí mật), khoa-chinh-sach.pub
./ai-guard/build.sh "$(cat khoa-chinh-sach.pub)"   # dựng agent có nhúng khoá công khai → ai-guard/dist/
```
Ghi nội dung `.pub` vào `AIGUARD_PUBKEY=` trong `.env` của máy chủ, rồi tạo lại dashboard. Cất `.key` như cất khoá két: mất khoá thì phải dựng lại agent với khoá mới; lộ khoá thì ai cũng ký được chính sách.

## Mỗi lần sửa chính sách

```bash
cybereye-aiguard sign khoa-chinh-sach.key aiguard-policy.yml   # → aiguard-policy.yml.sig
```
Rồi tải **cả hai tệp** lên *Thiết lập › Chính sách AI › Nâng cao*. Máy chủ từ chối nếu chữ ký không khớp, nội dung lỗi, trùng bản đang chạy, hoặc phiên bản không mới hơn (trừ khi xác nhận quay về bản cũ). Bản cũ luôn vào lịch sử trước khi ghi; có nút "Áp lại bản này".

Không dùng VNCyberEye dashboard (Wazuh thuần): chép `aiguard-policy.yml` và `.sig` vào `/var/ossec/etc/shared/<nhóm>/` trên manager. Wazuh agent tự kéo về máy, CyberEye-aiguard nạp lại ngay.

## Kiểm tra máy đã nhận chính sách

Trang *Chính sách AI* có bảng "máy nào đã nhận bản nào" (theo sự kiện sức khoẻ của agent trong 7 ngày). Trên một máy: `cybereye-aiguard scan -policy <tệp>` quét một lần và in sự kiện ra màn hình, dùng để thử chính sách trước khi áp.
