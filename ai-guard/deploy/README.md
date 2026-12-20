# Triển khai thử (pilot) CyberEye-aiguard lên VNCyberEye — soc.example.com

Chính sách pilot `aiguard-policy.pilot.yml` = chính sách chính, chỉ khác: `mode: audit`, `data_protection.on_access: alert`,
và profile `pilot-quan-tri` (máy `NGUYENs-MacBook-Pro`) **cho phép Claude Code**.
→ Chỉ giám sát và cảnh báo, **không kết thúc** tiến trình AI nào (kể cả Claude Code đang dùng trên máy thử).

## Bước 1 — Máy chủ SOC

```bash
# từ máy có mã nguồn:
rsync -a ai-guard/ <user>@<dia-chi-may-chu>:/opt/vncybereye/ai-guard/ --exclude agent --exclude dist
# trên máy chủ:
cd /opt/vncybereye && DASH_PASS='<mật khẩu admin>' sh ai-guard/deploy/server-deploy.sh
```

Script: nạp rule 100300–100409 (chạy `wazuh-analysisd -t` trước, lỗi thì khôi phục bản cũ và không restart),
tạo nhóm agent `ai-guard` kèm `agent.conf` + chính sách pilot, restart manager, import dashboard.
Không sửa `compose.yml`, không nạp dữ liệu mẫu. Rule nằm trong volume `wazuh_etc` nên giữ được qua restart.

## Bước 2 — Đường nối máy trạm → manager

Hiện manager **không mở cổng 1514/1515** ra ngoài (chỉ trong mạng Docker). Chọn một cách:

**A. Đường hầm SSH (thử nghiệm, không mở cổng) — đang dùng cho pilot:**
```bash
sh ai-guard/deploy/tunnel.sh <user>@<dia-chi-may-chu> [-i ~/.ssh/khoa]   # giữ cửa sổ này mở
# manager trong mac-pilot.sh = 127.0.0.1
```
Script tự hỏi máy chủ IP của container `wazuh.manager` rồi chuyển `127.0.0.1:1514/1515` tới đó.
Đóng đường hầm thì agent mất kết nối và tự nối lại khi mở hầm lần sau; sự kiện phát sinh trong lúc mất kết nối có thể mất một phần (bộ đệm của agent có giới hạn).

**B. Mở cổng (triển khai thật):** publish `1514/tcp` và `1515/tcp` của `wazuh.manager`
(file override riêng, không sửa `compose.yml`), firewall chỉ cho dải IP của đơn vị, bật mật khẩu đăng ký agent (`authd.pass`).

## Bước 3 — Mac thử

```bash
cd ai-guard && ./build.sh            # nếu chưa có dist/
sudo sh deploy/mac-pilot.sh 127.0.0.1   # hoặc IP manager nếu dùng cách B
```

Cài Wazuh agent 4.14.11 (gói chính thức từ packages.wazuh.com) vào nhóm `ai-guard`, rồi cài aiguard (LaunchDaemon).
Cấp **Full Disk Access** cho `/Library/VNCyberEye/aiguard/cybereye-aiguard` (System Settings → Privacy & Security) để quét được
Documents/Desktop/Downloads.

Kiểm tra trên dashboard: lọc `rule.groups:cybereye_aiguard and agent.name:<tên máy>`.

## Gỡ

```bash
sudo launchctl bootout system /Library/LaunchDaemons/vn.vncybereye.aiguard.plist
sudo rm -rf /Library/VNCyberEye /Library/LaunchDaemons/vn.vncybereye.aiguard.plist
sudo /Library/Ossec/bin/wazuh-control stop   # Wazuh agent: gỡ theo hướng dẫn của Wazuh
```

## Mục "Giám sát AI" trên trang Home của Wazuh

`patch_wazuh_home.py` thêm nhóm **Giám sát AI** (3 thẻ: Công cụ AI trên máy trạm · Data Guard · CyberEye-aiguard Gateway) vào trang
Home/Overview và menu trái của Wazuh; mỗi thẻ mở thẳng dashboard CyberEye-aiguard tương ứng.
Vá bundle `i18n/bundles/wazuh/wazuh.plugin.js` (đang mount đè lên plugin), nén lại `.br/.gz`, chạy lại nhiều lần không sao.

```bash
cd /opt/vncybereye && python3 ai-guard/deploy/patch_wazuh_home.py i18n/bundles/wazuh   # cần lệnh brotli
```
Hoàn tác: chép lại 3 file `wazuh.plugin.js*` từ `/root/backups/wazuh-bundle-before-cybereye-ai-<thời gian>/`.
Trình duyệt giữ cache bundle rất lâu → người dùng tải lại bằng Ctrl+Shift+R.
Nâng cấp Wazuh: chạy lại script sau khi tạo bundle mới.
