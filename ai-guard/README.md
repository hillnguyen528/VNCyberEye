# CyberEye-aiguard

Giám sát và kiểm soát việc dùng công cụ AI (Claude Code, Codex CLI, Gemini CLI, OpenCode, Aider, ChatGPT/Claude Desktop, Cursor…) trên **Windows, macOS, Ubuntu/Linux**, báo cáo tập trung về Wazuh.

Tài liệu thiết kế & triển khai đầy đủ: [`docs/CyberEye-aiguard.md`](../docs/CyberEye-aiguard.md)

```bash
./build.sh                                   # → dist/cybereye-aiguard-{windows,darwin,linux}-{amd64,arm64}
cd agent && go test ./...                    # unit test
dist/cybereye-aiguard-darwin-arm64 scan -policy policy/aiguard-policy.yml   # quét thử 1 lần, in JSON
dist/cybereye-aiguard-darwin-arm64 domains -format dnsmasq -kind api        # danh sách chặn DNS
```

| Thư mục | Nội dung |
|---|---|
| `agent/` | Mã nguồn Go của agent `aiguard` |
| `policy/` | Chính sách + danh mục chữ ký + tên miền AI (ký Ed25519 trước khi phát hành) |
| `gateway/` | CyberEye-aiguard Gateway: `gateway.yml` mẫu (luật DLP), systemd, `install.sh`, hướng dẫn cấu hình máy người dùng |
| `wazuh/` | Rule tiếng Việt 100300–100419, `agent.conf` cho 3 hệ điều hành, dashboard NDJSON (`build_dashboard.py`), dữ liệu mẫu (`seed_demo.py`) |
| `platform/windows` | Cài đặt (Scheduled Task SYSTEM), rule Fibratus, hướng dẫn WDAC |
| `platform/macos` | LaunchDaemon, cài đặt, chặn bằng Santa |
| `platform/linux` | systemd, cài đặt, rule auditd, fapolicyd |
