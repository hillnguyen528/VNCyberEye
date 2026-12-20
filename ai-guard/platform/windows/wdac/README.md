# Chặn trước khi chạy trên Windows — App Control for Business (WDAC)

aiguard và Fibratus chỉ phát hiện rồi kết thúc tiến trình **sau khi** nó đã chạy. Muốn tiến trình không chạy được, dùng WDAC.

## 1. Bản phát hành dạng file thực thi (claude.exe native, codex.exe, opencode.exe...)

```powershell
# Tạo chính sách từ chối theo hash + tên file gốc cho các file mẫu đã thu thập
$files = Get-ChildItem C:\AIGuard\samples\*.exe
New-CIPolicy -FilePath .\ai-deny.xml -Level FileName -Fallback Hash -ScanPath C:\AIGuard\samples -Deny -UserPEs
# Ghép vào chính sách đang dùng (ví dụ AllowAll ở chế độ audit trước)
Merge-CIPolicy -PolicyPaths .\base.xml, .\ai-deny.xml -OutputFilePath .\merged.xml
Set-RuleOption -FilePath .\merged.xml -Option 3          # 3 = Audit Mode — chạy audit 2–4 tuần trước
ConvertFrom-CIPolicy .\merged.xml .\merged.cip
# Triển khai qua Intune / GPO / CiTool.exe --update-policy .\merged.cip
```

- `-Level FileName` dựa vào OriginalFileName trong tài nguyên PE — đổi tên file không qua mặt được. Nếu nhà phát hành ký số, dùng `-Level Publisher`/`FilePublisher` để không phải cập nhật hash mỗi phiên bản.
- Sự kiện WDAC (kênh `Microsoft-Windows-CodeIntegrity/Operational`, ID 3076 audit / 3077 chặn) gửi về Wazuh để biết ai đang cố chạy.

## 2. Bản cài qua npm (chạy bằng node.exe)

WDAC **không** chặn được file `.js`: node.exe là chương trình hợp lệ. Cách xử lý:

1. Registry npm nội bộ (Nexus/Artifactory/Verdaccio) chặn các gói `@anthropic-ai/claude-code`, `@openai/codex`, `@google/gemini-cli`, `opencode-ai`, `@github/copilot`, `@qwen-code/qwen-code`, `@sourcegraph/amp`; cấu hình `npm config set registry` qua GPO.
2. Chặn tên miền API ở DNS/proxy: `cybereye-aiguard domains -format rpz -kind api`.
3. aiguard (chế độ restricted/strict) kết thúc tiến trình node có dòng lệnh khớp chữ ký.
