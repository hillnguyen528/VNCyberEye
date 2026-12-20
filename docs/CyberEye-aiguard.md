# CyberEye-aiguard

**Giám sát và kiểm soát việc dùng AI trên máy trạm Windows, macOS và Ubuntu/Linux, báo cáo tập trung về Wazuh**

Phiên bản tài liệu 0.1, ngày 06/12/2026. Mã nguồn nằm ở `ai-guard/`.

---

## 0. Tóm tắt

Bản đề xuất ban đầu dựa trên Fibratus và chỉ áp dụng cho Windows. Bản này mở rộng sang **ba hệ điều hành** theo kiến trúc hai lớp:

1. **Lớp chung `aiguard`**: một agent viết bằng Go, biên dịch ra một file thực thi duy nhất cho mỗi hệ điều hành (khoảng 4 MB, không cần cài thêm thư viện). Agent dùng cùng một file chính sách và cùng một lược đồ sự kiện cho cả ba nền tảng. Chức năng gồm: nhận diện công cụ AI, ghi nhận lệnh do AI Agent chạy, ghi nhận kết nối tới dịch vụ AI, kiểm kê công cụ đã cài, áp dụng chính sách theo chế độ, kết thúc tiến trình vi phạm và gửi sự kiện cho Wazuh.
2. **Lớp riêng của từng hệ điều hành**, dùng công cụ sẵn có thay vì tự viết lại:

| Nhiệm vụ | Windows | macOS | Ubuntu / Linux |
|---|---|---|---|
| Phát hiện thời gian thực | Fibratus (ETW) | `eslogger` / Endpoint Security (lộ trình) | auditd (đã có), eBPF/Tetragon (lộ trình) |
| Chặn trước khi chạy | WDAC / App Control for Business | Santa | fapolicyd / AppArmor |
| Chặn mạng | Windows Firewall + DNS/proxy | DNS/proxy (pf nếu cần) | nftables + DNS/proxy |
| Phân phối chính sách | Thư mục `shared` của Wazuh agent | như Windows | như Windows |

Bản MVP đã được **biên dịch cho cả ba hệ điều hành và chạy thử thật trên macOS**. Rule Wazuh đã được kiểm chứng trên Wazuh 4.14.11 (chi tiết ở mục 12). Windows và Ubuntu chưa được chạy thử trên máy thật.

---

## 1. Ba bài toán cần tách riêng

| Bài toán | Câu hỏi | Công cụ chính | Mức đảm bảo |
|---|---|---|---|
| **Phát hiện** | Ai đang dùng công cụ AI nào, trên máy nào, công cụ đó chạy lệnh gì? | aiguard + cảm biến thời gian thực | Cao |
| **Ngăn chạy** | Công cụ bị cấm có khởi động được không? | WDAC / Santa / fapolicyd | Cao với file thực thi; **thấp với gói npm/Python** (mục 7) |
| **Ngăn rò rỉ dữ liệu** | Tài liệu nội bộ có bị gửi lên dịch vụ AI không? | DNS/proxy chặn tên miền, CyberEye-aiguard Gateway nội bộ, DLP | Trung bình. Endpoint không thể tự làm hết |

Endpoint Guard xử lý trọn vẹn bài toán 1, xử lý phần lớn bài toán 2 khi kết hợp với cơ chế kiểm soát ứng dụng, và chỉ **hỗ trợ** bài toán 3 bằng cách cung cấp danh sách tên miền và cảnh báo kết nối. Muốn kiểm soát nội dung gửi đi thì cần CyberEye-aiguard Gateway hoặc DLP.

---

## 2. Những điểm cần sửa trong đề xuất ban đầu

Các điểm dưới đây rút ra từ thử nghiệm thực tế khi phát triển MVP:

1. **Fibratus chỉ chạy trên Windows** nên không thể làm lõi chung cho cả ba hệ điều hành. Fibratus vẫn được giữ làm cảm biến thời gian thực trên Windows. Cũng **không cần fork Fibratus**, vì rule YAML và việc ghi cảnh báo vào Event Log đã đáp ứng đủ nhu cầu.
2. **Nhận diện theo tên tiến trình là chưa đủ.** Kết quả thử thật trên macOS:
   - Claude Code bản native có tên tiến trình là **số phiên bản** (`2.1.337`, lấy từ file `~/.local/share/claude/versions/2.1.337`). Chỉ `argv[0]` mới là `claude`.
   - Các bản cài qua npm có tên tiến trình là `node`, nên chỉ nhận diện được qua dòng lệnh (`@anthropic-ai/claude-code`, `@openai/codex`...).
   - Claude Desktop và Claude Code CLI đều có tên `Claude`/`claude`, nên phải phân biệt bằng đường dẫn file thực thi.
   - Trình duyệt kết nối mạng qua tiến trình phụ (`Google Chrome Helper (...)`), không phải tiến trình chính.

   Vì vậy aiguard đối chiếu đồng thời **4 nguồn**: tên tiến trình, `argv[0]`, đường dẫn exe và dòng lệnh. Agent còn đi ngược cây tiến trình để gom các tiến trình phụ về đúng công cụ.
3. **WDAC/Santa không chặn được gói npm**, vì `node` là chương trình hợp lệ còn file `.js` không phải file thực thi. Phải kết hợp registry npm nội bộ, chặn tên miền và để aiguard kết thúc tiến trình (mục 7).
4. **"Kết thúc tiến trình" không thay thế được "chặn trước khi chạy"**, vì công cụ có thể đã chạy được vài giây trước khi bị dừng. Ở chế độ restricted/strict, aiguard đóng vai trò lớp dự phòng; lớp chính vẫn là WDAC/Santa/fapolicyd.

---

## 3. Kiến trúc

```
 Máy trạm (Windows / macOS / Linux)                              Wazuh (SOC)
┌──────────────────────────────────────────────────┐        ┌───────────────────────────┐
│  aiguard (dịch vụ, quyền SYSTEM/root)             │        │ manager                   │
│   ├ quét tiến trình 3s  → ai_process / child_exec │        │  rules 100300–100381      │
│   ├ quét kết nối 15s    → ai_network              │ events │  shared/<nhóm>/           │
│   ├ kiểm kê 6h          → ai_inventory            │ .json  │   ├ agent.conf            │
│   ├ heartbeat 1h        → agent_health            ├───────►│   ├ aiguard-policy.yml    │
│   └ chính sách (ký Ed25519) ◄─────────────────────┼────────┤   └ aiguard-policy.yml.sig│
│                                                   │ đồng bộ│ indexer + dashboard       │
│  Cảm biến thời gian thực:                         │        │  "AI Usage Monitoring"    │
│   Fibratus(ETW) │ eslogger(ESF) │ auditd(eBPF)   ├───────►│                           │
│  Chặn trước khi chạy:                             │        └───────────────────────────┘
│   WDAC          │ Santa         │ fapolicyd       │
└──────────────────────────────────────────────────┘
        DNS/Proxy nội bộ ← `cybereye-aiguard domains -format rpz|dnsmasq|squid` (cùng nguồn tên miền)
```

Các nguyên tắc thiết kế:
- **Wazuh là kênh truyền duy nhất.** Agent không mở cổng và không tự gọi về máy chủ. Chính sách đi xuống theo cơ chế đồng bộ thư mục `shared` của Wazuh, sự kiện đi lên qua `localfile` dạng JSON. Không cần thêm máy chủ quản lý trong giai đoạn đầu.
- **Một nguồn sự thật.** Danh mục chữ ký và tên miền AI chỉ nằm trong `aiguard-policy.yml`. Danh sách chặn DNS/proxy được sinh ra từ chính file này.
- **An toàn khi gặp lỗi.** Nếu chính sách sai chữ ký, agent vẫn phát hiện nhưng chuyển về chế độ audit, không bao giờ kết thúc tiến trình theo một chính sách không đáng tin. Danh sách `protected_processes` không bao giờ bị kết thúc.
- **Chạy offline, không dùng LLM.** Phù hợp với cơ quan có yêu cầu bảo mật cao.

---

## 4. Các module: kế hoạch và tình trạng

| Module (theo đề xuất gốc) | Thực hiện | Tình trạng |
|---|---|---|
| AI Process Detector | `guard.go/scanProcesses`, `policy.go/match`. Đối chiếu tên, argv0, exe, cmdline; gom tiến trình phụ | ✅ MVP, đã thử thật trên macOS |
| AI Application Registry | `signatures:` trong chính sách: 18 công cụ + 5 extension IDE | ✅ |
| AI Policy Engine | 3 chế độ + hồ sơ theo hostname (phòng ban) | ✅ có unit test |
| AI Network Monitor | Phân giải 19 tên miền AI ra IP rồi đối chiếu kết nối TCP. Phân biệt công cụ AI / trình duyệt / ứng dụng lạ | ✅ (mục 13: hạn chế CDN) |
| AI Agent Exec Monitor *(mới)* | Ghi nhận shell/curl/scp/certutil... do AI Agent chạy | ✅ |
| AI Inventory *(mới)* | Phát hiện công cụ đã cài nhưng chưa chạy (`~/.claude`, `~/.codex`, gói npm toàn cục, extension VS Code/Cursor) | ✅ |
| AI Data Protection | Không thực hiện trên endpoint; chuyển sang DNS/proxy, CyberEye-aiguard Gateway, DLP | ⏳ tích hợp |
| **CyberEye-aiguard Gateway** *(mới)* | Proxy API Anthropic/OpenAI/Gemini, quét DLP câu hỏi + kết quả công cụ + file đính kèm trước khi gửi ra ngoài, xem mục 17 | ✅ đã thử với Claude Code thật |
| **Data Guard** *(mới)* | Quét tài liệu mật + phát hiện/chặn AI Agent truy cập vùng dữ liệu mật + sinh cấu hình chặn (Claude managed settings, Santa FAA, fapolicyd), xem mục 16 | ✅ đã thử thật trên macOS |
| AI Response Engine | Kết thúc cả cây tiến trình, kiểm tra PID bị tái sử dụng, có danh sách bảo vệ | ✅ đã thử thật |
| Wazuh Connector | JSON `aiguard.*` + 26 rule tiếng Việt | ✅ đã kiểm chứng bằng logtest |
| Policy Update có chữ ký | Ed25519; `cybereye-aiguard keygen/sign/verify`; tự nạp lại khi file đổi | ✅ có unit test |
| Agent Health | Heartbeat hằng giờ; cảnh báo khi agent dừng hoặc không đủ quyền | ✅ |
| Local Notification (tiếng Việt) | Windows `msg.exe`; macOS `osascript` trong phiên người dùng; Linux `wall` | 🟡 chưa thử trên Windows/Linux |
| Central Management (REST + Dashboard) | Giai đoạn đầu dùng Wazuh; console riêng để sau | ⏳ |

---

## 5. Chính sách

File `ai-guard/policy/aiguard-policy.yml`, dùng chung cho ba hệ điều hành.

### 5.1 Chế độ

| Chế độ | Công cụ được phép | Công cụ bị cấm | Công cụ chưa phân loại |
|---|---|---|---|
| `audit` | ghi log | **cảnh báo** | cảnh báo |
| `restricted` | ghi log | **kết thúc tiến trình** | cảnh báo |
| `strict` | ghi log | kết thúc tiến trình | **kết thúc tiến trình** |

Lần đầu triển khai nên chạy `audit` 2–4 tuần để nắm thực trạng sử dụng, sau đó mới chuyển các nhóm máy sang `restricted`/`strict`.

### 5.2 Hồ sơ theo phòng ban

```yaml
profiles:
  - name: phong-phat-trien
    hosts: ['^PC-DEV-', '^DEV-']
    mode: audit
    allow: [claude-code, codex-cli]   # được dùng, nhưng vẫn được ghi nhận
  - name: may-chu
    hosts: ['^SRV-', '^WEB', '^DNS']
    mode: strict
```

Hồ sơ đầu tiên khớp với hostname (không phân biệt hoa thường) sẽ được áp dụng. Có thể thay tiêu chí hostname bằng nhóm Wazuh: mỗi nhóm agent nhận một file chính sách riêng.

### 5.3 Ký và phân phối

```bash
# Một lần, trên máy quản trị (KHÔNG đặt file .key lên Wazuh manager)
cybereye-aiguard keygen aiguard-policy            # → aiguard-policy.key (bí mật), aiguard-policy.pub
./ai-guard/build.sh "$(cat aiguard-policy.pub)"   # nhúng khoá công khai vào binary

# Mỗi lần sửa chính sách
cybereye-aiguard sign aiguard-policy.key aiguard-policy.yml
scp aiguard-policy.yml aiguard-policy.yml.sig  manager:/var/ossec/etc/shared/<nhóm>/
```

Wazuh agent tự kéo file về `C:\Program Files (x86)\ossec-agent\shared\` (Windows), `/Library/Ossec/etc/shared/` (macOS) hoặc `/var/ossec/etc/shared/` (Linux). aiguard phát hiện file thay đổi và nạp lại ngay. Nếu chữ ký sai, agent sinh cảnh báo **100341 (mức 12)** và chuyển về audit.

### 5.4 Quyền riêng tư

| Thu thập | Không thu thập |
|---|---|
| Tên công cụ, đường dẫn và SHA-256 của file thực thi, tài khoản, chuỗi tiến trình cha | Prompt, nội dung terminal, nội dung file, câu trả lời của AI |
| Dòng lệnh **rút gọn**: `minimal` chỉ giữ chương trình và tên cờ | Giá trị của tham số (prompt truyền qua `-p "..."` bị loại bỏ) |
| Lệnh do AI Agent chạy, chế độ `masked`: đã che API key, token, mật khẩu, Bearer, `user:pass@`; cắt còn 256 ký tự | Bí mật: `sk-…`, `sk-ant-…`, `AIza…`, `ghp_…`, `xox…-` |
| Tên miền và IP đích của kết nối tới dịch vụ AI | Nội dung gói tin, URL đầy đủ |

Ví dụ thật: `claude -p "tóm tắt hợp đồng mật số 12" --api-key sk-ant-…` được ghi lại thành `claude -p --api-key`.

Thư mục log chỉ SYSTEM/root và Administrators được đọc. Cần thông báo cho người lao động và đưa việc giám sát vào quy chế sử dụng thiết bị, theo quy định hiện hành về bảo vệ dữ liệu cá nhân.

---

## 6. Nhận diện

### 6.1 Danh mục chữ ký (rút gọn)

| ID | Công cụ | Cách nhận diện | Mặc định |
|---|---|---|---|
| claude-desktop | Claude Desktop | exe `Claude.app/`, `AnthropicClaude\`, `WindowsApps\Claude_` | chưa phân loại |
| chatgpt-desktop | ChatGPT Desktop | exe `ChatGPT.app/`, `WindowsApps\OpenAI.ChatGPT` | chưa phân loại |
| cursor / windsurf | IDE AI | exe | chưa phân loại |
| claude-code | Claude Code | tên/argv0 `claude`, exe `claude/versions/`, cmdline `@anthropic-ai/claude-code` | **cấm** |
| codex-cli | Codex CLI | `codex`, `@openai/codex` | **cấm** |
| gemini-cli | Gemini CLI | `gemini`, `@google/gemini-cli` | **cấm** |
| opencode | OpenCode | `opencode`, `opencode-ai/` | **cấm** |
| aider | Aider | `aider`, `python -m aider` | **cấm** |
| cursor-agent, copilot-cli, qwen-code, goose, amp, crush | AI Agent CLI khác | tên / gói npm | **cấm** |
| ollama, lm-studio, llama-cpp | LLM cục bộ | tên / exe | **được phép** (ollama, lm-studio) |
| ext-* | Extension AI trong VS Code/Cursor | chỉ qua kiểm kê thư mục extension | chưa phân loại |

**Thứ tự có ý nghĩa:** chữ ký đầu tiên khớp sẽ được chọn, nên ứng dụng desktop (nhận diện theo exe) phải đứng trước CLI cùng tên. Mọi regex không phân biệt hoa thường, và `[\\/]` khớp được cả hai kiểu dấu phân cách đường dẫn.

Thêm một công cụ mới chỉ cần sửa YAML, ký lại và đẩy lên manager, không phải build lại agent.

### 6.2 Lệnh do AI Agent thực thi

Rủi ro lớn nhất của AI Agent là nó **tự chạy lệnh**, có thể do prompt injection từ tài liệu, trang web hay repo độc hại. Khi một tiến trình thuộc `child_watch.names` (shell, python, git, docker, curl...) có tổ tiên là AI Agent, aiguard sinh sự kiện `ai_child_exec`. Nếu tiến trình thuộc nhóm `high_risk` (certutil, bitsadmin, mshta, curl, wget, scp, nc, `security` trên macOS, sudo...) thì sinh cảnh báo **100311 (mức 10)**. Nếu xảy ra ≥5 lần trong 5 phút thì sinh cảnh báo **100361 (mức 12)**.

### 6.3 Kết nối mạng

Mỗi 5 phút, aiguard phân giải các tên miền trong `ai_domains` ra IP (giữ lại 24 giờ để theo kịp CDN), rồi cứ 15 giây đối chiếu với các kết nối TCP đang mở. Kết quả được chia thành ba loại:
- **Công cụ AI đã biết** → mức độ theo chính sách (100320 / 100323 / 100324).
- **Trình duyệt** (kể cả các tiến trình helper) → `web-ai` (100321). Đây là cách duy nhất endpoint thấy được việc dùng ChatGPT/Claude/Gemini trên web.
- **Ứng dụng lạ** (script Python dùng SDK, curl, extension IDE...) → `unknown-ai-client` (**100322**, mức 8, MITRE T1567). Đây là tín hiệu có giá trị nhất để phát hiện công cụ chưa có trong danh mục.

---

## 7. Chặn trước khi chạy, theo từng hệ điều hành

| Dạng phát hành | Windows | macOS | Linux |
|---|---|---|---|
| File thực thi native (claude, codex, opencode, cursor-agent...) | WDAC `-Level FilePublisher` hoặc `FileName` + hash (`platform/windows/wdac/`) | Santa SIGNINGID, hoặc BINARY nếu chưa ký (`platform/macos/santa-block.sh`) | fapolicyd `deny perm=execute dir=/home/ trust=0` |
| Gói npm (node + file .js) | registry npm nội bộ + DNS + aiguard kết thúc tiến trình | như Windows | fapolicyd `deny perm=open exe=/usr/bin/node : dir=.../@anthropic-ai/` |
| Gói Python (aider) | chặn trên PyPI proxy + aiguard | như Windows | như Windows |
| Ứng dụng desktop (Claude, ChatGPT, Cursor) | WDAC Publisher / chặn Microsoft Store | Santa TEAMID (lấy bằng `codesign -dv`) | AppImage → fapolicyd |
| Dịch vụ web | Secure Web Gateway / DNS | như Windows | như Windows |

Tên miền cho DNS/proxy được sinh từ chính sách:

```bash
cybereye-aiguard domains -format rpz      -kind api > /etc/bind/rpz.ai.db     # BIND RPZ
cybereye-aiguard domains -format dnsmasq             > /etc/dnsmasq.d/ai.conf
cybereye-aiguard domains -format squid               > /etc/squid/ai-domains.txt
cybereye-aiguard domains -format hosts               # để thử trên một máy
```

`-kind api` chỉ chặn API (công cụ CLI và SDK ngừng hoạt động) mà vẫn cho dùng web. Bỏ `-kind` để chặn cả web.

---

## 8. Lược đồ sự kiện

Mỗi sự kiện là một dòng JSON, mọi trường nằm dưới khoá `aiguard`. Ví dụ lấy từ lần chạy thật:

```json
{"timestamp":"2026-12-06T23:41:07+07:00","aiguard":{
  "product":"cybereye-aiguard","version":"0.1.0","event_type":"ai_process",
  "host":"PC-DEV-005","os":"darwin","mode":"audit","policy_version":"2026.12.06-1",
  "tool":{"id":"claude-code","name":"Claude Code","vendor":"Anthropic","category":"cli-agent"},
  "verdict":"denied","action":"alert","risk":"high",
  "process":{"pid":20481,"name":"2.1.337","exe":"/Users/a/.local/share/claude/versions/2.1.337",
             "cmdline":"claude","user":"a","sha256":"…","chain":"zsh < login < Terminal < launchd"},
  "parent":{"pid":20410,"name":"zsh","exe":"/bin/zsh"},
  "message":"Claude Code nằm trong danh sách cấm"}}
```

| `event_type` | Khi nào | Trường riêng |
|---|---|---|
| `ai_process` | Công cụ AI khởi chạy, hoặc đang chạy khi agent khởi động | `tool, verdict, action, result, process, parent` |
| `ai_child_exec` | AI Agent chạy lệnh thuộc danh sách theo dõi | `tool` (agent cha), `process` (lệnh con), `risk` |
| `ai_network` | Có kết nối tới tên miền AI | `network{domain,remote_ip,vendor,kind}` |
| `ai_inventory` | Phát hiện công cụ đã cài | `inventory{path,user}` |
| `policy` | Nạp chính sách / chữ ký sai / lỗi nạp | `policy{status,hash,error}` |
| `agent_health` | Heartbeat hằng giờ, agent dừng | `health{…, elevated, kills, detections}` |

---

## 9. Rule Wazuh (`ai-guard/wazuh/cybereye_aiguard_rules.xml`, ID 100300–100409)

| ID | Mức | Ý nghĩa |
|---|---|---|
| 100301 | 3 | Dùng AI hợp lệ |
| 100302 | 7 | AI chưa phân loại đang chạy |
| 100303 | 10 | **Vi phạm chính sách AI** |
| 100304 | 12 | Đã chặn (kết thúc tiến trình) |
| 100305 | 13 | Không chặn được, cần xử lý thủ công |
| 100310 / 100311 | 4 / 10 | AI Agent chạy lệnh / chạy công cụ rủi ro cao |
| 100320–100324 | 3–10 | Kết nối dịch vụ AI: hợp lệ / trình duyệt / **ứng dụng lạ (8)** / công cụ bị cấm (10) / chưa phân loại |
| 100330 / 100331 | 3 / 5 | Kiểm kê: đã cài / đã cài công cụ bị cấm |
| 100340 / 100341 / 100342 | 3 / **12** / 8 | Nạp chính sách / **chữ ký sai (nghi can thiệp)** / lỗi nạp |
| 100350 / 100351 / 100352 | 3 / 9 / 9 | Heartbeat / agent bị dừng / agent không đủ quyền |
| 100360 | 12 | ≥3 vi phạm trên một máy trong 10 phút |
| 100361 | 12 | ≥5 lệnh rủi ro cao do AI Agent chạy trong 5 phút |
| 100370 | 10 | Cảnh báo Fibratus (Windows, thời gian thực) |
| 100390 / 100391 | 12 / **14** | AI Agent truy cập dữ liệu được bảo vệ / truy cập tài liệu TỐI MẬT, TUYỆT MẬT |
| 100392 / 100393 | 12 / 14 | Đã chặn AI truy cập dữ liệu mật / không chặn được |
| 100395 / 100396 / 100397 | 3 / 8 / 11 | Tài liệu mật trong vùng bảo vệ / nằm ngoài vùng bảo vệ / TỐI MẬT, TUYỆT MẬT nằm ngoài vùng bảo vệ |
| 100398 | 3 | Kết quả một lần quét tài liệu mật |
| 100400 / 100401 / 100402 | 2 / 5 / 7 | CyberEye-aiguard Gateway: câu hỏi sạch / có dữ liệu cần ghi nhận / đã che dữ liệu |
| 100403 / 100404 | 10 / **13** | CyberEye-aiguard Gateway chặn câu hỏi / chặn câu hỏi chứa tài liệu TỐI MẬT, TUYỆT MẬT |
| 100405 / 100406 / 100407 | 6 / 6 / 10 | Từ chối (không được dùng AI ngoài, quá lớn, không đọc được) / khoá sai / dò khoá liên tục (8 lần/2 phút) |
| 100408 | 12 | Một người bị chặn ≥5 lần trong 10 phút |
| 100409 | 2 | Tổng hợp lượt dùng theo người dùng/mô hình (10 phút/lần) |
| 100380 / 100381 | 7 / 6 | auditd: thực thi công cụ AI / ghi file đăng nhập AI (Linux) |

Mọi rule đều thuộc nhóm `cybereye_aiguard`. Các rule vi phạm có thêm nhóm `ai_violation`, rule chặn có nhóm `ai_blocked`, rule can thiệp agent có nhóm `ai_guard_tamper`.

---

## 10. Dashboard "CyberEye-aiguard — Giám sát sử dụng AI" trên Wazuh


File import: `ai-guard/wazuh/cybereye-aiguard-dashboard.ndjson`, gồm 43 đối tượng: 39 visualization, 1 saved search và **3 dashboard** có thanh điều hướng qua lại: **Endpoint** (`cybereye-aiguard-dashboard`, công cụ AI trên máy trạm), **Data Guard** (`cybereye-aiguard-dataguard-dashboard`, dữ liệu mật) và **CyberEye-aiguard Gateway** (`cybereye-aiguard-gateway-dashboard`, nội dung gửi tới AI). Đơn vị chưa dùng Data Guard hay Gateway thì các khối đó không chiếm chỗ trên dashboard chính. Kèm theo là `cybereye-aiguard-template.json`: template khai báo kiểu cho 90 trường `data.aiguard.*`, vì Wazuh lưu mọi giá trị dạng chuỗi nên trường số phải khai báo `long`. `server-deploy.sh` cài template này và thêm các trường mới vào index pattern `wazuh-alerts-*`. File được sinh bằng `build_dashboard.py`. Muốn sửa dashboard thì sửa script này rồi chạy lại, không sửa trực tiếp file NDJSON.

- Mọi đối tượng tham chiếu index pattern `wazuh-alerts-*` sẵn có của Wazuh. File **không chứa index pattern**, nên import với `overwrite` không ghi đè cấu hình của Wazuh. ID cố định (`cybereye-aiguard-*`), nên import lại chỉ cập nhật đúng các đối tượng đó.
- Dashboard dùng visualization dạng legacy (metric, bar, line, pie, table, markdown), vì loại này ổn định giữa các bản OpenSearch Dashboards.
- Màu được cố định trên mọi biểu đồ: `allowed` xanh lá, `unlisted` vàng, `denied` đỏ. Mặc định hiển thị 7 ngày gần nhất và tự làm mới mỗi 5 phút.
- **Đã kiểm thử:** import 43/43 đối tượng thành công vào OpenSearch Dashboards 2.19.0 (cùng nhánh với Wazuh Dashboard 4.14.11, bản 2.19.x), dùng template `wazuh-alerts` của Wazuh 4.14.11 và 5.194 cảnh báo mẫu. Mọi panel đều hiển thị dữ liệu (ảnh trên). Chưa import thử trên Wazuh Dashboard thật.

| Panel | Truy vấn |
|---|---|
| AI truy cập dữ liệu mật / tài liệu mật ngoài vùng bảo vệ | `rule.groups:ai_data_access` / đếm duy nhất `data.aiguard.data.path`, `rule.groups:data_exposure` |
| Data Guard: AI Agent truy cập dữ liệu mật · tài liệu mật theo độ mật · tài liệu mật NGOÀI vùng bảo vệ | bảng / biểu đồ tròn / bảng toàn chiều rộng |
| CyberEye-aiguard Gateway: số câu hỏi bị chặn / đã che · câu hỏi bị chặn theo người dùng và luật · luật DLP khớp nhiều nhất · diễn biến theo thời gian · lượt dùng theo người dùng | 2 ô chỉ số, bảng, biểu đồ tròn, đường, bảng (tổng `gateway.requests`) |
| Endpoint được giám sát | đếm duy nhất `data.aiguard.host`, `rule.groups:cybereye_aiguard` |
| Vi phạm chính sách AI | `rule.groups:ai_violation and not rule.groups:ai_inventory` |
| Sử dụng AI hợp lệ / bị chặn / ứng dụng lạ / can thiệp | `rule.id:(100301 or 100320)` / `rule.groups:ai_blocked` / `rule.id:100322` / `rule.groups:(ai_guard_tamper or ai_block_failed)` |
| Công cụ AI được phát hiện | số máy theo `tool.name`, chia màu theo `verdict` |
| Diễn biến theo thời gian | số sự kiện theo `verdict` |
| Phân bố kết luận, chế độ triển khai, hệ điều hành, dịch vụ AI qua trình duyệt | biểu đồ tròn |
| Máy & người dùng vi phạm, lệnh rủi ro cao do AI Agent chạy (100311), ứng dụng lạ gọi API AI (100322), kiểm kê công cụ đã cài | bảng điều tra |
| Tình trạng agent | heartbeat gần nhất của từng máy, máy lâu chưa báo về xếp trên cùng |
| Sự kiện AI gần nhất | saved search, `rule.level >= 7` |

### 10.1 Import

```bash
# Cách 1 — giao diện: Trình đơn → Quản lý → Đối tượng đã lưu (Saved objects) → Import → chọn file, bật "Overwrite"
# Cách 2 — API (tài khoản admin, tenant Global):
curl -sk -u admin:"$INDEXER_ADMIN_PASSWORD" -H 'osd-xsrf: true' \
  -X POST 'https://soc.example.com/api/saved_objects/_import?overwrite=true' \
  --form file=@ai-guard/wazuh/cybereye-aiguard-dashboard.ndjson
```

**Sau khi có sự kiện CyberEye-aiguard đầu tiên**, chạy `python3 refresh_index_patterns.py` để danh sách trường của index pattern có `data.aiguard.*`. Nếu bỏ bước này, tài khoản chỉ đọc (người xem) có thể thấy panel báo lỗi trường, vì dashboard không tự cập nhật index pattern bằng quyền đọc được.

### 10.2 Dữ liệu mẫu (trình diễn)

`ai-guard/wazuh/seed_demo.py` sinh cảnh báo Wazuh hoàn chỉnh theo cách của `backfill.py`. Mặc định là 14 ngày, 40 máy giả lập chia theo 5 nhóm phòng ban và cả 3 hệ điều hành, khoảng 6.600 cảnh báo. Rule, mức độ và mô tả được đọc trực tiếp từ `cybereye_aiguard_rules.xml`.

```bash
python3 ai-guard/wazuh/seed_demo.py 14 40 > /tmp/aiguard-bulk.ndjson
curl -sk -u admin:"$INDEXER_ADMIN_PASSWORD" -H 'Content-Type: application/x-ndjson' \
  -X POST 'https://127.0.0.1:9200/_bulk' --data-binary @/tmp/aiguard-bulk.ndjson | head -c 200
# Xoá dữ liệu mẫu (mọi bản ghi có data.aiguard.demo=true):
curl -sk -u admin:"$INDEXER_ADMIN_PASSWORD" -H 'Content-Type: application/json' \
  -X POST 'https://127.0.0.1:9200/wazuh-alerts-4.x-*/_delete_by_query' -d '{"query":{"term":{"data.aiguard.demo":true}}}'
```

Kịch bản có sẵn trong dữ liệu mẫu, dùng để trình diễn và kiểm tra phát hiện: phòng IT dùng OpenCode/Gemini CLI bị cấm; Claude Code chạy `curl`/`scp`/`certutil`; script Python và extension IDE gọi API AI; khối hành chính bị chặn ChatGPT Desktop. Ngoài ra, **máy PC-IT-007 có chính sách bị sửa trái phép rồi agent bị dừng** (rule 100341 rồi 100351), 3 ngày trước thời điểm sinh dữ liệu.

---

## 11. Triển khai

### 11.1 Wazuh manager (một lần)
1. Copy `ai-guard/wazuh/cybereye_aiguard_rules.xml` vào `/var/ossec/etc/rules/`. Với VNCyberEye này, thêm một dòng mount như `vncybereye_rules.xml` trong `compose.yml`, rồi chạy `docker compose up -d --force-recreate wazuh.manager`.
2. Thêm nội dung của `ai-guard/wazuh/agent.conf.snippet.xml` vào `shared/<nhóm>/agent.conf`. Snippet có các khối `os="Windows|Darwin|Linux"` để mỗi hệ điều hành chỉ đọc đúng log của mình.
3. Đặt `aiguard-policy.yml` và file `.sig` vào `shared/<nhóm>/`.

### 11.2 Windows 10/11
```powershell
.\platform\windows\install.ps1 -Binary .\dist\cybereye-aiguard-windows-amd64.exe
# Tuỳ chọn: Fibratus + rule thời gian thực
copy platform\windows\fibratus\*.yml "$env:ProgramFiles\Fibratus\Rules\"
# fibratus.yml: alertsenders.eventlog.enabled: true
```
Agent chạy dưới tài khoản SYSTEM bằng Scheduled Task (khởi động cùng máy, tự chạy lại sau 1 phút nếu bị dừng). Có thể triển khai hàng loạt qua GPO/Intune. WDAC xem `platform/windows/wdac/README.md`.

### 11.3 macOS 13+
```bash
sudo ./platform/macos/install.sh dist/cybereye-aiguard-darwin-arm64
```
Agent chạy dưới dạng LaunchDaemon (`KeepAlive`). Qua MDM, cấp **Full Disk Access** cho `/Library/VNCyberEye/aiguard/cybereye-aiguard` (PPPC profile). Santa: `sudo ./platform/macos/santa-block.sh <binary mẫu>…`.

### 11.4 Ubuntu 22.04/24.04 (và Debian/RHEL)
```bash
sudo ./platform/linux/install.sh dist/cybereye-aiguard-linux-amd64 --auditd
```
Agent chạy dưới dạng dịch vụ systemd có hardening (`ProtectSystem=strict`, giới hạn 200 MB RAM và 20% CPU). `--auditd` sinh rule `cybereye_aiguard_exec`/`cybereye_aiguard_cfg` dựa trên các công cụ đang có trên máy. fapolicyd: `platform/linux/fapolicyd-90-cybereye-aiguard.rules`.

### 11.5 Lộ trình triển khai đề xuất
1. **Tuần 1–2:** thử trên 5–10 máy (mỗi hệ điều hành vài máy), chế độ audit. Tinh chỉnh chữ ký và loại trừ báo nhầm.
2. **Tuần 3–6:** mở rộng toàn đơn vị ở chế độ audit, dựng dashboard, công bố quy chế sử dụng AI.
3. **Tuần 7+:** chuyển máy chủ sang `strict`, khối hành chính/kế toán sang `restricted`. Bật WDAC/Santa/fapolicyd ở chế độ audit rồi enforce. Chặn API AI ở DNS, trừ CyberEye-aiguard Gateway nội bộ.

---

## 12. Kiểm thử đã thực hiện

| Hạng mục | Kết quả |
|---|---|
| Biên dịch chéo windows/darwin/linux × amd64/arm64 | ✅ 6 binary, ~4 MB, không phụ thuộc CGO |
| Unit test (`go test`): nhận diện 14 tình huống (kể cả không được báo nhầm), 3 chế độ × 3 kết luận, hồ sơ phòng ban, che bí mật, ký/xác minh, chính sách bị sửa phải về audit | ✅ |
| Chạy thật trên macOS: phát hiện Claude Code (native và trong Chrome native host), OpenCode, lệnh python/zsh do Claude Code chạy, kết nối claude.ai/opencode.ai, Chrome vào chatgpt.com, kiểm kê `~/.claude`, `~/.codex`, gói npm | ✅ |
| Kết thúc tiến trình ở chế độ restricted (chính sách cô lập, tiến trình giả) | ✅ `result: done` |
| `wazuh-logtest` trên Wazuh 4.14.11: 21 sự kiện (thật + tổng hợp) khớp đúng 21 rule mong đợi, kể cả rule tương quan 100360 | ✅ (đã sửa 1 lỗi thứ tự rule 100321/100324) |
| Data Guard trên macOS: phân loại tài liệu (docx có dấu ở header và chữ tách nhiều run, xlsx, txt "Độ mật:", văn bản NFD, nhãn Purview; không báo nhầm "bảo mật", "MẬT KHẨU"); phát hiện AI truy cập qua `cwd`, dòng lệnh và file đang mở; sinh cấu hình Claude/Santa/fapolicyd (plist qua `plutil -lint`) | ✅ unit test + chạy thật |
| `wazuh-logtest`: 11 sự kiện Data Guard khớp đúng rule 100390–100398 | ✅ |
| CyberEye-aiguard Gateway, test tự động với upstream giả: chuyển tiếp yêu cầu sạch bằng khoá thật (khoá người dùng không lọt ra); chặn dấu độ mật; che mật khẩu, số điện thoại, khoá API; chặn trích đoạn tài liệu mật trong `tool_result`; chặn file docx đính kèm có dấu MẬT ở header qua cả 3 định dạng API (Anthropic, OpenAI, Gemini); chặn khi không đọc được nội dung (fail-closed); log không chứa nội dung | ✅ |
| CyberEye-aiguard Gateway với **Claude Code thật** (gửi tới upstream giả): 8 yêu cầu sạch, system prompt khoảng 65.000 ký tự, 12–49 tools, không báo nhầm; câu hỏi có dấu TỐI MẬT hoặc khoá riêng tư bị chặn và Claude Code hiển thị nguyên thông báo tiếng Việt | ✅ |
| `wazuh-logtest`: 10 sự kiện gateway khớp đúng rule 100400–100409, rule tương quan 100407 và 100408 kích hoạt đúng | ✅ |
| CyberEye-aiguard Gateway gọi dịch vụ AI thật bằng khoá thật của đơn vị; Codex CLI, Gemini CLI | ⏳ **chưa thử** |
| Windows 11 thật (aiguard, Fibratus, WDAC, `msg.exe`) | ⏳ **chưa thử** |
| Ubuntu thật (aiguard, auditd, `wall`), fapolicyd trên RHEL | ⏳ **chưa thử** |

Kịch bản cần thử trên Windows/Ubuntu: (1) cài Claude Code bằng npm và bằng bản native; (2) chạy `codex`, `gemini`, `opencode` trong PowerShell, Windows Terminal, bash và tmux; (3) cho agent chạy `curl`, `certutil`; (4) sửa file chính sách mà không ký lại; (5) dừng dịch vụ aiguard; (6) chạy với tài khoản không có quyền quản trị.

---

## 13. Hạn chế và cách người dùng có thể lách

| Cách lách / hạn chế | Ảnh hưởng | Giảm thiểu |
|---|---|---|
| Lệnh chạy dưới 3 giây (vòng quét) | Có thể bỏ lỡ `ai_child_exec` ngắn | Cảm biến thời gian thực: Fibratus, auditd; lộ trình: ESF, eBPF |
| Đổi tên file thực thi | Không khớp theo tên | Vẫn khớp exe/cmdline/gói npm; lưu SHA-256 để làm IOC; WDAC `FileName` dựa trên OriginalFileName |
| **WSL** trên Windows | Tiến trình bên trong WSL không hiện trên Windows | Cài aiguard (bản Linux) trong distro WSL, hoặc tắt WSL bằng GPO |
| Docker Desktop (Windows/macOS) | Container chạy trong VM, agent không thấy | Chặn API ở DNS/proxy; trên Linux thì container vẫn hiện trong `/proc` của host |
| SSH sang máy khác để chạy AI | Không thấy trên máy trạm | Cài agent trên máy chủ (hồ sơ `may-chu` dùng chế độ strict) |
| IP CDN dùng chung (Cloudflare) | `ai_network` có thể báo nhầm | Mức thấp cho web; xác nhận bằng log DNS/SNI ở proxy |
| DNS-over-HTTPS, VPN cá nhân | Lách được chặn DNS | Chặn DoH/VPN tại firewall; proxy bắt buộc |
| Quản trị viên cục bộ dừng agent | Mất giám sát | Rule 100351, cảnh báo mất heartbeat, thu hồi quyền admin cục bộ |
| Data Guard: AI đọc file rồi thoát ngay trong <3 giây | Có thể lọt (nhất là cách "file đang mở") | Chặn trước bằng Claude managed settings + sandbox, Santa FAA, fapolicyd (mục 16.3) |
| Data Guard: chép tài liệu mật sang nơi khác, đổi tên, chụp ảnh, gõ lại nội dung | Vùng bảo vệ không còn tác dụng | Lần quét sau phát hiện bản sao (dấu độ mật vẫn còn trong file); CyberEye-aiguard Gateway + DLP; quy chế |
| Data Guard: PDF scan (ảnh), file .doc cũ, file mã hoá | Không đọc được nội dung | Đặt trong vùng bảo vệ theo thư mục; lộ trình: OCR, đọc .doc |
| Extension AI trong IDE | Chạy bên trong tiến trình IDE | Kiểm kê `ext-*` + `unknown-ai-client`/`web-ai` theo kết nối |
| Công cụ mới chưa có chữ ký | Không nhận diện được theo tiến trình | `unknown-ai-client` (100322) cảnh báo khi công cụ gọi API AI; cập nhật danh mục |

---

## 14. Lộ trình phát triển

| Giai đoạn | Nội dung |
|---|---|
| **0. MVP (đã làm)** | Agent chung cho 3 hệ điều hành, chính sách có chữ ký, 26 rule Wazuh, Fibratus, auditd, Santa, WDAC, fapolicyd |
| 1. Thử nghiệm thực tế | Chạy thử Windows/Ubuntu, đóng gói MSI/PKG/DEB, dashboard NDJSON, chạy thật như Windows Service (`x/sys/windows/svc`) |
| 2. Thời gian thực trên mọi hệ điều hành | Đọc ETW trực tiếp hoặc nhận sự kiện Fibratus; `eslogger exec` / System Extension ESF trên macOS; eBPF (cilium/ebpf) trên Linux, thay cho vòng quét |
| 3. Kiểm soát dữ liệu | Tích hợp CyberEye-aiguard Gateway nội bộ (cho phép dùng AI qua gateway có DLP và nhật ký), ánh xạ người dùng ↔ phòng ban từ AD/LDAP |
| 4. Quản lý tập trung | Console riêng (Go REST + React) nếu Wazuh không đáp ứng: phê duyệt công cụ theo yêu cầu, báo cáo tuân thủ |

---

## 15. Cấu trúc mã nguồn

```
ai-guard/
├── agent/                       # Go — aiguard (một mã nguồn, ba hệ điều hành)
│   ├── main.go                  # lệnh run | scan | keygen | sign | verify | domains | protect | gateway | gateway-key
│   ├── guard.go                 # quét tiến trình / lệnh con / mạng / kiểm kê / heartbeat / kết thúc tiến trình
│   ├── policy.go                # nạp chính sách, hồ sơ, chế độ, đối chiếu chữ ký
│   ├── redact.go                # rút gọn dòng lệnh, che bí mật
│   ├── sign.go                  # Ed25519
│   ├── domains.go               # xuất danh sách DNS/proxy
│   ├── dataguard.go             # Data Guard: quét tài liệu mật, phát hiện/chặn AI truy cập dữ liệu mật
│   ├── protect.go               # sinh cấu hình chặn: Claude managed settings, Santa FAA, fapolicyd
│   ├── gateway.go               # CyberEye-aiguard Gateway: proxy Anthropic/OpenAI/Gemini, xác thực, log
│   ├── gateway_dlp.go           # DLP: dấu độ mật, mẫu dữ liệu nhạy cảm, dấu vân tay tài liệu mật
│   ├── output.go                # JSON lines + xoay vòng log
│   ├── platform_{windows,darwin,linux}.go
│   └── aiguard_test.go
├── policy/aiguard-policy.yml    # chính sách + danh mục chữ ký + tên miền
├── wazuh/                       # rule 100300–100381, agent.conf, dashboard NDJSON + build_dashboard.py, seed_demo.py
├── platform/
│   ├── windows/  install.ps1, fibratus/*.yml, wdac/
│   ├── macos/    install.sh, LaunchDaemon plist, santa-block.sh
│   └── linux/    install.sh, systemd unit, gen-auditd-rules.sh, fapolicyd rules
└── build.sh                     # → dist/aiguard-{os}-{arch}
```

---

## 16. Data Guard: chặn AI đọc dữ liệu mật và quét tài liệu mật

Mục tiêu: **AI Agent (Claude Code, Codex, Gemini CLI, OpenCode…) không được đọc thư mục hay tài liệu mật**, và đơn vị biết **tài liệu mật đang nằm ở đâu** trên máy trạm. Cấu hình nằm trong `data_protection` của `aiguard-policy.yml`.

### 16.1 Quét tìm tài liệu mật

- **Phạm vi:** các thư mục trong `scan.roots` (Documents, Desktop, Downloads, ổ D:, /srv, /data…), chạy mỗi 24 giờ ở luồng nền. Chỉ đọc lại file đã thay đổi; chỉ mục lưu ở `data-index.json` cạnh log.
- **Định dạng:** docx, xlsx, pptx, odt/ods/odp (đọc cả header/footer, nơi thường đóng dấu độ mật), txt, md, csv, rtf. PDF đọc được nếu máy có `pdftotext`, chỉ 3 trang đầu.
- **Dấu hiệu** (sửa được trong `markers`, là regex chạy trên văn bản đã chuẩn hoá Unicode NFC, mỗi đoạn văn một dòng):

  | Dấu hiệu | Độ mật |
  |---|---|
  | Dòng chỉ có "TUYỆT MẬT" / "TỐI MẬT" / "MẬT" (dấu độ mật đóng riêng) | TUYỆT MẬT / TỐI MẬT / MẬT |
  | "Độ mật: …" | theo giá trị |
  | Chỉ dẫn phạm vi lưu hành: "Chỉ người có tên mới được bóc bì", "TÀI LIỆU THU HỒI", "KHÔNG PHỔ BIẾN" | MẬT |
  | Nhãn Microsoft Purview / AIP (`sensitivity_labels`) | NHÃN |
  | Từ khoá riêng của đơn vị | TỪ KHOÁ |

  Vì dấu độ mật phải đứng riêng một dòng, các cụm "bảo mật thông tin", "MẬT KHẨU" **không** bị báo nhầm (đã có test).
- **Kết quả:** sự kiện `data_classified` chỉ chứa đường dẫn, độ mật, dấu hiệu khớp, chủ sở hữu và SHA-256, **không chứa nội dung**.
  - Tài liệu nằm ngoài vùng bảo vệ (ví dụ trong Downloads) sinh cảnh báo **100396**. Nếu là TỐI MẬT hoặc TUYỆT MẬT thì sinh **100397 (mức 11)**.
  - `auto_protect: true`: tài liệu mật tìm được **tự động được đưa vào vùng cấm AI**, dù nằm ở đâu.

### 16.2 Phát hiện và kết thúc AI Agent truy cập dữ liệu mật

Mỗi 3 giây, aiguard xét mọi AI Agent **và mọi tiến trình con của nó** (shell, `cat`, `python`, `rg`…) theo 3 dấu hiệu:

| Dấu hiệu | Ví dụ | Đã thử thật |
|---|---|---|
| `cwd`: thư mục làm việc nằm trong vùng bảo vệ | mở Claude Code trong `D:\HoSoMat` | ✅ |
| `cmdline`: dòng lệnh nhắc tới đường dẫn hay tên tài liệu mật | `cat "KeHoach-2027.docx"`, `python -c "open('/srv/mat/…')"` | ✅ |
| `open_file`: tiến trình đang mở file trong vùng bảo vệ (kể cả truy cập qua symlink) | script đọc file | ✅ (macOS dùng `lsof`, Linux `/proc`, Windows handle) |

Hành vi khi phát hiện, đặt bằng `on_access`:
- `alert`: chỉ cảnh báo.
- `kill_process`: kết thúc tiến trình đang đọc.
- `kill_agent` (mặc định): kết thúc **cả AI Agent**.

Data Guard áp dụng **ở mọi chế độ**, kể cả audit, vì đây là bảo vệ dữ liệu chứ không phải kiểm soát công cụ. Ngoại lệ: nếu chính sách sai chữ ký thì agent chỉ cảnh báo. Người dùng nhận thông báo tiếng Việt; SOC nhận cảnh báo 100390–100393.

### 16.3 Chặn TRƯỚC khi AI đọc được

Phát hiện rồi mới kết thúc là chậm: nếu AI đọc file trong chưa tới 3 giây thì vẫn lọt. Vì vậy cần thêm lớp chặn trước. Lệnh `cybereye-aiguard protect` sinh cấu hình từ chính `protected_paths`; thêm `-index data-index.json` để kèm từng tài liệu mật đã quét được:

```bash
cybereye-aiguard protect -format claude -os darwin  > 50-cybereye-aiguard.json   # rồi copy vào managed-settings.d/
cybereye-aiguard protect -format claude -os windows > 50-cybereye-aiguard.json
cybereye-aiguard protect -format santa  -index /Library/Logs/VNCyberEye/data-index.json > cybereye-faa.plist
cybereye-aiguard protect -format fapolicyd > /etc/fapolicyd/rules.d/80-cybereye-aiguard-data.rules
```

| Hệ điều hành | Cơ chế | Chặn được gì |
|---|---|---|
| Mọi OS | **Claude Code managed settings**, đặt ở `managed-settings.d/50-cybereye-aiguard.json` trong thư mục quản lý: `/Library/Application Support/ClaudeCode/` (macOS), `/etc/claude-code/` (Linux), `C:\Program Files\ClaudeCode\` (Windows). Gồm luật `Read(…)` deny và `disableBypassPermissionsMode` | Công cụ Read/Edit của Claude và các lệnh nó nhận ra được (`cat`, `head`, `sed`…). Người dùng không gỡ được vì managed settings ưu tiên cao nhất. **Có thể bị lách** bằng script Python hoặc Node tự mở file |
| macOS, Linux, WSL2 | Thêm `sandbox.filesystem.denyRead` (sinh kèm ở trên) | Chặn ở mức hệ điều hành cho mọi lệnh Bash và tiến trình con của Claude Code, nên vá được lỗ hổng script ở dòng trên |
| macOS | **Santa File Access Authorization** (`PathsWithDeniedProcesses`, `AllowReadAccess=false`) | Mọi tiến trình AI trong danh sách đều bị kernel từ chối đọc. Claude Code được nhận theo `TeamID Q6L2SF6YDW` + `com.anthropic.claude-code`, giữ nguyên qua các phiên bản. Nên thử với `AuditOnly=true` trước khi chặn thật |
| Linux | **fapolicyd** `deny_audit perm=open comm=node\|claude\|codex… : dir=<vùng mật>/` | Kernel từ chối mở file |
| Windows | Chưa có cơ chế sẵn để chặn đọc theo từng tiến trình | Dùng Claude managed settings + aiguard `kill_agent` + phân quyền NTFS: thư mục mật chỉ cấp cho nhóm người dùng được phép và **không** đặt trên máy có cài công cụ AI. Bên thứ ba: Purview Endpoint DLP |

**Chưa kiểm thử khi triển khai thật:** áp managed settings vào Claude Code, bật Santa FAA, nạp fapolicyd. Các cấu hình đã được sinh ra và kiểm tra cú pháp, nhưng chưa được áp lên máy.

### 16.4 Tình huống mẫu để trình diễn

`seed_demo.py` có sẵn các tình huống: AI Agent bị kết thúc khi đọc `D:/HoSoMat/…` qua dòng lệnh; tài liệu TỐI MẬT nằm trong Downloads và Desktop của người dùng; máy chủ có hợp đồng mật trong `/srv/Downloads`. Trên dashboard, xem hàng **Data Guard** ngay dưới các ô chỉ số.

---

## 17. CyberEye-aiguard Gateway: quét nội dung câu hỏi gửi tới AI

Data Guard (mục 16) ngăn AI Agent **đọc** file mật trên máy. Nhưng người dùng vẫn có thể tự dán nội dung mật vào câu hỏi, đính kèm file, hoặc để AI Agent đọc một bản sao đã đổi tên. CyberEye-aiguard Gateway chặn ở điểm cuối cùng: **nội dung rời khỏi đơn vị**.

### 17.1 Kiến trúc

```
Máy trạm (Claude Code, Codex, SDK…)  ──khoá vce-…──▶  CyberEye-aiguard Gateway  ──khoá thật của đơn vị──▶  Anthropic / OpenAI / Gemini / AI nội bộ
         │ firewall/DNS: chặn api.* trực tiếp            │ DLP + log JSON
                                                         ▼
                                                 Wazuh agent → rule 100400–100409 → dashboard
```

- Chạy bằng `cybereye-aiguard gateway -config gateway.yml`, cùng binary với agent. Cài trên Linux qua `ai-guard/gateway/install.sh` và systemd.
- Tương thích API Anthropic (`/v1/messages`), OpenAI (`/v1/chat/completions`, `/v1/responses`…) và Gemini (`/v1beta/models/…:generateContent`). Phản hồi streaming được chuyển tiếp ngay.
- **Mỗi người dùng một khoá** (`cybereye-aiguard gateway-key`). Gateway chỉ lưu SHA-256 của khoá; thu hồi bằng `disabled: true`. Khoá thật của nhà cung cấp chỉ nằm trên máy gateway.
- `allow_external: false` buộc một người dùng chỉ được dùng AI nội bộ.
- Không đọc được nội dung (JSON hỏng, vượt `max_body_mb`, file đính kèm hỏng) thì **chặn** (`fail_closed: true`).

### 17.2 Quét những gì

Gateway quét mọi chuỗi văn bản trong yêu cầu: câu hỏi, system prompt, **`tool_result`** (nội dung file mà AI Agent đã đọc trên máy) và **file đính kèm** dạng base64 (docx, xlsx, pptx, odt, txt, csv, pdf). Định nghĩa tools và siêu dữ liệu không được quét.

| Luật | Cách nhận diện | Xử lý mặc định |
|---|---|---|
| `markers` | Cùng định dạng dấu độ mật với Data Guard | chặn (theo `level_actions`) |
| Nhãn Purview trong file đính kèm | `sensitivity_labels` | chặn |
| `fingerprints` | Băm từng đoạn 8 từ của các tài liệu mật đặt trong `dirs`. Câu hỏi có ≥3 đoạn trùng thì bị chặn, kể cả khi đã xoá dấu độ mật, đổi định dạng hay xuống dòng. Chỉ giữ giá trị băm | chặn |
| `patterns` | Regex: khoá riêng tư, mật danh dự án → chặn; mật khẩu, khoá API, token, JWT, chuỗi kết nối CSDL, CCCD, số điện thoại, số thẻ → **che** (`[Số điện thoại VN]`…) rồi gửi tiếp; IP nội bộ → ghi nhận | tuỳ luật |
| Ảnh | Không đọc được chữ trong ảnh | ghi nhận (`images`) |

Khi bị chặn, gateway trả lỗi đúng định dạng API của từng nhà cung cấp, nên công cụ AI hiển thị thông báo tiếng Việt cho người dùng. Với Anthropic, gateway trả mã 400 vì Claude Code hiểu 403 là lỗi đăng nhập. Nếu nội dung bị chặn đến từ tài liệu mật, thông báo nhắc người dùng mở phiên mới (`/clear`), vì nội dung đã nằm trong lịch sử hội thoại và sẽ bị gửi lại ở mọi lượt sau.

### 17.3 Ép người dùng đi qua gateway

1. **Claude Code:** `cybereye-aiguard protect -format claude -gateway https://aigw.example.local:8443` thêm `env.ANTHROPIC_BASE_URL` vào managed settings, cùng file với luật Data Guard.
2. **Công cụ khác:** đặt biến môi trường `OPENAI_BASE_URL` hoặc `GOOGLE_GEMINI_BASE_URL` (xem `ai-guard/gateway/README.md`).
3. **Bắt buộc:** chặn máy trạm truy cập trực tiếp các API AI (firewall, DNS RPZ từ `cybereye-aiguard domains`), chỉ cho máy gateway ra ngoài. aiguard trên máy trạm vẫn báo kết nối trực tiếp tới tên miền AI (rule 100320–100324).

### 17.4 Giới hạn

| Giới hạn | Cách xử lý |
|---|---|
| Giao diện web (claude.ai, chatgpt.com) và đăng nhập bằng gói thuê bao không đi qua API gateway | Chặn bằng DNS; nếu buộc phải cho dùng thì cần proxy giải mã TLS + DLP trình duyệt (Purview, Netskope…) |
| Đơn vị phải dùng khoá API (trả theo lượt dùng), không dùng được gói Claude Pro/Max hay ChatGPT Plus qua gateway | Ngân sách; theo dõi lượt dùng trên dashboard (rule 100409) |
| Ảnh, PDF scan | Chưa có OCR; mặc định chỉ ghi nhận, có thể đặt `images: block` |
| Diễn đạt lại nội dung mật bằng lời của mình | Không phát hiện được bằng luật; cần quy chế và đào tạo |
| Câu trả lời của AI không được quét | Lộ trình |
| Gateway giải mã toàn bộ câu hỏi, nên chính nó là điểm tập trung dữ liệu nhạy cảm | Đặt trong vùng mạng quản trị, bật TLS, không ghi nội dung ra log (mặc định), hạn chế quyền quản trị |
