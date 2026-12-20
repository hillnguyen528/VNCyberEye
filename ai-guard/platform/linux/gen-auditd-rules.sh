#!/bin/sh
# Sinh rule auditd cho các công cụ AI đang có trên máy (chạy lại theo cron khi có người cài thêm).
# auditd ghi nhận execve thời gian thực — bắt được cả lệnh chạy rất nhanh mà vòng quét của aiguard bỏ lỡ.
#   cybereye_aiguard_exec : thực thi binary AI CLI / file JS đầu vào của gói npm   → Wazuh rule 100380
#   cybereye_aiguard_cfg  : ghi file đăng nhập / API key của công cụ AI            → Wazuh rule 100381
# Không dùng `-S execve` toàn cục để tránh log khổng lồ.
set -eu
echo "## CyberEye-aiguard — sinh tự động $(date -Iseconds)"

emit_x() { [ -e "$1" ] && echo "-w $(readlink -f "$1") -p x -k cybereye_aiguard_exec" || true; }
emit_w() { [ -e "$1" ] && echo "-w $1 -p wa -k cybereye_aiguard_cfg" || true; }

for h in /root /home/*; do
  [ -d "$h" ] || continue
  for b in .local/bin/claude .local/bin/aider .local/bin/cursor-agent .local/bin/goose .opencode/bin/opencode; do
    emit_x "$h/$b"
  done
  for f in .claude/.credentials.json .codex/auth.json .gemini/oauth_creds.json .local/share/opencode/auth.json; do
    emit_w "$h/$f"
  done
done

for nm in /usr/lib/node_modules /usr/local/lib/node_modules /home/*/.npm-global/lib/node_modules /home/*/.nvm/versions/node/*/lib/node_modules; do
  [ -d "$nm" ] || continue
  # file JS đầu vào được node mở để chạy → quyền r, khoá exec
  for pkg in @anthropic-ai/claude-code/cli.js @openai/codex/bin/codex.js @google/gemini-cli/dist/index.js @github/copilot/index.js @qwen-code/qwen-code/cli.js; do
    [ -e "$nm/$pkg" ] && echo "-w $nm/$pkg -p r -k cybereye_aiguard_exec"
  done
  for d in opencode-ai/bin; do
    [ -d "$nm/$d" ] && for f in "$nm/$d"/*; do emit_x "$f"; done
  done
done

for b in /usr/local/bin/ollama /usr/bin/ollama /usr/local/bin/opencode /usr/local/bin/codex /usr/local/bin/claude; do
  emit_x "$b"
done
