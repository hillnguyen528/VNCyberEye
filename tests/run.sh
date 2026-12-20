#!/bin/sh
# Chạy toàn bộ kiểm thử VNCyberEye + CyberEye-aiguard. Không đụng tới hệ thống đang chạy, không cần mạng (chỉ cần Docker + image đã có).
#   tests/run.sh          # tất cả
#   tests/run.sh quick    # bỏ phần cần Docker / trình duyệt
set -e
cd "$(dirname "$0")/.."
tap() { out=$(node --test --test-reporter=tap "$@" 2>&1) || { echo "$out"; exit 1; }; echo "$out" | grep -E '^# (pass|fail) '; }
echo "== Tĩnh: bundle Việt hoá, bản dịch ICU, backfill, cấu hình môi trường mô phỏng/AI gateway"; python3 -m unittest discover -s tests
if command -v node >/dev/null; then
  echo "== SSO"; tap tests/sso.test.js
  echo "== Extension trình duyệt (logic + manifest phủ đủ trang AI)"; tap ai-guard/browser/test/core.test.js
  echo "== VNCyberEye trong Wazuh dashboard (plugin: phân quyền, truy vấn, từ điển, bản dựng)"; tap tests/vncybereye/vncybereye.test.js
fi
if command -v go >/dev/null; then echo "== CyberEye-aiguard agent + gateway (API + web)"; (cd ai-guard/agent && go test ./...); fi
[ "$1" = quick ] && exit 0
echo "== Phát hiện: engine Wazuh thật (wazuh-logtest)"; python3 tests/detection/run.py
if [ -d ai-guard/browser/test/e2e/node_modules/playwright-core ]; then
  echo "== Extension E2E: Chromium thật + gateway thật"; out=$(cd ai-guard/browser/test/e2e && node e2e.mjs 2>&1) || { echo "$out"; exit 1; }; echo "$out" | tail -1
  echo "== VNCyberEye E2E: Chromium thật + bundle plugin thật, 100% chữ giao diện tiếng Việt"; out=$(node tests/vncybereye/e2e.mjs 2>&1) || { echo "$out"; exit 1; }; echo "$out" | tail -1
else
  echo "== Extension E2E: bỏ qua (cd ai-guard/browser/test/e2e && npm i để bật)"
fi
