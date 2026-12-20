// Đo chữ tiếng Anh còn HIỂN THỊ trong Wazuh dashboard (hệ thống đang chạy). Không sửa gì.
// Dùng: WZ=https://vncybereye.localhost WZ_USER=viewer WZ_PASS=… node tests/dashboard/crawl.mjs [tab]
//   TABS=1: bấm qua cả các tab con của mỗi trang
//   in ra: mỗi trang có bao nhiêu chuỗi tiếng Anh + danh sách chuỗi (xếp theo số trang gặp)
import { createRequire } from 'node:module';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
const HERE = path.dirname(new URL(import.meta.url).pathname);
const require = createRequire(path.join(HERE, '../../ai-guard/browser/test/e2e/package.json'));
const { chromium } = require('playwright-core');
function findChrome() {
  if (process.env.CHROME) return process.env.CHROME;
  for (const b of [path.join(os.homedir(), 'Library/Caches/ms-playwright'), path.join(os.homedir(), '.cache/ms-playwright')]) {
    if (!fs.existsSync(b)) continue;
    for (const d of fs.readdirSync(b).filter((x) => x.startsWith('chromium-')).sort().reverse())
      for (const p of ['chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing', 'chrome-linux64/chrome'])
        if (fs.existsSync(path.join(b, d, p))) return path.join(b, d, p);
  }
  throw new Error('không tìm thấy Chromium');
}
export const APPS = ['wz-home', 'threat-hunting', 'file-integrity-monitoring', 'mitre-attack', 'configuration-assessment', 'malware-detection',
  'vulnerability-detection', 'it-hygiene', 'pci-dss', 'endpoints-summary', 'rules', 'decoders', 'server-status', 'statistics', 'logs', 'docker'];
// tên riêng / thuật ngữ giữ nguyên
const KEEP = /^(Wazuh|OpenSearch|Dashboards?|MITRE|ATT&CK|PCI|DSS|GDPR|HIPAA|NIST|TSC|SCA|CIS|FIM|IoC|API|ID|IP|OS|CVE|CVSS|Docker|AWS|Amazon|Google|GitHub|Office|Microsoft|Linux|Windows|macOS|Ubuntu|Debian|Kibana|JSON|CSV|PDF|URL|HTTP|SSH|DNS|TCP|UDP|agent|agents|Agent|Agents|rule|Suricata|Zeek|syscheck|ossec|manager|wazuh-\S+|\S+\.\S+)$/;
const ENGLISH_WORDS = /\b(the|and|or|of|to|in|for|with|no|not|is|are|be|by|on|from|this|that|all|any|select|show|hide|view|search|filter|add|edit|delete|remove|save|cancel|close|open|refresh|export|import|loading|load|more|less|events?|alerts?|results?|found|top|last|first|total|count|status|name|description|level|group|groups|details?|summary|overview|dashboard|inventory|configuration|policy|policies|check|checks|passed|failed|score|time|date|actions?|value|values|field|fields|columns?|rows?|page|per|items?|selected|enabled|disabled|active|disconnected|never|connected|pending|version|platform|registration|update|updated|last|keep|alive|cluster|node|nodes|rules?|decoders?|file|files|path|user|users|data|table|chart|visualization|query|documents?|hits|message|error|warning|unknown|empty|none|yes|true|false|download|report|generate|module|modules|settings?|help|learn|documentation|go|back|next|previous|of|days?|hours?|minutes?|ago|severity|critical|high|medium|low)\b/i;
export async function crawl({ base, user, pass, apps = APPS, tabs = !!process.env.TABS }) {
  const br = await chromium.launch({ executablePath: findChrome() });
  const ctx = await br.newContext({ viewport: { width: 1440, height: 1000 }, locale: 'vi-VN', ignoreHTTPSErrors: true });   // chứng chỉ ký bởi CA local (local/tls.sh)
  const pg = await ctx.newPage();
  await pg.goto(base + '/app/login');
  await pg.fill('[data-test-subj=user-name]', user); await pg.fill('[data-test-subj=password]', pass); await pg.click('[data-test-subj=submit]');
  await pg.waitForURL(u => !String(u).includes('/login'), { timeout: 60000 });
  const out = {};
  const grab = () => pg.evaluate(() => {
      const r = new Set();
      const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      for (let n = w.nextNode(); n; n = w.nextNode()) {
        const el = n.parentElement, t = n.textContent.replace(/\s+/g, ' ').trim();
        if (!t || t.length < 2 || el.closest('script,style,pre,code,[class*=euiCodeBlock],.euiDataGrid__content,.euiTableRowCell,.euiTableCellContent,.visLegend__list,.visLegend__valueTitle,svg')) continue;
        if (!el.getClientRects().length) continue;
        r.add(t);
      }
      for (const el of document.querySelectorAll('[placeholder],[aria-label]')) if (el.getClientRects().length) r.add((el.getAttribute('placeholder') || '').trim());
      return [...r].filter(Boolean);
    });
  const english = (texts) => texts.filter(t => !/[À-ỹĐđ]/.test(t) && /[A-Za-z]{2}/.test(t) && !t.split(/[\s:()\/,]+/).every(w => !w || KEEP.test(w) || /^[\d.,%\-+#]+$/.test(w)) && ENGLISH_WORDS.test(t));
  for (const app of apps) {
    await pg.goto(`${base}/app/${app}`); await pg.waitForTimeout(9000);
    out[app] = english(await grab());
    if (!tabs) continue;
    // bấm qua từng tab con (Bảng điều khiển / Sự kiện / Kiểm kê…)
    const n = await pg.locator('[role=tab]:visible').count();
    for (let i = 1; i < Math.min(n, 6); i++) {
      const tab = pg.locator('[role=tab]:visible').nth(i);
      const name = (await tab.innerText().catch(() => '')).trim().slice(0, 30) || String(i);
      try { await tab.click({ timeout: 3000 }); } catch (e) { continue; }
      await pg.waitForTimeout(6000);
      out[`${app} › ${name}`] = english(await grab());
    }
  }
  await br.close();
  return out;
}
if (import.meta.url === `file://${process.argv[1]}`) {
  const out = await crawl({ base: process.env.WZ || 'https://vncybereye.localhost', user: process.env.WZ_USER, pass: process.env.WZ_PASS });
  const freq = {};
  for (const [app, list] of Object.entries(out)) { console.log(app.padEnd(28), list.length); for (const t of list) (freq[t] ||= []).push(app); }
  fs.writeFileSync(process.env.OUT || '/dev/stdout', JSON.stringify(Object.entries(freq).sort((a, b) => b[1].length - a[1].length).map(([t, a]) => [t, a.length]), null, 0) + '\n');
}
