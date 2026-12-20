// Vẽ PNG favicon/PWA của dashboard từ SVG thương hiệu (Chromium của Playwright). Dùng: node brand/render_png.mjs
import { createRequire } from 'node:module';
import fs from 'node:fs'; import path from 'node:path'; import os from 'node:os'; import { fileURLToPath } from 'node:url';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(path.join(HERE, '../ai-guard/browser/test/e2e/package.json'));
const { chromium } = require('playwright-core');
const b = path.join(os.homedir(), 'Library/Caches/ms-playwright');
const exe = process.env.CHROME || path.join(b, fs.readdirSync(b).filter(x => x.startsWith('chromium-')).sort().reverse()[0],
  'chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing');
const uri = f => 'data:image/svg+xml;base64,' + fs.readFileSync(path.join(HERE, f)).toString('base64');
const small = uri('favicon.svg'), big = uri('mark.svg');
// [tên, rộng, cao, nền] — icon nhỏ trong suốt; icon ứng dụng có nền xanh đêm + lề như iOS/Android yêu cầu
const JOBS = [['favicon-16x16.png', 16, 16, null], ['favicon-32x32.png', 32, 32, null], ['apple-touch-icon.png', 180, 180, '#0B2140'],
  ['android-chrome-192x192.png', 192, 192, '#0B2140'], ['android-chrome-512x512.png', 512, 512, '#0B2140'],
  ['mstile-70x70.png', 70, 70, null], ['mstile-144x144.png', 144, 144, null], ['mstile-150x150.png', 150, 150, null],
  ['mstile-310x310.png', 310, 310, null], ['mstile-310x150.png', 310, 150, null]];
const br = await chromium.launch({ executablePath: exe });
for (const [name, w, h, bg] of JOBS) {
  const pg = await br.newPage({ viewport: { width: w, height: h } });
  const s = Math.round(Math.min(w, h) * (bg ? 0.74 : w <= 32 ? 1 : 0.9));
  await pg.setContent(`<html><body style="margin:0;width:${w}px;height:${h}px;display:grid;place-items:center;background:${bg || 'transparent'}">
    <img src="${w <= 32 ? small : big}" style="width:${s}px;height:${s}px"></body></html>`);
  await pg.waitForTimeout(100);
  await pg.screenshot({ path: path.join(HERE, 'dashboard/favicons', name), omitBackground: !bg });
  await pg.close();
}
await br.close();
console.log(`${JOBS.length} PNG`);
