// Kiểm thử đầu-cuối: Chromium thật + extension CyberEye-aiguard + CyberEye-aiguard Gateway thật (binary Go) + trang chat giả lập.
// Chạy: (cd ai-guard/browser/test/e2e && npm i && node e2e.mjs). Cần Chrome for Testing/Chromium (biến CHROME hoặc cache Playwright).
import { chromium } from 'playwright-core';
import { spawn, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';

const HERE = path.dirname(new URL(import.meta.url).pathname);
const EXT_SRC = path.resolve(HERE, '../..');
const AGENT = path.resolve(HERE, '../../../agent');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aiguard-e2e-'));
const KEY = 'vce-e2e-' + crypto.randomBytes(8).toString('hex');
const CHAT = 'chat.e2e.test', BLOCKED = 'blocked.e2e.test';

function findChrome() {
  if (process.env.CHROME) return process.env.CHROME;
  const base = path.join(os.homedir(), 'Library/Caches/ms-playwright');
  const linux = path.join(os.homedir(), '.cache/ms-playwright');
  for (const b of [base, linux]) {
    if (!fs.existsSync(b)) continue;
    for (const d of fs.readdirSync(b).filter((x) => x.startsWith('chromium-')).sort().reverse()) {
      for (const p of ['chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing',
        'chrome-mac/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing', 'chrome-linux64/chrome', 'chrome-linux/chrome']) {
        if (fs.existsSync(path.join(b, d, p))) return path.join(b, d, p);
      }
    }
  }
  throw new Error('không tìm thấy Chromium — đặt biến CHROME');
}

// ---- 1. Gateway thật ----
const freePort = () => new Promise((r) => { const s = http.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
const gwPort = await freePort(), webPort = await freePort();
execFileSync('go', ['build', '-o', path.join(tmp, 'aiguard'), '.'], { cwd: AGENT, stdio: 'inherit' });
const events = path.join(tmp, 'events.json');
fs.mkdirSync(path.join(tmp, 'mat'));
const SECRET_DOC = 'Kế hoạch triển khai hệ thống giám sát an ninh mạng năm 2027 của đơn vị gồm ba giai đoạn chính. ' +
  'Giai đoạn một tập trung nâng cấp trung tâm điều hành an ninh mạng tại trụ sở chính với ngân sách dự kiến bốn mươi hai tỷ đồng. ' +
  'Giai đoạn hai mở rộng kết nối tới mười hai chi nhánh và triển khai cảm biến mạng tại các điểm trung chuyển dữ liệu quan trọng.';
fs.writeFileSync(path.join(tmp, 'mat', 'KeHoach.txt'), 'TỐI MẬT\n' + SECRET_DOC);
let cfg = fs.readFileSync(path.join(AGENT, '../gateway/gateway.yml'), 'utf8');
cfg = cfg.replace(/^listen:.*$/m, `listen: 127.0.0.1:${gwPort}`).replace(/^(tls_cert|tls_key):.*$/mg, '');
cfg = cfg.replace(/^web:[\s\S]*$/m, `web:
  enabled: true
  fail_closed: true
  sites:
    - {match: ${CHAT}, name: Chat E2E, action: dlp}
    - {match: ${BLOCKED}, name: Cấm E2E, action: block}
`);
cfg = cfg.replace(/^users:[\s\S]*?(?=^\S)/m, `users:\n  - {name: e2e.user, department: kiem-thu, key_sha256: ${crypto.createHash('sha256').update(KEY).digest('hex')}}\n`);
cfg = cfg.replace(/^(\s*)path: .*events\.json.*$/m, `$1path: ${events}`);
cfg = cfg.replace(/^(\s*)dirs: \[.*\]$/m, `$1dirs: [${path.join(tmp, 'mat')}]`);
fs.writeFileSync(path.join(tmp, 'gateway.yml'), cfg);
let gw;
const startGw = () => new Promise((res, rej) => {
  gw = spawn(path.join(tmp, 'aiguard'), ['gateway', '-config', path.join(tmp, 'gateway.yml')], { stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  const on = (b) => { log += b; if (/lắng nghe/.test(log)) res(); };
  gw.stdout.on('data', on); gw.stderr.on('data', on);
  gw.on('exit', (c) => rej(new Error('gateway thoát ' + c + ':\n' + log)));
  setTimeout(() => rej(new Error('gateway không khởi động:\n' + log)), 10000);
});
await startGw();

// ---- 2. Trang chat giả lập ----
const page = fs.readFileSync(path.join(HERE, 'chat.html'));
const web = http.createServer((q, r) => { r.setHeader('Content-Type', 'text/html; charset=utf-8'); r.end(page); }).listen(webPort, '127.0.0.1');

// ---- 3. Bản extension cho kiểm thử: chỉ thêm 2 tên miền .test (http) vào matches ----
const ext = path.join(tmp, 'ext');
fs.cpSync(EXT_SRC, ext, { recursive: true, filter: (s) => !s.includes(`${path.sep}test${path.sep}`) && !s.endsWith(`${path.sep}test`) });
const man = JSON.parse(fs.readFileSync(path.join(ext, 'manifest.json'), 'utf8'));
man.content_scripts[0].matches.push(`http://${CHAT}/*`, `http://${BLOCKED}/*`);
fs.writeFileSync(path.join(ext, 'manifest.json'), JSON.stringify(man));

const ctx = await chromium.launchPersistentContext(path.join(tmp, 'profile'), {
  executablePath: findChrome(), headless: false,
  args: ['--headless=new', `--disable-extensions-except=${ext}`, `--load-extension=${ext}`,
    `--host-resolver-rules=MAP ${CHAT} 127.0.0.1:${webPort}, MAP ${BLOCKED} 127.0.0.1:${webPort}`],
});
let [sw] = ctx.serviceWorkers();
sw = sw || await ctx.waitForEvent('serviceworker');
await sw.evaluate(([u, k]) => chrome.storage.local.set({ gatewayUrl: u, apiKey: k }), [`http://127.0.0.1:${gwPort}`, KEY]);

const results = [];
async function step(name, fn) {
  const t0 = Date.now();
  try { await fn(); results.push(['ok', name, Date.now() - t0]); console.log(`ok   ${name} (${Date.now() - t0} ms)`); }
  catch (e) { results.push(['FAIL', name]); console.log(`FAIL ${name}\n     ${String(e.stack || e).split('\n').slice(0, 4).join('\n     ')}`); }
}
const p = await ctx.newPage();
const toast = async () => { await p.evaluate(() => window.dispatchEvent(new Event('cybereye-aiguard-probe'))); return p.evaluate(() => document.documentElement.dataset.cyberEyeAiGuard || ''); };
const sent = () => p.evaluate(() => window.sent);
const waitFor = async (fn, ms = 5000) => { const end = Date.now() + ms; let v; while (Date.now() < end) { v = await fn(); if (v) return v; await p.waitForTimeout(100); } return v; };
const evs = () => fs.existsSync(events) ? fs.readFileSync(events, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l).aiguard) : [];

await p.goto(`http://${CHAT}/`);
await step('extension nạp vào trang chat, nhận chính sách từ gateway', async () => {
  assert.equal(await waitFor(() => p.evaluate(() => document.documentElement.dataset.cyberEyeAiGuardReady)), 'dlp');
});

await step('câu hỏi sạch + Enter → được gửi', async () => {
  await p.fill('#ta', 'Viết giúp tôi email mời họp giao ban');
  await p.press('#ta', 'Enter');
  assert.deepEqual(await waitFor(async () => (await sent()).length && sent()), ['Viết giúp tôi email mời họp giao ban']);
});

await step('câu hỏi đã kiểm tra trước lúc gõ → Enter gửi ngay, không chờ', async () => {
  await p.click('#ta'); await p.keyboard.type('Dịch sang tiếng Anh: chúc mừng năm mới');
  await p.waitForTimeout(1200);
  const n = (await sent()).length;
  await p.press('#ta', 'Enter');
  const s = await sent();
  assert.equal(s.length, n + 1, 'phải gửi đồng bộ ngay trong sự kiện phím');
});

await step('văn bản có dấu TỐI MẬT + bấm nút Gửi → KHÔNG gửi, hiện thông báo chặn', async () => {
  const n = (await sent()).length;
  await p.fill('#ta', 'TỐI MẬT\nTóm tắt giúp kế hoạch nhân sự');
  await p.click('#send');
  const t = await waitFor(async () => { const x = await toast(); return x.startsWith('block') && x; });
  assert.match(t, /Dấu TỐI MẬT/);
  await p.waitForTimeout(300);
  assert.equal((await sent()).length, n);
  assert.match(await p.inputValue('#ta'), /TỐI MẬT/); // không mất nội dung người dùng
});

await step('mật khẩu → che trong ô nhập, không gửi; gửi lại thì đi bản đã che', async () => {
  const n = (await sent()).length;
  await p.fill('#ta', 'Sửa lỗi kết nối: password=Sup3rS3cret! host=db01');
  await p.press('#ta', 'Enter');
  await waitFor(async () => (await p.inputValue('#ta')).includes('[MẬT KHẨU]'));
  assert.ok(!(await p.inputValue('#ta')).includes('Sup3rS3cret'));
  assert.equal((await sent()).length, n);
  assert.match(await toast(), /^redact/);
  await p.press('#ta', 'Enter');
  const s = await waitFor(async () => (await sent()).length > n && sent());
  assert.ok(s.at(-1).includes('[MẬT KHẨU]') && !s.at(-1).includes('Sup3rS3cret'));
});

await step('dán tài liệu mật (đã xoá dấu) vào ô contenteditable → không vào trang', async () => {
  await p.click('#ce');
  await p.evaluate((txt) => { const dt = new DataTransfer(); dt.setData('text/plain', txt);
    document.getElementById('ce').dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true })); }, 'Sửa câu chữ: ' + SECRET_DOC);
  await waitFor(async () => (await toast()).startsWith('block'));
  assert.equal(await p.evaluate(() => document.getElementById('ce').innerText.trim()), '');
  assert.deepEqual(await p.evaluate(() => window.pasted), []);
});

await step('dán văn bản thường → được chèn vào ô', async () => {
  await p.evaluate(() => { const dt = new DataTransfer(); dt.setData('text/plain', 'Lịch họp tuần sau');
    document.getElementById('ce').dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true })); });
  assert.ok(await waitFor(async () => (await p.evaluate(() => document.getElementById('ce').innerText)).includes('Lịch họp tuần sau')));
});

await step('tải file mật → trang không nhận file; file thường → nhận', async () => {
  fs.writeFileSync(path.join(tmp, 'mat.txt'), 'MẬT\nDanh sách lương nhân viên quý 4');
  fs.writeFileSync(path.join(tmp, 'thuong.txt'), 'Thực đơn tuần này: phở, bún chả');
  await p.setInputFiles('#file', path.join(tmp, 'mat.txt'));
  await waitFor(async () => (await toast()).startsWith('block'));
  assert.deepEqual(await p.evaluate(() => window.uploads), []);
  assert.equal(await p.evaluate(() => document.getElementById('file').files.length), 0);
  await p.setInputFiles('#file', path.join(tmp, 'thuong.txt'));
  assert.deepEqual(await waitFor(async () => (await p.evaluate(() => window.uploads)).length && p.evaluate(() => window.uploads)), ['thuong.txt']);
});

await step('trang AI bị cấm → thay bằng trang chặn, gateway ghi sự kiện', async () => {
  const p2 = await ctx.newPage();
  await p2.goto(`http://${BLOCKED}/`);
  assert.equal(await p2.waitForFunction(() => document.documentElement.dataset.cyberEyeAiGuardBlocked, null, { timeout: 5000 }).then((h) => h.jsonValue()), '1');
  assert.match(await p2.innerText('body'), /bị chặn/);
  assert.equal(await p2.locator('#ta, #send, #file').count(), 0); // ô nhập / nút gửi / chọn file của trang đã bị gỡ
  await p2.close();
  assert.ok(await waitFor(async () => evs().some((e) => e.event_type === 'web_activity' && e.result === 'blocked_site' && e.gateway.site === BLOCKED)));
});

await step('log gateway có đủ sự kiện, KHÔNG chứa nội dung người dùng', async () => {
  const e = evs(), raw = fs.readFileSync(events, 'utf8');
  const web = e.filter((x) => x.event_type === 'web_prompt');
  assert.ok(web.some((x) => x.verdict === 'block' && x.dlp && x.dlp.top_level === 'TỐI MẬT'), 'thiếu block TỐI MẬT');
  assert.ok(web.some((x) => x.verdict === 'redact'), 'thiếu redact');
  assert.ok(web.some((x) => x.verdict === 'block' && x.gateway.kind === 'paste' && x.dlp.top_kind === 'fingerprint'), 'thiếu paste fingerprint');
  assert.ok(web.some((x) => x.verdict === 'block' && x.gateway.kind === 'file'), 'thiếu file');
  assert.ok(web.every((x) => x.gateway.user === 'e2e.user' && x.gateway.site === CHAT));
  for (const s of ['Sup3rS3cret', 'kế hoạch nhân sự', 'Danh sách lương', 'bốn mươi hai tỷ', 'phở']) assert.ok(!raw.includes(s), 'log lộ: ' + s);
});

await step('gateway ngừng → extension CHẶN gửi (fail-closed), không làm mất nội dung', async () => {
  gw.removeAllListeners('exit'); gw.kill('SIGTERM'); await new Promise((r) => gw.once('exit', r));
  const n = (await sent()).length;
  await p.fill('#ta', 'Câu hỏi mới hoàn toàn khi gateway ngừng ' + Date.now());
  await p.click('#send');
  const t = await waitFor(async () => { const x = await toast(); return x.startsWith('block') && x; }, 20000);
  assert.match(t, /không liên lạc được CyberEye-aiguard Gateway/);
  assert.equal((await sent()).length, n);
  assert.match(await p.inputValue('#ta'), /gateway ngừng/);
});

await ctx.close(); web.close();
try { gw.kill(); } catch (e) { /* đã dừng */ }
const fail = results.filter((r) => r[0] !== 'ok');
console.log(`\n${results.length - fail.length}/${results.length} bước đạt`);
if (!process.env.KEEP) fs.rmSync(tmp, { recursive: true, force: true }); else console.log('giữ lại', tmp);
process.exit(fail.length ? 1 : 0);
