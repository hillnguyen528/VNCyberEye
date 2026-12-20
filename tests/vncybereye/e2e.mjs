// Kiểm thử đầu-cuối các trang VNCyberEye trong Wazuh dashboard: Chromium thật + ĐÚNG bundle plugin (vncybereye/target/public)
// + ĐÚNG mã máy chủ plugin (vncybereye/server) chạy trong khung giả lập OSD (tests/vncybereye/osd-mock.js, harness.js)
// + indexer giả + Wazuh API giả (HTTPS). Chạy: node tests/vncybereye/e2e.mjs
// Với LIVE=https://vncybereye.localhost LIVE_USER=… LIVE_PASS=… : chạy trên Wazuh dashboard thật (dữ liệu thật), kiểm tra 100% tiếng Việt.
import { createRequire } from 'node:module';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import crypto from 'node:crypto';
import path from 'node:path';
import assert from 'node:assert/strict';
import { start as fakeIndexer, USER, PASS } from './fake-indexer.mjs';
import { start as fakeWazuh, files as wzFiles, AGENTS as WZ_AGENTS } from './fake-wazuh.mjs';

const HERE = path.dirname(new URL(import.meta.url).pathname);
const require = createRequire(path.join(HERE, '../../ai-guard/browser/test/e2e/package.json'));
const { chromium } = require('playwright-core');
const M = createRequire(import.meta.url)('./osd-mock.js');
const PUB = path.join(HERE, '../../vncybereye/target/public');

function findChrome() {
  if (process.env.CHROME) return process.env.CHROME;
  for (const b of [path.join(os.homedir(), 'Library/Caches/ms-playwright'), path.join(os.homedir(), '.cache/ms-playwright')]) {
    if (!fs.existsSync(b)) continue;
    for (const d of fs.readdirSync(b).filter((x) => x.startsWith('chromium-')).sort().reverse())
      for (const p of ['chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing',
        'chrome-mac/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing', 'chrome-linux64/chrome', 'chrome-linux/chrome'])
        if (fs.existsSync(path.join(b, d, p))) return path.join(b, d, p);
  }
  throw new Error('không tìm thấy Chromium — đặt biến CHROME');
}

// Từ không dấu vẫn là tiếng Việt / tên riêng / viết tắt kỹ thuật chuẩn được phép trên giao diện.
const ALLOW = new Set(`cybereye aiguard gateway hai byte thao csv soc ip ai mitre att ck wazuh ssh dns http https sql web php api ok id c2 fim sca cis chatgpt gemini
  claude copilot fake token github gitlab url ra vi tin cho theo khi xem cao ban to nhanh sao mong mang tim kinh can nhu nhin
  log json brute force shell beacon dlp file script cron sudo registry phishing trojan rpc web
  t1110 t1078 t1190 h m s
  ghi giai giao trong trung chat che chi danh do dung gian hay khai ngay qua quan quanh sai tham thu tra trang truy
  guard internet agent injection path traversal lan sang duy leo thang
  vn cyber eye vncybereye minh
  an kho xong sinh nhau nguy thay sau csdl so trinh thi xa gateway j k x enter ninh quy chung xml
  ubuntu debian rhel centos amazon linux windows root tcp sh etc cve cvss cis benchmark gb mb kb syslog email
  ketoan pc01 congty ba macos im chia`.split(/\s+/).filter(Boolean));
function englishTokens(text) {
  const bad = new Set();
  for (const t of text.match(/[A-Za-zÀ-ỹĐđ0-9]+/g) || []) {
    if (/[^\x00-\x7f]/.test(t) || /^\d+$/.test(t) || ALLOW.has(t.toLowerCase())) continue;
    bad.add(t);
  }
  return [...bad];
}
// Chữ giao diện = mọi nút chữ đang hiển thị, trừ dữ liệu gốc (data-raw), <pre>, <code>
const UI_TEXT = () => {
  const out = [];
  const root = document.querySelector('.vce') || document.body;
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let n = w.nextNode(); n; n = w.nextNode()) {
    const el = n.parentElement;
    if (!n.textContent.trim() || el.closest('[data-raw],pre,code,[hidden],script,style')) continue;
    if (!el.getClientRects().length) continue;
    out.push(n.textContent.trim());
  }
  for (const el of root.querySelectorAll('[placeholder],[aria-label],[title]'))
    if (!el.closest('[data-raw],[hidden]')) out.push(el.getAttribute('placeholder') || '', el.getAttribute('aria-label') || '', el.getAttribute('title') || '');
  return out.join('\n');
};

const TITLES = { 'tong-quan': 'Tổng quan', 'canh-bao': 'Cảnh báo', may: 'Máy giám sát', 'them-may': 'Thêm máy giám sát', 'lo-hong': 'Lỗ hổng',
  'cau-hinh': 'Cấu hình an toàn', 'toan-ven-tep': 'Toàn vẹn tệp', ai: 'Kiểm soát AI', 'he-thong': 'Tình trạng hệ thống', 'huong-dan': 'Hướng dẫn',
  'quy-tac': 'Quy tắc phát hiện', 'giam-sat': 'Cấu hình giám sát', 'nhat-ky': 'Nhật ký hoạt động', 'chinh-sach-ai': 'Chính sách AI', 'cai-dat': 'Cài đặt chung', 'bao-ve': 'Bảo vệ hệ thống' };
const PAGES = Object.keys(TITLES);
let base, idx, srv, wzf, aiDir, aiSign, aiSeed;
const aiPol = (v, mode, prof = 'ke-toan-hanh-chinh') => Buffer.from(`version: "${v}"\nmode: ${mode}\nallowed: [ollama, lm-studio]\ndenied: [claude-code, codex-cli]\n` +
  `profiles:\n  - name: '${prof}'\n    hosts: ['^KT-']\n    mode: restricted\n  - name: dev\n    hosts: ['^DEV-']\n    allow: [codex-cli]\n` +
  `network: {enabled: true, web_ai: alert, unknown_client: alert}\ndata_protection:\n  enabled: true\n  on_access: kill_agent\n  protected_paths: ['D:/HoSoMat']\n`);
if (process.env.LIVE) base = process.env.LIVE.replace(/\/$/, '') + '/app/';
else {
  idx = await fakeIndexer(); wzf = await fakeWazuh();
  // Chính sách AI: thư mục nhóm ai-guard tạm + cặp khoá Ed25519 thử; bản đang chạy có tên hồ sơ chứa HTML (phải hiện nguyên chữ)
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  aiSign = (buf) => crypto.sign(null, buf, privateKey).toString('base64');
  aiSeed = privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(16).toString('base64');   // = nội dung tệp aiguard-policy.key
  aiDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vce-e2e-ai-'));
  process.env.VCE_AIGUARD_DIR = aiDir; process.env.AIGUARD_PUBKEY = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64');
  const p0 = aiPol('2026.12.06-1', 'audit', '<img src=x onerror=window.__xss=1>');
  fs.writeFileSync(path.join(aiDir, 'aiguard-policy.yml'), p0); fs.writeFileSync(path.join(aiDir, 'aiguard-policy.yml.sig'), aiSign(p0) + '\n');
  idx.st.aiVersion = '2026.12.06-1'; idx.st.aiHash = crypto.createHash('sha256').update(p0).digest('hex');
  // Thêm máy: bộ cài agent giả trên máy chủ (manifest + mã kiểm) và mật khẩu đăng ký thử
  const pkgDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vce-e2e-pkg-')), files = {};
  for (const [n, o, a] of [['wazuh-agent_4.14.11-1_amd64.deb', 'linux', 'amd64'], ['wazuh-agent-4.14.11-1.msi', 'windows', 'amd64'], ['wazuh-agent-4.14.11-1.arm64.pkg', 'macos', 'arm64'], ['wazuh-agent-4.14.11-1.intel64.pkg', 'macos', 'amd64']]) {
    const b = Buffer.from('bo cai thu ' + n); fs.writeFileSync(path.join(pkgDir, n), b); files[n] = { sha256: crypto.createHash('sha256').update(b).digest('hex'), size: b.length, os: o, arch: a };
  }
  fs.writeFileSync(path.join(pkgDir, 'manifest.json'), JSON.stringify({ version: '4.14.11', files }));
  process.env.VCE_AGENT_PKG_DIR = pkgDir; process.env.AGENT_ENROLL_PASSWORD = 'MatKhauDangKyThu123';
  const routes = M.loadPlugin();
  const TYPES = { '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };
  srv = http.createServer(async (rq, rs) => {
    const u = new URL(rq.url, 'http://x');
    try {
      if (u.pathname.startsWith('/app/')) { rs.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return rs.end('<!doctype html><html lang="vi"><meta charset="utf-8"><title>VNCyberEye</title><body><div id="app"></div><script src="/harness.js"></script></body></html>'); }
      if (u.pathname === '/favicon.ico') { rs.writeHead(204); return rs.end(); }
      if (u.pathname === '/harness.js') { rs.writeHead(200, { 'Content-Type': TYPES['.js'] }); return rs.end(fs.readFileSync(path.join(HERE, 'harness.js'))); }
      if (u.pathname.startsWith('/pub/')) {
        const f = path.join(PUB, path.basename(u.pathname));
        if (!fs.existsSync(f)) { rs.writeHead(404); return rs.end(); }
        rs.writeHead(200, { 'Content-Type': TYPES[path.extname(f)] || 'application/octet-stream' }); return rs.end(fs.readFileSync(f));
      }
      if (u.pathname.startsWith('/api/vncybereye/')) {
        let b = ''; for await (const c of rq) b += c;
        if (rq.method !== 'GET' && rq.headers['osd-xsrf'] !== 'true') { rs.writeHead(400); return rs.end('{"message":"thiếu osd-xsrf"}'); }   // như Wazuh dashboard thật
        const { ctx } = M.context({ indexer: M.httpIndexer(idx.url, `${USER}:${PASS}`), wazuh: M.httpsWazuh(wzf.url) });
        const r = await M.call(routes, ctx, rq.method, rq.url, { headers: rq.headers, body: b ? JSON.parse(b) : undefined });
        rs.writeHead(r.status, { 'Content-Type': 'application/json' }); return rs.end(JSON.stringify(r.body));
      }
      rs.writeHead(404); rs.end();
    } catch (e) { rs.writeHead(500); rs.end(String(e.message)); }
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${srv.address().port}/app/`;
}

const browser = await chromium.launch({ executablePath: findChrome() });
const page = await browser.newPage({ viewport: { width: 1366, height: 900 }, locale: 'vi-VN', ignoreHTTPSErrors: true });   // bản dùng thử local: chứng chỉ ký bởi CA local (local/tls.sh)
const errors = [];
page.on('pageerror', e => errors.push('pageerror: ' + e.message));
// Trên Wazuh thật: bỏ qua lỗi sẵn có của chính OSD (tự thử script nội tuyến sha256-75Xt…, defaultIndex bị khoá, Forbidden của tài khoản chỉ đọc)
const OSD_OWN = /sha256-75XtnrpDA0UHDMcl7S8lvswryIOd0RqgacRh0AMOgdk=|defaultIndex|Forbidden/;
page.on('console', m => { if (m.type() === 'error' && !/401 \(Unauthorized\)/.test(m.text()) && !(process.env.LIVE && OSD_OWN.test(m.text()))) errors.push(m.text()); });
// lỗi 5xx: in kèm địa chỉ để biết ngay yêu cầu nào hỏng
page.on('response', r => { if (r.status() >= 500) console.error('HTTP', r.status(), r.request().method(), r.url().replace(/^https?:\/\/[^/]+/, '')); });
let step = 0;
const ok = (name) => console.log(`ok ${++step} - ${name}`);
const untranslated = {};
// Chỉ kiểm chữ trong phần VNCyberEye (.vce): khung/menu là của Wazuh (đã Việt hoá riêng, kiểm bằng tests/dashboard/crawl.mjs)
async function checkVietnamese(where) {
  const bad = englishTokens(await page.evaluate(UI_TEXT));
  if (bad.length) untranslated[where] = bad;
  // khung <pre> = lệnh / mã hiển thị nguyên văn (vd 2>/dev/null trong script cài) → không tính
  const t = await page.evaluate(() => { const r = document.querySelector('.vce') || document.body; let x = r.innerText;
    for (const p of r.querySelectorAll('pre')) if (p.innerText) x = x.split(p.innerText).join(''); return x; });
  assert.ok(!/\b(null|undefined|NaN|\[object Object\])\b/.test(t), `${where}: lọt "null/undefined/NaN" ra giao diện`);
}

try {
  if (process.env.LIVE) {
    await page.goto(base + 'login');
    await page.fill('input[data-test-subj=user-name]', process.env.LIVE_USER); await page.fill('input[data-test-subj=password]', process.env.LIVE_PASS);
    await page.click('button[data-test-subj=submit]');
    await page.waitForFunction(() => location.pathname.endsWith('/app/vce-tong-quan'), null, { timeout: 60000 })   // OSD chuyển trang phía trình duyệt
      .catch(async (e) => { console.log('URL:', page.url(), '|', (await page.innerText('body')).slice(0, 300)); throw e; });
    errors.length = 0;   // lỗi trên trang đăng nhập (OSD tự gọi API khi chưa đăng nhập → 401) không thuộc VNCyberEye
    ok('đăng nhập Wazuh → vào thẳng Tổng quan VNCyberEye');
  }
  for (const p of PAGES) {
    await page.goto(base + 'vce-' + p);
    await page.waitForFunction((t) => { const e = document.querySelector('#title'); return e && e.textContent === t; }, TITLES[p], { timeout: 60000 });
    await page.waitForFunction(() => { const v = document.querySelector('#view'); return v && !/Đang tải…/.test(v.innerText) && v.children.length > 0; }, null, { timeout: 60000 });
    assert.ok(!(await page.$('#view .banner.bad')) || p === 'tong-quan' || p === 'may', `${p}: lỗi tải dữ liệu`);
    await checkVietnamese(p);
  }
  ok(`${PAGES.length} trang tải được, không lọt null/undefined`);

  if (process.env.LIVE) {
    // sang các trang Wazuh gốc rồi bấm "Về VNCyberEye": CSS của Wazuh ở lại trong trang (ứng dụng một trang) không được làm vỡ bố cục
    const n0 = errors.length;
    await page.goto(base + 'wz-home'); await page.waitForSelector('a.vce-back', { timeout: 60000 });
    await page.goto(base + 'threat-hunting').catch(() => {}); await page.waitForSelector('a.vce-back', { timeout: 60000 }); await page.waitForTimeout(3000);
    errors.splice(n0);   // lỗi console của chính các trang Wazuh gốc không thuộc VNCyberEye; từ lúc quay về thì vẫn tính
    await page.click('a.vce-back'); await page.waitForSelector('.status > *', { timeout: 60000 }); await page.waitForTimeout(1500);
    const lay = await page.evaluate(() => ({ view: document.querySelector('#view').getBoundingClientRect().width, status: document.querySelector('.status').getBoundingClientRect().width,
      cells: [...document.querySelectorAll('.status > *')].map(e => Math.round(e.getBoundingClientRect().width)), drawerClose: getComputedStyle(document.querySelector('#d-close')).opacity,
      cardH: [...document.querySelectorAll('.card.kpi')].map(e => getComputedStyle(e).height) }));
    assert.ok(lay.status > lay.view * 0.95, 'dải tình trạng phải rộng hết trang: ' + JSON.stringify(lay));
    assert.ok(lay.cells.length === 4 && lay.cells.every(w => w > lay.view / 6), 'bốn ô tình trạng chia đều: ' + JSON.stringify(lay));
    assert.equal(lay.drawerClose, '1', 'nút đóng không bị CSS Wazuh làm mờ');
    assert.ok(!lay.cardH.includes('183px'), 'ô số liệu không bị CSS Wazuh ép cao 183px');
    ok('sang Wazuh nâng cao rồi bấm "Về VNCyberEye": giao diện không vỡ (CSS của Wazuh còn lại không ảnh hưởng)');
  }

  if (!process.env.LIVE) {
    await page.goto(base + 'vce-tong-quan'); await page.waitForSelector('.status a');
    const strip = await page.textContent('.status');
    assert.match(strip, /1\/2 đang hoạt động/); assert.match(strip, /1 nghiêm trọng/); assert.match(strip, /Hoạt động bình thường/);
    ok('tổng quan: dải tình trạng (máy, dữ liệu mới nhất, lỗ hổng, hệ thống)');

    await page.goto(base + 'vce-may'); await page.waitForSelector('tr.click');
    assert.match(await page.textContent('#view'), /1\/2 máy đang gửi dữ liệu về hệ thống\./);
    await page.click('tr.click >> text=WEB01');
    await page.waitForFunction(() => location.pathname === '/app/vce-may' && location.hash === '#/003' && /CIS Amazon Linux/.test(document.querySelector('#view').innerText));
    const v = await page.textContent('#view');
    assert.match(v, /46 mục chưa đạt/); assert.deepEqual(await page.$$eval('#ag-groups .tag', t => t.map(x => x.textContent)), ['default', 'web']); assert.match(v, /Cao trở lên\s*3/);
    assert.equal(await page.$('text=Khởi động lại agent'), null, 'tài khoản chỉ đọc không thấy nút khởi động lại');
    await checkVietnamese('chi tiết máy');
    await page.click('text=46 mục chưa đạt'); await page.waitForSelector('#drawer:not([hidden]) details');
    await page.click('#drawer details summary');
    assert.match(await page.textContent('#d-body'), /Cách sửa: Run: dnf install aide/);
    assert.match(await page.textContent('#d-body'), /<b>x<\/b>/, 'HTML trong dữ liệu SCA hiện dạng chữ');
    await page.keyboard.press('Escape');
    ok('máy giám sát → chi tiết máy: SCA, lỗ hổng, cảnh báo 7 ngày; nút khởi động lại ẩn với tài khoản chỉ đọc');

    await page.goto(base + 'vce-lo-hong'); await page.waitForSelector('tr.click');
    await page.click('tr.click >> text=CVE-2024-5535'); await page.waitForSelector('#drawer:not([hidden]) .explain');
    assert.equal(await page.getAttribute('#d-body a[target=_blank]', 'href'), 'https://nvd.nist.gov/vuln/detail/CVE-2024-5535');
    assert.equal(await page.evaluate(() => window.__xss), undefined);
    await page.keyboard.press('Escape');
    await page.click('tr.click >> text=CVE-2024-45491'); await page.waitForSelector('#drawer:not([hidden]) .explain');
    assert.equal(await page.$('#d-body a[href^="javascript"]'), null, 'liên kết tham khảo không phải https → không hiện');
    await page.keyboard.press('Escape');
    await page.click('.card.kpi.crit'); await page.waitForTimeout(300);
    assert.equal(idx.log.filter(x => x.url.startsWith('/wazuh-states-vulnerabilities')).pop().q.query.bool.filter[0].term['vulnerability.severity'], 'Critical');
    // thanh tỷ lệ: mỗi khối có màu nền thật (từng bị CSS xoá mất), bấm khối → lọc
    const segs = await page.$$eval('.segbar > *', x => x.map(e => [e.className, getComputedStyle(e).backgroundColor]));
    assert.ok(segs.length >= 2 && segs.every(([, c]) => c !== 'rgba(0, 0, 0, 0)'), 'thanh tỷ lệ phải có màu: ' + JSON.stringify(segs));
    ok('lỗ hổng: bấm mức độ → lọc; thanh tỷ lệ theo mức; chi tiết có cách khắc phục; mô tả HTML không chạy; chỉ nhận liên kết https');

    await page.goto(base + 'vce-toan-ven-tep'); await page.waitForSelector('code');
    assert.match(await page.textContent('#view'), /\/var\/www\/html\/shell\.php/);
    assert.match(await page.textContent('#view'), /Thêm mới\s*1/);
    assert.equal(await page.$$eval('svg.chart .col', x => x.length), 12, 'biểu đồ thay đổi tệp theo thời gian');
    assert.deepEqual(await page.$$eval('.card .legend span', x => x.map(e => e.textContent.trim()).slice(0, 3)), ['Thêm mới', 'Sửa', 'Xoá']);
    ok('toàn vẹn tệp: thêm/sửa/xoá, biểu đồ theo thời gian, tệp và máy thay đổi nhiều nhất');

    await page.goto(base + 'vce-he-thong'); await page.waitForSelector('.banner.good');
    const hv = await page.textContent('#view');
    assert.match(hv, /Phân tích log, sinh cảnh báo/); assert.match(hv, /22%/); assert.match(hv, /Wazuh 4\.14\.11/); assert.match(hv, /24,8 MB/);
    ok('tình trạng hệ thống: tiến trình tiếng Việt, ổ đĩa, kho dữ liệu, lượng cảnh báo');

    await page.goto(base + 'vce-them-may'); await page.waitForSelector('.wizard .os-pick');
    // tài khoản chỉ xem: không thấy lệnh (lệnh có mật khẩu đăng ký agent), máy chủ cũng không gửi mật khẩu
    assert.match(await page.textContent('.wizard .banner.warn'), /chỉ quản trị viên xem được/); assert.equal(await page.$('.cmd pre'), null);
    assert.doesNotMatch(await page.content(), /MatKhauDangKyThu123/);
    idx.st.admin = true; await page.reload(); await page.waitForSelector('.wizard .os-pick');
    await page.waitForSelector('.cmd pre', { timeout: 5000 }).catch(async () => assert.fail('trang Thêm máy không có lệnh: ' + (await page.textContent('#view')).slice(0, 400)));
    await page.fill('input[placeholder^="ví dụ: KETOAN"]', "PC01'; rm -rf / #");
    const cmd = await page.textContent('.cmd pre');
    const sh = crypto.createHash('sha256').update(fs.readFileSync(path.join(HERE, '..', '..', 'vncybereye/packs/agent-linux.sh'))).digest('hex');
    assert.ok(cmd.includes(`echo "${sh}  /tmp/vce-agent.sh" | sha256sum -c --quiet && sudo sh /tmp/vce-agent.sh`), 'script cài được kiểm SHA-256 trước khi chạy');
    assert.match(cmd, /--manager 127\.0\.0\.1 /); assert.match(cmd, /--pass MatKhauDangKyThu123 /); assert.match(cmd, /--groups default /);
    assert.match(cmd, /--manifest [0-9a-f]{64}/); assert.doesNotMatch(cmd, /packages\.wazuh\.com/, 'không cần Internet: tải từ máy chủ VNCyberEye');
    assert.match(cmd, /--name PC01rm-rf( |$)/, 'ký tự lạ trong tên máy bị loại khỏi lệnh'); assert.doesNotMatch(cmd, /'/, 'lệnh Linux không có dấu nháy đơn (tệp nhiều máy bọc lệnh trong nháy đơn)');
    assert.match(await page.textContent('.wizard .banner.warn'), /trỏ về chính máy cài agent/, '127.0.0.1 → cảnh báo rõ');
    await page.click('.os-pick >> text=Windows');
    const winTxt = await page.textContent('.wizard details .cmd pre');
    assert.match(winTxt, /\$NAME = ""/, 'tệp Windows dùng cho nhiều máy: không ghi cứng tên máy'); assert.equal(await page.$('input[placeholder^="ví dụ: KETOAN"]'), null);
    assert.match(winTxt, /msiexec\.exe/); assert.match(winTxt, /WAZUH_REGISTRATION_PASSWORD=\$PASS/); assert.match(winTxt, /Get-FileHash/);
    assert.ok(winTxt.includes(JSON.parse(fs.readFileSync(path.join(process.env.VCE_AGENT_PKG_DIR, 'manifest.json'))).files['wazuh-agent-4.14.11-1.msi'].sha256), 'mã kiểm bộ cài .msi nằm trong tệp');
    assert.match(winTxt, /\$PACKS = ""/, 'chưa chọn gói: tệp Windows không bật gói');
    assert.deepEqual(await page.locator('.wizard fieldset.ckset:has(legend:has-text("Gói bảo vệ")) .ckl').allTextContents().then(a => a.map(t => t.trim().split(' — ')[0])), ['Máy tính Windows'], 'Windows: chỉ hiện gói của Windows');
    await page.click('.os-pick >> text=macOS'); assert.match(await page.textContent('.cmd pre'), /shasum -a 256 -c -s && .*installer -pkg/);
    await page.click('.os-pick >> text=Nhiều máy Linux (SSH)'); await page.fill('.wizard textarea', 'admin@10.0.0.21\nroot@srv-02; reboot');
    assert.match(await page.textContent('.wizard .err'), /không hợp lệ: root@srv-02;/, "địa chỉ có ký tự lạ bị chặn");
    await page.fill('.wizard textarea', 'admin@10.0.0.21\nsrv-02.noi-bo');
    assert.match(await page.textContent('.wizard details .cmd pre'), /for H in admin@10\.0\.0\.21 srv-02\.noi-bo; do/);
    await page.click('.os-pick >> text=Máy Linux');
    await page.fill('input[placeholder^="ví dụ: 192"]', '192.168.1.10');
    assert.equal(await page.$('.wizard .banner.warn'), null, 'địa chỉ mạng nội bộ → hết cảnh báo');
    assert.match(await page.textContent('.cmd pre'), /--manager 192\.168\.1\.10 /);
    idx.st.admin = false;
    ok('thêm máy: chỉ quản trị viên thấy lệnh (có mật khẩu đăng ký); cài từ máy chủ, có kiểm mã; Linux / nhiều máy SSH / Windows / macOS; cảnh báo 127.0.0.1; không chèn được lệnh');
    wzf.st.down = true;   // từ đây: Wazuh API hỏng → console phải lùi về bản chụp
  }

  if (!process.env.LIVE) {
    await page.goto(base + 'vce-tong-quan'); await page.waitForSelector('.kpi.crit');
    assert.match(await page.textContent('.banner'), /84 cảnh báo mức Cao \/ Nghiêm trọng trong 24 giờ qua/);
    assert.match(await page.textContent('#view'), /Đánh cắp thông tin đăng nhập/);   // tactic MITRE đã Việt hoá
    assert.match(await page.textContent('#view'), /Máy chủ SOC \(cảm biến mạng\)/);
    ok('tổng quan: dải cảnh báo, giai đoạn MITRE tiếng Việt, tên máy chủ dễ hiểu');

    // chỉ số so với kỳ trước: Cao 80 (kỳ trước 40) → ▲ 100% tô đỏ; Nghiêm trọng 4 (kỳ trước 0) → "mới xuất hiện"
    assert.match(await page.textContent('.kpi.high .delta'), /▲ 100%/);
    assert.ok(await page.$('.kpi.high .delta.up-bad'));
    assert.match(await page.textContent('.kpi.crit .delta'), /mới xuất hiện/);
    // xu hướng: mặc định ẩn mức Thấp; rê chuột → chú giải đủ mọi mức tại mốc đó; phím → đọc được không cần chuột; có bảng thay thế
    assert.match(await page.textContent('.trend .legend'), /ẩn mức Thấp \(1\.000\)/);
    // biểu đồ vẽ lại theo bề rộng thật ngay sau khi gắn vào trang: chờ xong rồi mới rê chuột
    await page.waitForFunction(() => { const e = document.querySelector('.trend svg.chart'); return e && Math.abs(e.viewBox.baseVal.width - e.getBoundingClientRect().width) < 6; });
    const box = await page.$eval('.trend svg.chart', e => { const b = e.getBoundingClientRect(); return [b.right - 4, b.top + b.height / 2]; });
    await page.mouse.move(box[0], box[1]);
    assert.match(await page.textContent('.trend .tip'), /bây giờ|\d{2}:\d{2}/);
    assert.match(await page.textContent('.trend .tip'), /Nghiêm trọng[\s\S]*Cao[\s\S]*Trung bình[\s\S]*cộng/);
    await page.mouse.move(0, 0); await page.focus('.trend svg.chart'); await page.keyboard.press('ArrowLeft');
    assert.equal(await page.$eval('.trend .tip', e => e.hidden), false, 'phím mũi tên hiện số');
    await page.click('.trend button[aria-pressed]:has-text("Bảng số liệu")');
    assert.equal(await page.$$eval('.trend tbody tr', r => r.length), 24, 'bảng đủ 24 mốc');
    // hàng đợi ưu tiên: mỗi loại một dòng, mức nặng nhất trước, có giai đoạn + lần cuối; giai đoạn ATT&CK đủ 14, bấm để lọc
    const tri = await page.$$eval('.card tbody tr.click', r => r.map(x => x.innerText));
    assert.ok(tri.length >= 2 && /Cao/.test(tri[0]) && /Đánh cắp thông tin đăng nhập/.test(tri[0]) && /phút trước/.test(tri[0]), tri.join(' | '));
    assert.equal(await page.$$eval('.chain li', l => l.length), 14);
    await page.click('.chain button.ln:has-text("Đánh cắp thông tin đăng nhập")');
    await page.waitForSelector('.chip');
    assert.match(await page.textContent('.chips'), /Giai đoạn: Đánh cắp thông tin đăng nhập/);
    const tq = idx.log.filter(x => x.url.startsWith('/wazuh-alerts-4.x-*/_search') && x.q.size === 50).pop().q;
    assert.ok(tq.query.bool.filter.some(f => f.term && f.term['rule.mitre.tactic'] === 'Credential Access'));
    ok('tổng quan kiểu SOC: so với kỳ trước, xu hướng theo mức (chuột + phím + bảng), hàng đợi ưu tiên, chuỗi ATT&CK bấm để lọc');
    await page.goto(base + 'vce-tong-quan'); await page.waitForSelector('.kpi.crit');

    await page.click('.kpi.crit');
    await page.waitForSelector('tbody tr td.desc');
    const q = idx.log.filter(x => x.url.startsWith('/wazuh-alerts-4.x-*/_search') && x.q.size === 50).pop().q;
    assert.deepEqual(q.query.bool.filter[1], { range: { 'rule.level': { gte: 15, lte: 15 } } });
    ok('bấm ô "Nghiêm trọng" → danh sách lọc mức 15 (đúng thang Wazuh)');

    await page.fill('input[type=search]', 'ketoan01 "TỐI MẬT"'); await page.press('input[type=search]', 'Enter');
  }

  if (!process.env.LIVE) {
    // tìm kiếm: chuỗi người dùng chỉ đi vào simple_query_string (không bao giờ query_string/script)
    await page.waitForTimeout(300);
    const s = idx.log.filter(x => x.q && x.q.size === 50).pop().q;
    assert.equal(s.query.bool.must[0].simple_query_string.query, 'ketoan01 "TỐI MẬT"');
    assert.ok(!JSON.stringify(s).includes('query_string":{') || JSON.stringify(s).includes('simple_query_string'));
    ok('ô tìm kiếm → simple_query_string (không lỗi cú pháp, không chèn truy vấn)');

    await page.goto(base + 'vce-canh-bao'); await page.waitForSelector('tbody tr td.desc');
    const rows = await page.$$('tbody tr');
    await rows[2].click();
    await page.waitForSelector('#drawer:not([hidden]) .explain');
    const d = await page.textContent('#d-body');
    assert.match(d, /Tấn công vào ứng dụng web/); assert.match(d, /Nên làm gì\?/); assert.match(d, /Khai thác ứng dụng công khai trên Internet/);
    assert.equal(await page.evaluate(() => window.__xss), undefined, 'mô tả chứa HTML không được thực thi');
    assert.equal(await page.$$eval('#d-body img, tbody img', x => x.length), 0, 'mô tả chứa HTML phải hiện dạng chữ');
    await checkVietnamese('chi tiết cảnh báo');
    ok('chi tiết: giải thích + việc cần làm + MITRE tiếng Việt; HTML trong log hiện dạng chữ (không XSS)');
    await page.keyboard.press('Escape');
    assert.ok(await page.$('#drawer[hidden]'));

    await rows[0].click(); await page.waitForSelector('#drawer:not([hidden]) .explain');
    assert.match(await page.textContent('#d-body'), /Kẻ tấn công đã đăng nhập được sau khi dò mật khẩu/);
    await page.click('text=Mọi cảnh báo từ nguồn này');
    await page.waitForFunction(() => /IP: 10\.66\.0\.200/.test(document.querySelector('.chips').innerText));
    const ipq = idx.log.filter(x => x.q && x.q.size === 50).pop().q;
    assert.ok(JSON.stringify(ipq).includes('"query":"10.66.0.200"'));
    ok('lần theo nguồn: nút "Mọi cảnh báo từ nguồn này" lọc đúng IP');

    // hàng đợi xử lý: quản trị viên nhận / đóng (hàng loạt + trong ngăn chi tiết), mọi thứ có nhật ký; người xem chỉ xem
    idx.st.admin = true;
    await page.goto(base + 'vce-canh-bao'); await page.waitForSelector('tbody tr.click');
    assert.match(await page.textContent('.tabs'), /Chưa xử lý\s*3[\s\S]*Đang xử lý\s*0[\s\S]*Đã đóng\s*0/);
    await page.focus('tbody tr.click'); await page.keyboard.press('x'); await page.keyboard.press('j'); await page.keyboard.press('x');   // phím tắt
    assert.match(await page.textContent('.bulk'), /Đã chọn 2/);
    await page.click('.bulk button:has-text("Nhận xử lý")');
    await page.waitForFunction(() => /Đang xử lý\s*2/.test(document.querySelector('.tabs').textContent));
    assert.equal(await page.$$eval('tbody tr.click', r => r.length), 1, '"Chưa xử lý" chỉ còn 1');
    assert.deepEqual(Object.values(idx.xl).map(x => [x.doc.status, x.doc.assignee]), [['dang', 'admin'], ['dang', 'admin']]);
    await page.click('.tabs button:has-text("Đang xử lý")'); await page.waitForSelector('tbody tr.click .xl.dang');
    await page.click('tbody tr.click'); await page.waitForSelector('.xl-box .xl-acts');
    await page.click('.xl-acts button:has-text("Đóng…")');
    await page.click('.xl-box .closef .btn.primary');
    assert.match(await page.textContent('.xl-box .closef .err'), /Hãy chọn kết luận/, 'đóng bắt buộc có kết luận');
    await page.selectOption('.xl-box .closef select', 'nham');
    await page.fill('.xl-box .closef input', 'Máy quét <b>nội bộ</b> của phòng IT');
    await page.click('.xl-box .closef .btn.primary');
    await page.waitForSelector('.xl-box .xl.dong');
    assert.match(await page.textContent('.xl-hist'), /Đóng — Báo nhầm[\s\S]*Máy quét <b>nội bộ<\/b> của phòng IT[\s\S]*Nhận xử lý/);
    assert.equal(await page.$('.xl-n b'), null, 'ghi chú hiện dạng chữ, không chạy HTML');
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => /Đã đóng\s*1/.test(document.querySelector('.tabs').textContent));
    idx.st.admin = false;
    await page.goto(base + 'vce-canh-bao'); await page.waitForSelector('tbody tr.click');
    assert.equal(await page.$('th.cb'), null, 'người xem: không có ô chọn');
    await page.click('tbody tr.click'); await page.waitForSelector('.xl-box .xl-head');
    assert.match(await page.textContent('.xl-box'), /Chỉ quản trị viên cập nhật được trạng thái xử lý[\s\S]*Nhận xử lý/);
    assert.equal(await page.$('.xl-box button'), null);
    await page.keyboard.press('Escape'); await page.evaluate(() => localStorage.removeItem('soc_st'));
    assert.ok(await page.$('.qchart svg.chart'), 'hàng đợi có biểu đồ phân bố theo thời gian');
    ok('hàng đợi xử lý: tab trạng thái có số, phím x/j, nhận hàng loạt, đóng phải có kết luận, nhật ký + ghi chú an toàn; người xem chỉ xem');

    await page.goto(base + 'vce-may'); await page.waitForSelector('.st');
    assert.match(await page.textContent('#view'), /1\/2 máy đang gửi dữ liệu về hệ thống \(bản chụp lúc/);
    assert.match(await page.textContent('#view'), /Mất kết nối/);
    ok('máy giám sát: không có Wazuh API → ghi rõ là bản chụp, trạng thái tiếng Việt');

    await page.goto(base + 'vce-ai'); await page.waitForSelector('.kpi.crit');
    assert.match(await page.textContent('#view'), /Đã chặn\s*2/);
    assert.equal(await page.$$eval('svg.chart .col', x => x.length), 12, 'biểu đồ sự kiện AI theo thời gian');
    ok('kiểm soát AI: số lần chặn / che, biểu đồ theo thời gian, người dùng, loại dữ liệu');
    // khung riêng: khung gốc Wazuh ẩn (chromeless), menu bên đánh dấu trang đang mở, có lối sang Wazuh nâng cao và đăng xuất
    assert.equal(await page.getAttribute('.sh-n a[aria-current=page]', 'data-p'), 'ai');
    assert.match(await page.getAttribute('.sh-wz', 'href'), /\/app\/wz-home$/);
    await page.click('#sh-user'); assert.match(await page.innerText('#sh-menu'), /Đăng xuất/);
    assert.match(await page.innerText('#sh-user'), /Tài khoản:[\s\S]+(Quản trị viên|Chỉ xem)/);
    assert.match(await page.textContent('#sh-av'), /^[A-Z0-9]{1,2}$/, 'bong bóng: chữ viết tắt');
    await page.keyboard.press('Escape'); await page.click('h1'); assert.ok(await page.$('#sh-menu[hidden]'), 'bấm ra ngoài → đóng menu');
    ok('khung VNCyberEye: menu bên theo trang, lối sang Wazuh nâng cao, menu tài khoản có đăng xuất');

    // Thiết lập: quy tắc (chỉ sửa local_rules.xml; tệp trong mã nguồn chỉ xem), cấu hình nhóm (default chỉ xem, tóm tắt từ XML không chèn HTML)
    idx.st.admin = true; wzf.st.down = false;   // bước trước giả lập Wazuh API hỏng
    await page.goto(base + 'vce-quy-tac'); await page.waitForSelector('tr.click');
    assert.match(await page.textContent('#view'), /Sửa được trên giao diện/);
    await page.click('tr.click >> text=100220'); await page.waitForSelector('#drawer:not([hidden]) dl.kv');
    assert.equal(await page.evaluate(() => window.__xss), undefined, 'mô tả quy tắc hiện dạng chữ');
    assert.match(await page.textContent('#d-body'), /if_sid: 5715/);
    await page.keyboard.press('Escape');
    await page.click('.card li:has-text("vncybereye_rules.xml") >> button'); await page.waitForSelector('#drawer:not([hidden]) textarea.xml');
    assert.ok(await page.$('#d-body textarea[readonly]'), 'tệp trong mã nguồn chỉ xem'); assert.match(await page.textContent('#d-body'), /quản lý trong mã nguồn/);
    await page.keyboard.press('Escape');
    await page.click('.card li:has-text("local_rules.xml") >> button'); await page.waitForSelector('#drawer:not([hidden]) textarea.xml:not([readonly])');
    const nErr = errors.length;
    await page.fill('textarea.xml', '<group name="local,"><rule id="100990" level="3"'); await page.click('text=Kiểm tra, lưu và áp dụng');
    await page.waitForFunction(() => /bản cũ được giữ nguyên/.test(document.querySelector('#d-body').innerText));
    errors.splice(nErr, errors.length - nErr, ...errors.slice(nErr).filter(e => !/status of 400/.test(e)));   // 400 là phản hồi CỐ Ý cho XML sai
    const NEWX = '<group name="local,">\n  <rule id="100990" level="3"><if_sid>5716</if_sid><description>thử</description></rule>\n</group>\n';
    await page.fill('textarea.xml', NEWX); await page.click('text=Kiểm tra, lưu và áp dụng');
    await page.waitForFunction(() => /Đã lưu và nạp lại bộ quy tắc/.test(document.querySelector('#d-body').innerText));
    const put = wzf.log.filter(x => x.method === 'PUT' && x.url.startsWith('/rules/files/local_rules.xml')).pop();
    assert.equal(put.body, NEWX); assert.equal(put.ctype, 'application/octet-stream');
    assert.ok(wzf.log.some(x => x.method === 'PUT' && x.url.startsWith('/manager/analysisd/reload')));
    await page.keyboard.press('Escape');
    await page.goto(base + 'vce-giam-sat'); await page.waitForSelector('.list button.row');
    assert.match(await page.textContent('#view'), /\/var\/log\/nginx\/access\.log/); assert.match(await page.textContent('#view'), /theo dõi tức thời/);
    // xoá nhóm: hỏi lại ngay trên trang, nói rõ số máy bị ảnh hưởng; Huỷ thì không gọi Wazuh
    await page.click('.card h2 >> text=Xoá nhóm'); assert.match(await page.textContent('.xl-box'), /1 máy trong nhóm sẽ thôi nhận cấu hình/);
    await page.click('.xl-box >> text=Huỷ'); assert.ok(!wzf.log.some(x => x.method === 'DELETE'));
    await page.click('.card h2 >> text=Xoá nhóm'); await page.click('.xl-box >> button:text-is("Xoá nhóm")');
    await page.waitForFunction(() => /Đã xoá nhóm web/.test(document.querySelector('#toast').innerText));
    assert.ok(wzf.log.some(x => x.method === 'DELETE' && x.url === '/groups?groups_list=web'));
    assert.ok(idx.cfg.some(x => x.kind === 'group' && x.name === 'web' && /nginx/.test(x.before) && x.after === ''), 'cấu hình nhóm đã lưu vào lịch sử trước khi xoá');
    assert.ok(idx.cfg.some(x => x.kind === 'rule' && x.name === 'local_rules.xml' && /100990/.test(x.after)), 'sửa quy tắc có lịch sử');
    await page.click('.list button.row >> text=default'); await page.waitForFunction(() => /quản lý trong mã nguồn VNCyberEye/.test(document.querySelector('#view').innerText));
    assert.match(await page.textContent('#view'), /\/mo-phong\/html/); assert.match(await page.textContent('#view'), /mỗi 6 giờ/);
    await checkVietnamese('thiết lập');
    idx.st.admin = false;
    await page.goto(base + 'vce-quy-tac'); await page.waitForSelector('tr.click');
    assert.match(await page.textContent('#view'), /Chỉ quản trị viên sửa được quy tắc/);
    ok('thiết lập: quy tắc (xem, lọc, sửa local_rules.xml có kiểm tra + nạp lại; tệp trong mã nguồn chỉ xem), cấu hình giám sát theo nhóm');

    // nhật ký hoạt động: chỉ quản trị viên; số liệu, biểu đồ, bảng; dữ liệu gốc hiện nguyên chữ (không chạy mã); lọc theo tài khoản; tải CSV
    await page.goto(base + 'vce-nhat-ky'); await page.waitForSelector('#view .banner.warn');
    assert.match(await page.textContent('#view'), /Chỉ quản trị viên được xem nhật ký hoạt động/);
    assert.equal(idx.auditQ.length, 0, 'người xem: không truy vấn nhật ký');
    idx.st.admin = true;
    await page.goto(base + 'vce-nhat-ky'); await page.waitForSelector('tr.au-row');
    const au = await page.evaluate(() => ({ rows: document.querySelectorAll('tr.au-row').length, kpi: [...document.querySelectorAll('.card.kpi .n')].map(e => e.textContent),
      bars: document.querySelectorAll('svg.chart .col path').length, legend: [...document.querySelectorAll('.legend span')].map(e => e.textContent), xss: window.__xss, text: document.querySelector('#view').innerText }));
    assert.equal(au.rows, 4); assert.deepEqual(au.kpi, ['4', '2', '1', '1']);
    assert.ok(au.bars >= 3, 'biểu đồ có cột'); assert.deepEqual(au.legend, ['Xem', 'Đăng nhập / đăng xuất', 'Thay đổi', 'Thay đổi nhạy cảm']);
    assert.equal(au.xss, undefined); assert.match(au.text, /local_rules\.xml <img src=x onerror/);
    assert.match(au.text, /Bị từ chối quyền/); assert.match(au.text, /Chưa đăng nhập \/ sai mật khẩu/);
    await page.click('.rank button.ln >> text=ketoan'); await page.waitForSelector('.chips .chip');
    assert.deepEqual(idx.auditQ.at(-1).query.bool.filter.find(f => f.term && f.term['data.vce_audit.user']), { term: { 'data.vce_audit.user': 'ketoan' } });
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click('button:has-text("Tải về CSV")')]);
    const csv = fs.readFileSync(await dl.path(), 'utf8');
    assert.match(dl.suggestedFilename(), /^nhat-ky-hoat-dong-\d{4}-\d{2}-\d{2}\.csv$/);
    assert.match(csv, /^\ufeff"Thời gian","Tài khoản"/); assert.equal(csv.split('\r\n').length, 5);
    await page.selectOption('select[aria-label="Kết quả"]', 'bi_tu_choi'); await page.waitForTimeout(300);
    assert.deepEqual(idx.auditQ.at(-1).query.bool.filter.find(f => f.term && f.term['data.vce_audit.result']), { term: { 'data.vce_audit.result': 'bi_tu_choi' } });
    await checkVietnamese('nhật ký hoạt động');
    idx.st.admin = false;
    ok('nhật ký hoạt động: chỉ quản trị viên; số liệu, biểu đồ, bảng, lọc theo tài khoản / kết quả, tải CSV; dữ liệu gốc không chạy mã');

    // Chính sách AI: người xem chỉ xem; quản trị viên tải lên .yml + .sig — sửa sau khi ký bị chặn, bản mới hơn được áp dụng, bản cũ phải xác nhận
    await page.goto(base + 'vce-chinh-sach-ai'); await page.waitForSelector('.card.kpi');
    let t = await page.textContent('#view');
    assert.match(t, /2026\.12\.06-1/); assert.match(t, /Chỉ giám sát/); assert.match(t, /Hợp lệ/); assert.match(t, /1\/2/);
    assert.match(t, /<img src=x onerror=window\.__xss=1>/); assert.equal(await page.evaluate(() => window.__xss), undefined);
    assert.match(t, /Dừng cả AI Agent/); assert.match(t, /bản hiện tại/); assert.match(t, /chưa thấy CyberEye-aiguard báo về/);
    assert.match(t, /Chỉ quản trị viên áp dụng được chính sách mới/); assert.ok(!(await page.$('input[type=file]')));
    await checkVietnamese('chính sách AI (chỉ xem)');
    idx.st.admin = true;
    await page.goto(base + 'vce-chinh-sach-ai'); await page.waitForSelector('.card.kpi');
    await page.click('summary:has-text("Nâng cao")'); await page.waitForSelector('input[type=file]');
    const up = async (pol, sig) => {
      await page.$eval('details:has(input[type=file])', d => { d.open = true; });   // trang vẽ lại sau mỗi lần áp dụng → mục Nâng cao đóng
      await page.setInputFiles('input[aria-label="Tệp chính sách"]', { name: 'aiguard-policy.yml', mimeType: 'text/yaml', buffer: pol });
      await page.setInputFiles('input[aria-label="Tệp chữ ký"]', { name: 'aiguard-policy.yml.sig', mimeType: 'text/plain', buffer: Buffer.from(sig + '\n') });
      await page.click('button:has-text("Kiểm chữ ký và áp dụng")');
    };
    const n0 = errors.length;
    const p1 = aiPol('2026.12.13-1', 'restricted');
    await up(Buffer.concat([p1, Buffer.from('# sửa sau khi ký\n')]), aiSign(p1));
    await page.waitForSelector('#view .banner.warn[role=alert]'); assert.match(await page.textContent('#view'), /Chữ ký không khớp/);
    assert.match(fs.readFileSync(path.join(aiDir, 'aiguard-policy.yml'), 'utf8'), /2026\.12\.06-1/, 'bị từ chối thì giữ nguyên bản cũ');
    await up(p1, aiSign(p1));
    await page.waitForFunction(() => /Đã áp dụng chính sách AI 2026\.12\.13-1/.test(document.querySelector('#toast').innerText));
    await page.waitForFunction(() => /Hạn chế/.test(document.querySelector('.grid.g4').innerText));
    assert.ok(fs.readFileSync(path.join(aiDir, 'aiguard-policy.yml')).equals(p1), 'ghi đúng các byte đã ký');
    assert.ok(idx.cfg.some(x => x.kind === 'ai-policy' && x.version === '2026.12.13-1' && x.sig_after === aiSign(p1)), 'lịch sử có chữ ký');
    t = await page.textContent('#view'); assert.match(t, /0\/2/); assert.match(t, /bản khác/);   // máy chưa báo về bản mới
    // áp lại bản cũ từ lịch sử: phải xác nhận
    const p2 = aiPol('2026.12.01-1', 'strict');
    await up(p2, aiSign(p2));
    await page.waitForSelector('.xl-box >> text=Áp dụng bản không mới hơn?');
    await page.click('.xl-box >> text=Vẫn áp dụng');
    await page.waitForFunction(() => /Nghiêm ngặt/.test(document.querySelector('.grid.g4').innerText));
    errors.splice(n0);   // 400/409 cố ý ở trên in lỗi tải tài nguyên ra console
    await checkVietnamese('chính sách AI');
    idx.st.admin = false;
    ok('chính sách AI: xem chế độ, chữ ký, công cụ, hồ sơ, máy đã nhận; chỉ quản trị viên áp dụng; sửa sau khi ký bị chặn; bản cũ phải xác nhận');

    // Chính sách AI bằng biểu mẫu: bản đang chạy = bản đầy đủ của repo (có danh mục công cụ). Quản trị viên sửa trên giao diện →
    // máy chủ dựng bản mới → xem lại thay đổi → chọn tệp khoá → TRÌNH DUYỆT ký (khoá không lên máy chủ) → áp dụng; lần sau dùng khoá đã nhớ
    const full = fs.readFileSync(path.join(HERE, '../../ai-guard/policy/aiguard-policy.yml'));
    fs.writeFileSync(path.join(aiDir, 'aiguard-policy.yml'), full); fs.writeFileSync(path.join(aiDir, 'aiguard-policy.yml.sig'), aiSign(full) + '\n');
    await page.goto(base + 'vce-chinh-sach-ai'); await page.waitForSelector('.card.kpi');
    assert.equal(await page.$('button:has-text("Sửa chính sách")'), null, 'người xem: không có nút sửa');
    idx.st.admin = true;
    await page.goto(base + 'vce-chinh-sach-ai'); await page.click('button:has-text("Sửa chính sách")'); await page.waitForSelector('.aipe');
    await page.click('.aipe .modes button:has-text("Hạn chế")');
    assert.equal(await page.textContent('.aipe tr:has-text("Claude Desktop") td:last-child'), 'Cảnh báo');
    await page.click('.aipe [aria-label="Quy định cho claude-desktop"] button:has-text("Cấm")');
    assert.equal(await page.textContent('.aipe tr:has-text("Claude Desktop") td:last-child'), 'Bị chặn');
    await page.click('.aipe button:has-text("Thêm hồ sơ")');
    await page.fill('.aipe .prof:last-child input[placeholder="ví dụ: ke-toan"]', 'ke-toan-moi');
    await page.fill('.aipe .prof:last-child input[placeholder="KT-PC07, KT-*"]', 'KT-PC07');
    await page.selectOption('.aipe .prof:last-child select', 'strict');
    await page.fill('.aipe textarea[aria-label="Thư mục mật"]', (await page.inputValue('.aipe textarea[aria-label="Thư mục mật"]')) + '\nD:/HoSoMoi');
    await page.click('.aipe button:has-text("Xem lại thay đổi")'); await page.waitForSelector('.aipe .xl-box ul.changes');
    const ch = await page.textContent('.aipe ul.changes');
    for (const x of [/Chế độ chung: Chỉ giám sát → Hạn chế/, /Claude Desktop: theo chế độ → bị cấm/, /Thêm hồ sơ ke-toan-moi \(KT-PC07\)/, /Thêm thư mục mật: D:\/HoSoMoi/]) assert.match(ch, x);
    assert.ok(fs.readFileSync(path.join(aiDir, 'aiguard-policy.yml')).equals(full), 'xem lại: chưa ghi gì');
    assert.match(await page.textContent('.aipe .xl-box .banner.warn'), /KT-PC07 đã khớp hồ sơ ke-toan-hanh-chinh ở trên/);
    const m2 = errors.length;
    // khoá sai → trình duyệt tự phát hiện, không gửi gì
    const other = crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(16).toString('base64');
    await page.setInputFiles('input[aria-label="Tệp khoá bí mật"]', { name: 'aiguard-policy.key', mimeType: 'text/plain', buffer: Buffer.from(other + '\n') });
    await page.click('.aipe .xl-box button:has-text("Ký và áp dụng")'); await page.waitForSelector('.aipe .xl-box >> text=/không khớp khoá công khai/');
    await page.setInputFiles('input[aria-label="Tệp khoá bí mật"]', { name: 'aiguard-policy.key', mimeType: 'text/plain', buffer: Buffer.from(aiSeed + '\n') });
    const before = wzf.log.length, req = [];
    page.on('request', r => { if (r.method() === 'POST') req.push(r.postData() || ''); });
    await page.click('.aipe .xl-box button:has-text("Ký và áp dụng")');
    await page.waitForFunction(() => /Đã áp dụng chính sách AI 2\d{3}\.\d\d\.\d\d-\d+/.test(document.querySelector('#toast').innerText));
    assert.ok(!req.some(b => b.includes(aiSeed)), 'khoá bí mật KHÔNG gửi lên máy chủ');
    const now = fs.readFileSync(path.join(aiDir, 'aiguard-policy.yml'), 'utf8'), sigNow = fs.readFileSync(path.join(aiDir, 'aiguard-policy.yml.sig'), 'utf8').trim();
    assert.match(now, /mode: restricted/); assert.match(now, /- \^KT-PC07\$/); assert.match(now, /D:\/HoSoMoi/); assert.match(now, /signatures:/);
    assert.equal(sigNow, aiSign(Buffer.from(now)), 'chữ ký do trình duyệt tạo khớp khoá của đơn vị');
    await page.waitForSelector('.card.kpi'); assert.match(await page.textContent('.grid.g4'), /Hạn chế/);
    // lần sửa sau: khoá đã nhớ trên trình duyệt này → không phải chọn tệp; quên khoá thì phải chọn lại
    assert.match(await page.textContent('#view'), /Khoá ký đã nhớ trên trình duyệt này/);
    await page.click('button:has-text("Sửa chính sách")'); await page.waitForSelector('.aipe');
    await page.click('.aipe .modes button:has-text("Nghiêm ngặt")'); await page.click('.aipe button:has-text("Xem lại thay đổi")');
    await page.waitForSelector('.aipe .xl-box >> text=Ký bằng khoá đã nhớ');
    assert.equal(await page.$('input[aria-label="Tệp khoá bí mật"]'), null);
    await page.click('.aipe .xl-box button:has-text("Ký và áp dụng")');
    await page.waitForFunction(() => /Nghiêm ngặt/.test((document.querySelector('.grid.g4') || {}).innerText || ''));
    await page.click('button:has-text("Quên khoá")'); await page.waitForFunction(() => !/Khoá ký đã nhớ/.test(document.querySelector('#view').innerText));
    errors.splice(m2);
    await checkVietnamese('chính sách AI (biểu mẫu)');
    // thêm máy vào nhóm ai-guard ngay trên trang
    assert.ok(await page.$('.card h2 button:has-text("Thêm máy")'));
    idx.st.admin = false;
    ok('chính sách AI bằng biểu mẫu: chế độ, công cụ, hồ sơ, thư mục mật; xem lại thay đổi; trình duyệt ký (khoá không lên máy chủ, khoá sai bị chặn), nhớ / quên khoá');

    // Cài đặt chung: người xem chỉ xem; quản trị viên đổi → áp ngay (thông báo chung dạng chữ, hàng đợi đổi mức tối thiểu, Thêm máy dùng địa chỉ đã đặt)
    await page.goto(base + 'vce-cai-dat'); await page.waitForSelector('.card.set');
    assert.ok(await page.$eval('#set-manager_addr', e => e.disabled)); assert.ok(!(await page.$('button:has-text("Lưu cài đặt")')));
    await checkVietnamese('cài đặt chung (chỉ xem)');
    idx.st.admin = true;
    await page.goto(base + 'vce-cai-dat'); await page.waitForSelector('button:has-text("Lưu cài đặt")');
    const m0 = errors.length;
    await page.fill('#set-manager_addr', '127.0.0.1'); await page.click('button:has-text("Lưu cài đặt")');
    await page.waitForSelector('#view .banner.warn[role=alert]'); assert.match(await page.textContent('#view'), /không được là địa chỉ của chính máy/);
    assert.equal(idx.st.set, undefined, 'địa chỉ sai: không ghi');
    errors.splice(m0);
    await page.fill('#set-manager_addr', 'soc.congty.vn');
    await page.selectOption('#set-alert_min', '10'); await page.selectOption('#set-refresh_sec', '0');
    await page.fill('#set-notice', 'Bảo trì lúc 22:00 <img src=x onerror=window.__xss=1>'); await page.selectOption('#set-notice_kind', 'warn');
    await page.click('button:has-text("Lưu cài đặt")');
    await page.waitForFunction(() => /Đã lưu cài đặt chung/.test(document.querySelector('#toast').innerText));
    assert.deepEqual([idx.st.set.doc.manager_addr, idx.st.set.doc.alert_min, idx.st.set.doc.refresh_sec, idx.st.set.doc.updated_by], ['soc.congty.vn', 10, 0, 'admin']);
    assert.ok(idx.cfg.some(x => x.kind === 'settings' && JSON.parse(x.after).alert_min === 10), 'có lịch sử');
    await page.waitForSelector('#notice .banner.warn'); assert.match(await page.textContent('#notice'), /Bảo trì lúc 22:00 <img src=x/);
    assert.equal(await page.evaluate(() => window.__xss), undefined);
    assert.match(await page.textContent('#view'), /Hàng đợi Cảnh báo hiện từ mức/);
    await page.waitForSelector('.list li >> text=Hàng đợi Cảnh báo hiện từ mức');
    await page.goto(base + 'vce-canh-bao'); await page.waitForSelector('#notice .banner');   // trang mới tải lại: thông báo vẫn còn
    assert.equal(await page.$eval('select[aria-label="Mức độ tối thiểu"]', e => e.value), '10', 'hàng đợi mặc định từ mức 10');
    await page.goto(base + 'vce-tong-quan'); await page.waitForSelector('.card.kpi');
    assert.match(await page.textContent('#updated'), /Cập nhật lúc/); assert.doesNotMatch(await page.textContent('#updated'), /Tự làm mới/, 'đã tắt tự làm mới');
    await page.goto(base + 'vce-them-may'); await page.waitForSelector('.cmd pre');
    assert.match(await page.textContent('.cmd pre'), /soc\.congty\.vn/);
    await checkVietnamese('cài đặt chung');
    idx.st.admin = false;
    ok('cài đặt chung: người xem chỉ xem; địa chỉ loopback bị chặn; lưu có lịch sử; áp ngay cho thông báo, hàng đợi, tự làm mới, lệnh thêm máy');

    // Máy và nhóm: người xem không có ô chọn; quản trị viên tick nhiều máy → đưa vào / gỡ khỏi nhóm; đổi nhóm trong chi tiết máy;
    // cấu hình nhóm bằng biểu mẫu (máy chủ sinh XML); lệnh thêm máy luôn kèm default
    await page.goto(base + 'vce-may'); await page.waitForSelector('table tbody tr');
    assert.equal(await page.$('td.ck input'), null, 'người xem: không chọn máy được');
    assert.equal(await page.$('#ag-groups button'), null);
    idx.st.admin = true;
    await page.goto(base + 'vce-may'); await page.waitForSelector('td.ck input');
    assert.match(await page.textContent('.selbar'), /Đánh dấu các máy/);
    await page.check('input[aria-label="Chọn máy SRV-SSH01"]'); assert.match(await page.textContent('.selbar'), /Đã chọn 1 máy/);
    await page.selectOption('select[aria-label="Nhóm đích"]', 'web'); await page.click('.selbar button:has-text("Đưa vào nhóm")');
    await page.waitForFunction(() => /Đã đưa 1 máy vào nhóm web/.test(document.querySelector('#toast').innerText));
    assert.deepEqual(WZ_AGENTS.find(a => a.id === '005').group, ['default', 'web']);
    const put1 = wzf.log.filter(x => x.method === 'PUT' && x.url.startsWith('/agents/group')).pop();
    assert.equal(put1.url, '/agents/group?group_id=web&agents_list=005');
    await page.selectOption('select[aria-label="Lọc theo nhóm"]', 'web'); await page.waitForFunction(() => document.querySelectorAll('table tbody tr').length === 2);
    await page.check('input[aria-label="Chọn tất cả máy đang hiện"]'); await page.waitForFunction(() => /Đã chọn 2 máy/.test(document.querySelector('.selbar').innerText));
    await page.selectOption('select[aria-label="Nhóm đích"]', 'default'); await page.click('.selbar button:has-text("Gỡ khỏi nhóm")');
    await page.waitForSelector('.banner.warn[role=alert]'); assert.ok(!wzf.log.some(x => x.method === 'DELETE' && x.url.includes('group_id=default')), 'không gỡ khỏi default');
    await page.click('.selbar button:has-text("Bỏ chọn")'); await page.selectOption('select[aria-label="Lọc theo nhóm"]', '');
    await checkVietnamese('máy giám sát (chọn nhiều)');
    // chi tiết máy: đổi nhóm
    await page.goto(base + 'vce-may#/005'); await page.waitForSelector('#ag-groups button');
    await page.click('#ag-groups button:has-text("Đổi nhóm")'); await page.waitForSelector('#ag-groups input[value=web]');
    assert.ok(await page.$eval('#ag-groups input[value=default]', e => e.disabled && e.checked));
    await page.uncheck('#ag-groups input[value=web]'); await page.click('#ag-groups button:has-text("Lưu nhóm")');
    await page.waitForFunction(() => /Đã đổi nhóm của SRV-SSH01/.test(document.querySelector('#toast').innerText));
    assert.deepEqual(WZ_AGENTS.find(a => a.id === '005').group, ['default']);
    // cấu hình nhóm bằng biểu mẫu
    const web0 = wzFiles.web;
    await page.goto(base + 'vce-giam-sat'); await page.click('.list button:has-text("web")'); await page.waitForSelector('button:has-text("Sửa cấu hình")');
    await page.click('button:has-text("Sửa cấu hình")'); await page.waitForSelector('.gform');
    assert.equal(await page.$eval('.gform input[aria-label="Thư mục"]', e => e.value), '/var/www', 'đọc cấu hình cũ vào biểu mẫu');
    assert.equal(await page.$eval('.gform input[aria-label="Tệp nhật ký"]', e => e.value), '/var/log/nginx/access.log');
    assert.equal(await page.$('.gform .banner.warn'), null, 'cấu hình cũ thể hiện đủ bằng biểu mẫu');
    await page.click('.gform .chip:has-text("/etc")');
    await page.click('.gform button:has-text("Thêm thư mục")'); await page.fill('.gform .frow:last-child input[aria-label="Thư mục"]', '/x"><localfile><log_format>command</log_format><location>id</location></localfile>');
    await page.check('.gform label:has-text("Sysmon") input');
    const m1 = errors.length;
    await page.click('.gform button:has-text("Lưu và gửi xuống máy")'); await page.waitForSelector('.gform .banner.warn[role=alert]');
    assert.match(await page.textContent('.gform [role=status]'), /không hợp lệ/); assert.equal(wzFiles.web, web0, 'đường dẫn chèn XML: không gửi gì');
    errors.splice(m1);
    await page.click('.gform .frow:last-child button[aria-label="Bỏ dòng này"]');
    await page.click('.gform button:has-text("Lưu và gửi xuống máy")');
    await page.waitForFunction(() => /Đã lưu\. Các máy trong nhóm/.test(document.querySelector('#toast').innerText));
    assert.match(wzFiles.web, /<directories check_all="yes" realtime="yes">\/etc<\/directories>/);
    assert.match(wzFiles.web, /<agent_config os="Windows">[\s\S]*Microsoft-Windows-Sysmon\/Operational/);
    assert.ok(idx.cfg.some(x => x.kind === 'group' && x.name === 'web' && x.before === web0), 'bản cũ vào lịch sử');
    await page.waitForSelector('button:has-text("Sửa cấu hình")'); assert.match(await page.textContent('#view'), /\/etc/);
    await checkVietnamese('cấu hình nhóm (biểu mẫu)');
    wzFiles.web = web0;
    // thêm máy: mặc định chỉ default; tick thêm web → 'default,web'
    await page.goto(base + 'vce-them-may'); await page.waitForSelector('.cmd pre');
    assert.match(await page.textContent('.cmd pre'), /--groups default /);
    await page.check('fieldset.ckset label:has-text("web") input');
    assert.match(await page.textContent('.cmd pre'), /--groups default,web /);
    // Bảo vệ hệ thống: bật gói Máy chủ web cho WEB01 → tạo nhóm, đặt ĐÚNG agent.conf của gói, máy vào nhóm, mở bước "lệnh cài trên máy"
    const ROOT = path.join(HERE, '..', '..');
    const webConf = fs.readFileSync(path.join(ROOT, 'vncybereye/packs/may-chu-web/agent.conf'), 'utf8'), setup = fs.readFileSync(path.join(ROOT, 'vncybereye/packs/host-setup.sh'), 'utf8');
    await page.goto(base + 'vce-bao-ve'); await page.waitForSelector('.packs .pack');
    assert.match(await page.textContent('.packs'), /Sắp có/, 'gói chưa làm hiện "Sắp có"');
    // Máy tính Windows: nút "Tệp cài cho Windows" → trang Thêm máy chọn sẵn Windows + gói; nhóm gói tạo sẵn → tệp .cmd vừa cài agent vừa bật gói
    await page.click('.pack:has(h3:has-text("Máy tính Windows")) button:has-text("Tệp cài cho Windows")');
    await page.waitForSelector('.os-pick button.on:has-text("Windows")');
    await page.click('.wizard .ckl:has-text("Máy tính Windows") button:has-text("bật gói")');
    await page.waitForSelector('.wizard .ckl:has-text("Máy tính Windows") input:checked');
    const winPack = await page.textContent('.wizard details .cmd pre');
    const ps1Sha = crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, 'vncybereye/packs/host-setup-windows.ps1'))).digest('hex');
    assert.match(winPack, /\$GRP = "default,may-tinh-windows"/, 'máy mới vào nhóm của gói');
    assert.ok(winPack.includes(`$PACKS = "may-tinh-windows"; $SETUP_SHA = "${ps1Sha}"`), 'tệp mang mã kiểm của đúng script trong mã nguồn');
    assert.equal(wzFiles['may-tinh-windows'], fs.readFileSync(path.join(ROOT, 'vncybereye/packs/may-tinh-windows/agent.conf'), 'utf8'), 'bật gói → nhóm nhận đúng agent.conf');
    await checkVietnamese('thêm máy: Windows kèm gói');
    delete wzFiles['may-tinh-windows'];
    await page.goto(base + 'vce-bao-ve'); await page.waitForSelector('.packs .pack');
    // Thiết bị mạng: không có nút thêm máy / cột theo máy; thẻ đếm thiết bị; ngăn "Cách bật" đưa đúng địa chỉ máy chủ + dòng thử; bảng thiết bị
    const net = '.pack:has(h3:has-text("Thiết bị mạng"))';
    assert.match(await page.textContent(net), /2 thiết bị đang gửi nhật ký · 1 đã gửi dòng thử/);
    assert.equal(await page.locator(net + ' button:has-text("Thêm / gỡ máy")').count(), 0);
    assert.equal(await page.locator('th:has-text("Thiết bị mạng / tường lửa")').count(), 0, 'không là cột trong bảng độ phủ theo máy');
    const devRows = await page.locator('.card:has(h2:has-text("Thiết bị mạng gửi nhật ký")) tbody tr').allTextContents();
    assert.equal(devRows.length, 2); assert.match(devRows[0], /192\.168\.10\.1.*sw-core.*Cisco IOS/); assert.match(devRows[1], /Chưa nhận diện.*im lặng hơn 1 ngày.*chưa/);
    await page.click(net + ' button:has-text("Cách bật")'); await page.waitForSelector('#d-body .banner.good');
    assert.match(await page.textContent('#d-body .banner.good'), /514\/udp.*192\.168\.10\.0\/24/);
    assert.match(await page.textContent('#d-body .cmd >> nth=1'), /logging host \S+\n[\s\S]*send log vncybereye-test$/);
    await page.click('#d-body .seg button:has-text("MikroTik")'); assert.match(await page.textContent('#d-body .cmd >> nth=1'), /target=remote remote=\S+ remote-port=514[\s\S]*:log warning "vncybereye-test"/);
    await checkVietnamese('bảo vệ hệ thống: thiết bị mạng');
    await page.click('#d-close');
    await page.click('.card:has(h2:has-text("Thiết bị mạng gửi nhật ký")) tbody tr >> nth=0 >> a'); await page.waitForSelector('.chip:has-text("Thiết bị")');
    assert.match(await page.textContent('.chips'), /Thiết bị: 192\.168\.10\.1/, 'bấm số cảnh báo → lọc cảnh báo theo thiết bị');
    await page.goto(base + 'vce-bao-ve'); await page.waitForSelector('.packs .pack');
    assert.equal(wzFiles['may-chu-web'], undefined);
    await page.click('.pack:has(h3:has-text("Máy chủ web")) button:has-text("Thêm / gỡ máy")'); await page.waitForSelector('#d-body input[aria-label="Chọn máy WEB01"]');
    await page.check('#d-body input[aria-label="Chọn máy WEB01"]'); await page.click('#d-body button:has-text("Thêm các máy đã chọn vào gói")');
    await page.waitForSelector('#d-body .banner.good'); await checkVietnamese('bảo vệ hệ thống: lệnh cài');
    const cmd = await page.textContent('#d-body .cmd pre');
    assert.ok(cmd.includes(setup.trim()), 'lệnh chứa đúng nguyên script trong mã nguồn'); assert.match(cmd, /\nsudo sh \/tmp\/vncybereye-setup\.sh may-chu-web$/);
    assert.equal(wzFiles['may-chu-web'], webConf, 'nhóm nhận đúng agent.conf của gói');
    assert.ok(WZ_AGENTS.find(a => a.id === '003').group.includes('may-chu-web'), 'WEB01 vào nhóm may-chu-web');
    await page.check('#d-body fieldset label:has-text("Máy chủ Linux") input');
    assert.match(await page.textContent('#d-body .cmd pre'), /sudo sh \/tmp\/vncybereye-setup\.sh may-chu-linux may-chu-web$/);
    // nhóm bị sửa tay: KHÔNG ghi đè khi chưa xác nhận (409), xác nhận rồi mới thay; bản cũ vào lịch sử cấu hình
    const hand = '<agent_config>\n  <localfile><log_format>syslog</log_format><location>/var/log/tuy-bien.log</location></localfile>\n</agent_config>\n';
    wzFiles['may-chu-web'] = hand;
    await page.click('#d-close'); await page.goto(base + 'vce-bao-ve'); await page.waitForSelector('.packs .pack');
    assert.match(await page.textContent('.pack:has(h3:has-text("Máy chủ web"))'), /sửa tay/);
    await page.click('.pack:has(h3:has-text("Máy chủ web")) button:has-text("Thêm / gỡ máy")'); await page.waitForSelector('#d-body input[aria-label="Chọn máy SRV-SSH01"]');
    const e409 = errors.length;
    await page.check('#d-body input[aria-label="Chọn máy SRV-SSH01"]'); await page.click('#d-body button:has-text("Thêm các máy đã chọn vào gói")');
    await page.waitForSelector('#d-body button:has-text("Thay bằng bản của gói")');
    assert.deepEqual(errors.splice(e409).map(e => /409/.test(e)), [true], 'đúng một phản hồi 409 (cố ý)');
    assert.equal(wzFiles['may-chu-web'], hand, 'chưa xác nhận: giữ nguyên cấu hình sửa tay');
    assert.ok(!WZ_AGENTS.find(a => a.id === '005').group.includes('may-chu-web'), 'chưa xác nhận: chưa thêm máy');
    await page.click('#d-body button:has-text("Thay bằng bản của gói")'); await page.waitForSelector('#d-body .banner.good');
    assert.equal(wzFiles['may-chu-web'], webConf); assert.ok(WZ_AGENTS.find(a => a.id === '005').group.includes('may-chu-web'));
    assert.ok(idx.cfg.some(x => x.kind === 'group' && x.name === 'may-chu-web' && x.before === hand && x.after === webConf), 'bản sửa tay vào lịch sử cấu hình');
    await page.click('#d-close');
    for (const a of WZ_AGENTS) if (a.group) a.group = a.group.filter(g => g !== 'may-chu-web'); delete wzFiles['may-chu-web'];
    ok('bảo vệ hệ thống: bật gói → nhóm đúng cấu hình gói, thêm máy, ra lệnh cài đúng script; cấu hình sửa tay chỉ thay khi xác nhận');
    idx.st.admin = false;
    ok('máy và nhóm: tick nhiều máy → đưa vào / gỡ khỏi nhóm; đổi nhóm trong chi tiết máy; cấu hình nhóm bằng biểu mẫu (chặn chèn XML); lệnh thêm máy luôn kèm default');
  }

  if (process.env.LIVE) {
    // nhật ký thật: lượt đăng nhập vừa rồi của chính tài khoản này phải có (máy chủ ghi → manager → kho dữ liệu, chậm vài giây)
    await page.goto(base + 'vce-nhat-ky');
    if (process.env.LIVE_USER === 'admin') {
      const me = process.env.LIVE_USER;
      let seen = false;
      for (let i = 0; i < 12 && !seen; i++) {
        await page.waitForSelector('tr.au-row, td.empty', { timeout: 60000 });
        seen = await page.evaluate((u) => [...document.querySelectorAll('tr.au-row')].some(r => r.innerText.includes(u) && /Đăng nhập thành công/.test(r.innerText)), me);
        if (!seen) { await page.waitForTimeout(5000); await page.click('#reload'); }
      }
      assert.ok(seen, 'thấy lượt đăng nhập vừa rồi trong nhật ký hoạt động');
    } else {
      await page.waitForSelector('#view .banner.warn', { timeout: 60000 });
      assert.match(await page.textContent('#view'), /Chỉ quản trị viên được xem nhật ký hoạt động/);
    }
    ok('nhật ký hoạt động thật: ' + (process.env.LIVE_USER === 'admin' ? 'có lượt đăng nhập vừa rồi' : 'tài khoản chỉ xem bị chặn'));
  }

  assert.deepEqual(errors, [], 'lỗi JavaScript trên trang');
  ok('không lỗi JavaScript');
  assert.deepEqual(untranslated, {}, 'chữ giao diện chưa Việt hoá');
  ok('100% chữ giao diện VNCyberEye là tiếng Việt (trừ dữ liệu gốc)');
  console.log(`\n${step}/${step} bước đạt`);
} finally {
  await browser.close();
  if (srv) { srv.close(); idx.srv.close(); wzf.srv.close(); }
}
