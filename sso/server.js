// SSO từ cổng đăng nhập bên ngoài (ví dụ cổng thông tin nội bộ của đơn vị) sang Wazuh dashboard. Không cần gói npm.
// Cổng ký token HMAC-SHA256 {u, n, exp, j}. Dịch vụ này kiểm tra token, tạo/cập nhật user indexer
// "<SSO_USER_PREFIX><username>" CHỈ ĐỌC với mật khẩu ngẫu nhiên mới, đăng nhập hộ vào dashboard rồi chuyển cookie phiên cho trình duyệt.
'use strict';
const http = require('http'), https = require('https'), crypto = require('crypto'), fs = require('fs');

const SECRET = process.env.SSO_SECRET || '';
const ADMIN_PW = process.env.INDEXER_ADMIN_PASSWORD || '';
const INDEXER = process.env.INDEXER_URL || 'https://wazuh.indexer:9200';
const DASH = process.env.DASHBOARD_URL || 'http://wazuh.dashboard:5601';
const CA = fs.readFileSync(process.env.CA_FILE || '/certs/root-ca.pem');
// SSO_BACKEND_ROLE → role soc_viewer của indexer (chỉ đọc, xem security-init.sh) và role readonly của Wazuh API.
const BACKEND_ROLES = [process.env.SSO_BACKEND_ROLE || 'sso_viewer'];
const PREFIX = process.env.SSO_USER_PREFIX || 'sso.';
// Liên kết "quay lại" trên trang lỗi: cổng đăng nhập của đơn vị (mặc định: trang chủ VNCyberEye)
const PORTAL = /^https?:\/\//.test(process.env.SSO_PORTAL_URL || '') ? process.env.SSO_PORTAL_URL : '/';
const esc = s => String(s).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
// Một nền tảng: Wazuh dashboard, trang đầu là Tổng quan của VNCyberEye (plugin vncybereye, chạy trong Wazuh)
const LANDING = '/app/vce-tong-quan';
if (SECRET.length < 32 || !ADMIN_PW) { console.error('Thiếu SSO_SECRET (>=32 ký tự) hoặc INDEXER_ADMIN_PASSWORD'); process.exit(1); }

const used = new Map(); // jti -> exp, chống dùng lại token
setInterval(() => { const t = Date.now() / 1000; for (const [k, e] of used) if (e < t) used.delete(k); }, 60000).unref();

function verify(tok) {
  const [p, sig] = String(tok || '').split('.');
  if (!p || !sig) return null;
  const want = crypto.createHmac('sha256', SECRET).update(p).digest();
  let got; try { got = Buffer.from(sig, 'base64url'); } catch (e) { return null; }
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
  let c; try { c = JSON.parse(Buffer.from(p, 'base64url').toString()); } catch (e) { return null; }
  const now = Date.now() / 1000;
  if (!c || typeof c.u !== 'string' || typeof c.j !== 'string' || !(c.exp > now) || c.exp > now + 120) return null;
  if (!/^[a-z0-9._-]{1,40}$/.test(c.u) || used.has(c.j)) return null;
  used.set(c.j, c.exp);
  return c;
}

function req(url, opts, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(url), mod = u.protocol === 'https:' ? https : http;
    const r = mod.request(u, Object.assign({ ca: CA, timeout: 15000 }, opts), res => {
      let d = ''; res.on('data', c => { d += c; }); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: d }));
    });
    r.on('error', reject); r.on('timeout', () => r.destroy(new Error('timeout')));
    if (body) r.write(body); r.end();
  });
}

async function upsertUser(name, fullName, password) {
  const body = JSON.stringify({ password, backend_roles: BACKEND_ROLES, attributes: { source: 'sso', full_name: String(fullName || '').slice(0, 80) } });
  const r = await req(`${INDEXER}/_plugins/_security/api/internalusers/${encodeURIComponent(name)}`, {
    method: 'PUT', auth: `admin:${ADMIN_PW}`, headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } }, body);
  if (r.status !== 200 && r.status !== 201) throw new Error(`indexer ${r.status}: ${r.body.slice(0, 200)}`);
}

async function dashLogin(username, password) {
  const body = JSON.stringify({ username, password });
  const r = await req(`${DASH}/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'osd-xsrf': 'true', 'Content-Length': Buffer.byteLength(body) } }, body);
  if (r.status !== 200 || !r.headers['set-cookie']) throw new Error(`dashboard login ${r.status}: ${r.body.slice(0, 200)}`);
  return r.headers['set-cookie'];
}

const page = (code, msg) => `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VNCyberEye</title>
<body style="font:16px system-ui;max-width:520px;margin:15vh auto;padding:0 20px;color:#222"><h2>VNCyberEye</h2><p>${msg}</p><p><a href="${esc(PORTAL)}">← Quay lại cổng đăng nhập</a></p></body>`;

module.exports = { verify };
if (require.main === module) http.createServer(async (rq, rs) => {
  const u = new URL(rq.url, 'http://x');
  if (u.pathname === '/sso/health') { rs.writeHead(200); return rs.end('ok'); }
  if (u.pathname !== '/sso' || rq.method !== 'GET') { rs.writeHead(404); return rs.end(); }
  const c = verify(u.searchParams.get('t'));
  const hdr = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' };
  if (!c) { rs.writeHead(403, hdr); return rs.end(page(403, 'Liên kết đăng nhập không hợp lệ hoặc đã hết hạn. Hãy mở lại VNCyberEye từ cổng đăng nhập của đơn vị.')); }
  const name = PREFIX + c.u;
  try {
    const pw = crypto.randomBytes(18).toString('base64url') + 'Aa1.';
    await upsertUser(name, c.n, pw);
    const cookies = await dashLogin(name, pw);
    console.log(new Date().toISOString(), 'sso ok', name);
    rs.writeHead(302, Object.assign({}, hdr, { 'Set-Cookie': cookies, Location: LANDING }));
    rs.end();
  } catch (e) {
    console.error(new Date().toISOString(), 'sso lỗi', name, e.message);
    rs.writeHead(502, hdr); rs.end(page(502, 'VNCyberEye đang khởi động hoặc gặp lỗi. Thử lại sau ít phút.'));
  }
}).listen(+process.env.PORT || 8080, () => console.log('SOC SSO :' + (+process.env.PORT || 8080)));
