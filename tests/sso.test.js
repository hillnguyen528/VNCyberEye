// Kiểm thử dịch vụ SSO (sso/server.js). Chạy: node --test tests/
// Không cần gói npm; indexer và dashboard được giả lập bằng HTTP server cục bộ.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const http = require('http');
const path = require('path');
const { spawn } = require('child_process');

const SECRET = 'x'.repeat(48);
const SERVER = path.join(__dirname, '..', 'sso', 'server.js');
const env = { SSO_SECRET: SECRET, INDEXER_ADMIN_PASSWORD: 'adminpw', CA_FILE: '/dev/null' };
Object.assign(process.env, env);
const { verify } = require(SERVER);

const now = () => Math.floor(Date.now() / 1000);
let seq = 0;
function sign(claims, secret = SECRET) {
  const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
  return p + '.' + crypto.createHmac('sha256', secret).update(p).digest('base64url');
}
const claims = (o = {}) => Object.assign({ u: 'nguyenvana', n: 'Nguyễn Văn A', exp: now() + 60, j: 'jti-' + (++seq) }, o);

test('token hợp lệ được chấp nhận đúng một lần (chống dùng lại)', () => {
  const t = sign(claims());
  assert.equal(verify(t).u, 'nguyenvana');
  assert.equal(verify(t), null);
});

test('chữ ký sai, payload bị sửa, sai secret đều bị từ chối', () => {
  const t = sign(claims());
  const [p, s] = t.split('.');
  const forged = Buffer.from(JSON.stringify(claims({ u: 'admin' }))).toString('base64url');
  assert.equal(verify(forged + '.' + s), null);
  assert.equal(verify(p + '.' + s.slice(0, -2)), null);          // chữ ký cụt
  assert.equal(verify(p + '.' + s + 'AA'), null);                 // chữ ký dài hơn
  assert.equal(verify(sign(claims(), 'y'.repeat(48))), null);
  assert.equal(verify(p), null);
  for (const v of [undefined, null, '', '.', 'a.b.c', 42, {}]) assert.equal(verify(v), null);
});

test('hết hạn hoặc hạn quá xa (> 120 giây) bị từ chối', () => {
  assert.equal(verify(sign(claims({ exp: now() - 1 }))), null);
  assert.equal(verify(sign(claims({ exp: now() + 121 }))), null);
  assert.equal(verify(sign(claims({ exp: 'abc' }))), null);
  assert.equal(verify(sign(claims({ exp: null }))), null);
  assert.ok(verify(sign(claims({ exp: now() + 119 }))));
});

test('tên người dùng chỉ chấp nhận [a-z0-9._-]{1,40} và claim phải đúng kiểu', () => {
  for (const u of ['Admin', '../admin', 'a/b', 'a b', 'x'.repeat(41), '', 'a%2f', 'ü', 'a\nb'])
    assert.equal(verify(sign(claims({ u }))), null, JSON.stringify(u));
  for (const o of [{ u: 1 }, { u: ['a'] }, { j: 1 }, { j: undefined }])
    assert.equal(verify(sign(claims(o))), null, JSON.stringify(o));
  assert.ok(verify(sign(claims({ u: 'a.b_c-9' }))));
});

test('thuộc tính: chuỗi ngẫu nhiên không bao giờ qua được verify', () => {
  for (let i = 0; i < 5000; i++) {
    const a = crypto.randomBytes(1 + (i % 64)).toString(i % 2 ? 'base64url' : 'latin1');
    const b = crypto.randomBytes(32).toString('base64url');
    assert.equal(verify(a + '.' + b), null);
  }
});

// ---- Kiểm thử đầu-cuối: server thật + indexer/dashboard giả ----
function fake(handler) {
  return new Promise(r => { const s = http.createServer(handler).listen(0, '127.0.0.1', () => r(s)); });
}
function get(port, p) {
  return new Promise((res, rej) => http.get({ port, path: p, host: '127.0.0.1' }, r => {
    let d = ''; r.on('data', c => { d += c; }); r.on('end', () => res({ status: r.statusCode, headers: r.headers, body: d }));
  }).on('error', rej));
}

test('đầu-cuối: tạo user sso.<u> CHỈ với backend role sso_viewer, rồi chuyển cookie phiên', async (t) => {
  const seen = [];
  const indexer = await fake((rq, rs) => {
    let b = ''; rq.on('data', c => { b += c; }); rq.on('end', () => { seen.push({ m: rq.method, url: rq.url, auth: rq.headers.authorization, body: JSON.parse(b) }); rs.writeHead(200); rs.end('{}'); });
  });
  let loginBody;
  const dash = await fake((rq, rs) => {
    let b = ''; rq.on('data', c => { b += c; }); rq.on('end', () => {
      loginBody = JSON.parse(b);
      rs.writeHead(200, { 'Set-Cookie': ['security_authentication=abc; Path=/; HttpOnly'] }); rs.end('{}');
    });
  });
  const port = 20000 + Math.floor(Math.random() * 20000);
  const proc = spawn(process.execPath, [SERVER], { env: Object.assign({}, process.env, env, {
    PORT: String(port), INDEXER_URL: `http://127.0.0.1:${indexer.address().port}`, DASHBOARD_URL: `http://127.0.0.1:${dash.address().port}` }) });
  t.after(() => { proc.kill(); indexer.close(); dash.close(); });
  await new Promise((res, rej) => { proc.stdout.on('data', d => /SOC SSO/.test(d) && res()); proc.on('exit', c => rej(new Error('exit ' + c))); });

  const tok = sign(claims({ u: 'tranthib', n: '<script>x</script>' }));
  const r = await get(port, '/sso?t=' + encodeURIComponent(tok));
  assert.equal(r.status, 302);
  assert.equal(r.headers.location, '/app/vce-tong-quan', 'một nền tảng: vào Tổng quan VNCyberEye trong Wazuh');
  assert.match(String(r.headers['set-cookie']), /security_authentication=abc/);
  assert.equal(r.headers['cache-control'], 'no-store');

  assert.equal(seen.length, 1);
  assert.equal(seen[0].m, 'PUT');
  assert.equal(seen[0].url, '/_plugins/_security/api/internalusers/sso.tranthib');
  assert.deepEqual(seen[0].body.backend_roles, ['sso_viewer']);
  assert.deepEqual(Object.keys(seen[0].body).sort(), ['attributes', 'backend_roles', 'password']);
  assert.ok(seen[0].body.password.length >= 24);
  assert.equal(loginBody.username, 'sso.tranthib');
  assert.equal(loginBody.password, seen[0].body.password);

  // dùng lại cùng token → 403, không gọi indexer thêm
  const again = await get(port, '/sso?t=' + encodeURIComponent(tok));
  assert.equal(again.status, 403);
  assert.equal(seen.length, 1);
  // token giả → 403, trang lỗi không phản chiếu dữ liệu người dùng
  const bad = await get(port, '/sso?t=%3Cscript%3E');
  assert.equal(bad.status, 403);
  assert.ok(!bad.body.includes('<script>'));
  assert.equal((await get(port, '/sso/health')).body, 'ok');
  assert.equal((await get(port, '/other')).status, 404);
});
