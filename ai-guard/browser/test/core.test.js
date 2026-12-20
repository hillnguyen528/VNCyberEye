// node --test ai-guard/browser/test/
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const C = require('../core.js');
const ROOT = path.join(__dirname, '..', '..');

test('siteFor khớp trang giống hệt gateway (TestWebSiteMatching trong gateway_web_test.go)', () => {
  const p = { default_action: 'dlp', upload: 'scan', sites: [{ match: 'google.com', action: 'block' }, { match: 'gemini.google.com', action: 'dlp' }] };
  const want = { 'gemini.google.com': 'dlp', 'GEMINI.google.com.': 'dlp', 'gemini.google.com:443': 'dlp', 'x.gemini.google.com': 'dlp',
    'mail.google.com': 'block', 'google.com': 'block', 'evilgoogle.com': 'dlp', 'google.com.evil.io': 'dlp' };
  for (const [h, a] of Object.entries(want)) assert.equal(C.siteFor(h, p).action, a, h);
  assert.equal(C.siteFor('x.y', null).action, 'dlp'); // chưa có chính sách: mặc định kiểm tra
});

test('decide: chưa kiểm tra → giữ lại; block/redact/allow', () => {
  assert.deepEqual(C.decide(null), { action: 'hold' });
  assert.equal(C.decide({ verdict: 'allow' }).action, 'send');
  assert.equal(C.decide({ verdict: 'alert' }).action, 'send');
  assert.equal(C.decide({ verdict: 'block', message: 'x' }).action, 'block');
  assert.deepEqual(C.decide({ verdict: 'redact', text: 'a [MẬT KHẨU]' }), { action: 'redact', text: 'a [MẬT KHẨU]', message: undefined });
  assert.equal(C.decide({ verdict: 'redact' }).action, 'block'); // redact mà không có văn bản thay → chặn
  assert.equal(C.decide({ verdict: 'lạ' }).action, 'block');     // kết luận lạ → an toàn: chặn
});

test('mất kết nối gateway: fail_closed mặc định chặn', () => {
  assert.equal(C.onGatewayError(null, 'x').verdict, 'block');
  assert.equal(C.onGatewayError({}, 'x').verdict, 'block');
  assert.equal(C.onGatewayError({ fail_closed: true }, 'x').reason, 'gateway_unreachable');
  assert.equal(C.onGatewayError({ fail_closed: false }, 'x').verdict, 'allow');
});

test('VerdictCache: theo nội dung đã chuẩn hoá, hết hạn, giới hạn kích thước', () => {
  const c = new C.VerdictCache(1000, 3);
  c.set('  xin chào ', { verdict: 'allow' });
  assert.equal(c.get('xin chào').verdict, 'allow');
  assert.equal(c.get('xin chao'), null);
  for (const t of ['a', 'b', 'c']) c.set(t, { verdict: 'allow' });
  assert.equal(c.get('xin chào'), null); // bị đẩy ra
  const old = Date.now; Date.now = () => old() + 5000;
  try { assert.equal(c.get('c'), null); } finally { Date.now = old; }
});

test('isSendKey: Enter gửi, Shift+Enter xuống dòng, đang gõ IME (Telex) không gửi', () => {
  assert.ok(C.isSendKey({ key: 'Enter' }));
  assert.ok(C.isSendKey({ key: 'Enter', ctrlKey: true }));
  assert.ok(C.isSendKey({ key: 'Enter', metaKey: true }));
  assert.ok(!C.isSendKey({ key: 'Enter', shiftKey: true }));
  assert.ok(!C.isSendKey({ key: 'Enter', isComposing: true }));
  assert.ok(!C.isSendKey({ key: 'Enter', keyCode: 229 }));
  assert.ok(!C.isSendKey({ key: 'a' }));
});

test('looksLikeSend nhận nút gửi của các trang AI phổ biến, không nhận nút khác', () => {
  for (const a of [{ 'data-testid': 'send-button' }, { id: 'composer-submit-button' }, { 'aria-label': 'Send message' }, { 'aria-label': 'Send prompt' },
    { 'aria-label': 'Gửi tin nhắn' }, { class: 'send-button mat-mdc-button' }, { 'aria-label': 'Submit' }, { 'data-testid': 'sendButton' }])
    assert.ok(C.looksLikeSend(a), JSON.stringify(a));
  for (const a of [{ 'aria-label': 'Attach files' }, { 'data-testid': 'stop-button' }, { 'aria-label': 'Sending tips' }, { class: 'sender-avatar' }, {}])
    assert.ok(!C.looksLikeSend(a), JSON.stringify(a));
});

test('hash ổn định, khác nhau theo nội dung', () => {
  assert.equal(C.hash('abc'), C.hash('abc'));
  assert.notEqual(C.hash('abc'), C.hash('abd'));
  const seen = new Set();
  for (let i = 0; i < 5000; i++) seen.add(C.hash('câu hỏi số ' + i));
  assert.equal(seen.size, 5000);
});

// ---- Bất biến cấu hình: extension phải chạy trên MỌI trang AI mà chính sách / gateway biết ----
function hostsInManifest() {
  const m = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'manifest.json'), 'utf8'));
  return m.content_scripts[0].matches.map((x) => x.replace(/^https:\/\/(\*\.)?/, '').replace(/\/\*$/, ''));
}
test('manifest phủ mọi tên miền web trong cả hai chính sách', () => {
  const have = new Set(hostsInManifest());
  for (const f of ['policy/aiguard-policy.yml', 'deploy/aiguard-policy.pilot.yml']) {
    const y = fs.readFileSync(path.join(ROOT, f), 'utf8');
    const web = [...y.matchAll(/\{name:\s*([\w.-]+),[^}]*kind:\s*web\}/g)].map((m) => m[1]);
    assert.ok(web.length >= 10, f);
    for (const d of web) assert.ok(have.has(d), `${f}: ${d} thiếu trong manifest.json`);
  }
});
test('manifest phủ mọi trang trong web.sites của gateway.yml', () => {
  const have = new Set(hostsInManifest());
  const y = fs.readFileSync(path.join(ROOT, 'gateway/gateway.yml'), 'utf8');
  const sites = [...y.matchAll(/^\s*- \{match:\s*([\w.-]+),/gm)].map((m) => m[1]);
  assert.ok(sites.length >= 10);
  for (const s of sites) assert.ok(have.has(s), `gateway.yml: ${s} thiếu trong manifest.json (extension sẽ không chạy trên trang này)`);
});
test('manifest: chỉ xin quyền storage, chạy ở document_start', () => {
  const m = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'manifest.json'), 'utf8'));
  assert.deepEqual(m.permissions, ['storage']);
  assert.equal(m.host_permissions, undefined);
  assert.equal(m.content_scripts[0].run_at, 'document_start');
  assert.deepEqual(m.content_scripts[0].js, ['core.js', 'content.js']);
});
