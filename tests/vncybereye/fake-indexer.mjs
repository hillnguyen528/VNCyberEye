// Indexer giả cho kiểm thử Bảng điều khiển SOC: trả dữ liệu cố định theo hình dạng truy vấn, ghi lại mọi truy vấn để kiểm tra.
import http from 'node:http';

export const USER = 'viewer', PASS = 'Dung.Mat-khau1';
const NOW = Date.now();
const iso = (minAgo) => new Date(NOW - minAgo * 60e3).toISOString();
const XSS = '<img src=x onerror="window.__xss=1">';

const ALERTS = [
  { _id: 'a1', _index: 'wazuh-alerts-4.x-2026.12.13', _source: { timestamp: iso(2), rule: { id: '100218', level: 13, description: 'Zeek: ĐĂNG NHẬP SSH THÀNH CÔNG sau 5 lần thử từ 10.66.0.200 → 10.66.0.30 - nghi bị dò trúng mật khẩu', groups: ['zeek', 'vce_alert', 'authentication_success'], mitre: { id: ['T1110', 'T1078'], tactic: ['Credential Access', 'Initial Access'] } },
    agent: { id: '000', name: 'wazuh.manager' }, data: { id_orig_h: '10.66.0.200', id_resp_h: '10.66.0.30', id_resp_p: '22', auth_success: 'true' }, full_log: '{"ts":1,"id.orig_h":"10.66.0.200"}', location: '/vce-logs/zeek/ssh.log', decoder: { name: 'json' } } },
  { _id: 'a2', _index: 'wazuh-alerts-4.x-2026.12.13', _source: { timestamp: iso(5), rule: { id: '100413', level: 13, description: 'Cố gửi tài liệu TỐI MẬT cho AI bên ngoài: ketoan01 (Dấu TỐI MẬT) — đã chặn', groups: ['ai_usage', 'ai_blocked'] },
    agent: { id: '000', name: 'wazuh.manager' }, data: { aiguard: { verdict: 'block', gateway: { user: 'ketoan01', site: 'chatgpt.com', provider: 'web', kind_vi: 'văn bản dán' }, dlp: { top_rule: 'Dấu TỐI MẬT', top_level: 'TỐI MẬT' }, result_vi: 'dữ liệu nhạy cảm' } } } },
  { _id: 'a3', _index: 'wazuh-alerts-4.x-2026.12.13', _source: { timestamp: iso(9), rule: { id: '31106', level: 6, description: 'Tấn công web trả về mã 200 ' + XSS, groups: ['web', 'attack'], mitre: { id: ['T1190'], tactic: ['Initial Access'] } },
    agent: { id: '003', name: 'WEB01', ip: '10.66.0.10' }, data: { srcip: '10.66.0.200', url: "/?id=1' OR '1'='1", status_code: '200' }, full_log: '10.66.0.200 - - "GET /?id=1 OR 1=1"' } },
];

const sevB = (t, m, c, n) => ({ buckets: [{ key: 'thap', doc_count: t }, { key: 'tb', doc_count: m }, { key: 'cao', doc_count: c }, { key: 'nghiem', doc_count: n }] });
function overview() {
  // kỳ này 1.234 (Cao 80 ↑ so với 40 kỳ trước, Nghiêm trọng 4 mới xuất hiện); 24 mốc giờ, mỗi mốc chia theo mức độ
  return { hits: { total: { value: 2034 }, hits: [] }, aggregations: {
    prev: { doc_count: 800, sev: sevB(700, 60, 40, 0) },
    cur: { doc_count: 1234, sev: sevB(1000, 150, 80, 4),
      time: { buckets: Array.from({ length: 24 }, (_, i) => ({ key: NOW - (24 - i) * 3600e3, doc_count: 40 + i * 3 + 8 + (i % 6 === 0 ? 4 : 0),
        sev: sevB(40 + i * 3, 8, i % 6 === 0 ? 3 : 0, i % 6 === 0 ? 1 : 0) })) },
      rules: { buckets: ALERTS.map((a, i) => ({ key: a._source.rule.id, doc_count: 7, maxlv: { value: a._source.rule.level }, last: { value: NOW - (i + 1) * 600e3 }, hosts: { value: 1 },
        d: { hits: { hits: [{ _source: { rule: a._source.rule, agent: a._source.agent } }] } } })) },
      agents: { buckets: [{ key: 'wazuh.manager', doc_count: 900, maxlv: { value: 13 } }, { key: 'WEB01', doc_count: 200, maxlv: { value: 6 } }] },
      src: { buckets: [{ key: '10.66.0.200', doc_count: 300, maxlv: { value: 13 } }] },
      tactic: { buckets: [{ key: 'Credential Access', doc_count: 50, maxlv: { value: 13 } }, { key: 'Initial Access', doc_count: 9, maxlv: { value: 8 } }] },
      ai: { doc_count: 3, blocked: { doc_count: 2 } } } } };
}
// chuỗi thời gian giả: 12 mốc, giá trị cố định để test so được (mốc 11 có dữ liệu, còn lại 0)
const ts = (sub, mk) => ({ buckets: Array.from({ length: 12 }, (_, i) => ({ key: NOW - (12 - i) * 3600e3, doc_count: i === 10 ? 3 : 0, [sub]: { buckets: i === 10 ? mk() : [] } })) });
function ai() {
  const a = ALERTS[1];
  return { hits: { total: { value: 3 }, hits: [a] }, aggregations: {
    users: { buckets: [{ key: 'ketoan01', doc_count: 3, blocked: { doc_count: 2 } }] }, sites: { buckets: [{ key: 'chatgpt.com', doc_count: 2 }] },
    providers: { buckets: [{ key: 'web', doc_count: 2 }, { key: 'anthropic', doc_count: 1 }] }, dlp: { buckets: [{ key: 'Dấu TỐI MẬT', doc_count: 2 }] },
    verdict: { buckets: [{ key: 'block', doc_count: 2 }, { key: 'redact', doc_count: 1 }] },
    time: ts('v', () => [{ key: 'block', doc_count: 2 }, { key: 'redact', doc_count: 1 }]) } };
}

const VULNS = [
  { agent: { id: '003', name: 'WEB01' }, package: { name: 'openssl-libs', version: '3.0.8' }, vulnerability: { id: 'CVE-2024-5535', severity: 'Critical', score: { base: 9.1 },
    description: 'SSL_select_next_proto buffer overread ' + XSS, reference: 'https://nvd.nist.gov/vuln/detail/CVE-2024-5535', detected_at: iso(600), published_at: iso(90000) } },
  { agent: { id: '005', name: 'SRV-SSH01' }, package: { name: 'expat', version: '2.5.0' }, vulnerability: { id: 'CVE-2024-45491', severity: 'High', score: { base: 7.5 },
    description: 'Integer overflow in dtdCopy', reference: 'javascript:alert(1)', detected_at: iso(700), published_at: iso(80000) } },
];
const FIM = [{ _source: { timestamp: iso(3), agent: { id: '003', name: 'WEB01' }, rule: { id: '554', level: 5, description: 'File added to the system.' },
  syscheck: { path: '/var/www/html/shell.php', event: 'added', uname_after: 'apache' } } }];

export const cfg = [];
export const auditQ = [];   // truy vấn trang Nhật ký hoạt động (kiểm tra bộ lọc)
// trạng thái xử lý cảnh báo (index vncybereye-xu-ly) giữ trong bộ nhớ; st.admin = true → người đăng nhập là quản trị viên
const idsIn = (x) => (x && x.ids ? x.ids.values : null);
function postFilter(pf, id) {
  if (!pf) return true;
  if (pf.ids) return pf.ids.values.includes(id);
  if (pf.bool && pf.bool.must_not) return !pf.bool.must_not.some(m => idsIn(m).includes(id));
  return true;
}
export function start() {
  const log = [], st = { admin: false }, xl = {};
  const srv = http.createServer((rq, rs) => {
    let body = ''; rq.on('data', c => { body += c; });
    rq.on('end', () => {
      const auth = Buffer.from(String(rq.headers.authorization || '').replace(/^Basic /, ''), 'base64').toString();
      const q = body ? JSON.parse(body) : null;
      log.push({ method: rq.method, url: rq.url, auth, q });
      const send = (code, obj) => { rs.writeHead(code, { 'Content-Type': 'application/json' }); rs.end(JSON.stringify(obj)); };
      if (auth !== `${USER}:${PASS}`) return send(401, { error: 'unauthorized' });
      const u = decodeURIComponent(rq.url);
      if (u === '/_plugins/_security/authinfo') return send(200, st.admin ? { user_name: 'admin', roles: ['all_access'], backend_roles: ['admin'] } : { user_name: USER, roles: ['soc_viewer'], backend_roles: ['soc_viewer'] });
      // lịch sử phiên bản cấu hình (index vncybereye-cau-hinh): chỉ quản trị viên ghi được
      if (u.startsWith('/vncybereye-cau-hinh')) {
        if (rq.method === 'PUT' && u === '/vncybereye-cau-hinh') return st.admin ? send(200, { acknowledged: true }) : send(403, {});
        if (rq.method === 'POST' && u.startsWith('/vncybereye-cau-hinh/_doc')) { if (!st.admin) return send(403, {}); cfg.push(q); return send(201, { result: 'created' }); }
        if (u === '/vncybereye-cau-hinh/_search') { const f = JSON.stringify(q.query);
          return send(200, { hits: { hits: cfg.filter(x => f.includes('"' + x.kind + '"') && f.includes('"' + x.name + '"')).reverse().map(x => ({ _source: x })) } }); }
        return send(404, {});
      }
      if (u.startsWith('/vncybereye-cai-dat')) {   // Cài đặt chung: một tài liệu, khoá lạc quan như OpenSearch
        if (rq.method === 'PUT' && u === '/vncybereye-cai-dat') return st.admin ? send(200, { acknowledged: true }) : send(403, {});
        if (rq.method === 'POST' && u === '/vncybereye-cai-dat*/_search') return send(200, { hits: { hits: st.set ? [{ _index: 'vncybereye-cai-dat', _id: 'chung', _seq_no: st.set.seq, _primary_term: 1, _source: st.set.doc }] : [] } });
        if (rq.method === 'PUT' && u.startsWith('/vncybereye-cai-dat/_doc/chung?')) {
          if (!st.admin) return send(403, {});
          const qs = new URLSearchParams(u.split('?')[1]);
          if (qs.get('op_type') === 'create' ? st.set : (!st.set || +qs.get('if_seq_no') !== st.set.seq)) return send(409, {});
          st.set = { seq: st.set ? st.set.seq + 1 : 0, doc: q }; return send(st.set.seq ? 200 : 201, { result: 'ok' });
        }
        return send(404, {});
      }
      if (u.startsWith('/vncybereye-xu-ly')) {
        const m = /^\/vncybereye-xu-ly\/_doc\/([\w.:-]+)(?:\?(.*))?$/.exec(u);
        if (rq.method === 'PUT' && u === '/vncybereye-xu-ly') return st.admin ? send(200, { acknowledged: true }) : send(403, {});
        if (m && rq.method === 'GET') return xl[m[1]] ? send(200, { _seq_no: xl[m[1]].seq, _primary_term: 1, _source: xl[m[1]].doc }) : send(404, { found: false });
        if (m && rq.method === 'PUT') {
          if (!st.admin) return send(403, {});
          const qs = new URLSearchParams(m[2]), cur = xl[m[1]];
          if (qs.get('op_type') === 'create' ? cur : (!cur || +qs.get('if_seq_no') !== cur.seq)) return send(409, {});
          xl[m[1]] = { seq: cur ? cur.seq + 1 : 0, doc: q }; return send(201, { result: 'created' });
        }
        if (u === '/vncybereye-xu-ly/_search') return send(200, { hits: { hits: Object.entries(xl).filter(([, v]) => ['dang', 'dong'].includes(v.doc.status)).map(([k, v]) => ({ _id: k, _source: { status: v.doc.status } })) } });
        if (u.startsWith('/vncybereye-xu-ly/_mget')) if (q._source) return send(400, { error: 'unknown key [_source]' }); else return send(200, { docs: q.ids.map(id => (xl[id] ? { _id: id, found: true, _source: xl[id].doc } : { _id: id, found: false })) });
        return send(404, {});
      }
      if (u === '/_mget') return send(200, { docs: q.docs.map(d => { const a = ALERTS.find(x => x._id === d._id && x._index === d._index); return a ? { _id: a._id, _index: a._index, found: true, _source: a._source } : { _id: d._id, found: false }; }) });
      if (u === '/wazuh-alerts-4.x-*/_count') return send(200, { count: ALERTS.length });
      if (u.startsWith('/wazuh-monitoring-*/_search')) {
        if (q.aggs && q.aggs.t) return send(200, { aggregations: { t: { value: NOW - 5 * 60e3 } } });
        return send(200, { aggregations: { a: { buckets: [
          { last: { hits: { hits: [{ _source: { id: '003', name: 'WEB01', ip: '10.66.0.10', status: 'active', os: { name: 'Amazon Linux', version: '2023' }, lastKeepAlive: iso(1) } }] } } },
          { last: { hits: { hits: [{ _source: { id: '005', name: 'SRV-SSH01', ip: '10.66.0.30', status: 'disconnected', os: { name: 'Amazon Linux', version: '2023' }, lastKeepAlive: iso(40) } }] } } }] } } });
      }
      if (u.startsWith('/wazuh-alerts-4.x-*/_search')) {
        if (JSON.stringify(q.query || {}).includes('"vncybereye_audit"') && !(q.query.bool.must_not || []).length) {   // nhật ký hoạt động
          if (!st.admin) return send(403, { error: 'forbidden' });
          auditQ.push(q);
          const A = (i, v) => ({ _id: 'u' + i, sort: [NOW - i * 1000, 'u' + i], _source: { timestamp: iso(i), rule: { id: v.rule, level: v.level }, data: { vce_audit: Object.assign({ ts: iso(i), ip: '203.0.113.7', admin: false, count: 1, status: 200, result: 'thanh_cong' }, v) } } });
          const hits = [
            A(1, { rule: '100606', level: 9, user: 'admin', admin: true, kind: 'bao_mat', action: 'Sửa tệp quy tắc phát hiện', target: 'local_rules.xml ' + XSS, detail: 'sửa nội dung (812 byte)', method: 'POST', path: '/api/vncybereye/rules/file' }),
            A(2, { rule: '100607', level: 6, user: 'viewer', kind: 'bao_mat', action: 'Sửa tệp quy tắc phát hiện', status: 403, result: 'bi_tu_choi', method: 'POST', path: '/api/vncybereye/rules/file' }),
            A(3, { rule: '100603', level: 5, user: 'ketoan', kind: 'dang_nhap', action: 'Đăng nhập thất bại', status: 401, result: 'chua_dang_nhap', ip: '198.51.100.23', method: 'POST', path: '/auth/login' }),
            A(4, { rule: '100601', level: 3, user: 'viewer', kind: 'xem', action: 'Xem Tổng quan', count: 14, method: 'GET', path: '/api/vncybereye/overview' })];
          return send(200, { hits: { total: { value: hits.length }, hits }, aggregations: {
            time: ts('k', () => [{ key: 'xem', doc_count: 3 }, { key: 'bao_mat', doc_count: 1 }, { key: 'dang_nhap', doc_count: 1 }]),
            users: { buckets: [{ key: 'viewer', doc_count: 15, bad: { doc_count: 1 } }, { key: 'admin', doc_count: 2, bad: { doc_count: 0 } }, { key: 'ketoan', doc_count: 1, bad: { doc_count: 1 } }] },
            ips: { buckets: [{ key: '203.0.113.7', doc_count: 17 }, { key: '198.51.100.23', doc_count: 1 }] },
            actions: { buckets: [{ key: 'Xem Tổng quan', doc_count: 14 }, { key: 'Sửa tệp quy tắc phát hiện', doc_count: 2 }] },
            res: { buckets: [{ key: 'thanh_cong', doc_count: 16 }, { key: 'bi_tu_choi', doc_count: 1 }, { key: 'chua_dang_nhap', doc_count: 1 }] },
            kind: { buckets: [{ key: 'xem', doc_count: 15 }, { key: 'bao_mat', doc_count: 2 }, { key: 'dang_nhap', doc_count: 1 }] }, loginFail: { doc_count: 1 } } });
        }
        if (JSON.stringify(q.query || {}).includes('"agent_health"')) return send(200, { hits: { total: { value: 0 }, hits: [] }, aggregations: { a: { buckets: [   // Chính sách AI: máy đã nhận bản nào
          { key: 'KT-PC07', doc_count: 3, last: { hits: { hits: [{ _source: { timestamp: iso(3), data: { aiguard: { event_type: 'agent_health', policy_version: st.aiVersion || '?', mode: 'restricted', profile: 'ke-toan-hanh-chinh',
            health: { policy_hash: st.aiHash || '', policy_verified: true } } } } }] } } }] } } });
        if (q.aggs && q.aggs.cur && q.aggs.prev) return send(200, overview());
        if (q.aggs && q.aggs.sev && q.aggs.rules) return send(200, { hits: { total: { value: 9 }, hits: [] }, aggregations: {   // chi tiết 1 máy, 7 ngày
          sev: { buckets: [{ key: 'tb', doc_count: 6 }, { key: 'cao', doc_count: 3 }] },
          rules: { buckets: [{ key: '31106', doc_count: 3, d: { hits: { hits: [{ _source: { rule: { description: 'Tấn công web trả về mã 200', level: 6 } } }] } } }] } } });
        if (q.aggs && q.aggs.ev) return send(200, { hits: { total: { value: 1 }, hits: FIM }, aggregations: {
          ev: { buckets: [{ key: 'added', doc_count: 1 }] }, agents: { buckets: [{ key: 'WEB01', doc_count: 1 }] }, dirs: { buckets: [{ key: '/var/www/html/shell.php', doc_count: 1 }] },
          time: ts('ev', () => [{ key: 'added', doc_count: 1 }]) } });
        if (q.aggs && q.aggs.per) return send(200, { hits: { total: { value: 600 } }, aggregations: { last: { value: NOW - 30e3 },
          per: { buckets: Array.from({ length: 12 }, (_, i) => ({ key: NOW - (12 - i) * 300e3, doc_count: 40 + i })) } } });
        if (q.aggs && q.aggs.users) return send(200, ai());
        if (q.aggs && q.aggs.d && q.aggs.d.terms && q.aggs.d.terms.field === 'location') return send(200, { aggregations: { d: { buckets: [   // thiết bị mạng gửi syslog
          { key: '192.168.10.1', doc_count: 42, last: { value: NOW - 120e3 }, test: { doc_count: 1, t: { value: NOW - 3600e3 } }, high: { doc_count: 3 }, dec: { buckets: [{ key: 'cisco-ios' }] }, host: { buckets: [{ key: 'sw-core' }] } },
          { key: '192.168.10.2', doc_count: 5, last: { value: NOW - 3 * 86400e3 }, test: { doc_count: 0, t: { value: null } }, high: { doc_count: 0 }, dec: { buckets: [] }, host: { buckets: [] } }] } } });
        if (q.aggs && q.aggs.a) return send(200, { aggregations: { a: { buckets: [{ key: '003', doc_count: 12, hi: { doc_count: 1 } }] } } });
        const hit = ALERTS.filter(a => postFilter(q.post_filter, a._id));
        const cnt = (k) => (q.aggs && q.aggs[k] ? ALERTS.filter(a => idsIn(q.aggs[k].filter).includes(a._id)).length : 0);
        return send(200, { hits: { total: { value: hit.length }, hits: hit.map((a, i) => Object.assign({ sort: [NOW - i, a._id] }, a)) },
          aggregations: { dang: { doc_count: cnt('dang') }, dong: { doc_count: cnt('dong') },
            ...(q.aggs && q.aggs.time ? { time: { doc_count: hit.length, h: ts('sev', () => [{ key: 'tb', doc_count: 2 }, { key: 'cao', doc_count: 1 }]) } } : {}) } });
      }
      if (u.startsWith('/wazuh-states-vulnerabilities-*/_search')) {
        const hit = VULNS.filter(v => !q.query.bool || !JSON.stringify(q.query.bool.filter || []).includes('agent.name') || JSON.stringify(q.query).includes(v.agent.name));
        if (!q.aggs.cve) return send(200, { aggregations: { sev: { buckets: [{ key: 'Critical', doc_count: 1 }] } } });
        return send(200, { hits: { total: { value: hit.length }, hits: hit.map(v => ({ _source: v })) }, aggregations: {
          sev: { buckets: [{ key: 'Critical', doc_count: 1 }, { key: 'High', doc_count: 1 }] }, cve: { value: 2 },
          agents: { buckets: [{ key: 'WEB01', doc_count: 1, crit: { doc_count: 1 } }, { key: 'SRV-SSH01', doc_count: 1, crit: { doc_count: 1 } }] },
          pkgs: { buckets: [{ key: 'openssl-libs', doc_count: 1, max: { value: 9.1 } }, { key: 'expat', doc_count: 1, max: { value: 7.5 } }] } } });
      }
      if (u === '/_cluster/health') return send(200, { status: 'yellow', number_of_nodes: 1, unassigned_shards: 3, active_shards_percent_as_number: 90 });
      if (u === '/_cat/allocation?format=json&bytes=b') return send(200, [{ node: 'wazuh.indexer', 'disk.used': '219000000000', 'disk.total': '979000000000', 'disk.indices': '26000000', 'disk.percent': '22' }]);
      const m = /^\/(wazuh-alerts-4\.x-[\w.]+)\/_doc\/(\w+)$/.exec(u);
      if (m) { const a = ALERTS.find(x => x._id === m[2] && x._index === m[1]); return a ? send(200, { found: true, _source: a._source }) : send(404, { found: false }); }
      send(404, { error: 'no route ' + u });
    });
  });
  return new Promise(r => srv.listen(0, '127.0.0.1', () => r({ srv, log, st, xl, cfg, auditQ, url: `http://127.0.0.1:${srv.address().port}` })));
}
