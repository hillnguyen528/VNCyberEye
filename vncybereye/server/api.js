// VNCyberEye — logic dữ liệu của các trang quản trị tiếng Việt trong Wazuh dashboard.
// Không dựng truy vấn tuỳ ý từ trình duyệt: mọi truy vấn được dựng ở đây từ tham số đã kiểm tra (q = URLSearchParams).
// idx(method, path, _, body) → { status, body }: gọi indexer BẰNG QUYỀN NGƯỜI ĐANG ĐĂNG NHẬP (asCurrentUser).
// wz(method, path) → { status, body } | null: gọi Wazuh API bằng token run_as của chính người đó (quyền RBAC của Wazuh giữ nguyên).
'use strict';
const RANGES = { 1: '1 giờ', 6: '6 giờ', 24: '24 giờ', 72: '3 ngày', 168: '7 ngày', 720: '30 ngày' };
const ALERTS = 'wazuh-alerts-4.x-*';
const AUDIT_GROUP = 'vncybereye_audit';
const AUDIT_LOW = { bool: { filter: [{ term: { 'rule.groups': AUDIT_GROUP } }, { range: { 'rule.level': { lt: 7 } } }] } };

const AIP = require('./aipolicy');
const AIP_YAML = (() => { try { return require('js-yaml'); } catch (e) { return null; } })();
const GF = require('./groupform');
const PK = require('./packs');
// đã tạo index lịch sử / cài đặt (dùng chung mọi yêu cầu: makeApi được dựng lại theo từng yêu cầu)
const ready = { cfg: false, set: false };

function makeApi({ idx, wz, managerAddr, aip, dl, enrollPass }) {
  // ---------- truy vấn (chỉ dựng từ tham số đã kiểm tra) ----------
  const hoursOf = (v) => (RANGES[+v] ? +v : 24);
  const clampLevel = (v, d) => { const n = parseInt(v, 10); return Number.isFinite(n) && n >= 0 && n <= 15 ? n : d; };
  const word = (v, max = 80) => String(v || '').slice(0, max);

  function filters(q) {
    const h = hoursOf(q.get('h'));
    const f = [{ range: { timestamp: { gte: `now-${h}h` } } }];
    const min = clampLevel(q.get('min'), 0), max = clampLevel(q.get('max'), 15);
    f.push({ range: { 'rule.level': { gte: min, lte: Math.max(min, max) } } });
    if (q.get('agent')) f.push({ term: { 'agent.name': word(q.get('agent'), 64) } });
    if (q.get('rule')) f.push({ term: { 'rule.id': word(q.get('rule'), 10) } });
    if (q.get('group')) f.push({ term: { 'rule.groups': word(q.get('group'), 64) } });
    if (q.get('loc')) f.push({ term: { location: word(q.get('loc'), 64) } });   // nguồn syslog (thiết bị mạng: location = IP)
    if (q.get('tactic')) f.push({ term: { 'rule.mitre.tactic': word(q.get('tactic'), 40) } });
    if (q.get('ip')) f.push({ multi_match: { query: word(q.get('ip'), 45), fields: ['data.srcip', 'data.src_ip', 'data.id_orig_h', 'data.aiguard.gateway.client_ip'], type: 'phrase' } });
    const must = [];
    // simple_query_string không bao giờ báo lỗi cú pháp; tìm trong mô tả, log gốc, tên máy, IP
    if (q.get('q')) must.push({ simple_query_string: { query: word(q.get('q'), 200), default_operator: 'and', lenient: true,
      fields: ['rule.description^3', 'full_log', 'agent.name', 'data.srcip', 'data.src_ip', 'data.id_orig_h', 'data.alert.signature', 'data.aiguard.gateway.user', 'rule.id'] } });
    // Nhật ký hoạt động người dùng (nhóm vncybereye_audit) dưới mức 7 = thao tác bình thường (xem, đăng nhập thành công):
    // KHÔNG đưa vào hàng đợi cảnh báo an ninh; xem đủ ở trang "Nhật ký hoạt động" hoặc lọc nhóm vncybereye_audit
    return { bool: { filter: f, must, must_not: q.get('group') === AUDIT_GROUP ? [] : [AUDIT_LOW] } };
  }
  const interval = (h) => (h <= 1 ? '2m' : h <= 6 ? '10m' : h <= 24 ? '30m' : h <= 72 ? '2h' : h <= 168 ? '6h' : '1d');

  // Bản cũ của luật 40112 có 2 thẻ <description> (Wazuh ghép nối) → cảnh báo đã lưu còn đuôi tiếng Anh; luật đã sửa, đây chỉ làm sạch dữ liệu cũ
  const cleanDesc = (d) => String(d || '').replace(/\.by a success\.$/, '.');
  const SEV = [{ key: 'thap', from: 0, to: 7 }, { key: 'tb', from: 7, to: 12 }, { key: 'cao', from: 12, to: 15 }, { key: 'nghiem', from: 15 }];
  const sevOf = (agg) => Object.fromEntries(agg.buckets.map(b => [b.key, b.doc_count]));
  const sev4 = (agg) => { const v = sevOf(agg); return [v.thap || 0, v.tb || 0, v.cao || 0, v.nghiem || 0]; };
  const hist = (h, field = 'timestamp') => ({ field, fixed_interval: interval(h), min_doc_count: 0, extended_bounds: { min: `now-${h}h`, max: 'now' } });
  // [thời điểm, [số theo từng khoá]] — biểu đồ cột chồng phía trình duyệt đọc đúng một dạng này
  const series = (buckets, sub, keys) => buckets.map(b => [b.key, keys.map(k => ((b[sub].buckets || []).find(x => x.key === k) || { doc_count: 0 }).doc_count)]);

  async function overview(s, q) {
    const h = hoursOf(q.get('h'));
    // Lấy 2 kỳ liền nhau (kỳ này + kỳ trước cùng độ dài) trong MỘT truy vấn → mỗi con số có so sánh "so với kỳ trước"
    const cur = { range: { timestamp: { gte: `now-${h}h` } } };
    // Thang mức độ GIỐNG HỆT Wazuh dashboard (Thấp 0–6, Trung bình 7–11, Cao 12–14, Nghiêm trọng 15+): hai giao diện cùng một con số
    const body = { size: 0, query: { bool: { filter: [{ range: { timestamp: { gte: `now-${2 * h}h` } } }], must_not: [AUDIT_LOW] } }, aggs: {
      prev: { filter: { range: { timestamp: { lt: `now-${h}h` } } }, aggs: { sev: { range: { field: 'rule.level', ranges: SEV } } } },
      cur: { filter: cur, aggs: {
        sev: { range: { field: 'rule.level', ranges: SEV } },
        time: { date_histogram: { field: 'timestamp', fixed_interval: interval(h), min_doc_count: 0, extended_bounds: { min: `now-${h}h`, max: 'now' } },
          aggs: { sev: { range: { field: 'rule.level', ranges: SEV } } } },
        rules: { terms: { field: 'rule.id', size: 10, order: [{ maxlv: 'desc' }, { _count: 'desc' }] }, aggs: { maxlv: { max: { field: 'rule.level' } },
          last: { max: { field: 'timestamp' } }, hosts: { cardinality: { field: 'agent.name' } },
          d: { top_hits: { size: 1, sort: [{ timestamp: 'desc' }], _source: ['rule.description', 'rule.level', 'rule.groups', 'rule.mitre', 'agent.name'] } } } },
        agents: { terms: { field: 'agent.name', size: 8 }, aggs: { maxlv: { max: { field: 'rule.level' } } } },
        src: { terms: { script: { source: "def f=['data.srcip','data.src_ip','data.id_orig_h']; for (x in f) { if (doc.containsKey(x) && doc[x].size()>0) return doc[x].value; } return null;", lang: 'painless' }, size: 8 },
          aggs: { maxlv: { max: { field: 'rule.level' } } } },
        tactic: { terms: { field: 'rule.mitre.tactic', size: 14 }, aggs: { maxlv: { max: { field: 'rule.level' } } } },
        ai: { filter: { term: { 'rule.groups': 'ai_usage' } }, aggs: { blocked: { filter: { term: { 'rule.groups': 'ai_blocked' } } } } },
      } },
    } };
    const r = await idx('POST', `/${ALERTS}/_search`, s.auth, body);
    if (r.status !== 200) return { status: r.status, body: { error: 'indexer ' + r.status } };
    const a = r.body.aggregations.cur;
    return { status: 200, body: {
      hours: h, total: a.doc_count, sev: sevOf(a.sev), prev: { total: r.body.aggregations.prev.doc_count, sev: sevOf(r.body.aggregations.prev.sev) },
      // [thời điểm, tổng, Cao trở lên, [Thấp, Trung bình, Cao, Nghiêm trọng]]
      time: a.time.buckets.map(b => { const v = sevOf(b.sev); return [b.key, b.doc_count, (v.cao || 0) + (v.nghiem || 0), [v.thap || 0, v.tb || 0, v.cao || 0, v.nghiem || 0]]; }),
      rules: a.rules.buckets.map(b => { const src = b.d.hits.hits[0]._source; return { id: b.key, n: b.doc_count, level: src.rule.level, desc: cleanDesc(src.rule.description),
        groups: src.rule.groups, mitre: src.rule.mitre, last: b.last.value, hosts: b.hosts.value, agent: src.agent && src.agent.name }; }),
      agents: a.agents.buckets.map(b => ({ name: b.key, n: b.doc_count, level: b.maxlv.value })),
      sources: a.src.buckets.map(b => ({ ip: b.key, n: b.doc_count, level: b.maxlv.value })),
      tactics: a.tactic.buckets.map(b => ({ name: b.key, n: b.doc_count, level: b.maxlv.value })),
      ai: { n: a.ai.doc_count, blocked: a.ai.blocked.doc_count },
    } };
  }

  const clean = (x) => { if (x.rule) x.rule.description = cleanDesc(x.rule.description); return x; };
  const LIST_FIELDS = ['timestamp', 'rule.id', 'rule.level', 'rule.description', 'rule.groups', 'rule.mitre', 'agent.name', 'agent.ip',
    'data.srcip', 'data.src_ip', 'data.id_orig_h', 'data.dest_ip', 'data.id_resp_h', 'data.alert.category', 'data.aiguard.gateway.user', 'data.aiguard.gateway.site'];
  // ---------- xử lý cảnh báo (hàng đợi kiểu Sentinel): trạng thái + người phụ trách + kết luận + nhật ký ----------
  // Lưu ở index riêng (không sửa index cảnh báo của Wazuh); mọi đọc/ghi bằng quyền của chính người đang đăng nhập.
  const XL = 'vncybereye-xu-ly';
  const XL_ST = ['moi', 'dang', 'dong'], XL_KL = ['that', 'nham', 'vo_hai'];
  const DOC_ID = /^[\w.:-]{1,80}$/, ALERT_IDX = /^wazuh-alerts-4\.x-[\w.]+$/;
  // id cảnh báo đang "Đang xử lý" / "Đã đóng" trong khoảng thời gian; null = không đọc được (thiếu quyền) → vẫn hiện danh sách
  async function xlIds(auth, h) {
    const r = await idx('POST', `/${XL}/_search`, auth, { size: 10000, _source: ['status'],
      query: { bool: { filter: [{ range: { alert_ts: { gte: `now-${h}h` } } }, { terms: { status: ['dang', 'dong'] } }] } } });
    if (r.status === 404) return { dang: [], dong: [] };
    if (r.status !== 200) return null;
    const out = { dang: [], dong: [] };
    for (const x of ((r.body || {}).hits || {}).hits || []) if (out[x._source && x._source.status]) out[x._source.status].push(x._id);
    return out;
  }
  async function alerts(s, q) {
    const h = hoursOf(q.get('h'));
    const st = XL_ST.includes(q.get('st')) ? q.get('st') : 'all';
    const xl = await xlIds(s.auth, h);
    const ids = xl || { dang: [], dong: [] };
    const body = { size: 50, track_total_hits: true, query: filters(q), sort: [{ timestamp: 'desc' }, { _id: 'desc' }], _source: LIST_FIELDS,
      aggs: { dang: { filter: { ids: { values: ids.dang } } }, dong: { filter: { ids: { values: ids.dong } } } } };
    if (st === 'moi') body.post_filter = { bool: { must_not: [{ ids: { values: ids.dang.concat(ids.dong) } }] } };
    else if (st !== 'all') body.post_filter = { ids: { values: ids[st] } };
    if (!q.get('after')) body.aggs.time = { filter: body.post_filter || { match_all: {} }, aggs: { h: { date_histogram: hist(h), aggs: { sev: { range: { field: 'rule.level', ranges: SEV } } } } } };
    // tổng của bộ lọc (chưa tách trạng thái) để đếm "Chưa xử lý"
    const all = st === 'all' ? null : idx('POST', `/${ALERTS}/_count`, s.auth, { query: body.query });
    const after = q.get('after');
    if (after && /^\d{10,16}\|[\w.:-]{1,80}$/.test(after)) body.search_after = [+after.split('|')[0], after.split('|')[1]];
    const r = await idx('POST', `/${ALERTS}/_search`, s.auth, body);
    if (r.status !== 200) return { status: r.status, body: { error: 'indexer ' + r.status } };
    const hits = r.body.hits.hits;
    const last = hits[hits.length - 1];
    const ag = r.body.aggregations || {}, tot = all ? ((await all).body || {}).count : r.body.hits.total.value;
    const nd = (ag.dang || {}).doc_count || 0, nc = (ag.dong || {}).doc_count || 0;
    const state = {};
    if (xl && hits.length) {
      // _mget không nhận _source trong thân (indexer trả 400) → chọn trường qua tham số URL
      const m = await idx('POST', `/${XL}/_mget?_source_includes=status,conclusion,assignee`, s.auth, { ids: hits.map(x => x._id) });
      if (m.status === 200) for (const d of m.body.docs) if (d.found) state[d._id] = d._source;
    }
    return { status: 200, body: { total: r.body.hits.total.value, xl: !!xl, time: ag.time ? ag.time.h.buckets.map(b => [b.key, sev4(b.sev)]) : null, counts: { all: tot, dang: nd, dong: nc, moi: Math.max(0, (tot || 0) - nd - nc) },
      items: hits.map(x => clean(Object.assign({ _id: x._id, _index: x._index, xl: state[x._id] || { status: 'moi' } }, x._source))),
      next: hits.length === 50 && last ? `${last.sort[0]}|${last.sort[1]}` : null } };
  }

  async function triageGet(s, q) {
    const id = word(q.get('id'), 80);
    if (!DOC_ID.test(id)) return { status: 400, body: { error: 'tham số không hợp lệ' } };
    const r = await idx('GET', `/${XL}/_doc/${encodeURIComponent(id)}`, s.auth);
    if (r.status === 404) return { status: 200, body: { status: 'moi', history: [], admin: s.admin } };
    if (r.status !== 200) return { status: r.status, body: { error: 'indexer ' + r.status } };
    return { status: 200, body: Object.assign({ admin: s.admin }, r.body._source) };
  }

  let xlReady = false;
  async function xlEnsure(auth) {
    if (xlReady) return true;
    const r = await idx('PUT', `/${XL}`, auth, { settings: { number_of_shards: 1, number_of_replicas: 0 }, mappings: { dynamic: false, properties: {
      alert_index: { type: 'keyword' }, alert_ts: { type: 'date' }, rule_id: { type: 'keyword' }, level: { type: 'integer' }, agent: { type: 'keyword' },
      status: { type: 'keyword' }, conclusion: { type: 'keyword' }, assignee: { type: 'keyword' }, updated_at: { type: 'date' }, updated_by: { type: 'keyword' },
      history: { type: 'object', enabled: false } } } });
    xlReady = r.status === 200 || (r.status === 400 && /already_exists/.test(JSON.stringify(r.body)));
    return xlReady;
  }
  // body: { items: [{id, index}] (1–100), status?: moi|dang|dong, conclusion? (bắt buộc khi đóng), assign?: me|none, note? (≤ 2000 ký tự) }
  async function triageSet(s, body) {
    if (!s.admin) return { status: 403, body: { error: 'Chỉ quản trị viên được cập nhật xử lý cảnh báo.' } };
    const items = Array.isArray(body.items) ? body.items : [];
    if (!items.length || items.length > 100 || !items.every(x => x && DOC_ID.test(String(x.id)) && ALERT_IDX.test(String(x.index))))
      return { status: 400, body: { error: 'danh sách cảnh báo không hợp lệ' } };
    const status = body.status, kl = body.conclusion, assign = body.assign, note = typeof body.note === 'string' ? body.note.trim() : '';
    if (status !== undefined && !XL_ST.includes(status)) return { status: 400, body: { error: 'trạng thái không hợp lệ' } };
    if (status === 'dong' && !XL_KL.includes(kl)) return { status: 400, body: { error: 'Đóng cảnh báo cần chọn kết luận.' } };
    if (assign !== undefined && assign !== 'me' && assign !== 'none') return { status: 400, body: { error: 'người phụ trách không hợp lệ' } };
    if (note.length > 2000) return { status: 400, body: { error: 'ghi chú quá dài (tối đa 2000 ký tự)' } };
    if (status === undefined && assign === undefined && !note) return { status: 400, body: { error: 'không có thay đổi nào' } };
    // cảnh báo phải có thật và đọc được bằng quyền của người này
    const g = await idx('POST', '/_mget', s.auth, { docs: items.map(x => ({ _index: String(x.index), _id: String(x.id), _source: ['timestamp', 'rule.id', 'rule.level', 'agent.name'] })) });
    if (g.status !== 200) return { status: g.status, body: { error: 'indexer ' + g.status } };
    if (!(await xlEnsure(s.auth))) return { status: 502, body: { error: 'Không tạo được nơi lưu trạng thái xử lý.' } };
    const now = new Date().toISOString();
    let ok = 0, missing = 0, conflict = 0;
    for (const a of g.body.docs) {
      if (!a.found) { missing++; continue; }
      for (let tryN = 0; tryN < 2; tryN++) {
        const cur = await idx('GET', `/${XL}/_doc/${encodeURIComponent(a._id)}`, s.auth);
        const old = cur.status === 200 ? cur.body._source : { status: 'moi', history: [] };
        const d = Object.assign({}, old, { alert_index: a._index, alert_ts: a._source.timestamp, rule_id: a._source.rule && a._source.rule.id,
          level: a._source.rule && a._source.rule.level, agent: a._source.agent && a._source.agent.name, updated_at: now, updated_by: s.user });
        const ev = { at: now, by: s.user };
        if (status !== undefined) { d.status = status; d.conclusion = status === 'dong' ? kl : null; ev.status = status; if (status === 'dong') ev.conclusion = kl; }
        if (assign !== undefined) { d.assignee = assign === 'me' ? s.user : null; ev.assignee = d.assignee; }
        if (note) ev.note = note;
        d.history = (old.history || []).concat([ev]).slice(-100);
        const qs = cur.status === 200 ? `if_seq_no=${cur.body._seq_no}&if_primary_term=${cur.body._primary_term}` : 'op_type=create';
        const w = await idx('PUT', `/${XL}/_doc/${encodeURIComponent(a._id)}?${qs}&refresh=wait_for`, s.auth, d);
        if (w.status === 200 || w.status === 201) { ok++; break; }
        if (w.status !== 409 || tryN) { conflict++; break; }   // 409: người khác vừa sửa → đọc lại, thử thêm 1 lần
      }
    }
    console.log(now, 'VNCyberEye AUDIT', s.user, 'triage', items.length, 'status=' + (status || '-'), 'conclusion=' + (kl || '-'),
      'assign=' + (assign || '-'), 'note=' + note.length, 'ok=' + ok, 'missing=' + missing, 'failed=' + conflict);
    if (!ok) return { status: missing ? 404 : 502, body: { error: missing ? 'không tìm thấy cảnh báo' : 'Không lưu được, hãy thử lại.' } };
    return { status: 200, body: { ok: true, updated: ok, missing, failed: conflict } };
  }

  async function alertOne(s, q) {
    const id = word(q.get('id'), 80), index = word(q.get('index'), 80);
    if (!/^[\w.:-]+$/.test(id) || !/^wazuh-alerts-4\.x-[\w.]+$/.test(index)) return { status: 400, body: { error: 'tham số không hợp lệ' } };
    const r = await idx('GET', `/${index}/_doc/${encodeURIComponent(id)}`, s.auth);
    if (r.status !== 200 || !r.body || !r.body.found) return { status: 404, body: { error: 'không tìm thấy' } };
    return { status: 200, body: clean(Object.assign({ _id: id, _index: index }, r.body._source)) };
  }

  const wzItems = async (p) => { const r = await wz('GET', p); return r && r.status === 200 && r.body ? r.body.data.affected_items : null; };
  const AGENT_SELECT = 'id,name,ip,status,os.name,os.version,os.platform,version,lastKeepAlive,dateAdd,group,node_name,registerIP';
  async function liveAgents() { return wzItems('/agents?limit=500&select=' + AGENT_SELECT); }

  async function agents(s) {
    let live = null;
    try { live = await liveAgents(); } catch (e) { console.error(new Date().toISOString(), 'Wazuh API', e.message); }
    if (live) return agentCounts(s, { live: true, at: Date.now(), items: live.filter(x => x.id !== '000') });
    return snapshotAgents(s);
  }
  async function snapshotAgents(s) {
    // Wazuh chụp trạng thái mọi máy vào wazuh-monitoring-* 15 phút/lần. CHỈ lấy lần chụp gần nhất: máy đã xoá không còn trong đó
    // (lấy "bản ghi mới nhất của từng máy" sẽ hiện cả máy đã xoá với trạng thái cũ — sai).
    const m = await idx('POST', '/wazuh-monitoring-*/_search', s.auth, { size: 0, aggs: { t: { max: { field: 'timestamp' } } } });
    if (m.status === 404 || (m.status === 200 && !m.body.aggregations.t.value)) return { status: 200, body: { items: [], at: null } };
    if (m.status !== 200) return { status: m.status, body: { error: 'indexer ' + m.status } };
    const at = m.body.aggregations.t.value;
    const r = await idx('POST', '/wazuh-monitoring-*/_search', s.auth, { size: 0, query: { range: { timestamp: { gte: at - 120000, format: 'epoch_millis' } } },
      aggs: { a: { terms: { field: 'id', size: 500 },
      aggs: { last: { top_hits: { size: 1, sort: [{ timestamp: 'desc' }], _source: ['id', 'name', 'ip', 'status', 'os.name', 'os.version', 'version', 'lastKeepAlive', 'group', 'timestamp'] } } } } } });
    if (r.status !== 200) return { status: r.status, body: { error: 'indexer ' + r.status } };
    const items = r.body.aggregations.a.buckets.map(b => b.last.hits.hits[0]._source).filter(x => x.id !== '000');
    return agentCounts(s, { live: false, at, items });
  }
  async function agentCounts(s, out) {
    const items = out.items;
    // số cảnh báo 24 giờ theo máy
    const c = await idx('POST', `/${ALERTS}/_search`, s.auth, { size: 0, query: { bool: { filter: [{ range: { timestamp: { gte: 'now-24h' } } }, { range: { 'rule.level': { gte: 3 } } }] } },
      aggs: { a: { terms: { field: 'agent.id', size: 500 }, aggs: { hi: { filter: { range: { 'rule.level': { gte: 12 } } } } } } } });
    const cnt = c.status === 200 ? Object.fromEntries(c.body.aggregations.a.buckets.map(b => [b.key, [b.doc_count, b.hi.doc_count]])) : {};
    items.forEach(x => { const k = cnt[x.id] || [0, 0]; x.alerts24 = k[0]; x.high24 = k[1]; });
    items.sort((a, b) => String(a.id).localeCompare(String(b.id)));
    return { status: 200, body: out };
  }

  async function ai(s, q) {
    const h = hoursOf(q.get('h'));
    const body = { size: 30, sort: [{ timestamp: 'desc' }], query: { bool: { filter: [{ range: { timestamp: { gte: `now-${h}h` } } }, { term: { 'rule.groups': 'ai_usage' } }, { range: { 'rule.level': { gte: 3 } } }] } },
      _source: ['timestamp', 'rule.id', 'rule.level', 'rule.description', 'rule.groups', 'data.aiguard.gateway', 'data.aiguard.verdict', 'data.aiguard.dlp.top_rule', 'data.aiguard.dlp.top_level', 'data.aiguard.event_type'],
      aggs: {
        users: { terms: { field: 'data.aiguard.gateway.user', size: 10 }, aggs: { blocked: { filter: { term: { 'rule.groups': 'ai_blocked' } } } } },
        sites: { terms: { field: 'data.aiguard.gateway.site', size: 10 } },
        providers: { terms: { field: 'data.aiguard.gateway.provider', size: 10 } },
        dlp: { terms: { field: 'data.aiguard.dlp.top_rule', size: 10 } },
        verdict: { terms: { field: 'data.aiguard.verdict', size: 5 } },
        time: { date_histogram: hist(h), aggs: { v: { terms: { field: 'data.aiguard.verdict', size: 5 } } } },
      } };
    const r = await idx('POST', `/${ALERTS}/_search`, s.auth, body);
    if (r.status !== 200) return { status: r.status, body: { error: 'indexer ' + r.status } };
    const a = r.body.aggregations, t = (x) => x.buckets.map(b => ({ name: b.key, n: b.doc_count, blocked: b.blocked ? b.blocked.doc_count : undefined }));
    return { status: 200, body: { hours: h, total: r.body.hits.total.value, users: t(a.users), sites: t(a.sites), providers: t(a.providers), dlp: t(a.dlp), verdict: t(a.verdict), time: a.time ? series(a.time.buckets, 'v', ['alert', 'redact', 'block']) : null,
      items: r.body.hits.hits.map(x => Object.assign({ _id: x._id, _index: x._index }, x._source)) } };
  }

  // ---------- Quản trị: chi tiết máy, lỗ hổng, cấu hình an toàn, toàn vẹn tệp, tình trạng hệ thống ----------
  const AGENT_ID = /^\d{3,5}$/;
  const VULNS = 'wazuh-states-vulnerabilities-*';
  const sevOrder = ['Critical', 'High', 'Medium', 'Low'];
  const terms = (b) => b.buckets.map(x => ({ name: x.key, n: x.doc_count }));

  async function agentOne(s, q) {
    const id = word(q.get('id'), 5);
    if (!AGENT_ID.test(id) || id === '000') return { status: 400, body: { error: 'mã máy không hợp lệ' } };
    const [info, sca, al, vu] = await Promise.all([
      wzItems(`/agents?agents_list=${id}&select=${AGENT_SELECT}`).catch(() => null),
      wzItems(`/sca/${id}`).catch(() => null),
      idx('POST', `/${ALERTS}/_search`, s.auth, { size: 8, track_total_hits: true, sort: [{ timestamp: 'desc' }],
        _source: ['timestamp', 'rule.id', 'rule.level', 'rule.description'],
        query: { bool: { filter: [{ term: { 'agent.id': id } }, { range: { timestamp: { gte: 'now-7d' } } }, { range: { 'rule.level': { gte: 7 } } }] } },
        aggs: { sev: { range: { field: 'rule.level', ranges: [{ key: 'tb', from: 7, to: 12 }, { key: 'cao', from: 12 }] } },
          time: { date_histogram: { field: 'timestamp', fixed_interval: '12h', min_doc_count: 0, extended_bounds: { min: 'now-7d', max: 'now' } }, aggs: { sev: { range: { field: 'rule.level', ranges: SEV } } } },
          rules: { terms: { field: 'rule.id', size: 6 }, aggs: { d: { top_hits: { size: 1, _source: ['rule.description', 'rule.level'] } } } } } }),
      idx('POST', `/${VULNS}/_search`, s.auth, { size: 0, query: { term: { 'agent.id': id } }, aggs: { sev: { terms: { field: 'vulnerability.severity', size: 5 } } } }),
    ]);
    if (info && !info.length) return { status: 404, body: { error: 'không có máy này' } };
    const a = al.status === 200 ? al.body : null;
    return { status: 200, body: {
      agent: info ? info[0] : null, live: !!info,
      sca: sca ? sca.map(x => ({ policy: x.policy_id, name: x.name, score: x.score, pass: x.pass, fail: x.fail, invalid: x.invalid, total: x.total_checks, end: x.end_scan })) : null,
      alerts7d: a ? { total: a.hits.total.value, sev: Object.fromEntries(a.aggregations.sev.buckets.map(b => [b.key, b.doc_count])),
        rules: a.aggregations.rules.buckets.map(b => { const r = b.d.hits.hits[0]._source.rule; return { id: b.key, n: b.doc_count, desc: r.description, level: r.level }; }),
        recent: a.hits.hits.map(x => x._source), time: a.aggregations.time ? a.aggregations.time.buckets.map(b => [b.key, sev4(b.sev)]) : null } : null,
      vulns: vu.status === 200 ? Object.fromEntries(vu.body.aggregations.sev.buckets.map(b => [b.key, b.doc_count])) : null,
    } };
  }

  async function vulns(s, q) {
    const f = [];
    const sev = q.get('sev'); if (sev && sevOrder.includes(sev)) f.push({ term: { 'vulnerability.severity': sev } });
    if (q.get('agent')) f.push({ term: { 'agent.name': word(q.get('agent'), 64) } });
    if (q.get('pkg')) f.push({ term: { 'package.name': word(q.get('pkg'), 120) } });
    const must = q.get('q') ? [{ simple_query_string: { query: word(q.get('q'), 120), lenient: true, default_operator: 'and',
      fields: ['vulnerability.id^3', 'package.name^2', 'vulnerability.description', 'agent.name'] } }] : [];
    const body = { size: q.get('sum') === '1' ? 0 : 100, track_total_hits: true, query: { bool: { filter: f, must } },
      sort: [{ 'vulnerability.score.base': { order: 'desc', unmapped_type: 'float' } }, { 'vulnerability.id': 'asc' }],
      _source: ['agent.id', 'agent.name', 'package.name', 'package.version', 'vulnerability.id', 'vulnerability.severity', 'vulnerability.score.base',
        'vulnerability.description', 'vulnerability.reference', 'vulnerability.detected_at', 'vulnerability.published_at', 'vulnerability.scanner.condition'],
      aggs: { sev: { terms: { field: 'vulnerability.severity', size: 5 } }, cve: { cardinality: { field: 'vulnerability.id' } },
        agents: { terms: { field: 'agent.name', size: 10 }, aggs: { crit: { filter: { terms: { 'vulnerability.severity': ['Critical', 'High'] } } } } },
        pkgs: { terms: { field: 'package.name', size: 10 }, aggs: { max: { max: { field: 'vulnerability.score.base' } } } } } };
    const r = await idx('POST', `/${VULNS}/_search`, s.auth, body);
    if (r.status === 404) return { status: 200, body: { total: 0, items: [], sev: {}, agents: [], pkgs: [], cves: 0 } };
    if (r.status !== 200) return { status: r.status, body: { error: 'indexer ' + r.status } };
    const g = r.body.aggregations;
    return { status: 200, body: { total: r.body.hits.total.value, cves: g.cve.value,
      sev: Object.fromEntries(g.sev.buckets.map(b => [b.key, b.doc_count])),
      agents: g.agents.buckets.map(b => ({ name: b.key, n: b.doc_count, hi: b.crit.doc_count })),
      pkgs: g.pkgs.buckets.map(b => ({ name: b.key, n: b.doc_count, max: b.max.value })),
      items: r.body.hits.hits.map(x => x._source) } };
  }

  async function scaAll() {
    const ags = await liveAgents();
    if (!ags) return { status: 503, body: { error: 'Không đọc được Wazuh API' } };
    const rows = await Promise.all(ags.filter(a => a.id !== '000').map(async a => {
      const p = await wzItems(`/sca/${a.id}`).catch(() => null);
      return (p || []).map(x => ({ agent: a.id, name: a.name, status: a.status, policy: x.policy_id, title: x.name, score: x.score, pass: x.pass, fail: x.fail, total: x.total_checks, end: x.end_scan }));
    }));
    return { status: 200, body: { items: rows.flat() } };
  }
  async function scaChecks(q) {
    const id = word(q.get('agent'), 5), pol = word(q.get('policy'), 80);
    if (!AGENT_ID.test(id) || !/^[\w.-]{1,80}$/.test(pol)) return { status: 400, body: { error: 'tham số không hợp lệ' } };
    const res = q.get('result') === 'passed' ? 'passed' : 'failed';
    const items = await wzItems(`/sca/${id}/checks/${encodeURIComponent(pol)}?result=${res}&limit=500&select=id,title,description,rationale,remediation,result`);
    if (!items) return { status: 503, body: { error: 'Không đọc được Wazuh API' } };
    return { status: 200, body: { items } };
  }

  async function fim(s, q) {
    const h = hoursOf(q.get('h'));
    const f = [{ range: { timestamp: { gte: `now-${h}h` } } }, { term: { 'rule.groups': 'syscheck' } }];
    if (q.get('agent')) f.push({ term: { 'agent.name': word(q.get('agent'), 64) } });
    const ev = q.get('event'); if (['added', 'modified', 'deleted'].includes(ev)) f.push({ term: { 'syscheck.event': ev } });
    const body = { size: 100, track_total_hits: true, sort: [{ timestamp: 'desc' }], query: { bool: { filter: f } },
      _source: ['timestamp', 'agent.id', 'agent.name', 'rule.id', 'rule.level', 'rule.description', 'syscheck.path', 'syscheck.event', 'syscheck.uname_after', 'syscheck.size_after', 'syscheck.md5_after', 'syscheck.changed_attributes'],
      aggs: { ev: { terms: { field: 'syscheck.event', size: 5 } }, agents: { terms: { field: 'agent.name', size: 10 } },
        dirs: { terms: { field: 'syscheck.path', size: 10 } }, time: { date_histogram: hist(h), aggs: { ev: { terms: { field: 'syscheck.event', size: 5 } } } } } };
    const r = await idx('POST', `/${ALERTS}/_search`, s.auth, body);
    if (r.status !== 200) return { status: r.status, body: { error: 'indexer ' + r.status } };
    const g = r.body.aggregations;
    return { status: 200, body: { hours: h, total: r.body.hits.total.value, events: terms(g.ev), agents: terms(g.agents), paths: terms(g.dirs), time: g.time ? series(g.time.buckets, 'ev', ['added', 'modified', 'deleted']) : null, items: r.body.hits.hits.map(x => x._source) } };
  }

  async function health(s) {
    const [mgr, info, sum, cl, al, last] = await Promise.all([
      wzItems('/manager/status').catch(() => null),
      wz('GET', '/').catch(() => null),
      wz('GET', '/agents/summary/status').catch(() => null),
      idx('GET', '/_cluster/health', s.auth).catch(() => null),
      idx('GET', '/_cat/allocation?format=json&bytes=b', s.auth).catch(() => null),
      idx('POST', `/${ALERTS}/_search`, s.auth, { size: 0, query: { range: { timestamp: { gte: 'now-1h' } } },
        aggs: { last: { max: { field: 'timestamp' } }, per: { date_histogram: { field: 'timestamp', fixed_interval: '5m', min_doc_count: 0, extended_bounds: { min: 'now-1h', max: 'now' } } } } }).catch(() => null),
    ]);
    const disk = al && al.status === 200 && Array.isArray(al.body) ? al.body.filter(x => x.node && x.node !== 'UNASSIGNED')
      .map(x => ({ node: x.node, used: +x['disk.used'], total: +x['disk.total'], indices: +x['disk.indices'], pct: +x['disk.percent'] })) : null;
    const ok = (r) => r && r.status === 200 && r.body;
    return { status: 200, body: {
      manager: mgr ? mgr[0] : null,
      version: ok(info) ? info.body.data.api_version : null,
      agents: ok(sum) ? sum.body.data.connection : null,
      indexer: ok(cl) ? { status: cl.body.status, nodes: cl.body.number_of_nodes, unassigned: cl.body.unassigned_shards, active: cl.body.active_shards_percent_as_number } : null,
      disk,
      ingest: ok(last) ? { last: last.body.aggregations.last.value, perMin: Math.round(last.body.hits.total.value / 60),
        series: last.body.aggregations.per.buckets.map(b => [b.key, b.doc_count]) } : null,
    } };
  }

  // Thêm máy: lệnh cài agent dựng ở trình duyệt; ở đây trả địa chỉ manager, phiên bản, danh sách nhóm, bộ cài có trên máy chủ (mã kiểm)
  // và mật khẩu đăng ký agent — mật khẩu CHỈ cho quản trị viên (người khác thấy lệnh nhưng không có mật khẩu).
  async function enroll(s, rq) {
    const [groups, info, st] = await Promise.all([wzItems('/groups?limit=100&select=name,count').catch(() => null), wz('GET', '/').catch(() => null), settingsRead(s)]);
    // thứ tự: Cài đặt chung (quản trị viên đặt) → biến MANAGER_PUBLIC_ADDR → tên miền đang truy cập
    const host = (st.values.manager_addr || managerAddr || String(rq.headers['x-forwarded-host'] || rq.headers.host || '').split(':')[0]).replace(/[^\w.-]/g, '');
    return { status: 200, body: { manager: host, from: st.values.manager_addr ? 'cai-dat' : managerAddr ? 'bien-moi-truong' : 'trinh-duyet', version: info && info.status === 200 && info.body ? info.body.data.api_version : null,
      groups: groups ? groups.map(g => ({ name: g.name, count: g.count })) : [{ name: 'default', count: null }],
      pkgs: dl ? dl.info() : { ready: false, files: {}, scripts: {} }, passSet: !!enrollPass, pass: s.admin && enrollPass ? enrollPass : null,
      // gói bảo vệ chạy phần trên máy Linux: chọn ngay lúc cài agent (máy vào nhóm của gói + chạy host-setup.sh)
      // Linux: host-setup.sh; Windows: host-setup-windows.ps1 (tệp .cmd chạy)
      packs: PK.CATALOG.filter(p => p.ready && (p.host === true || p.host === 'windows')).map(p => ({ id: p.id, title: p.title, group: p.group, os: p.os })) } };
  }

  // ---------- Cài đặt chung: quản trị viên đặt, áp cho MỌI người dùng ----------
  // Một tài liệu duy nhất vncybereye-cai-dat/_doc/chung. Đọc: mọi tài khoản (soc_viewer đọc được vncybereye-*). Ghi: CHỈ quản trị viên,
  // khoá lạc quan (if_seq_no) để hai người sửa cùng lúc không đè nhau, lưu bản cũ vào lịch sử TRƯỚC khi ghi.
  const SET = 'vncybereye-cai-dat', SET_ID = 'chung';
  const LOOPBACK = /^(127\.|0\.0\.0\.0$|localhost$|::1?$|0+:)/i;
  const SETTINGS = {
    manager_addr: { def: '', check: (v) => typeof v === 'string' && (v === '' || (/^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$|^[0-9a-fA-F:]{2,39}$/.test(v) && !LOOPBACK.test(v))),
      why: 'Địa chỉ máy chủ chỉ gồm chữ, số, dấu chấm, gạch ngang (tên miền hoặc IP), và không được là địa chỉ của chính máy (127.x, localhost, ::1).' },
    default_hours: { def: 24, check: (v) => Object.prototype.hasOwnProperty.call(RANGES, v), why: 'Khoảng thời gian không hợp lệ.' },
    alert_min: { def: 7, check: (v) => [0, 7, 10, 12, 15].includes(v), why: 'Mức tối thiểu của hàng đợi không hợp lệ.' },
    urgent_min: { def: 10, check: (v) => [7, 10, 12, 15].includes(v), why: 'Ngưỡng "Cần xử lý trước" không hợp lệ.' },
    refresh_sec: { def: 30, check: (v) => [0, 15, 30, 60, 120, 300].includes(v), why: 'Chu kỳ tự làm mới không hợp lệ.' },
    notice: { def: '', check: (v) => typeof v === 'string' && v.length <= 300 && !/[\u0000-\u0008\u000b-\u001f]/.test(v), why: 'Thông báo tối đa 300 ký tự, không chứa ký tự điều khiển.' },
    notice_kind: { def: 'info', check: (v) => ['info', 'warn'].includes(v), why: 'Kiểu thông báo không hợp lệ.' },
  };
  const DEFAULTS = Object.fromEntries(Object.entries(SETTINGS).map(([k, x]) => [k, x.def]));
  async function settingsRead(s) {
    // tìm theo mẫu tên (…*): chưa có index (chưa ai lưu cài đặt) → 200 rỗng, không làm OSD ghi lỗi "no such index" mỗi lần mở trang
    const r = await idx('POST', `/${SET}*/_search`, s && s.auth, { size: 1, seq_no_primary_term: true, query: { ids: { values: [SET_ID] } } });
    const hit = r.status === 200 && r.body && r.body.hits ? r.body.hits.hits.find(x => x._index === SET) : null;
    if (!hit) return { values: Object.assign({}, DEFAULTS), seq: null, ok: r.status === 200, by: null, at: null };
    const src = hit._source || {}, v = Object.assign({}, DEFAULTS);
    for (const k of Object.keys(SETTINGS)) if (src[k] !== undefined && SETTINGS[k].check(src[k])) v[k] = src[k];   // giá trị hỏng trong kho → bỏ, dùng mặc định
    return { values: v, seq: `${hit._seq_no}:${hit._primary_term}`, ok: true, by: src.updated_by || null, at: src.updated_at || null };
  }
  async function settingsGet(s) {
    const st = await settingsRead(s);
    return { status: 200, body: { admin: s.admin, values: st.values, defaults: DEFAULTS, seq: st.seq, by: st.by, at: st.at, env_manager: managerAddr || '', readable: st.ok } };
  }
  async function settingsSave(s, b) {
    if (!s.admin) return { status: 403, body: { error: 'Chỉ quản trị viên được đổi cài đặt chung.' } };
    const next = {};
    for (const [k, x] of Object.entries(SETTINGS)) {
      const v = b.values && b.values[k] !== undefined ? (typeof x.def === 'string' ? String(b.values[k]).trim() : b.values[k]) : undefined;
      if (v === undefined) continue;
      if (!x.check(v)) return { status: 400, body: { error: x.why, field: k } };
      next[k] = v;
    }
    const cur = await settingsRead(s);
    if (!cur.ok) return { status: 502, body: { error: 'Không đọc được cài đặt hiện tại, chưa lưu.' } };
    if ((b.seq || null) !== cur.seq) return { status: 409, body: { error: `Cài đặt vừa được ${cur.by || 'người khác'} thay đổi. Tải lại trang để xem bản mới rồi sửa tiếp.` } };
    const after = Object.assign({}, cur.values, next);
    const changed = Object.keys(SETTINGS).filter(k => after[k] !== cur.values[k]);
    if (!changed.length) return { status: 200, body: { ok: true, changed: [] } };
    if (!(await cfgLog(s, 'settings', SET_ID, JSON.stringify(cur.values, null, 1), JSON.stringify(after, null, 1))))
      return { status: 502, body: { error: 'Chưa lưu được bản sao vào lịch sử nên chưa đổi cài đặt. Thử lại sau ít phút.' } };
    if (!ready.set) { const c = await idx('PUT', `/${SET}`, s.auth, { settings: { number_of_shards: 1, number_of_replicas: 0 }, mappings: { dynamic: false, properties: { updated_at: { type: 'date' }, updated_by: { type: 'keyword' } } } });
      ready.set = c.status === 200 || (c.status === 400 && /already_exists/.test(JSON.stringify(c.body))); }
    const [seq, term] = String(cur.seq || '').split(':');
    const qs = cur.seq ? `if_seq_no=${seq}&if_primary_term=${term}` : 'op_type=create';
    const w = await idx('PUT', `/${SET}/_doc/${SET_ID}?${qs}&refresh=wait_for`, s.auth, Object.assign({}, after, { updated_at: new Date().toISOString(), updated_by: s.user }));
    console.log(new Date().toISOString(), 'VNCyberEye AUDIT', s.user, 'settings', changed.join(','), 'ok=' + (w.status === 200 || w.status === 201));
    if (w.status === 409) return { status: 409, body: { error: 'Cài đặt vừa được người khác thay đổi. Tải lại trang để xem bản mới rồi sửa tiếp.' } };
    if (w.status !== 200 && w.status !== 201) return { status: w.status === 403 ? 403 : 502, body: { error: w.status === 403 ? 'Tài khoản không có quyền ghi cài đặt.' : 'Không lưu được, hãy thử lại.' } };
    return { status: 200, body: { ok: true, changed } };
  }

  // ---------- Quy tắc phát hiện + cấu hình giám sát (Wazuh API, token run_as của chính người dùng) ----------
  // Tệp của VNCyberEye (vncybereye_rules.xml, cybereye_aiguard_rules.xml, vi_overwrite_rules.xml) và agent.conf nhóm default được gắn từ mã nguồn
  // (compose.yml → /wazuh-config-mount): sửa trên giao diện sẽ bị ghi đè khi tạo lại manager → chỉ cho XEM. Sửa được:
  // local_rules.xml (tệp tuỳ chỉnh chuẩn của Wazuh, nằm trong volume) và agent.conf của các nhóm khác default.
  const RULE_EDIT = 'local_rules.xml';
  const RULE_CODE = { 'vncybereye_rules.xml': 'wazuh/vncybereye_rules.xml', 'cybereye_aiguard_rules.xml': 'ai-guard/wazuh/cybereye_aiguard_rules.xml', 'vi_overwrite_rules.xml': 'wazuh/vi_overwrite_rules.xml' };
  const XML_FILE = /^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,80}\.xml$/;
  const GROUP = /^(?!\.{1,2}$)[A-Za-z0-9_.-]{1,64}$/;
  const MAX_XML = 512 * 1024;
  const CFG = 'vncybereye-cau-hinh';
  const wzErr = (r) => { const f = r && r.body && r.body.data && r.body.data.failed_items && r.body.data.failed_items[0];
    return String((f && f.error && (f.error.message || f.error.remediation)) || (r && r.body && (r.body.detail || r.body.title)) || 'không rõ lý do').slice(0, 600); };
  const noApi = { status: 503, body: { error: 'Chưa kết nối được Wazuh API. Thử lại sau ít phút.' } };
  const wzText = (r) => (r && r.status === 200 ? (typeof r.body === 'string' ? r.body : JSON.stringify(r.body)) : null);

  async function rules(s, q) {
    const p = new URLSearchParams({ limit: '50', offset: String(Math.min(10000, Math.max(0, parseInt(q.get('offset'), 10) || 0))), sort: '-level' });
    if (q.get('q')) p.set('search', word(q.get('q'), 80));
    const min = clampLevel(q.get('min'), 0); if (min > 0) p.set('level', `${min}-16`);
    if (q.get('src') === 'rieng') p.set('relative_dirname', 'etc/rules'); else if (q.get('src') === 'goc') p.set('relative_dirname', 'ruleset/rules');
    if (q.get('file') && XML_FILE.test(q.get('file'))) p.set('filename', q.get('file'));
    const [r, f] = await Promise.all([wz('GET', '/rules?' + p), wz('GET', '/rules/files?relative_dirname=etc/rules&limit=100')]);
    if (!r) return noApi;
    if (r.status === 403) return { status: 403, body: { error: 'Tài khoản Wazuh của bạn không có quyền xem quy tắc.' } };
    if (r.status !== 200) return { status: 502, body: { error: 'Wazuh API lỗi: ' + wzErr(r) } };
    const d = r.body.data;
    return { status: 200, body: { admin: s.admin, total: d.total_affected_items, offset: +p.get('offset'),
      items: d.affected_items.map(x => ({ id: x.id, level: x.level, description: x.description, filename: x.filename, dir: x.relative_dirname, status: x.status,
        groups: x.groups || [], mitre: x.mitre || [], details: x.details || {} })),
      files: f && f.status === 200 ? f.body.data.affected_items.map(x => ({ name: x.filename, status: x.status,
        editable: x.filename === RULE_EDIT, code: RULE_CODE[x.filename] || null })) : [] } };
  }
  async function ruleFile(s, q) {
    const name = String(q.get('name') || '');
    if (!XML_FILE.test(name)) return { status: 400, body: { error: 'tên tệp không hợp lệ' } };
    const r = await wz('GET', `/rules/files/${name}?raw=true&relative_dirname=etc/rules`);
    if (!r) return noApi;
    if (r.status !== 200) return { status: r.status === 404 ? 404 : 502, body: { error: 'Không đọc được tệp: ' + wzErr(r) } };
    return { status: 200, body: { name, content: wzText(r), editable: s.admin && name === RULE_EDIT, code: RULE_CODE[name] || null } };
  }
  async function cfgEnsure() {
    if (ready.cfg) return true;
    const r = await idx('PUT', `/${CFG}`, null, { settings: { number_of_shards: 1, number_of_replicas: 0 }, mappings: { dynamic: false, properties: {
      ts: { type: 'date' }, user: { type: 'keyword' }, kind: { type: 'keyword' }, name: { type: 'keyword' }, ok: { type: 'boolean' },
      before: { type: 'text', index: false }, after: { type: 'text', index: false } } } });
    ready.cfg = r.status === 200 || (r.status === 400 && /already_exists/.test(JSON.stringify(r.body)));
    return ready.cfg;
  }
  // lịch sử phiên bản: không làm hỏng việc lưu nếu ghi lịch sử lỗi (nhưng báo lại để người dùng biết)
  async function cfgLog(s, kind, name, before, after, extra) {
    if (!(await cfgEnsure())) return false;
    const r = await idx('POST', `/${CFG}/_doc?refresh=wait_for`, null, Object.assign({ ts: new Date().toISOString(), user: s.user, kind, name, ok: true, before, after }, extra || {}));
    return r.status === 201;
  }
  async function cfgHistory(s, q) {
    const kind = ['group', 'ai-policy', 'settings'].includes(q.get('kind')) ? q.get('kind') : 'rule', name = String(q.get('name') || '');
    if (!(kind === 'rule' ? XML_FILE : GROUP).test(name)) return { status: 400, body: { error: 'tên không hợp lệ' } };
    const r = await idx('POST', `/${CFG}/_search`, null, { size: 20, sort: [{ ts: 'desc' }], query: { bool: { filter: [{ term: { kind } }, { term: { name } }] } } });
    if (r.status === 404) return { status: 200, body: { items: [] } };
    if (r.status !== 200) return { status: 502, body: { error: 'Không đọc được lịch sử' } };
    return { status: 200, body: { items: r.body.hits.hits.map(x => Object.assign({ ts: x._source.ts, user: x._source.user, before: x._source.before, after: x._source.after },
      kind === 'ai-policy' ? { version: x._source.version, sig: x._source.sig_after, b64: x._source.b64_after } : {})) } };
  }
  // Lưu local_rules.xml: Wazuh tự kiểm tra (XML + chạy thử logtest) và tự trả bản cũ nếu lỗi; sau đó nạp lại analysisd (không khởi động lại manager)
  async function ruleSave(s, body) {
    if (!s.admin) return { status: 403, body: { error: 'Chỉ quản trị viên được sửa quy tắc.' } };
    const name = String(body.name || ''), content = String(body.content || '');
    if (name !== RULE_EDIT) return { status: 400, body: { error: RULE_CODE[name] ? `Tệp này quản lý trong mã nguồn VNCyberEye (${RULE_CODE[name]}); sửa ở đó rồi chạy deploy-update.sh.` : 'Chỉ sửa được ' + RULE_EDIT + ' trên giao diện.' } };
    if (!content.trim() || content.length > MAX_XML) return { status: 400, body: { error: 'Nội dung trống hoặc quá lớn (tối đa 512 KB).' } };
    const old = await wz('GET', `/rules/files/${name}?raw=true&relative_dirname=etc/rules`);
    if (!old) return noApi;
    const before = wzText(old) || '';
    if (before === content) return { status: 400, body: { error: 'không có thay đổi nào' } };
    const r = await wz('PUT', `/rules/files/${name}?overwrite=true&relative_dirname=etc/rules`, content, 'application/octet-stream');
    const saved = r && r.status === 200 && r.body.data && r.body.data.total_failed_items === 0;
    console.log(new Date().toISOString(), 'VNCyberEye AUDIT', s.user, 'rule-file', name, `bytes=${content.length}`, 'saved=' + !!saved);
    if (!r) return noApi;
    if (!saved) return { status: 400, body: { error: 'Wazuh không nhận tệp (bản cũ được giữ nguyên): ' + wzErr(r) } };
    const logged = await cfgLog(s, 'rule', name, before, content);
    const rl = await wz('PUT', '/manager/analysisd/reload');
    const reloaded = !!(rl && rl.status === 200 && rl.body.data && rl.body.data.total_failed_items === 0);
    console.log(new Date().toISOString(), 'VNCyberEye AUDIT', s.user, 'analysisd-reload', 'ok=' + reloaded);
    return { status: 200, body: { ok: true, reloaded, logged } };
  }

  async function groups(s) {
    const r = await wz('GET', '/groups?limit=100');
    if (!r) return noApi;
    if (r.status !== 200) return { status: r.status === 403 ? 403 : 502, body: { error: r.status === 403 ? 'Tài khoản Wazuh của bạn không có quyền xem nhóm máy.' : 'Wazuh API lỗi: ' + wzErr(r) } };
    return { status: 200, body: { admin: s.admin, items: r.body.data.affected_items.map(g => ({ name: g.name, count: g.count, code: g.name === 'default' ? 'wazuh/agent.conf' : null })) } };
  }
  async function groupOne(s, q) {
    const g = String(q.get('name') || '');
    if (!GROUP.test(g)) return { status: 400, body: { error: 'tên nhóm không hợp lệ' } };
    const [c, a, all] = await Promise.all([wz('GET', `/groups/${g}/files/agent.conf?raw=true`), wz('GET', `/groups/${g}/agents?limit=500&select=id,name,status`),
      wz('GET', '/agents?limit=500&select=id,name,group&q=id!=000')]);
    if (!c) return noApi;
    if (c.status !== 200) return { status: c.status === 404 ? 404 : 502, body: { error: 'Không đọc được cấu hình nhóm: ' + wzErr(c) } };
    const ag = (x) => ({ id: x.id, name: x.name, status: x.status, groups: x.group || [] });
    return { status: 200, body: { name: g, content: wzText(c), editable: s.admin && g !== 'default', code: g === 'default' ? 'wazuh/agent.conf' : null,
      options: { formats: GF.FORMATS, channels: GF.CHANNELS, freq_h: GF.FREQ_H, max: GF.MAX_ITEMS },
      agents: a && a.status === 200 ? a.body.data.affected_items.map(ag) : [], all: all && all.status === 200 ? all.body.data.affected_items.map(ag) : [] } };
  }
  // body: { name, content? } | { name, form } | { name, create: true } | { name, agent, member: true|false } | { name, agents: [..], member }
  async function groupSave(s, body) {
    if (!s.admin) return { status: 403, body: { error: 'Chỉ quản trị viên được sửa cấu hình giám sát.' } };
    const g = String(body.name || '');
    if (!GROUP.test(g)) return { status: 400, body: { error: 'Tên nhóm chỉ gồm chữ không dấu, số, dấu chấm, gạch ngang, gạch dưới (tối đa 64 ký tự).' } };
    const audit = (what, ok) => console.log(new Date().toISOString(), 'VNCyberEye AUDIT', s.user, 'group', g, what, 'ok=' + ok);
    // "all" là từ khoá của Wazuh API (groups_list=all = MỌI nhóm) → không bao giờ dùng làm tên nhóm
    if (g.toLowerCase() === 'all') return { status: 400, body: { error: 'Tên nhóm "all" là từ khoá dành riêng của Wazuh.' } };
    // Xoá nhóm: máy trong nhóm KHÔNG bị xoá, chỉ thôi nhận cấu hình của nhóm này (vẫn còn nhóm default). Lưu agent.conf vào lịch sử trước khi xoá.
    if (body.remove) {
      if (g === 'default') return { status: 400, body: { error: 'Không xoá được nhóm default (cấu hình chung của mọi máy).' } };
      const old = await wz('GET', `/groups/${g}/files/agent.conf?raw=true`);
      if (!old) return noApi;
      if (old.status === 404) return { status: 404, body: { error: 'Nhóm không còn tồn tại.' } };
      // không lưu được bản sao → KHÔNG xoá (giao diện hứa là tạo lại được)
      if (!(await cfgLog(s, 'group', g, wzText(old) || '', ''))) return { status: 502, body: { error: 'Chưa lưu được bản sao cấu hình nên chưa xoá nhóm. Thử lại sau.' } };
      const r = await wz('DELETE', `/groups?groups_list=${g}`);
      const ok = !!(r && r.status === 200 && r.body.error === 0 && r.body.data && r.body.data.total_affected_items === 1); audit('delete', ok);
      if (!r) return noApi;
      return ok ? { status: 200, body: { ok: true } } : { status: 400, body: { error: 'Wazuh không xoá được nhóm: ' + wzErr(r) } };
    }
    if (body.create) {
      const r = await wz('POST', '/groups', JSON.stringify({ group_id: g }), 'application/json');
      if (!r) return noApi;
      const ok = r.status === 200 && r.body.error === 0; audit('create', ok);
      return ok ? { status: 200, body: { ok: true } } : { status: 400, body: { error: 'Không tạo được nhóm: ' + wzErr(r) } };
    }
    // nhiều máy một lần (trang Máy giám sát: tick chọn → Đưa vào nhóm / Gỡ khỏi nhóm). Wazuh làm từng máy, trả máy nào được / không.
    if (body.agents !== undefined) {
      const ids = Array.isArray(body.agents) ? [...new Set(body.agents.map(String))] : [];
      if (!ids.length || ids.length > 500 || ids.some(id => !AGENT_ID.test(id) || id === '000')) return { status: 400, body: { error: 'Danh sách máy không hợp lệ (1–500 mã máy).' } };
      if (g === 'default' && !body.member) return { status: 400, body: { error: 'Không gỡ máy khỏi nhóm default (mọi máy luôn nhận cấu hình chung).' } };
      // luôn có group_id: DELETE /agents/group KHÔNG có group_id = gỡ máy khỏi MỌI nhóm
      const r = await wz(body.member ? 'PUT' : 'DELETE', `/agents/group?group_id=${encodeURIComponent(g)}&agents_list=${ids.join(',')}`);
      if (!r) return noApi;
      if (r.status !== 200 || !r.body || !r.body.data) { audit(`${body.member ? 'add' : 'remove'} ${ids.join(',')}`, false); return { status: r.status === 403 ? 403 : 400, body: { error: 'Wazuh không thực hiện được: ' + wzErr(r) } }; }
      const done = (r.body.data.affected_items || []).map(String), already = [], failed = [];
      for (const f of r.body.data.failed_items || []) for (const id of [].concat(f.id || []))
        (f.error && f.error.code === 1751 ? already : failed).push({ id: String(id), why: f.error ? f.error.message : 'lỗi' });
      audit(`${body.member ? 'add' : 'remove'} ok=${done.join(',') || '-'} fail=${failed.map(x => x.id).join(',') || '-'}`, !failed.length);
      return { status: 200, body: { ok: !failed.length, done, already: already.map(x => x.id), failed } };
    }
    if (body.agent !== undefined) {
      const id = String(body.agent);
      if (!AGENT_ID.test(id) || id === '000') return { status: 400, body: { error: 'mã máy không hợp lệ' } };
      if (g === 'default' && !body.member) return { status: 400, body: { error: 'Không gỡ máy khỏi nhóm default (mọi máy luôn nhận cấu hình chung).' } };
      const r = await wz(body.member ? 'PUT' : 'DELETE', `/agents/${id}/group/${g}`);
      if (!r) return noApi;
      const ok = r.status === 200 && r.body.error === 0; audit((body.member ? 'add ' : 'remove ') + id, ok);
      return ok ? { status: 200, body: { ok: true } } : { status: 400, body: { error: 'Wazuh không thực hiện được: ' + wzErr(r) } };
    }
    if (g === 'default') return { status: 400, body: { error: 'Cấu hình nhóm default quản lý trong mã nguồn VNCyberEye (wazuh/agent.conf); sửa ở đó rồi chạy deploy-update.sh. Muốn thêm cấu hình cho một số máy: tạo nhóm mới.' } };
    // biểu mẫu: máy chủ tự sinh XML từ giá trị đã kiểm (không nhận XML ở đường này)
    if (body.form !== undefined) { const c = GF.check(body.form); if (!c.ok) return { status: 400, body: { error: c.why } }; body = Object.assign({}, body, { content: GF.toXml(c.form) }); }
    const content = String(body.content || '');
    if (!content.trim() || content.length > MAX_XML) return { status: 400, body: { error: 'Nội dung trống hoặc quá lớn (tối đa 512 KB).' } };
    const old = await wz('GET', `/groups/${g}/files/agent.conf?raw=true`);
    if (!old) return noApi;
    const before = wzText(old) || '';
    if (before === content) return { status: 400, body: { error: 'không có thay đổi nào' } };
    // PUT /groups/{g}/configuration (Wazuh 4.x; /groups/{g}/files/agent.conf chỉ ĐỌC, ghi vào đó bị 405). Wazuh kiểm XML trước khi nhận;
    // máy trong nhóm tự nhận cấu hình mới trong vài phút
    const r = await wz('PUT', `/groups/${g}/configuration`, content, 'application/xml');
    const ok = !!(r && r.status === 200 && r.body.error === 0); audit(`agent.conf bytes=${content.length}`, ok);
    if (!r) return noApi;
    if (!ok) return { status: 400, body: { error: 'Wazuh không nhận cấu hình (bản cũ được giữ nguyên): ' + wzErr(r) } };
    const logged = await cfgLog(s, 'group', g, before, content);
    return { status: 200, body: { ok: true, logged } };
  }

  // ---------- Nhật ký hoạt động người dùng: CHỈ quản trị viên ----------
  // Nguồn: cảnh báo nhóm vncybereye_audit (plugin ghi tệp → manager → quy tắc 1006xx → wazuh-alerts). Chỉ đọc; không ai sửa/xoá được từ đây.
  const AU_KIND = ['xem', 'thay_doi', 'bao_mat', 'dang_nhap'], AU_RES = ['thanh_cong', 'bi_tu_choi', 'chua_dang_nhap', 'loi'];
  const A = (k) => 'data.vce_audit.' + k;
  async function audit(s, q) {
    if (!s.admin) return { status: 403, body: { error: 'Chỉ quản trị viên được xem nhật ký hoạt động.' } };
    const h = hoursOf(q.get('h'));
    const f = [{ range: { timestamp: { gte: `now-${h}h` } } }, { term: { 'rule.groups': AUDIT_GROUP } }];
    if (q.get('user')) f.push({ term: { [A('user')]: word(q.get('user'), 64) } });
    if (q.get('ip')) f.push({ term: { [A('ip')]: word(q.get('ip'), 45) } });
    if (AU_KIND.includes(q.get('kind'))) f.push({ term: { [A('kind')]: q.get('kind') } });
    if (AU_RES.includes(q.get('result'))) f.push({ term: { [A('result')]: q.get('result') } });
    if (q.get('only') === 'canh-bao') f.push({ range: { 'rule.level': { gte: 5 } } });
    const must = q.get('q') ? [{ simple_query_string: { query: word(q.get('q'), 200), default_operator: 'and', lenient: true,
      fields: [A('action'), A('target'), A('detail'), A('path'), A('user'), A('ip'), 'rule.description'] } }] : [];
    const body = { size: 100, track_total_hits: true, query: { bool: { filter: f, must } }, sort: [{ timestamp: 'desc' }, { _id: 'desc' }],
      _source: ['timestamp', 'rule.id', 'rule.level', 'rule.description', 'data.vce_audit'] };
    const after = q.get('after');
    if (after && /^\d{10,16}\|[\w.:-]{1,80}$/.test(after)) body.search_after = [+after.split('|')[0], after.split('|')[1]];
    else body.aggs = {
      time: { date_histogram: hist(h), aggs: { k: { terms: { field: A('kind'), size: 4 } } } },
      users: { terms: { field: A('user'), size: 10 }, aggs: { bad: { filter: { terms: { [A('result')]: ['bi_tu_choi', 'chua_dang_nhap', 'loi'] } } } } },
      ips: { terms: { field: A('ip'), size: 8 } },
      actions: { terms: { field: A('action'), size: 10 } },
      res: { terms: { field: A('result'), size: 4 } },
      kind: { terms: { field: A('kind'), size: 4 } },
      loginFail: { filter: { bool: { filter: [{ term: { [A('kind')]: 'dang_nhap' } }, { terms: { [A('result')]: ['chua_dang_nhap', 'loi', 'bi_tu_choi'] } }] } } },
    };
    const r = await idx('POST', `/${ALERTS}/_search`, s.auth, body);
    if (r.status !== 200) return { status: r.status, body: { error: 'indexer ' + r.status } };
    const hits = r.body.hits.hits, last = hits[hits.length - 1], ag = r.body.aggregations;
    const kv = (a) => a.buckets.map(b => [b.key, b.doc_count]);
    return { status: 200, body: { total: r.body.hits.total.value,
      items: hits.map(x => Object.assign({ _id: x._id, timestamp: x._source.timestamp, level: x._source.rule.level, rule: x._source.rule.id },
        (x._source.data || {}).vce_audit || {})),
      next: hits.length === 100 && last ? `${last.sort[0]}|${last.sort[1]}` : null,
      stats: ag ? { time: ag.time.buckets.map(b => [b.key, AU_KIND.map(k => ((b.k.buckets.find(x => x.key === k)) || { doc_count: 0 }).doc_count)]),
        users: ag.users.buckets.map(b => [b.key, b.doc_count, b.bad.doc_count]), ips: kv(ag.ips), actions: kv(ag.actions),
        res: Object.fromEntries(kv(ag.res)), kind: Object.fromEntries(kv(ag.kind)), loginFail: ag.loginFail.doc_count } : null } };
  }

  // ---------- Chính sách AI (nhóm máy ai-guard) ----------
  // Xem: mọi tài khoản. Áp dụng: CHỈ quản trị viên, CHỈ chính sách có chữ ký Ed25519 hợp lệ của đơn vị (aipolicy.js), lưu lịch sử TRƯỚC khi ghi.
  const AI_GROUP = 'ai-guard';
  async function aiPolicy(s) {
    if (!aip) return { status: 503, body: { error: 'Máy chủ chưa gắn thư mục chính sách AI.' } };
    const cur = aip.read();
    const [ag, st] = await Promise.all([
      wz('GET', `/groups/${AI_GROUP}/agents?select=id,name,status,lastKeepAlive,os.name&limit=500`),
      // trạng thái từng máy theo sự kiện sức khoẻ / nạp chính sách MỚI NHẤT của CyberEye-aiguard trên máy đó (7 ngày)
      idx('POST', `/${ALERTS}/_search`, s.auth, { size: 0, query: { bool: { filter: [{ range: { timestamp: { gte: 'now-7d' } } },
        { terms: { 'data.aiguard.event_type': ['agent_health', 'policy'] } }] } },
        aggs: { a: { terms: { field: 'agent.name', size: 500 }, aggs: { last: { top_hits: { size: 1, sort: [{ timestamp: 'desc' }],
          _source: ['timestamp', 'data.aiguard.event_type', 'data.aiguard.policy_version', 'data.aiguard.mode', 'data.aiguard.profile', 'data.aiguard.health.policy_hash',
            'data.aiguard.health.policy_verified', 'data.aiguard.policy.status', 'data.aiguard.policy.hash', 'data.aiguard.version'] } } } } } })]);
    const seen = {};
    if (st.status === 200) for (const b of st.body.aggregations.a.buckets) {
      const x = ((b.last.hits.hits[0] || {})._source) || {}, a = (x.data || {}).aiguard || {};
      seen[b.key] = { ts: x.timestamp, version: a.policy_version || '', mode: a.mode || '', profile: a.profile || '', agent: a.version || '',
        hash: (a.health && a.health.policy_hash) || (a.policy && a.policy.hash) || '', verified: a.health ? !!a.health.policy_verified : (a.policy ? a.policy.status === 'loaded' : null),
        status: a.policy ? a.policy.status : '' };
    }
    const agents = ag && ag.status === 200 ? ag.body.data.affected_items.map(x => ({ id: x.id, name: x.name, status: x.status, os: x.os && x.os.name, last: x.lastKeepAlive, guard: seen[x.name] || null })) : null;
    const c = Object.assign({}, cur); delete c.raw;
    return { status: 200, body: Object.assign(c, { admin: s.admin, group: AI_GROUP, groupExists: !!(ag && ag.status === 200), agents,
      text: cur.exists ? cur.raw.toString('utf8') : '', editor: aip.editor(), pub: aip.pub }) };
  }
  async function aiPolicyDraft(s, b) {
    if (!s.admin) return { status: 403, body: { error: 'Chỉ quản trị viên được sửa chính sách AI.' } };
    if (!aip) return { status: 503, body: { error: 'Máy chủ chưa gắn thư mục chính sách AI.' } };
    const bs = aip.base();
    if (!bs.raw) return { status: 409, body: { error: 'Chưa có chính sách gốc để sửa (nhóm chưa có chính sách và máy chủ không thấy bản mẫu).' } };
    const r = AIP.applyForm(bs.raw, b.form, AIP_YAML, { user: s.user });
    if (!r.ok) return { status: r.status || 400, body: { error: r.why } };
    if (!r.changes.length) return { status: 400, body: { error: 'Chưa thay đổi gì so với chính sách đang áp dụng.' } };
    return { status: 200, body: { policy: r.raw.toString('base64'), version: r.version, changes: r.changes, warnings: r.warnings, base: bs.cur.exists ? bs.cur.sha256 : null,
      sha256: require('crypto').createHash('sha256').update(r.raw).digest('hex') } };
  }
  async function aiPolicySave(s, b) {
    if (!s.admin) return { status: 403, body: { error: 'Chỉ quản trị viên được áp dụng chính sách AI.' } };
    if (!aip) return { status: 503, body: { error: 'Máy chủ chưa gắn thư mục chính sách AI.' } };
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b.policy || '')) return { status: 400, body: { error: 'Tệp chính sách không đọc được.' } };
    const raw = Buffer.from(b.policy, 'base64'), cur = aip.read();
    if (!cur.dirOk) return { status: 503, body: { error: 'Chưa có thư mục nhóm ai-guard trên máy chủ (data/ai-guard-group). Chạy lại setup.sh hoặc deploy-update.sh.' } };
    // soạn từ biểu mẫu trên bản X nhưng người khác vừa áp dụng bản Y → không đè
    if (b.base !== undefined && (cur.exists ? cur.sha256 : null) !== b.base) return { status: 409, body: { error: 'Chính sách vừa được người khác thay đổi. Tải lại trang để sửa trên bản mới nhất.' } };
    const c = aip.check(raw, b.sig, cur, !!b.force);
    console.log(new Date().toISOString(), 'VNCyberEye AUDIT', s.user, 'ai-policy', AI_GROUP, 'bytes=' + raw.length, 'ok=' + c.ok, c.ok ? 'sha256=' + c.sha256 : 'lỗi=' + c.error);
    if (!c.ok) return { status: c.status, body: { error: c.error, older: !!c.older } };
    // lịch sử phải ghi được TRƯỚC (kèm chữ ký) — để còn quay lại đúng bản cũ đã ký
    const logged = await cfgLog(s, 'ai-policy', AI_GROUP, cur.exists ? cur.raw.toString('utf8') : '', raw.toString('utf8'),
      { version: c.summary.version, sig_after: String(b.sig).trim(), b64_after: b.policy });
    if (!logged) return { status: 502, body: { error: 'Chưa lưu được bản sao vào lịch sử nên chưa áp dụng. Thử lại sau ít phút.' } };
    aip.write(raw, b.sig);
    return { status: 200, body: { ok: true, version: c.summary.version, sha256: c.sha256 } };
  }

  // Khởi động lại agent: CHỈ quản trị viên (vai trò all_access/admin trong indexer); có ghi nhật ký.
  async function restartAgent(s, body) {
    if (!s.admin) return { status: 403, body: { error: 'Chỉ quản trị viên được khởi động lại agent.' } };
    const id = String(body.id || '');
    if (!AGENT_ID.test(id) || id === '000') return { status: 400, body: { error: 'mã máy không hợp lệ' } };
    const r = await wz('PUT', `/agents/restart?agents_list=${id}`);
    console.log(new Date().toISOString(), 'VNCyberEye AUDIT', s.user, 'restart agent', id, r ? r.status : 'api-unavailable');
    if (!r || r.status !== 200 || !r.body || r.body.data.total_affected_items !== 1)
      return { status: 502, body: { error: 'Wazuh không thực hiện được lệnh (máy có thể đang mất kết nối).' } };
    return { status: 200, body: { ok: true } };
  }


  // ---------- Gói bảo vệ (trang "Bảo vệ hệ thống") ----------
  // Đọc: danh mục + máy nào thuộc gói + máy nào ĐÃ chạy phần trên máy (luật xác nhận 10079x / nhịp CyberEye-aiguard) — bằng quyền của chính người xem.
  async function packs(s) {
    const [ag, gr] = await Promise.all([liveAgents().catch(() => null), wz('GET', '/groups?limit=500')]);
    if (!ag || !gr) return noApi;
    if (gr.status !== 200) return { status: gr.status === 403 ? 403 : 502, body: { error: gr.status === 403 ? 'Tài khoản Wazuh của bạn không có quyền xem nhóm máy.' : 'Wazuh API lỗi: ' + wzErr(gr) } };
    const groups = new Set(gr.body.data.affected_items.map(g => g.name));
    const cfg = {};
    await Promise.all(PK.CATALOG.filter(p => p.ready && p.conf && groups.has(p.group)).map(async p => {
      cfg[p.group] = wzText(await wz('GET', `/groups/${p.group}/files/agent.conf?raw=true`));
    }));
    // thiết bị mạng: nguồn syslog có cảnh báo 30 ngày + bộ nhận syslog có bật không (null = không đọc được, vd. tài khoản không có quyền xem cấu hình)
    const [r, dv, rc] = await Promise.all([idx('POST', `/${ALERTS}/_search`, s.auth, PK.signalQuery(30)), idx('POST', `/${ALERTS}/_search`, s.auth, PK.deviceQuery(30)),
      wz('GET', '/manager/configuration?section=remote').catch(() => null)]);
    const rcItem = rc && rc.status === 200 && rc.body && rc.body.data && rc.body.data.affected_items && rc.body.data.affected_items[0];
    const cov = PK.coverage({ agents: ag.filter(x => x.id !== '000'), groups, cfg, seen: r.status === 200 ? PK.parseSignals(r.body) : {} });
    return { status: 200, body: Object.assign(cov, { admin: s.admin, signals: r.status === 200, script: PK.script(), at: Date.now(),
      devices: dv.status === 200 ? PK.parseDevices(dv.body) : null, syslog: rcItem ? PK.syslogReceiver(rcItem.remote) : null, manager: managerAddr || null }) };
  }
  // Ghi (quản trị viên): bật gói = tạo nhóm + đặt agent.conf ĐÚNG bản của gói; thêm / gỡ máy. Mọi bước qua groupSave (kiểm quyền, nhật ký, lịch sử cấu hình).
  // Nhóm đã có cấu hình KHÁC bản của gói (ai đó sửa tay) → không ghi đè nếu chưa được xác nhận (overwrite).
  async function packApply(s, b) {
    if (!s.admin) return { status: 403, body: { error: 'Chỉ quản trị viên được bật gói bảo vệ.' } };
    const p = PK.get(String(b.id || ''));
    if (!p || !p.ready) return { status: 400, body: { error: 'Gói không có hoặc chưa sẵn sàng.' } };
    if (!p.group) return { status: 400, body: { error: 'Gói này không dùng nhóm máy: thiết bị gửi nhật ký thẳng về máy chủ (xem Cách bật).' } };
    const g = p.group;
    if (p.conf) {
      const cur = await wz('GET', `/groups/${g}/files/agent.conf?raw=true`);
      if (!cur) return noApi;
      if (cur.status !== 200) { const c = await groupSave(s, { name: g, create: true }); if (c.status !== 200) return c; }
      const text = cur.status === 200 ? wzText(cur) : '';
      if (!PK.same(text, PK.conf(p.id))) {
        if (!PK.empty(text) && !b.overwrite) return { status: 409, body: { error: `Nhóm ${g} đang có cấu hình khác bản của gói (có thể đã sửa tay ở Cấu hình giám sát). Xác nhận để thay bằng bản của gói; bản cũ được lưu trong lịch sử cấu hình.`, code: 'khac' } };
        const w = await groupSave(s, { name: g, content: PK.conf(p.id) });
        if (w.status !== 200) return w;
      }
    } else if (b.agents === undefined) return { status: 400, body: { error: 'Gói này cấu hình ở trang riêng; ở đây chỉ thêm / gỡ máy.' } };
    if (b.agents === undefined) return { status: 200, body: { ok: true, done: [], already: [], failed: [] } };
    return groupSave(s, { name: g, agents: b.agents, member: b.member !== false });
  }

  return { overview, alerts, alertOne, agents, ai, agentOne, vulns, scaAll, scaChecks, fim, health, enroll, restartAgent, triageGet, triageSet, rules, ruleFile, ruleSave, groups, groupOne, groupSave, cfgHistory, audit, aiPolicy, aiPolicyDraft, aiPolicySave, settingsGet, settingsSave, settingsRead, packs, packApply };
}
module.exports = { makeApi, RANGES };
