// VNCyberEye — Chính sách AI (CyberEye-aiguard) của nhóm máy ai-guard.
// Chính sách được KÝ Ed25519 trên máy quản trị (cybereye-aiguard sign aiguard-policy.key aiguard-policy.yml). Khoá bí mật KHÔNG BAO GIỜ lên máy chủ:
// máy chủ chỉ giữ khoá công khai (AIGUARD_PUBKEY) để kiểm chữ ký TRƯỚC khi ghi; agent kiểm lại lần nữa bằng khoá nhúng lúc build.
// Wazuh API chỉ cho ghi agent.conf, nên thư mục nhóm ai-guard của manager được gắn chung với dashboard (compose.yml):
// dashboard chỉ ghi được ĐÚNG hai tệp aiguard-policy.yml + .sig trong thư mục đó, Wazuh tự đồng bộ xuống máy trạm.
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const POLICY = 'aiguard-policy.yml', SIG = POLICY + '.sig';
const MODES = ['audit', 'restricted', 'strict'];
const MAX_POLICY = 256 * 1024;
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');   // tiền tố DER của khoá công khai Ed25519 32 byte

function loadYaml() {
  try { return require('js-yaml'); } catch (e) { return null; }   // OSD có sẵn js-yaml; thiếu thì chỉ không tóm tắt được nội dung
}

function pubKeyOf(b64) {
  const s = String(b64 || '').trim();
  if (!s) return { key: null, error: 'chua_co_khoa' };
  const raw = Buffer.from(s, 'base64');
  if (raw.length !== 32 || raw.toString('base64') !== s.replace(/\s+/g, '')) return { key: null, error: 'khoa_sai' };
  try { return { key: crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw]), format: 'der', type: 'spki' }), fp: crypto.createHash('sha256').update(raw).digest('hex').slice(0, 16) }; }
  catch (e) { return { key: null, error: 'khoa_sai' }; }
}

// so phiên bản kiểu "2026.12.06-1": từng đoạn số so theo số, đoạn chữ so theo chữ
function cmpVersion(a, b) {
  const pa = String(a || '').match(/\d+|\D+/g) || [], pb = String(b || '').match(/\d+|\D+/g) || [];
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i], y = pb[i];
    if (x === undefined) return -1; if (y === undefined) return 1;
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    const c = nx && ny ? Math.sign(+x - +y) : x < y ? -1 : x > y ? 1 : 0;
    if (c) return c;
  }
  return 0;
}

const list = (v, n = 200) => (Array.isArray(v) ? v.slice(0, n).map(x => String(x).slice(0, 200)) : []);
// Tóm tắt nội dung để hiển thị (chỉ đọc; thứ agent thực sự dùng vẫn là đúng các byte đã ký)
function summarize(raw, yaml) {
  if (!yaml) return { summary: null, error: null };
  let d;
  try { d = yaml.load(raw.toString('utf8'), { schema: yaml.CORE_SCHEMA, json: true }); }
  catch (e) { return { summary: null, error: 'YAML lỗi: ' + String(e.reason || e.message).slice(0, 200) }; }
  if (!d || typeof d !== 'object' || Array.isArray(d)) return { summary: null, error: 'Chính sách phải là một bảng khoá: giá trị (YAML)' };
  const o = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
  const errs = [];
  if (typeof d.version !== 'string' || !d.version.trim() || d.version.length > 64) errs.push('thiếu "version" (chuỗi, tối đa 64 ký tự)');
  if (!MODES.includes(d.mode)) errs.push('"mode" phải là audit, restricted hoặc strict');
  const profiles = (Array.isArray(d.profiles) ? d.profiles : []).slice(0, 100).map(p => ({ name: String(o(p).name || '').slice(0, 80), hosts: list(o(p).hosts, 20),
    mode: o(p).mode ? String(o(p).mode) : '', allow: list(o(p).allow, 50), deny: list(o(p).deny, 50) }));
  for (const p of profiles) if (p.mode && !MODES.includes(p.mode)) errs.push(`hồ sơ "${p.name}": chế độ "${p.mode}" không hợp lệ`);
  const net = o(d.network), dp = o(d.data_protection), pv = o(d.privacy), rs = o(d.response), iv = o(d.interval);
  return { error: errs.length ? errs.join('; ') : null, summary: {
    version: String(d.version || '').slice(0, 64), mode: String(d.mode || ''), allowed: list(d.allowed), denied: list(d.denied), profiles,
    interval: { scan: +iv.scan_seconds || 3, network: +iv.network_seconds || 15, inventory: +iv.inventory_minutes || 360, heartbeat: +iv.heartbeat_seconds || 300 },
    network: { enabled: net.enabled !== false, web_ai: String(net.web_ai || 'log'), unknown_client: String(net.unknown_client || 'alert') },
    privacy: { tool: String(pv.tool_cmdline || 'minimal'), child: String(pv.child_cmdline || 'masked') },
    notify: rs.notify_user !== false,
    data: { enabled: !!dp.enabled, on_access: String(dp.on_access || 'alert'), paths: list(dp.protected_paths, 100), scan: !!o(dp.scan).enabled, markers: Array.isArray(dp.markers) ? dp.markers.length : 0 },
    domains: Array.isArray(d.ai_domains) ? d.ai_domains.length : 0, signatures: Array.isArray(d.signatures) ? d.signatures.length : 0 } };
}

// ---------- Biểu mẫu chính sách (trang Chính sách AI › Sửa chính sách) ----------
// Quản trị viên chỉ chỉnh phần nghiệp vụ; phần kỹ thuật (danh mục nhận diện công cụ, tên miền AI, chu kỳ quét, quyền riêng tư…) giữ nguyên
// từ bản đang áp dụng. Máy chủ dựng ra ĐÚNG các byte sẽ ký; trình duyệt ký bằng khoá của đơn vị (khoá không lên máy chủ), rồi gửi lại
// qua đường áp dụng cũ (kiểm chữ ký → lịch sử → ghi). Giá trị lạ bị chặn ở đây, không phụ thuộc vào trình duyệt.
const ACTIONS = ['log', 'alert'], ON_ACCESS = ['alert', 'kill_process', 'kill_agent'];
const HOST = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}\*?$/;               // "KT-PC07" = đúng tên máy, "KT-*" = tên bắt đầu bằng KT-
const PROFILE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const PATH_OK = (p) => typeof p === 'string' && p.trim().length > 0 && p.length <= 260 && !/[\u0000-\u001f]/.test(p);
const reEsc = (x) => x.replace(/[.]/g, '\\.');
// mẫu tên máy (regex agent dùng) ⇄ cách viết trong biểu mẫu; mẫu phức tạp hơn thì giữ nguyên dạng "re:" (chỉ được giữ lại, không thêm mới)
function hostToForm(re) {
  const m = /^\^((?:[A-Za-z0-9_-]|\\\.)+)(\$?)$/.exec(String(re));
  return m ? m[1].replace(/\\\./g, '.') + (m[2] ? '' : '*') : 're:' + re;
}
function hostFromForm(x) { return x.endsWith('*') ? '^' + reEsc(x.slice(0, -1)) : '^' + reEsc(x) + '$'; }
const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});

function catalog(d) {
  return (Array.isArray(d.signatures) ? d.signatures : []).filter(x => x && x.id).map(x => ({ id: String(x.id), name: String(x.name || x.id), vendor: String(x.vendor || ''), category: String(x.category || '') }));
}
function formOf(d) {
  const dp = obj(d.data_protection), net = obj(d.network);
  const ids = new Set(catalog(d).map(x => x.id)), tools = {}, extra = { allow: [], deny: [] };
  // công cụ ngoài danh mục nhận diện (vd. AI nội bộ của đơn vị): giữ nguyên, chỉ hiện để xem
  for (const id of Array.isArray(d.allowed) ? d.allowed.map(String) : []) if (ids.has(id)) tools[id] = 'allow'; else extra.allow.push(id);
  for (const id of Array.isArray(d.denied) ? d.denied.map(String) : []) if (ids.has(id)) tools[id] = 'deny'; else extra.deny.push(id);
  return { mode: d.mode, tools, extra,
    profiles: (Array.isArray(d.profiles) ? d.profiles : []).map(p => ({ name: String(obj(p).name || ''), hosts: (obj(p).hosts || []).map(hostToForm), mode: obj(p).mode || '',
      allow: (obj(p).allow || []).map(String), deny: (obj(p).deny || []).map(String) })),
    notify: obj(d.response).notify_user !== false,
    network: { enabled: net.enabled !== false, web_ai: net.web_ai || 'log', unknown_client: net.unknown_client || 'alert' },
    data: { enabled: !!dp.enabled, on_access: dp.on_access || 'alert', paths: (dp.protected_paths || []).map(String), scan: !!obj(dp.scan).enabled } };
}
// phiên bản kế tiếp theo ngày: 2026.12.13-1, -2…; luôn lớn hơn bản hiện tại
function nextVersion(cur, now = new Date()) {
  const p = (n) => String(n).padStart(2, '0');
  const day = `${now.getFullYear()}.${p(now.getMonth() + 1)}.${p(now.getDate())}`;
  const v = `${day}-1`;
  if (!cur || cmpVersion(v, cur) > 0) return v;
  // bản hiện tại cùng ngày hoặc ghi ngày tương lai (đồng hồ lệch / đặt tay): tăng số thứ tự của chính bản đó
  const m = /^(.*-)(\d+)$/.exec(String(cur));
  return m ? m[1] + (+m[2] + 1) : String(cur) + '-1';
}
// áp biểu mẫu lên chính sách gốc → { ok, raw, version, changes } | { ok:false, why }
function applyForm(baseRaw, f, yaml, { user = '', now = new Date() } = {}) {
  if (!yaml) return { ok: false, status: 503, why: 'Máy chủ thiếu thư viện đọc YAML.' };
  let d;
  try { d = yaml.load(baseRaw.toString('utf8'), { schema: yaml.CORE_SCHEMA, json: true }); } catch (e) { return { ok: false, status: 409, why: 'Chính sách gốc bị lỗi YAML, sửa bằng tệp (Nâng cao).' }; }
  if (!d || typeof d !== 'object') return { ok: false, status: 409, why: 'Chính sách gốc không hợp lệ.' };
  f = obj(f);
  const ids = new Set(catalog(d).map(x => x.id)), old = formOf(d);
  const bad = (why) => ({ ok: false, status: 400, why });
  if (!MODES.includes(f.mode)) return bad('Chế độ không hợp lệ.');
  const tools = obj(f.tools);
  for (const [id, v] of Object.entries(tools)) if (!ids.has(id) || !['allow', 'deny', 'none'].includes(v)) return bad(`Công cụ "${String(id).slice(0, 60)}" hoặc lựa chọn của nó không hợp lệ.`);
  // công cụ không có trong danh mục (vd. AI nội bộ) giữ nguyên chỗ cũ
  const keepA = (d.allowed || []).filter(x => !ids.has(x)), keepD = (d.denied || []).filter(x => !ids.has(x));
  const allowed = keepA.concat([...ids].filter(id => (tools[id] || old.tools[id]) === 'allow'));
  const denied = keepD.concat([...ids].filter(id => (tools[id] || old.tools[id]) === 'deny'));
  const oldRe = new Set((d.profiles || []).flatMap(p => obj(p).hosts || []).map(String));
  const profiles = [];
  const ps = Array.isArray(f.profiles) ? f.profiles : [];
  if (ps.length > 50) return bad('Tối đa 50 hồ sơ.');
  const names = new Set();
  for (const p0 of ps) {
    const p = obj(p0), name = String(p.name || '');
    if (!PROFILE.test(name)) return bad(`Tên hồ sơ "${name.slice(0, 40)}" chỉ gồm chữ thường không dấu, số, gạch ngang.`);
    if (names.has(name)) return bad(`Trùng tên hồ sơ "${name}".`); names.add(name);
    const hosts = [];
    for (const x of Array.isArray(p.hosts) ? p.hosts.slice(0, 50) : []) {
      const v = String(x).trim();
      if (v.startsWith('re:') && oldRe.has(v.slice(3))) hosts.push(v.slice(3));
      else if (HOST.test(v)) hosts.push(hostFromForm(v));
      else return bad(`Hồ sơ "${name}": "${v.slice(0, 60)}" không phải tên máy hợp lệ (ví dụ KT-PC07, hoặc KT-* cho mọi máy tên bắt đầu bằng KT-).`);
    }
    if (!hosts.length) return bad(`Hồ sơ "${name}" chưa chọn máy nào.`);
    if (p.mode && !MODES.includes(p.mode)) return bad(`Hồ sơ "${name}": chế độ không hợp lệ.`);
    const al = (Array.isArray(p.allow) ? p.allow : []).map(String), de = (Array.isArray(p.deny) ? p.deny : []).map(String);
    if (al.concat(de).some(id => !ids.has(id))) return bad(`Hồ sơ "${name}": công cụ không có trong danh mục.`);
    const o = { name, hosts };
    if (p.mode) o.mode = p.mode;
    if (al.length) o.allow = al;
    if (de.length) o.deny = de;
    profiles.push(o);
  }
  const net = obj(f.network), dp = obj(f.data);
  if (!ACTIONS.includes(net.web_ai) || !ACTIONS.includes(net.unknown_client)) return bad('Cách xử lý truy cập mạng không hợp lệ.');
  if (!ON_ACCESS.includes(dp.on_access)) return bad('Cách xử lý khi AI đọc tài liệu mật không hợp lệ.');
  const paths = Array.isArray(dp.paths) ? dp.paths.map(x => String(x).trim()).filter(Boolean) : [];
  if (paths.length > 100 || !paths.every(PATH_OK)) return bad('Thư mục mật: tối đa 100 dòng, mỗi dòng tối đa 260 ký tự, không chứa ký tự điều khiển.');
  const version = nextVersion(d.version, now);
  d.version = version; d.mode = f.mode; d.allowed = allowed; d.denied = denied; d.profiles = profiles;
  d.response = Object.assign(obj(d.response), { notify_user: f.notify !== false });
  d.network = Object.assign(obj(d.network), { enabled: net.enabled !== false, web_ai: net.web_ai, unknown_client: net.unknown_client });
  d.data_protection = Object.assign(obj(d.data_protection), { enabled: !!dp.enabled, on_access: dp.on_access, protected_paths: [...new Set(paths)] });
  d.data_protection.scan = Object.assign(obj(d.data_protection.scan), { enabled: !!dp.scan });
  const head = `# Chính sách AI (CyberEye-aiguard) phiên bản ${version}\n# Tạo bởi VNCyberEye › Chính sách AI${user ? ' (' + String(user).replace(/[^\w.@-]/g, '').slice(0, 60) + ')' : ''}; ký bằng khoá của đơn vị trước khi áp dụng.\n`;
  const raw = Buffer.from(head + yaml.dump(d, { lineWidth: 160, noRefs: true, sortKeys: false }), 'utf8');
  if (raw.length > MAX_POLICY) return bad('Chính sách quá lớn.');
  const sm = summarize(raw, yaml);
  if (sm.error) return bad('Nội dung sau khi sửa không hợp lệ: ' + sm.error);
  return { ok: true, raw, version, changes: diff(old, formOf(d), new Map(catalog(d).map(x => [x.id, x.name]))), warnings: shadowed(formOf(d).profiles) };
}
// agent dùng hồ sơ ĐẦU TIÊN khớp tên máy (không phân biệt hoa thường) → máy đã khớp hồ sơ phía trên thì hồ sơ phía dưới không có tác dụng
function shadowed(profiles) {
  const out = [], up = (x) => x.toUpperCase();
  const covers = (q, x) => (q.endsWith('*') ? up(x.replace(/\*$/, '')).startsWith(up(q.slice(0, -1))) : !x.endsWith('*') && up(q) === up(x));
  profiles.forEach((p, i) => { for (const x of p.hosts) { if (x.startsWith('re:')) continue;
    const by = profiles.slice(0, i).find(o => o.hosts.some(q => !q.startsWith('re:') && covers(q, x)));
    if (by) out.push(`Hồ sơ ${p.name}: ${x} đã khớp hồ sơ ${by.name} ở trên nên KHÔNG dùng hồ sơ này. Đưa ${p.name} lên trên nếu muốn áp cho ${x}.`); } });
  return out;
}
const MODE_VI = { audit: 'Chỉ giám sát', restricted: 'Hạn chế', strict: 'Nghiêm ngặt' };
const ACT_VI = { log: 'chỉ ghi nhận', alert: 'cảnh báo', kill_process: 'dừng tiến trình đang đọc', kill_agent: 'dừng cả công cụ AI' };
// chi tiết một hồ sơ đã sửa: "chế độ Chỉ giám sát → Hạn chế; cho phép thêm OpenCode"
function profDiff(a, b, n) {
  const out = [], md = (m) => (m ? MODE_VI[m] || m : 'theo chế độ chung');
  if (a.hosts.join() !== b.hosts.join()) out.push(`áp cho ${b.hosts.join(', ')}`);
  if ((a.mode || '') !== (b.mode || '')) out.push(`chế độ ${md(a.mode)} → ${md(b.mode)}`);
  for (const [f, add, del] of [['allow', 'cho phép thêm', 'thôi cho phép'], ['deny', 'cấm thêm', 'thôi cấm']]) {
    const x = b[f].filter(i => !a[f].includes(i)), y = a[f].filter(i => !b[f].includes(i));
    if (x.length) out.push(`${add} ${x.map(n).join(', ')}`); if (y.length) out.push(`${del} ${y.map(n).join(', ')}`);
  }
  return out.join('; ') || 'đổi thứ tự công cụ';
}
// danh sách thay đổi bằng lời, để quản trị viên xem lại TRƯỚC khi ký
function diff(a, b, nm) {
  const out = [], n = (id) => nm.get(id) || id;
  if (a.mode !== b.mode) out.push(`Chế độ chung: ${MODE_VI[a.mode] || a.mode} → ${MODE_VI[b.mode]}`);
  const st = { allow: 'được phép', deny: 'bị cấm', undefined: 'theo chế độ' };
  for (const id of new Set([...Object.keys(a.tools), ...Object.keys(b.tools)])) if (a.tools[id] !== b.tools[id]) out.push(`${n(id)}: ${st[a.tools[id]]} → ${st[b.tools[id]]}`);
  const pa = new Map(a.profiles.map(p => [p.name, p])), pb = new Map(b.profiles.map(p => [p.name, p]));
  for (const [k] of pa) if (!pb.has(k)) out.push(`Bỏ hồ sơ ${k}`);
  for (const [k, p] of pb) { if (!pa.has(k)) out.push(`Thêm hồ sơ ${k} (${p.hosts.join(', ')})`); else if (JSON.stringify(pa.get(k)) !== JSON.stringify(p)) out.push(`Sửa hồ sơ ${k}: ${profDiff(pa.get(k), p, n)}`); }
  const common = (x, y) => x.profiles.map(p => p.name).filter(k => y.profiles.some(q => q.name === k)).join();
  if (common(a, b) !== common(b, a)) out.push('Đổi thứ tự ưu tiên hồ sơ');
  if (a.notify !== b.notify) out.push(`Báo cho người dùng: ${b.notify ? 'bật' : 'tắt'}`);
  if (a.network.enabled !== b.network.enabled) out.push(`Theo dõi mạng: ${b.network.enabled ? 'bật' : 'tắt'}`);
  if (a.network.web_ai !== b.network.web_ai) out.push(`Trình duyệt vào trang AI: ${ACT_VI[b.network.web_ai]}`);
  if (a.network.unknown_client !== b.network.unknown_client) out.push(`Chương trình lạ gọi API AI: ${ACT_VI[b.network.unknown_client]}`);
  if (a.data.enabled !== b.data.enabled) out.push(`Bảo vệ tài liệu mật: ${b.data.enabled ? 'bật' : 'tắt'}`);
  if (a.data.on_access !== b.data.on_access) out.push(`Khi AI đọc tài liệu mật: ${ACT_VI[b.data.on_access]}`);
  const add = b.data.paths.filter(x => !a.data.paths.includes(x)), del = a.data.paths.filter(x => !b.data.paths.includes(x));
  if (add.length) out.push('Thêm thư mục mật: ' + add.join(', '));
  if (del.length) out.push('Bỏ thư mục mật: ' + del.join(', '));
  if (a.data.scan !== b.data.scan) out.push(`Quét tìm tài liệu mật: ${b.data.scan ? 'bật' : 'tắt'}`);
  return out;
}

function makeAiPolicy({ dir, pubKey, yaml = loadYaml(), template = null } = {}) {
  const pk = pubKeyOf(pubKey);
  const P = path.join(dir, POLICY), S = path.join(dir, SIG);
  const verify = (raw, sigText) => {
    if (sigText === null || sigText === undefined) return 'thieu_chu_ky';
    if (!pk.key) return pk.error;
    const sig = Buffer.from(String(sigText).trim(), 'base64');
    if (sig.length !== 64) return 'sai_dinh_dang';
    return crypto.verify(null, raw, pk.key, sig) ? 'hop_le' : 'khong_khop';
  };
  function read() {
    let raw = null, sig = null, mtime = null;
    try { raw = fs.readFileSync(P); mtime = fs.statSync(P).mtime.toISOString(); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    try { sig = fs.readFileSync(S, 'utf8'); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    if (!raw) return { exists: false, dirOk: fs.existsSync(dir), key: pk.key ? { fp: pk.fp } : { error: pk.error } };
    const sm = summarize(raw, yaml);
    return { exists: true, dirOk: true, raw, sha256: crypto.createHash('sha256').update(raw).digest('hex'), mtime, bytes: raw.length,
      signature: verify(raw, sig), summary: sm.summary, parseError: sm.error, key: pk.key ? { fp: pk.fp } : { error: pk.error } };
  }
  // Kiểm tra bản tải lên; KHÔNG ghi gì. Trả { ok, status, error, ... }
  function check(raw, sigText, cur, force) {
    if (!pk.key) return { ok: false, status: 503, error: pk.error === 'khoa_sai' ? 'Khoá công khai AIGUARD_PUBKEY sai định dạng (cần base64 của 32 byte). Chưa thể nhận chính sách.'
      : 'Máy chủ chưa cấu hình khoá công khai AIGUARD_PUBKEY nên chưa kiểm được chữ ký. Chưa thể nhận chính sách.' };
    if (!raw.length || raw.length > MAX_POLICY) return { ok: false, status: 400, error: `Tệp chính sách rỗng hoặc lớn hơn ${MAX_POLICY / 1024} KB.` };
    const v = verify(raw, sigText);
    if (v !== 'hop_le') return { ok: false, status: 400, error: v === 'sai_dinh_dang' ? 'Tệp chữ ký sai định dạng (cần nội dung base64 do "cybereye-aiguard sign" tạo ra).'
      : 'Chữ ký không khớp nội dung chính sách hoặc không do khoá của đơn vị ký. Không áp dụng. Ký lại bằng: cybereye-aiguard sign aiguard-policy.key aiguard-policy.yml' };
    if (!yaml) return { ok: false, status: 503, error: 'Máy chủ thiếu thư viện đọc YAML nên chưa kiểm được nội dung chính sách. Chưa áp dụng.' };
    const sm = summarize(raw, yaml);
    if (sm.error) return { ok: false, status: 400, error: 'Chính sách có chữ ký hợp lệ nhưng nội dung lỗi: ' + sm.error };
    const sha = crypto.createHash('sha256').update(raw).digest('hex');
    if (cur.exists && sha === cur.sha256) return { ok: false, status: 409, error: 'Đây đúng là chính sách đang áp dụng, không có gì thay đổi.' };
    if (cur.exists && cur.summary && sm.summary && cmpVersion(sm.summary.version, cur.summary.version) <= 0 && !force)
      return { ok: false, status: 409, older: true, error: `Phiên bản ${sm.summary.version} không mới hơn bản đang áp dụng (${cur.summary.version}). Có thể là bản cũ bị dùng lại. Chỉ áp dụng nếu bạn chủ động quay về bản cũ.` };
    return { ok: true, sha256: sha, summary: sm.summary };
  }
  // Ghi: chữ ký TRƯỚC, chính sách SAU (agent nạp lại theo thay đổi của tệp chính sách), mỗi tệp ghi ra tệp tạm trong thư mục con ẩn rồi đổi tên
  // (đổi tên trong cùng ổ đĩa là nguyên tử: Wazuh không bao giờ đồng bộ một tệp ghi dở; thư mục con không được Wazuh đồng bộ)
  function write(raw, sigText) {
    const tmp = path.join(dir, '.vce-tmp');
    fs.mkdirSync(tmp, { recursive: true, mode: 0o750 });
    const put = (name, data) => { const t = path.join(tmp, name + '.' + process.pid + '.' + Date.now());
      fs.writeFileSync(t, data, { mode: 0o644 }); fs.chmodSync(t, 0o644); fs.renameSync(t, path.join(dir, name)); };
    put(SIG, String(sigText).trim() + '\n');
    put(POLICY, raw);
  }
  // gốc để sửa bằng biểu mẫu: bản đang áp dụng; chưa có thì bản mẫu trong mã nguồn (ai-guard/policy/aiguard-policy.yml)
  function base() {
    const cur = read();
    if (cur.exists) return { raw: cur.raw, cur, from: 'dang-ap-dung' };
    try { return template ? { raw: fs.readFileSync(template), cur, from: 'mau' } : { raw: null, cur }; } catch (e) { return { raw: null, cur }; }
  }
  function editor() {
    const b = base();
    if (!b.raw || !yaml) return { ok: false, from: b.from || null };
    let d; try { d = yaml.load(b.raw.toString('utf8'), { schema: yaml.CORE_SCHEMA, json: true }); } catch (e) { return { ok: false, from: b.from, error: 'YAML lỗi' }; }
    return { ok: true, from: b.from, form: formOf(obj(d)), catalog: catalog(obj(d)), next: nextVersion(obj(d).version) };
  }
  return { read, check, write, verify, key: pk, base, editor, pub: pk.key ? String(pubKey).trim() : null };
}

module.exports = { makeAiPolicy, cmpVersion, summarize, pubKeyOf, applyForm, formOf, nextVersion, hostToForm, POLICY, SIG };
