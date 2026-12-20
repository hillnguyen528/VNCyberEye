'use strict';
// Gói bảo vệ: danh mục + tính độ phủ (máy nào được bảo vệ THẬT). Không gọi mạng ở đây: api.js lấy dữ liệu rồi đưa vào coverage().
// Cấu hình nhóm Wazuh + script chạy trên máy nằm trong vncybereye/packs (mã nguồn, có kiểm thử); luật: wazuh/vncybereye_packs_rules.xml.
const fs = require('fs');
const path = require('path');
const DIR = path.join(__dirname, '..', 'packs');

// ready=false: đã thiết kế, CHƯA có cấu hình/luật — hiện "Sắp có" (không hứa điều chưa làm).
// confirm: luật chứng minh phần trên máy đã chạy và nhật ký về tới máy chủ ('*' = mọi sự kiện của gói: CyberEye-aiguard chỉ gửi khi đang chạy);
// ruleGroup(s): nhóm luật của gói (đếm cảnh báo).
const CATALOG = [
  { id: 'may-chu-linux', group: 'may-chu-linux', title: 'Máy chủ Linux', os: 'linux', ready: true, host: true, conf: true,
    what: 'Ai làm gì bằng quyền root, và những thay đổi kẻ tấn công hay dùng để cài cửa hậu trên máy chủ.',
    detects: ['Lệnh chạy bằng quyền root (`sudo`, `su`), kèm người đăng nhập thật', 'Tắt `auditd`, Wazuh agent, tường lửa, `SELinux`', 'Sửa tài khoản / mật khẩu / nhóm; sửa `sudoers`',
      'Thêm khoá SSH (`authorized_keys`), sửa cấu hình SSH', 'Thêm lịch chạy (`cron`) hoặc dịch vụ `systemd`', 'Nạp mô-đun nhân (mã độc ẩn mình), đặt cờ `SUID`', 'Công cụ dò quét chạy bằng root (`nmap`, `nc`, `tcpdump`)'],
    rules: '100700–100717', confirm: '100790', ruleGroup: 'linux_server_pack' },
  { id: 'may-chu-web', group: 'may-chu-web', title: 'Máy chủ web', os: 'linux', ready: true, host: true, conf: true,
    what: 'Tấn công vào trang web và dấu hiệu trang web đã bị cài cửa hậu.',
    detects: ['Tấn công trong nhật ký truy cập: chèn SQL, chèn mã kịch bản, dò quét (luật Wazuh)', 'Dò mật khẩu trang đăng nhập, kể cả khi ứng dụng trả mã 200',
      'Tệp `.php` / `.jsp` / `.aspx` mới trong thư mục web; mức cao nhất nếu ở thư mục tải lên', 'Máy chủ web chạy lệnh hệ thống (`id`, `whoami`, `curl`, `python`…)', 'Sửa `.htaccess` / `.user.ini` / `web.config`'],
    rules: '100720–100741', confirm: '100791', ruleGroup: 'web_server_pack' },
  { id: 'ai-tren-may', group: 'ai-guard', title: 'AI trên máy tính', os: 'any', ready: true, host: 'aiguard', conf: false, link: 'chinh-sach-ai',
    what: 'Kiểm soát công cụ AI trên máy người dùng theo Chính sách AI đã ký.',
    detects: ['Công cụ AI đang chạy, đã cài, kết nối ra ngoài', 'Chặn công cụ AI không được phép', 'AI đọc tài liệu mật', 'Chính sách bị sửa trái phép (sai chữ ký)'],
    rules: '100300–100419', confirm: '*', ruleGroup: 'cybereye_aiguard', ruleGroups: ['cybereye_aiguard'] },
  // host 'windows': phần trên máy (host-setup-windows.ps1) do tệp cài .cmd ở trang Thêm máy chạy — một tệp vừa cài agent vừa bật gói
  { id: 'may-tinh-windows', group: 'may-tinh-windows', title: 'Máy tính Windows', os: 'windows', ready: true, host: 'windows', conf: true,
    what: 'Máy nhân viên chạy Windows: mã độc, mã độc tống tiền, cửa hậu, và việc tắt các lớp bảo vệ có sẵn của Windows.',
    detects: ['`Windows Defender` phát hiện mã độc; bị tắt hoặc bị thêm mục bỏ qua', 'Mã độc tống tiền: nhiều tài liệu bị sửa trong 1 phút, tệp đòi tiền chuộc',
      '`PowerShell` tải mã từ mạng về chạy, vô hiệu bảo vệ, đánh cắp mật khẩu', 'Chương trình tự khởi động, dịch vụ chạy từ thư mục người dùng',
      'Tạo tài khoản, thêm vào nhóm quản trị, đăng nhập sai nhiều lần, đăng nhập từ xa (`RDP`)', 'Gắn ổ `USB` / điện thoại, xoá nhật ký bảo mật'],
    rules: '100770–100784', confirm: '100770', ruleGroup: 'windows_pc_pack' },
  { id: 'may-chu-windows', title: 'Máy chủ Windows', os: 'windows', ready: false,
    what: 'Máy chủ Windows, `IIS`, `Active Directory`.', detects: ['Đăng nhập máy tính từ xa (`RDP`) bất thường', 'Thay đổi nhóm quản trị, chính sách nhóm', 'Cửa hậu trên máy chủ web `IIS`'] },
  { id: 'may-tinh-macos', title: 'Máy tính macOS', os: 'darwin', ready: false,
    what: 'Máy nhân viên chạy macOS.', detects: ['Chương trình tự khởi động (`LaunchAgents`)', 'Tắt `Gatekeeper` / tường lửa', 'Đăng nhập, `sudo`'] },
  // không cài gì lên thiết bị, không có nhóm Wazuh: thiết bị gửi syslog THẲNG về máy chủ (bộ nhận do wazuh/manager_conf.py bật theo SYSLOG_ALLOWED_IPS);
  // danh sách thiết bị = nguồn syslog (location là địa chỉ IP) có cảnh báo trong 30 ngày — xem deviceQuery()
  { id: 'thiet-bi-mang', title: 'Thiết bị mạng / tường lửa', os: 'none', ready: true, host: 'syslog', conf: false,
    what: 'Bộ định tuyến, bộ chuyển mạch, tường lửa gửi nhật ký về máy chủ qua syslog. Không cài gì lên thiết bị; hãng nào cũng được.',
    detects: ['Đăng nhập quản trị thiết bị: thành công, thất bại, dò mật khẩu', 'Đổi cấu hình, lệnh quản trị, thêm tài khoản / đổi mật khẩu',
      'Xoá cấu hình, đổi phần mềm thiết bị (`firmware`), xoá hoặc tắt nhật ký', 'Thiết bị khởi động lại, cổng mạng bị ngắt', '`Cisco`, `FortiGate`, `pfSense`…: thêm các luật sẵn có của Wazuh'],
    rules: '100750–100761', confirm: '100793', ruleGroup: 'network_device_pack' },
  { id: 'website-tu-ngoai', title: 'Trang web nhìn từ bên ngoài', os: 'none', ready: false,
    what: 'Kiểm tra trang web từ máy chủ VNCyberEye, không cần cài gì lên máy chủ web.', detects: ['Trang web ngừng hoạt động', 'Bị thay giao diện', 'Chứng chỉ `SSL` sắp hết hạn', 'Bản ghi DNS bị đổi'] },
];
const get = (id) => CATALOG.find(p => p.id === id) || null;

const cache = {};
function read(rel) {
  if (!(rel in cache)) cache[rel] = fs.readFileSync(path.join(DIR, rel), 'utf8');
  return cache[rel];
}
const conf = (id) => (get(id) && get(id).conf ? read(id + '/agent.conf') : null);
const script = () => read('host-setup.sh');
const winScript = () => read('host-setup-windows.ps1');

// so nội dung agent.conf: bỏ khác biệt khoảng trắng đầu / cuối dòng, dòng trống, xuống dòng — Wazuh lưu lại sau khi THỤT LỀ mọi dòng (đo trên 4.14.11)
const norm = (t) => String(t || '').replace(/\r\n?/g, '\n').split('\n').map(l => l.trim()).filter(Boolean).join('\n');
const same = (a, b) => norm(a) === norm(b);
// agent.conf mặc định Wazuh tạo cho nhóm mới (chỉ có chú thích) → coi như trống, ghi đè không mất gì
const empty = (t) => norm(String(t || '').replace(/<!--[\s\S]*?-->/g, '')).replace(/\s+/g, '') === '<agent_config></agent_config>' || !norm(t);

// gói gắn với máy có agent (nhóm Wazuh); gói thiết bị mạng không có nhóm nên không có cột trong bảng độ phủ theo máy
const agentPacks = () => CATALOG.filter(p => p.ready && p.group);
const kind = (a) => { const p = String((a.os && a.os.platform) || '').toLowerCase(); return p === 'windows' ? 'windows' : p === 'darwin' ? 'darwin' : p ? 'linux' : ''; };
const fits = (p, a) => p.os === 'any' || !kind(a) || kind(a) === p.os;

// agents: [{id,name,status,os,group}]; groups: Set tên nhóm; cfg: {group: agent.conf | null}; seen: {agentId: {packId: {installed, last, n}}}
function coverage({ agents, groups, cfg, seen }) {
  const packs = CATALOG.map(p => {
    const out = { id: p.id, ruleGroup: p.ruleGroup || null, title: p.title, what: p.what, detects: p.detects, ready: p.ready, os: p.os, host: p.host || false, link: p.link || null, rules: p.rules || null, group: p.group || null };
    if (!p.ready || !p.group) return out;
    const has = groups.has(p.group);
    out.state = !has ? 'chua-bat' : !p.conf ? 'dung' : same(cfg[p.group], conf(p.id)) ? 'dung' : empty(cfg[p.group]) ? 'chua-bat' : 'khac';
    out.members = agents.filter(a => (a.group || []).includes(p.group)).map(a => a.id);
    out.confirmed = out.members.filter(id => seen[id] && seen[id][p.id] && seen[id][p.id].installed).length;
    return out;
  });
  const ready = agentPacks();
  const rows = agents.map(a => {
    const cells = {};
    for (const p of ready) {
      const s = (seen[a.id] || {})[p.id] || {};
      const member = (a.group || []).includes(p.group);
      // da-cai: phần trên máy đã gửi xác nhận / đang gửi dữ liệu; cho-may: đã vào nhóm, chờ chạy lệnh trên máy; nen: hợp hệ điều hành, chưa vào
      cells[p.id] = { member, installed: s.installed || null, last: s.last || null, n: s.n || 0,
        state: member ? (s.installed ? 'da-cai' : 'cho-may') : s.installed ? 'ngoai-nhom' : fits(p, a) ? 'nen' : 'khong-hop' };
    }
    const protectedBy = ready.filter(p => cells[p.id].state === 'da-cai').map(p => p.id);
    return { id: a.id, name: a.name, status: a.status, os: [a.os && a.os.name, a.os && a.os.version].filter(Boolean).join(' '), kind: kind(a), cells, protectedBy };
  });
  return { packs, rows, summary: { agents: rows.length, protected: rows.filter(r => r.protectedBy.length).length,
    waiting: rows.filter(r => Object.values(r.cells).some(c => c.state === 'cho-may')).length } };
}

// truy vấn tín hiệu 30 ngày theo máy: lần xác nhận cài gần nhất + cảnh báo của gói (số, lần gần nhất)
function signalQuery(days = 30) {
  const ready = agentPacks();
  const aggs = {};
  const grp = (p) => ({ terms: { 'rule.groups': p.ruleGroups || [p.ruleGroup] } });
  for (const p of ready) {
    const all = p.confirm === '*';
    aggs[p.id + '__i'] = { filter: all ? grp(p) : { term: { 'rule.id': p.confirm } }, aggs: { t: { max: { field: 'timestamp' } } } };
    aggs[p.id + '__a'] = { filter: { bool: { filter: [grp(p)], must_not: all ? [] : [{ term: { 'rule.id': p.confirm } }] } }, aggs: { t: { max: { field: 'timestamp' } } } };
  }
  return { size: 0, query: { bool: { filter: [{ range: { timestamp: { gte: `now-${days}d` } } }, { terms: { 'rule.groups': [...new Set(ready.flatMap(p => p.ruleGroups || [p.ruleGroup]))] } }] } },
    aggs: { a: { terms: { field: 'agent.id', size: 1000 }, aggs } } };
}
function parseSignals(body) {
  const seen = {};
  for (const b of ((body && body.aggregations && body.aggregations.a && body.aggregations.a.buckets) || [])) {
    const m = seen[b.key] = {};
    for (const p of agentPacks()) {
      const i = b[p.id + '__i'], a = b[p.id + '__a'];
      const at = (x) => (x && x.doc_count && x.t && x.t.value ? x.t.value : null);
      m[p.id] = { installed: at(i), last: at(a), n: a ? a.doc_count : 0 };
    }
  }
  return seen;
}

// ---------- Thiết bị mạng (syslog) ----------
// Wazuh ghi location = IP nguồn cho syslog nhận qua mạng (đo trên manager 4.14.11), agent thì là đường dẫn tệp → lọc theo dạng IPv4.
const IPV4 = '[0-9]{1,3}(\\.[0-9]{1,3}){3}';
function deviceQuery(days = 30) {
  const t = { max: { field: 'timestamp' } };
  return { size: 0, query: { bool: { filter: [{ range: { timestamp: { gte: `now-${days}d` } } }, { term: { 'agent.id': '000' } }, { regexp: { location: IPV4 } }] } },
    aggs: { d: { terms: { field: 'location', size: 500 }, aggs: { last: t,
      test: { filter: { term: { 'rule.id': '100793' } }, aggs: { t } },
      high: { filter: { range: { 'rule.level': { gte: 7 } } } },
      dec: { terms: { field: 'decoder.name', size: 1 } }, host: { terms: { field: 'predecoder.hostname', size: 1 } } } } } };
}
// tên hãng theo bộ giải mã của Wazuh (không có = hãng chưa có bộ giải mã riêng, vẫn nhận theo luật nội dung 10075x)
const VENDOR = [[/^cisco-ios/, 'Cisco IOS'], [/^(?:cisco-asa|pix|asa)/, 'Cisco ASA'], [/^fortigate|^fortios/, 'FortiGate'], [/^pf$|^pfsense/, 'pfSense'],
  [/^sonicwall/, 'SonicWall'], [/^junos|^juniper|^netscreen/, 'Juniper'], [/^checkpoint/, 'Check Point'], [/^paloalto/, 'Palo Alto'], [/^huawei/, 'Huawei'],
  [/^mikrotik/, 'MikroTik'], [/^dropbear/, 'Linux nhúng (OpenWrt…)'], [/^ubiquiti|^unifi/, 'Ubiquiti']];
const vendorOf = (dec) => { const d = String(dec || '').toLowerCase(); const m = VENDOR.find(([re]) => re.test(d)); return m ? m[1] : null; };
function parseDevices(body) {
  const bk = (body && body.aggregations && body.aggregations.d && body.aggregations.d.buckets) || [];
  const top = (a) => (a && a.buckets && a.buckets[0] ? String(a.buckets[0].key) : null);
  return bk.filter(b => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(b.key)).map(b => ({ ip: b.key, name: top(b.host), vendor: vendorOf(top(b.dec)),
    last: b.last && b.last.value || null, n: b.doc_count, high: b.high ? b.high.doc_count : 0,
    tested: b.test && b.test.doc_count && b.test.t && b.test.t.value ? b.test.t.value : null })).sort((a, b) => (b.last || 0) - (a.last || 0));
}
// bộ nhận syslog đang bật? — từ GET /manager/configuration?section=remote (mảng khối <remote>; Wazuh trả protocol dạng mảng hoặc chuỗi)
function syslogReceiver(remote) {
  const arr = Array.isArray(remote) ? remote : remote ? [remote] : [];
  const r = arr.find(x => x && String(x.connection).toLowerCase() === 'syslog');
  if (!r) return { on: false };
  const list = (v) => (Array.isArray(v) ? v : v == null || v === '' ? [] : [v]).map(String);
  return { on: true, port: String(r.port || '514'), protocol: list(r.protocol).join('/').toLowerCase() || 'udp', allowed: list(r['allowed-ips']) };
}

module.exports = { CATALOG, get, conf, script, winScript, same, empty, coverage, signalQuery, parseSignals, kind, fits, agentPacks, deviceQuery, parseDevices, syslogReceiver, vendorOf };
