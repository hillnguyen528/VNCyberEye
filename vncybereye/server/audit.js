// VNCyberEye — nhật ký hoạt động người dùng (audit log) của TOÀN BỘ dashboard: trang VNCyberEye lẫn các trang Wazuh gốc.
// Ghi ở tầng máy chủ (onPreResponse) nên không bỏ sót yêu cầu nào đi qua giao diện; người dùng không sửa được.
// Đích: tệp JSON audit.json (xoay vòng mỗi ngày thành audit-YYYY-MM-DD.json, giờ UTC) → Wazuh manager đọc (localfile) → quy tắc 1006xx → cảnh báo nhóm
// vncybereye_audit trong wazuh-alerts-* (lưu như mọi cảnh báo, tra cứu ở trang "Nhật ký hoạt động", có cảnh báo dò mật khẩu...).
// KHÔNG ghi: mật khẩu, cookie, header Authorization, nội dung tệp/thân yêu cầu. Chỉ ghi: ai, từ đâu, làm gì, với cái gì, kết quả.
'use strict';
const fs = require('fs');
const path = require('path');

// tài nguyên tĩnh và yêu cầu nền tự động của OSD (không phải hành động của người dùng)
const SKIP = [/^\/\d+\/bundles\//, /^\/bundles\//, /^\/ui\//, /^\/node_modules\//, /^\/translations\//, /^\/plugins\/[^/]+\/assets\//,
  /\.(js|css|map|svg|png|jpe?g|gif|ico|woff2?|ttf|eot|json)$/i, /^\/api\/status$/, /^\/api\/ui_metric\//, /^\/api\/core\/capabilities$/,
  /^\/api\/v1\/auth\/authinfo$/, /^\/api\/v1\/configuration\/account$/, /^\/api\/v1\/multitenancy\/info$/, /^\/api\/v1\/restapiinfo$/,
  /^\/api\/v1\/systeminfo\/permissiontenant/, /^\/api\/v1\/auth\/dashboardsinfo$/, /^\/api\/saved_objects\/_bulk_get$/,
  /^\/api\/opensearch-dashboards\/settings$/, /^\/api\/licensing\//, /^\/api\/check_wazuh$/, /^\/elastic\/samplealerts$/,
  /^\/api\/wazuh\/check-updates$/, /^\/utils\/configuration$/, /^\/api\/logos$/, /^\/login$/, /^\/app\/login$/, /^\/favicon/];

// thao tác trên các trang VNCyberEye: [loại, tên tiếng Việt]. Loại: xem | thay_doi | bao_mat (thay đổi nhạy cảm)
const VCE = {
  'GET me': ['xem', 'Mở VNCyberEye'], 'GET overview': ['xem', 'Xem Tổng quan'], 'GET alerts': ['xem', 'Xem danh sách cảnh báo'],
  'GET alert': ['xem', 'Xem chi tiết cảnh báo'], 'GET agents': ['xem', 'Xem máy giám sát'], 'GET agent': ['xem', 'Xem chi tiết máy'],
  'GET ai': ['xem', 'Xem Kiểm soát AI'], 'GET vulns': ['xem', 'Xem lỗ hổng'], 'GET sca': ['xem', 'Xem cấu hình an toàn'],
  'GET sca/checks': ['xem', 'Xem mục cấu hình chưa đạt'], 'GET fim': ['xem', 'Xem toàn vẹn tệp'], 'GET health': ['xem', 'Xem tình trạng hệ thống'],
  'GET enroll': ['xem', 'Xem lệnh thêm máy'], 'GET triage': ['xem', 'Xem xử lý cảnh báo'], 'GET rules': ['xem', 'Xem quy tắc phát hiện'],
  'GET rules/file': ['xem', 'Xem tệp quy tắc'], 'GET groups': ['xem', 'Xem nhóm máy'], 'GET group': ['xem', 'Xem cấu hình nhóm máy'],
  'GET config/history': ['xem', 'Xem lịch sử cấu hình'], 'GET audit': ['xem', 'Xem nhật ký hoạt động'], 'GET ai-policy': ['xem', 'Xem chính sách AI'], 'GET settings': ['xem', 'Xem cài đặt chung'],
  'POST settings': ['bao_mat', 'Đổi cài đặt chung'],
  'POST ai-policy': ['bao_mat', 'Áp dụng chính sách AI cho máy trạm'], 'POST ai-policy/draft': ['xem', 'Soạn bản chính sách AI (chưa áp dụng)'],
  'POST triage': ['thay_doi', 'Cập nhật xử lý cảnh báo'], 'POST agent/restart': ['thay_doi', 'Khởi động lại agent'],
  'POST rules/file': ['bao_mat', 'Sửa tệp quy tắc phát hiện'], 'POST group': ['bao_mat', 'Thay đổi nhóm máy / cấu hình giám sát'],
};

// trang Wazuh gốc và OSD: theo tiền tố đường dẫn
const NATIVE = [
  [/^\/auth\/login$/, 'POST', 'dang_nhap', 'Đăng nhập'],
  [/^\/auth\/logout$/, null, 'dang_nhap', 'Đăng xuất'],
  [/^\/api\/console\/proxy$/, null, 'bao_mat', 'Dev Tools: gửi lệnh ghi / xoá trực tiếp tới kho dữ liệu'],
  [/^\/api\/v1\/configuration\/(internalusers|roles|rolesmapping|actiongroups|tenants|audit|securityconfig)/, 'GET', 'xem', 'Xem tài khoản / phân quyền'],
  [/^\/api\/v1\/configuration\/(internalusers|roles|rolesmapping|actiongroups|tenants|audit|securityconfig)/, null, 'bao_mat', 'Thay đổi tài khoản / phân quyền'],
  [/^\/api\/v1\/configuration\/cache/, null, 'bao_mat', 'Xoá bộ nhớ đệm phân quyền'],
  [/^\/api\/request$/, null, 'wazuh_api', 'Thao tác qua Wazuh API (trang Wazuh gốc)'],
  // lệnh nền của trang Wazuh gốc: gửi bằng POST nhưng chỉ ĐỌC / lấy phiên — vẫn ghi, xếp loại xem (không báo động nhầm là thay đổi)
  [/^\/api\/ism\/accountInfo$/, null, 'xem', 'Wazuh nâng cao: kiểm tra quyền quản lý index'],
  [/^\/api\/(login|check-api|check-stored-api)$/, null, 'xem', 'Wazuh nâng cao: kết nối Wazuh API'],
  [/^\/(elastic|indexer|hosts)\//, 'GET', 'xem', 'Wazuh nâng cao: đọc cấu hình / dữ liệu Wazuh'],
  [/^\/api\/index_patterns\//, 'GET', 'xem', 'Đọc danh sách trường dữ liệu'],
  [/^\/api\/saved_objects\//, 'GET', 'xem', 'Xem dashboard / biểu đồ đã lưu'],
  [/^\/api\/saved_objects\//, null, 'thay_doi', 'Sửa / xoá dashboard, biểu đồ đã lưu'],
  [/^\/(internal\/search|internal\/_msearch|api\/opensearch-dashboards\/_msearch|internal\/bsearch)/, null, 'xem', 'Tìm kiếm / xem dữ liệu (Discover, dashboard)'],
  [/^\/app\/([\w-]+)/, 'GET', 'xem', 'Mở trang'],
  [/^\/api\/(alerting|reporting|notifications|ism|index_management|anomaly_detectors)/, 'GET', 'xem', 'Xem cấu hình cảnh báo / báo cáo / quản lý index'],
  [/^\/api\/(alerting|reporting|notifications|ism|index_management|anomaly_detectors)/, null, 'thay_doi', 'Thay đổi cấu hình cảnh báo / báo cáo / quản lý index'],
  [/^\/api\/(wazuh|v1\/configuration|hosts|setup|utils)/, 'GET', 'xem', 'Xem cài đặt Wazuh'],
  [/^\/api\/(wazuh|hosts|setup|utils|v1\/configuration)/, null, 'thay_doi', 'Thay đổi cài đặt Wazuh dashboard'],
];
const KEEP_QS = { 'GET rules/file': ['name'], 'GET group': ['name'], 'GET config/history': ['kind', 'name'], 'GET agent': ['id'], 'GET alert': ['id'],
  'console': ['method', 'path'] };

// Wazuh API gọi qua /api/request: thay đổi chạm tới bảo mật / cấu hình máy chủ / quy tắc → nhạy cảm
const WZ_SENSITIVE = /^\/(security|manager|cluster|rules\/files|decoders\/files|lists\/files|groups|active-response)/;
function classify(method, pathname, query, inner) {
  method = String(method || '').toUpperCase();
  if (SKIP.some(r => r.test(pathname))) return null;
  const m = /^\/api\/vncybereye\/(.+)$/.exec(pathname);
  if (m) {
    const key = method + ' ' + m[1], c = VCE[key];
    if (!c) return { kind: method === 'GET' ? 'xem' : 'thay_doi', action: 'VNCyberEye: ' + m[1] };
    const keep = KEEP_QS[key] || [];
    const target = keep.map(k => query && query[k] ? `${k}=${String(query[k]).slice(0, 80)}` : '').filter(Boolean).join(' ');
    return { kind: c[0], action: c[1], target };
  }
  if (pathname === '/api/request' && inner && inner.method) {
    const im = inner.method.toUpperCase(), ip = inner.path || '';
    if (im === 'GET') return { kind: 'xem', action: 'Xem qua Wazuh API (trang Wazuh gốc)', target: `GET ${ip}` };
    return { kind: WZ_SENSITIVE.test(ip) || (im === 'DELETE' && /^\/agents/.test(ip)) ? 'bao_mat' : 'thay_doi', action: 'Thay đổi qua Wazuh API (trang Wazuh gốc)', target: `${im} ${ip}` };
  }
  // Dev Tools: lệnh chỉ đọc (GET/HEAD) = xem; lệnh ghi / xoá = nhạy cảm
  if (pathname === '/api/console/proxy' && query && /^(GET|HEAD)$/i.test(String(query.method || '')))
    return { kind: 'xem', action: 'Dev Tools: truy vấn trực tiếp kho dữ liệu', target: `${String(query.method).toUpperCase()} ${String(query.path || '').slice(0, 160)}` };
  for (const [re, meth, kind, action] of NATIVE) {
    if (meth && meth !== method) continue;
    const x = re.exec(pathname);
    if (!x) continue;
    let target = '';
    if (kind === 'bao_mat' && /console/.test(pathname) && query) target = `${String(query.method || '').slice(0, 8)} ${String(query.path || '').slice(0, 160)}`.trim();
    else if (action === 'Mở trang') target = x[1];
    else if (/configuration|saved_objects/.test(pathname)) target = pathname.split('/').slice(3).join('/').slice(0, 160);
    return { kind, action, target };
  }
  return { kind: method === 'GET' ? 'xem' : 'thay_doi', action: method === 'GET' ? 'Truy cập' : 'Thay đổi khác', target: pathname.slice(0, 160) };
}

// IP người dùng: sau proxy tin cậy (Traefik ghi đè X-Forwarded-For) lấy địa chỉ proxy gắn vào cuối; không có proxy → địa chỉ socket
const PRIVATE = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|::1$|::ffff:(10|127|192\.168|172\.(1[6-9]|2\d|3[01]))\.|fc|fd)/i;
function clientIp(headers, remote) {
  const xff = String((headers && headers['x-forwarded-for']) || '').split(',').map(s => s.trim()).filter(Boolean);
  const r = String(remote || '').replace(/^::ffff:/, '');
  if (xff.length && PRIVATE.test(r)) return xff[xff.length - 1].replace(/^::ffff:/, '').slice(0, 45);
  return r.slice(0, 45);
}

function makeAudit({ dir, now = () => new Date(), windowMs = 60e3, log = console } = {}) {
  // Ghi vào MỘT tệp cố định audit.json; sang ngày mới (giờ UTC) thì đổi tên tệp cũ thành audit-YYYY-MM-DD.json rồi mở tệp mới.
  // Wazuh logcollector nhận ra kiểu xoay vòng này (đổi inode): đọc hết tệp cũ rồi đọc tệp mới TỪ ĐẦU → không mất dòng đầu ngày.
  // Ghi đồng bộ từng dòng (writeSync): không có bộ đệm nào bị mất khi dashboard dừng đột ngột; khối lượng nhỏ vì lượt xem đã gộp.
  const FILE = path.join(dir, 'audit.json');
  let day = '', fd = null, broken = '';
  const dayOf = (t) => t.toISOString().slice(0, 10);
  function open(d) {
    fs.mkdirSync(dir, { recursive: true });
    try {   // tệp còn lại từ ngày trước (dashboard tắt qua đêm): xoay vòng theo ngày ghi cuối của nó
      const old = dayOf(fs.statSync(FILE).mtime);
      if (old !== d) fs.renameSync(FILE, path.join(dir, `audit-${old}.json`));
    } catch (e) { if (e.code !== 'ENOENT') throw e; }
    fd = fs.openSync(FILE, 'a', 0o640); day = d;
  }
  const write = (ev) => {
    const line = JSON.stringify({ vce_audit: ev });
    const d = dayOf(now());
    // không ghi được tệp (thư mục chưa gắn / thiếu quyền): in ra nhật ký dashboard để KHÔNG mất dấu vết; ngày mới thử lại
    if (broken === d) { log.log('VNCyberEye AUDIT-EVENT', line); return; }
    try {
      if (fd === null || d !== day) {
        if (fd !== null) { fs.closeSync(fd); fd = null; fs.renameSync(FILE, path.join(dir, `audit-${day}.json`)); }
        open(d);
      }
      fs.writeSync(fd, line + '\n');
    } catch (e) { fail(e, d); if (fd !== null) { try { fs.closeSync(fd); } catch (x) { /* bỏ qua */ } fd = null; } log.log('VNCyberEye AUDIT-EVENT', line); }
  };
  function fail(e, d) {
    if (broken !== d) log.error(new Date().toISOString(), 'VNCyberEye AUDIT: không ghi được tệp nhật ký hoạt động tại', dir, '-', e && e.message, '→ ghi tạm vào nhật ký dashboard');
    broken = d;
  }
  // gộp lượt XEM lặp lại (tự làm mới 30 giây, phân trang…): mỗi (người, thao tác, đối tượng, IP) tối đa 1 dòng / cửa sổ 60 giây, kèm số lần
  const pend = new Map();
  const flush = () => { for (const [, v] of pend) write(v); pend.clear(); };
  const timer = setInterval(flush, windowMs); if (timer.unref) timer.unref();

  function record({ user, roles, admin, ip, method, pathname, query, status, ms, note, inner }) {
    const c = classify(method, pathname, query, inner);
    if (!c) return null;
    let kind = c.kind;
    if (kind === 'wazuh_api') kind = method === 'GET' ? 'xem' : 'thay_doi';
    const ok = status < 400;
    if (kind === 'dang_nhap' && /logout/.test(pathname)) c.action = 'Đăng xuất';
    if (kind === 'dang_nhap' && /login/.test(pathname)) c.action = ok ? 'Đăng nhập thành công' : 'Đăng nhập thất bại';
    const ev = { ts: now().toISOString(), user: user || '(chưa đăng nhập)', admin: !!admin, roles: (roles || []).slice(0, 10), ip: ip || '',
      method: String(method || '').toUpperCase(), path: pathname.slice(0, 200), kind, action: c.action, target: (note && note.target) || c.target || '',
      detail: (note && note.detail) || '', status, result: ok ? 'thanh_cong' : status === 401 ? 'chua_dang_nhap' : status === 403 ? 'bi_tu_choi' : 'loi', ms: ms || 0, count: 1 };
    if (kind === 'xem' && ok) {
      const key = [ev.user, ev.action, ev.target, ev.ip].join('|'), p = pend.get(key);
      if (p) { p.count++; p.ts_last = ev.ts; return p; }
      pend.set(key, ev); return ev;
    }
    write(ev); return ev;
  }
  return { record, flush, stop: () => { clearInterval(timer); flush(); if (fd !== null) { fs.closeSync(fd); fd = null; } }, classify, file: FILE };
}

module.exports = { makeAudit, classify, clientIp };
