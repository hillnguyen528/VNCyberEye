'use strict';
// Biểu mẫu "Cấu hình giám sát" → agent.conf của một nhóm Wazuh.
// Quản trị viên chỉ chọn / điền; máy chủ kiểm từng giá trị theo danh sách cho phép rồi TỰ sinh XML
// (không nhận XML từ trình duyệt ở đường này). Wazuh vẫn kiểm cú pháp lần nữa trước khi nhận.

const FORMATS = { syslog: 'Nhật ký dạng dòng (syslog)', json: 'JSON', apache: 'Web Apache / Nginx', iis: 'Web IIS', audit: 'Linux auditd',
  mysql_log: 'MySQL', postgresql_log: 'PostgreSQL' };
// kênh sự kiện Windows có thể thu THÊM (Security / System / Application agent đã thu sẵn)
const CHANNELS = {
  'Microsoft-Windows-Sysmon/Operational': 'Sysmon (tiến trình, kết nối mạng chi tiết; cần cài Sysmon)',
  'Microsoft-Windows-PowerShell/Operational': 'PowerShell (lệnh và script đã chạy)',
  'Microsoft-Windows-Windows Defender/Operational': 'Microsoft Defender (phát hiện mã độc)',
  'Microsoft-Windows-TaskScheduler/Operational': 'Tác vụ hẹn giờ (Task Scheduler)',
  'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational': 'Đăng nhập từ xa (Remote Desktop)',
  'Microsoft-Windows-Bits-Client/Operational': 'Tải tệp nền (BITS)',
};
const FREQ_H = [0, 1, 6, 12, 24];   // 0 = giữ mặc định của nhóm default
const MAX_ITEMS = 50;
// đường dẫn: Linux/macOS (/…) hoặc Windows (C:\…); không ký tự XML, không xuống dòng. Nhật ký cho phép * (Wazuh hỗ trợ ký tự đại diện)
const UNIX = /^\/[^\u0000-\u001f<>&"']{0,254}$/;
const WIN = /^[A-Za-z]:\\[^\u0000-\u001f<>&"'|?]{0,252}$/;
const isWin = (p) => WIN.test(p);
const pathOk = (p, glob) => typeof p === 'string' && (UNIX.test(p) || WIN.test(p)) && (glob || !p.includes('*'));
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

// trả { ok:true, form } (đã chuẩn hoá) hoặc { ok:false, why }
function check(f) {
  if (!f || typeof f !== 'object') return { ok: false, why: 'Biểu mẫu trống.' };
  const out = { freq_h: 0, dirs: [], logs: [], channels: [] };
  if (f.freq_h !== undefined) { if (!FREQ_H.includes(f.freq_h)) return { ok: false, why: 'Chu kỳ quét toàn vẹn tệp không hợp lệ.' }; out.freq_h = f.freq_h; }
  const dirs = Array.isArray(f.dirs) ? f.dirs : [], logs = Array.isArray(f.logs) ? f.logs : [], ch = Array.isArray(f.channels) ? f.channels : [];
  if (dirs.length > MAX_ITEMS || logs.length > MAX_ITEMS) return { ok: false, why: `Tối đa ${MAX_ITEMS} thư mục và ${MAX_ITEMS} tệp nhật ký mỗi nhóm.` };
  const seen = new Set();
  for (const d of dirs) {
    const p = d && typeof d.path === 'string' ? d.path.trim() : '';
    if (!pathOk(p, false)) return { ok: false, why: `Thư mục "${String(p).slice(0, 80)}" không hợp lệ: cần đường dẫn đầy đủ (/var/www hoặc C:\\inetpub), không chứa < > & " ' hay *.` };
    if (seen.has('d' + p)) continue; seen.add('d' + p);
    out.dirs.push({ path: p, realtime: d.realtime === true, whodata: d.whodata === true, changes: d.changes === true });
  }
  for (const l of logs) {
    const p = l && typeof l.path === 'string' ? l.path.trim() : '';
    if (!pathOk(p, true)) return { ok: false, why: `Tệp nhật ký "${String(p).slice(0, 80)}" không hợp lệ: cần đường dẫn đầy đủ (/var/log/nginx/access.log hoặc C:\\logs\\app.log).` };
    if (!l || !Object.prototype.hasOwnProperty.call(FORMATS, l.format)) return { ok: false, why: `Định dạng của "${p.slice(0, 80)}" không hợp lệ.` };
    if (seen.has('l' + p)) continue; seen.add('l' + p);
    out.logs.push({ path: p, format: l.format });
  }
  for (const c of ch) {
    if (!Object.prototype.hasOwnProperty.call(CHANNELS, c)) return { ok: false, why: 'Kênh sự kiện Windows không hợp lệ.' };
    if (!out.channels.includes(c)) out.channels.push(c);
  }
  return { ok: true, form: out };
}

// sinh agent.conf: phần chung (đường dẫn Linux / macOS) + khối os="Windows" (đường dẫn C:\…, kênh sự kiện)
function toXml(f) {
  const block = (dirs, logs, extra, freq) => {
    const x = [];
    if (freq || dirs.length) {
      x.push('  <syscheck>');
      if (freq) x.push(`    <frequency>${freq * 3600}</frequency>`);
      for (const d of dirs) x.push(`    <directories check_all="yes"${d.realtime ? ' realtime="yes"' : ''}${d.whodata ? ' whodata="yes"' : ''}${d.changes ? ' report_changes="yes"' : ''}>${esc(d.path)}</directories>`);
      x.push('  </syscheck>');
    }
    for (const l of logs) x.push('  <localfile>', `    <log_format>${l.format}</log_format>`, `    <location>${esc(l.path)}</location>`, '  </localfile>');
    for (const c of extra) x.push('  <localfile>', '    <log_format>eventchannel</log_format>', `    <location>${esc(c)}</location>`, '  </localfile>');
    return x;
  };
  const head = '<!-- Tạo bởi VNCyberEye (Cấu hình giám sát › biểu mẫu). Sửa bằng biểu mẫu; sửa XML tay ở mục Nâng cao sẽ được giữ nguyên tới lần lưu biểu mẫu kế tiếp. -->';
  const common = block(f.dirs.filter(d => !isWin(d.path)), f.logs.filter(l => !isWin(l.path)), [], f.freq_h);
  const win = block(f.dirs.filter(d => isWin(d.path)), f.logs.filter(l => isWin(l.path)), f.channels, 0);
  const out = [head, '<agent_config>', ...common, '</agent_config>'];
  if (win.length) out.push('', '<agent_config os="Windows">', ...win, '</agent_config>');
  return out.join('\n') + '\n';
}

module.exports = { check, toXml, FORMATS, CHANNELS, FREQ_H, MAX_ITEMS };
