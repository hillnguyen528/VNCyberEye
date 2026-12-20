// VNCyberEye — phát bộ cài Wazuh agent + script cài cho máy trong mạng nội bộ (không cần Internet, không cần đăng nhập dashboard).
// CHỈ phát đúng các tệp có tên trong manifest.json (wazuh/fetch-agent-packages.sh tạo, đã kiểm SHA-512 với Wazuh) và 3 script
// cố định trong vncybereye/packs. Không có đường dẫn do người dùng ghép → không đọc được tệp nào khác.
// Không tệp nào chứa bí mật: mật khẩu đăng ký chỉ nằm trong lệnh cài mà quản trị viên chép từ trang đã đăng nhập.
// Máy cài kiểm SHA-256 của MỌI tệp với giá trị trong lệnh đó (xem packs/agent-linux.sh), nên tải qua chứng chỉ tự ký vẫn an toàn.
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const SCRIPTS = { 'agent-linux.sh': 'agent-linux.sh', 'host-setup.sh': 'host-setup.sh', 'host-setup-windows.ps1': 'host-setup-windows.ps1' };
const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/;

function makeDownloads({ dir, packsDir }) {
  let cache = null;   // { mtime, manifest, raw, sha }
  function manifest() {
    const f = path.join(dir, 'manifest.json');
    let st; try { st = fs.statSync(f); } catch (e) { return null; }
    if (cache && cache.mtime === st.mtimeMs) return cache;
    try {
      const raw = fs.readFileSync(f);
      const m = JSON.parse(raw.toString('utf8'));
      if (!m || typeof m.version !== 'string' || !m.files || typeof m.files !== 'object') return null;
      cache = { mtime: st.mtimeMs, manifest: m, sha: crypto.createHash('sha256').update(raw).digest('hex') };
      return cache;
    } catch (e) { return null; }
  }
  const sha = (file) => { try { return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'); } catch (e) { return null; } };
  // tệp → { file, type } hoặc null
  function resolve(name) {
    if (typeof name !== 'string' || !NAME.test(name)) return null;
    if (name === 'manifest.json') return manifest() ? { file: path.join(dir, name), type: 'application/json' } : null;
    if (Object.prototype.hasOwnProperty.call(SCRIPTS, name)) return { file: path.join(packsDir, SCRIPTS[name]), type: /\.ps1$/.test(name) ? 'text/plain; charset=utf-8' : 'text/x-sh; charset=utf-8' };
    const m = manifest();
    if (!m || !Object.prototype.hasOwnProperty.call(m.manifest.files, name)) return null;
    return { file: path.join(dir, name), type: 'application/octet-stream' };
  }
  // cho trang Thêm máy: phiên bản, danh sách bộ cài (sha256/size/os/arch), mã kiểm của manifest và 2 script
  function info() {
    const m = manifest();
    return {
      ready: !!m, version: m ? m.manifest.version : null, manifest: m ? m.sha : null, files: m ? m.manifest.files : {},
      scripts: Object.fromEntries(Object.keys(SCRIPTS).map(k => [k, sha(path.join(packsDir, SCRIPTS[k]))])),
    };
  }
  return { resolve, info };
}

module.exports = { makeDownloads };
