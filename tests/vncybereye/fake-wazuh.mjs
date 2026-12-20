// Wazuh API giả (HTTPS, chứng chỉ tự ký để console ghim đúng như thật): trả dữ liệu cố định, ghi lại mọi lệnh gọi.
// down = true → mọi lệnh trả 500 (giả lập API hỏng: console phải lùi về bản chụp trong indexer).
import https from 'node:https';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const NOW = Date.now();
const iso = (minAgo) => new Date(NOW - minAgo * 60e3).toISOString();
export const AGENTS = [
  { id: '000', name: 'wazuh.manager', status: 'active' },
  { id: '003', name: 'WEB01', ip: '10.66.0.10', status: 'active', os: { name: 'Amazon Linux', version: '2023', platform: 'amzn' }, version: 'Wazuh v4.14.11',
    lastKeepAlive: iso(1), dateAdd: iso(3000), group: ['default', 'web'] },
  { id: '005', name: 'SRV-SSH01', ip: '10.66.0.30', status: 'disconnected', os: { name: 'Amazon Linux', version: '2023', platform: 'amzn' }, version: 'Wazuh v4.14.11',
    lastKeepAlive: iso(40), dateAdd: iso(3000), group: ['default'] },
];
const SCA = [{ policy_id: 'cis_amazon_linux_2023', name: 'CIS Amazon Linux 2023 Benchmark v1.0.0', score: 51, pass: 49, fail: 46, invalid: 0, total_checks: 95, end_scan: iso(300) }];
const CHECKS = [{ id: 30001, title: 'Ensure AIDE is installed.', description: 'AIDE takes a snapshot of filesystem state.', rationale: 'Detect unauthorized changes <b>x</b>', remediation: 'Run: dnf install aide', result: 'failed' }];
const DAEMONS = { 'wazuh-analysisd': 'running', 'wazuh-remoted': 'running', 'wazuh-authd': 'running', 'wazuh-db': 'running', 'wazuh-modulesd': 'running',
  'wazuh-apid': 'running', 'wazuh-execd': 'running', 'wazuh-syscheckd': 'running', 'wazuh-logcollector': 'running', 'wazuh-monitord': 'running',
  'wazuh-clusterd': 'stopped', 'wazuh-csyslogd': 'stopped', 'wazuh-integratord': 'stopped', 'wazuh-maild': 'stopped', 'wazuh-agentlessd': 'stopped', 'wazuh-dbd': 'stopped' };

// bộ quy tắc + cấu hình nhóm (trang Thiết lập)
export const RULES = [
  { id: 100220, level: 12, description: 'Đăng nhập SSH thành công sau nhiều lần sai <img src=x onerror=window.__xss=1>', filename: 'vncybereye_rules.xml', relative_dirname: 'etc/rules', status: 'enabled', groups: ['authentication_success'], mitre: ['T1110'], details: { if_sid: '5715', frequency: '1' } },
  { id: 5716, level: 5, description: 'sshd: authentication failed.', filename: '0095-sshd_rules.xml', relative_dirname: 'ruleset/rules', status: 'enabled', groups: ['sshd', 'authentication_failed'], mitre: [], details: { if_sid: '5700' } },
];
export const files = { 'local_rules.xml': '<group name="local,">\n</group>\n', web: '<agent_config>\n  <localfile><location>/var/log/nginx/access.log</location><log_format>apache</log_format></localfile>\n  <syscheck><directories realtime="yes">/var/www</directories></syscheck>\n</agent_config>\n',
  default: '<agent_config>\n  <syscheck><frequency>21600</frequency><directories realtime="yes" report_changes="yes">/mo-phong/html</directories></syscheck>\n</agent_config>\n' };
export async function start() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fake-wazuh-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=wazuh.com',
    '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.crt')], { stdio: 'ignore' });
  const log = [];
  const st = { down: false };
  const srv = https.createServer({ key: fs.readFileSync(path.join(dir, 'k.pem')), cert: fs.readFileSync(path.join(dir, 'c.crt')) }, (rq, rs) => {
    log.push({ method: rq.method, url: rq.url });
    const send = (code, data) => { rs.writeHead(code, { 'Content-Type': 'application/json' }); rs.end(JSON.stringify(data)); };
    const items = (a) => send(200, { data: { affected_items: a, total_affected_items: a.length } });
    if (st.down) return send(500, { title: 'down' });
    const u = new URL(rq.url, 'https://x');
    if (u.pathname === '/security/user/authenticate') return send(200, { data: { token: 'tok' } });
    if (rq.headers.authorization !== 'Bearer tok') return send(401, {});
    if (rq.method === 'PUT' && u.pathname === '/agents/restart') {
      const a = AGENTS.find(x => x.id === u.searchParams.get('agents_list') && x.status === 'active');
      return items(a ? [a.id] : []);
    }
    const text = (t) => { rs.writeHead(200, { 'Content-Type': 'text/plain' }); rs.end(t); };
    const readBody = () => new Promise(r => { let b = ''; rq.on('data', c => { b += c; }); rq.on('end', () => r(b)); });
    if (rq.method === 'PUT' && u.pathname === '/rules/files/local_rules.xml') return readBody().then(b => {
      log[log.length - 1].body = b; log[log.length - 1].ctype = rq.headers['content-type'];
      if (!/<\/group>\s*$/.test(b)) return send(200, { error: 1, data: { total_failed_items: 1, failed_items: [{ error: { code: 1113, message: 'XML syntax error' } }] } });
      files['local_rules.xml'] = b; send(200, { error: 0, data: { total_failed_items: 0, affected_items: ['etc/rules/local_rules.xml'] } });
    });
    if (rq.method === 'PUT' && u.pathname === '/manager/analysisd/reload') return send(200, { error: 0, data: { total_failed_items: 0, affected_items: [{ name: 'manager' }] } });
    // tạo nhóm như Wazuh 4.14: POST /groups {group_id} → nhóm mới có agent.conf mặc định (chỉ chú thích)
    if (rq.method === 'POST' && u.pathname === '/groups') return readBody().then(b => { const g = JSON.parse(b || '{}').group_id;
      if (files[g] !== undefined || g === 'default') return send(400, { error: 1, title: 'Bad Request', detail: 'Group already exists' });
      files[g] = '<agent_config>\n\n  <!-- Shared agent configuration here -->\n\n</agent_config>\n'; send(200, { error: 0, message: `Group '${g}' created.` }); });
    if (rq.method === 'DELETE' && u.pathname === '/groups') { const g = u.searchParams.get('groups_list');
      return send(200, { error: 0, data: { total_affected_items: g === 'web' ? 1 : 0, affected_items: g === 'web' ? ['web'] : [] } }); }
    // như Wazuh 4.14: ghi agent.conf qua /groups/{g}/configuration (tệp nhóm chỉ đọc); XML sai → 400 mã 1113
    let gc = /^\/groups\/([\w.-]+)\/configuration$/.exec(u.pathname);
    if (rq.method === 'PUT' && gc) return readBody().then(b => { log[log.length - 1].body = b;
      if (!/<\/agent_config>\s*$/.test(b)) return send(400, { title: 'Bad Request', detail: 'XML syntax error', error: 1113 });
      files[gc[1]] = b; send(200, { error: 0, message: 'Agent configuration was successfully updated' }); });
    // gán / gỡ nhiều máy: PUT|DELETE /agents/group?group_id=&agents_list= (máy đã có → mã 1751; không có máy → 1701)
    if ((rq.method === 'PUT' || rq.method === 'DELETE') && u.pathname === '/agents/group') {
      const g = u.searchParams.get('group_id'); if (!g) return send(400, { detail: 'thiếu group_id' });
      const done = [], failed = [];
      for (const id of (u.searchParams.get('agents_list') || '').split(',')) {
        const a = AGENTS.find(x => x.id === id && id !== '000');
        if (!a) { failed.push({ error: { code: 1701, message: 'Agent does not exist' }, id: [id] }); continue; }
        a.group = a.group || ['default'];
        if (rq.method === 'PUT') { if (a.group.includes(g)) failed.push({ error: { code: 1751, message: 'Agent already belongs to specified group' }, id: [id] }); else { a.group.push(g); done.push(id); } }
        else if (g === 'default') failed.push({ error: { code: 1745, message: "Agent only belongs to 'default'" }, id: [id] });
        else if (a.group.includes(g)) { a.group = a.group.filter(x => x !== g); done.push(id); }
      }
      return send(200, { error: failed.length ? (done.length ? 2 : 1) : 0, data: { affected_items: done, total_affected_items: done.length, failed_items: failed, total_failed_items: failed.length } });
    }
    if (rq.method !== 'GET') return send(405, {});
    if (u.pathname === '/rules') { const q = u.searchParams; let r = RULES.filter(x => !q.get('relative_dirname') || x.relative_dirname === q.get('relative_dirname'));
      return send(200, { data: { affected_items: r, total_affected_items: r.length } }); }
    if (u.pathname === '/rules/files') return items(['cybereye_aiguard_rules.xml', 'local_rules.xml', 'vncybereye_rules.xml', 'vi_overwrite_rules.xml'].map(f => ({ filename: f, relative_dirname: 'etc/rules', status: 'enabled' })));
    if (u.pathname === '/rules/files/local_rules.xml') return text(files['local_rules.xml']);
    if (u.pathname === '/rules/files/vncybereye_rules.xml') return text('<group name="vi_lab,">\n</group>\n');
    let g = /^\/groups\/([\w.-]+)\/files\/agent\.conf$/.exec(u.pathname); if (g) return files[g[1]] !== undefined && !/\.xml$/.test(g[1]) ? text(files[g[1]]) : send(400, { error: 1, title: 'Bad Request', detail: 'Group does not exist' });
    if (u.pathname === '/groups/ai-guard/agents') return items([{ id: '007', name: 'KT-PC07', status: 'active', os: { name: 'Windows 11' } }, { id: '008', name: 'DEV-01', status: 'disconnected' }]);
    g = /^\/groups\/(default|web)\/agents$/.exec(u.pathname); if (g) return items(AGENTS.filter(a => (a.group || []).includes(g[1])));
    if (u.pathname === '/') return send(200, { data: { api_version: '4.14.11' } });
    if (u.pathname === '/agents') { const l = u.searchParams.get('agents_list'), q = u.searchParams.get('q');
      return items(AGENTS.filter(x => (!l || l.split(',').includes(x.id)) && (q !== 'id!=000' || x.id !== '000'))); }
    if (u.pathname === '/agents/summary/status') return send(200, { data: { connection: { active: 1, disconnected: 1, never_connected: 0, pending: 0, total: 2 } } });
    if (u.pathname === '/manager/status') return items([DAEMONS]);
    if (u.pathname === '/manager/configuration' && u.searchParams.get('section') === 'remote')   // bộ nhận syslog của thiết bị mạng (dạng trả về của Wazuh 4.14)
      return items([{ remote: [{ connection: 'secure', port: '1514', protocol: ['TCP'] }, { connection: 'syslog', port: '514', protocol: ['UDP'], 'allowed-ips': ['192.168.10.0/24'] }] }]);
    if (u.pathname === '/groups') return items(['default', 'web', ...Object.keys(files).filter(k => !['default', 'web'].includes(k) && !/\.xml$/.test(k))].map(name => ({ name, count: AGENTS.filter(x => x.id !== '000' && (x.group || []).includes(name)).length })));
    let m = /^\/sca\/(\d{3})$/.exec(u.pathname); if (m) return items(m[1] === '003' ? SCA : []);
    m = /^\/sca\/(\d{3})\/checks\/([\w.-]+)$/.exec(u.pathname); if (m) return items(CHECKS);
    send(404, {});
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  return { srv, log, st, url: `https://127.0.0.1:${srv.address().port}`, certFile: path.join(dir, 'c.crt') };
}
