// VNCyberEye — plugin phía máy chủ của Wazuh dashboard: API /api/vncybereye/* cho các trang quản trị tiếng Việt.
// Chạy NGAY TRONG Wazuh dashboard: cùng địa chỉ, cùng phiên đăng nhập, cùng phân quyền.
//  - Indexer: context.core.opensearch.client.asCurrentUser (quyền của người đang đăng nhập; viewer vẫn chỉ đọc).
//  - Wazuh API: token run_as của chính người đó (cookie wz-token do Wazuh tạo; chưa có thì xin token mới cho đúng người đó).
//  - Lệnh thay đổi (khởi động lại agent, cập nhật xử lý cảnh báo): POST → OSD bắt buộc header osd-xsrf (chống CSRF); chỉ vai trò all_access/admin; ghi nhật ký.
'use strict';
const { schema } = require('@osd/config-schema');   // có sẵn trong Wazuh dashboard
const { makeApi, RANGES } = require('./api');
const { makeAudit, clientIp } = require('./audit');
const { makeAiPolicy } = require('./aipolicy');
const { makeDownloads } = require('./download');
const path = require('path');

const cookieOf = (h, name) => { const m = new RegExp('(?:^|;\\s*)' + name + '=([^;]*)').exec(String(h || '')); return m ? decodeURIComponent(m[1]) : null; };

exports.plugin = () => {
  let wazuhCore = null, audit = null;
  return {
    setup(core, plugins) {
      wazuhCore = plugins.wazuhCore;
      const router = core.http.createRouter();

      // ---------- nhật ký hoạt động: MỌI yêu cầu của người dùng tới dashboard (cả trang Wazuh gốc), ghi sau khi có kết quả ----------
      audit = makeAudit({ dir: process.env.VCE_AUDIT_DIR || '/var/log/vncybereye' });
      // chính sách AI: thư mục nhóm ai-guard gắn chung với manager; khoá CÔNG KHAI để kiểm chữ ký (khoá bí mật không bao giờ ở đây)
      const aip = makeAiPolicy({ dir: process.env.VCE_AIGUARD_DIR || '/usr/share/wazuh-dashboard/data/vncybereye/ai-guard-group', pubKey: process.env.AIGUARD_PUBKEY,
        template: process.env.VCE_AIGUARD_TEMPLATE || '/usr/share/wazuh-dashboard/data/vncybereye/aiguard-policy.mau.yml' });   // bản mẫu khi nhóm chưa có chính sách
      // bộ cài agent cho máy trong mạng nội bộ (wazuh/fetch-agent-packages.sh tải về máy chủ)
      const dl = makeDownloads({ dir: process.env.VCE_AGENT_PKG_DIR || '/usr/share/wazuh-dashboard/data/vncybereye/agent-packages', packsDir: path.join(__dirname, '..', 'packs') });
      // KHÔNG cần đăng nhập: máy sắp cài chưa có tài khoản. Chỉ phát tệp trong danh mục (download.js), không bí mật; lượt tải vẫn vào nhật ký hoạt động.
      router.get({ path: '/api/vncybereye/tai/{name}', validate: { params: schema.object({ name: schema.string({ maxLength: 80 }) }) }, options: { authRequired: false } }, async (ctx, request, res) => {
        const f = dl.resolve(request.params.name);
        let st = null; try { st = f && require('fs').statSync(f.file); } catch (e) { st = null; }
        if (!st || !st.isFile()) return res.notFound({ body: { message: 'Không có tệp này trên máy chủ VNCyberEye.' } });
        return res.ok({ body: require('fs').createReadStream(f.file), headers: { 'content-type': f.type, 'content-length': String(st.size),
          'content-disposition': 'attachment; filename="' + request.params.name + '"', 'x-content-type-options': 'nosniff', 'cache-control': 'no-store' } });
      });
      const notes = new Map(), started = new Map();   // theo request.id: ghi chú đối tượng của route VNCyberEye, thời điểm bắt đầu
      const note = (request, n) => { if (request && request.id) notes.set(request.id, n); };
      if (core.http.registerOnPreRouting) core.http.registerOnPreRouting((request, response, t) => { started.set(request.id, Date.now()); return t.next(); });
      core.http.registerOnPreResponse((request, response, t) => {
        try {
          const a = core.http.auth && core.http.auth.get ? core.http.auth.get(request) : null;
          const info = (a && a.state && a.state.authInfo) || {};
          const roles = [].concat(info.roles || [], info.backend_roles || []);
          const u = request.url || {};
          const query = u.searchParams ? Object.fromEntries(u.searchParams) : (u.query || {});
          const sock = request.socket && request.socket.socket;
          const t0 = started.get(request.id);
          let who = info.user_name, inner = null;
          // Chỉ đọc ĐÚNG các trường cần từ thân yêu cầu gốc (đã được OSD đọc sẵn), không bao giờ ghi cả thân:
          // · đăng nhập: route chạy TRƯỚC khi có phiên → tên tài khoản đã gõ (username; KHÔNG BAO GIỜ mật khẩu)
          // · /api/request (trang Wazuh gốc gọi Wazuh API qua đây): phương thức + đường dẫn Wazuh API thật
          if ((!who && /^\/auth\/(login|logout)$/.test(u.pathname || '')) || u.pathname === '/api/request') {
            const rawReq = Object.getOwnPropertySymbols(request).map(k => request[k]).find(v => v && typeof v === 'object' && 'payload' in v);
            const pl = (rawReq && rawReq.payload) || {};
            if (u.pathname === '/api/request') inner = { method: typeof pl.method === 'string' ? pl.method.slice(0, 8) : '', path: typeof pl.path === 'string' ? pl.path.slice(0, 200) : '' };
            else if (typeof pl.username === 'string' && pl.username) who = pl.username.slice(0, 64);
          }
          audit.record({ inner, user: who, roles, admin: roles.includes('all_access') || roles.includes('admin'),
            ip: clientIp(request.headers, sock && sock.remoteAddress), method: request.route ? request.route.method : request.method,
            pathname: u.pathname || '', query, status: response.statusCode, ms: t0 ? Date.now() - t0 : 0, note: notes.get(request.id) });
        } catch (e) { console.error(new Date().toISOString(), 'VNCyberEye AUDIT lỗi', e.message); }
        finally { notes.delete(request.id); started.delete(request.id); }
        return t.next();
      });

      async function deps(ctx, request) {
        const os = ctx.core.opensearch.client.asCurrentUser;
        const idx = async (method, path, _auth, body) => {
          try { const r = await os.transport.request({ method, path, body }); return { status: r.statusCode, body: r.body }; }
          catch (e) { return { status: (e.meta && e.meta.statusCode) || 502, body: e.meta && e.meta.body }; }
        };
        const client = ctx.wazuh_core && ctx.wazuh_core.serverAPIClient;
        let hostID = cookieOf(request.headers.cookie, 'wz-api'), token = cookieOf(request.headers.cookie, 'wz-token'), tokenP = null;   // tokenP: các lời gọi song song chờ chung MỘT lần xin token
        // body/ctype: chỉ cho lệnh ghi tệp cấu hình (XML gửi nguyên dạng application/octet-stream như Wazuh API yêu cầu)
        const wz = async (method, path, body, ctype) => {
          if (!client) return null;
          try {
            if (!hostID) { const hosts = await ctx.wazuh_core.manageHosts.get(); hostID = hosts && hosts[0] && hosts[0].id; }
            if (!hostID) return null;
            if (!token) { tokenP = tokenP || client.asScoped(ctx, request).authenticate(hostID); try { token = await tokenP; } finally { tokenP = null; } }
            const [p, qs] = path.split('?');
            const data = { params: Object.fromEntries(new URLSearchParams(qs || '')) };
            if (body !== undefined) { data.body = body; data.headers = { 'content-type': ctype || 'application/json' }; }
            const r = await client._request(method, p, data, { apiHostID: hostID, token });
            return { status: r.status, body: r.data };
          } catch (e) {
            if (e.response) { if (e.response.status === 401) token = null; return { status: e.response.status, body: e.response.data }; }
            console.error(new Date().toISOString(), 'VNCyberEye Wazuh API', e.message); return null;
          }
        };
        const info = await idx('GET', '/_plugins/_security/authinfo');
        const roles = info.status === 200 ? [].concat(info.body.roles || [], info.body.backend_roles || []) : [];
        const s = { user: info.status === 200 ? info.body.user_name : '?', admin: roles.includes('all_access') || roles.includes('admin') };
        return { s, api: makeApi({ idx, wz, managerAddr: process.env.MANAGER_PUBLIC_ADDR || '', aip, dl, enrollPass: /^[A-Za-z0-9._-]{12,64}$/.test(process.env.AGENT_ENROLL_PASSWORD || '') ? process.env.AGENT_ENROLL_PASSWORD : '' }) };
      }
      // OSD bắt buộc phản hồi lỗi (>= 400) có dạng { message } — thiếu là thành 500
      const reply = (res, r) => {
        const msg = r.body && (r.body.message || r.body.error);
        if (r.status === 401) return res.unauthorized({ body: { message: 'Phiên đăng nhập đã hết hạn' } });
        if (r.status === 403) return res.forbidden({ body: { message: msg && /quản trị/.test(msg) ? msg : 'Tài khoản của bạn không có quyền xem mục này.' } });
        if (r.status >= 400) return res.custom({ statusCode: r.status, body: { message: String(msg || 'Lỗi ' + r.status) } });
        return res.custom({ statusCode: r.status, body: r.body, headers: { 'cache-control': 'no-store' } });
      };
      const GET = {
        me: async (d) => ({ status: 200, body: { user: d.s.user, admin: d.s.admin, ranges: RANGES, settings: (await d.api.settingsRead(d.s)).values } }),
        overview: (d, q) => d.api.overview(d.s, q), alerts: (d, q) => d.api.alerts(d.s, q), alert: (d, q) => d.api.alertOne(d.s, q),
        agents: (d) => d.api.agents(d.s), ai: (d, q) => d.api.ai(d.s, q), agent: (d, q) => d.api.agentOne(d.s, q),
        vulns: (d, q) => d.api.vulns(d.s, q), sca: (d) => d.api.scaAll(), 'sca/checks': (d, q) => d.api.scaChecks(q),
        fim: (d, q) => d.api.fim(d.s, q), health: (d) => d.api.health(d.s), enroll: (d, q, rq) => d.api.enroll(d.s, rq), triage: (d, q) => d.api.triageGet(d.s, q),
        rules: (d, q) => d.api.rules(d.s, q), 'rules/file': (d, q) => d.api.ruleFile(d.s, q), groups: (d) => d.api.groups(d.s), group: (d, q) => d.api.groupOne(d.s, q),
        'config/history': (d, q) => d.api.cfgHistory(d.s, q), audit: (d, q) => d.api.audit(d.s, q), 'ai-policy': (d) => d.api.aiPolicy(d.s), settings: (d) => d.api.settingsGet(d.s), packs: (d) => d.api.packs(d.s),
      };
      for (const [name, fn] of Object.entries(GET)) {
        router.get({ path: '/api/vncybereye/' + name, validate: { query: schema.recordOf(schema.string(), schema.string({ maxLength: 300 })) } }, async (ctx, request, res) => {
          try {
            const q = new URLSearchParams(request.query || {});
            return reply(res, await fn(await deps(ctx, request), q, { headers: request.headers }));
          } catch (e) {
            console.error(new Date().toISOString(), 'VNCyberEye lỗi', name, e.message);
            return res.custom({ statusCode: 502, body: { message: 'Không kết nối được kho dữ liệu. Thử lại sau ít phút.' } });
          }
        });
      }
      router.post({ path: '/api/vncybereye/agent/restart', validate: { body: schema.object({ id: schema.string({ maxLength: 8 }) }) } }, async (ctx, request, res) => {
        note(request, { target: 'agent=' + String(request.body.id).slice(0, 8) });
        const d = await deps(ctx, request);
        return reply(res, await d.api.restartAgent(d.s, request.body || {}));
      });
      // xử lý cảnh báo: chỉ quản trị viên (kiểm tra trong api.triageSet), osd-xsrf bắt buộc, ghi nhật ký kiểm toán
      const ID = schema.string({ maxLength: 80 });
      router.post({ path: '/api/vncybereye/triage', validate: { body: schema.object({
        items: schema.arrayOf(schema.object({ id: ID, index: ID }), { minSize: 1, maxSize: 100 }),
        status: schema.maybe(schema.oneOf([schema.literal('moi'), schema.literal('dang'), schema.literal('dong')])),
        conclusion: schema.maybe(schema.oneOf([schema.literal('that'), schema.literal('nham'), schema.literal('vo_hai')])),
        assign: schema.maybe(schema.oneOf([schema.literal('me'), schema.literal('none')])),
        note: schema.maybe(schema.string({ maxLength: 2000 })),
      }) } }, async (ctx, request, res) => {
        const b = request.body || {};
        note(request, { target: `${b.items.length} cảnh báo`, detail: ['status', 'conclusion', 'assign'].filter(k => b[k]).map(k => `${k}=${b[k]}`).concat(b.note ? ['ghi chú'] : []).join(' ') });
        try { const d = await deps(ctx, request); return reply(res, await d.api.triageSet(d.s, b)); }
        catch (e) {
          console.error(new Date().toISOString(), 'VNCyberEye lỗi triage', e.message);
          return res.custom({ statusCode: 502, body: { message: 'Không kết nối được kho dữ liệu. Thử lại sau ít phút.' } });
        }
      });
      // sửa quy tắc / cấu hình giám sát: chỉ quản trị viên (kiểm tra trong api), osd-xsrf bắt buộc, ghi nhật ký kiểm toán + lịch sử phiên bản
      const NAME = schema.string({ maxLength: 90 }), XML = schema.string({ maxLength: 512 * 1024 });
      const POST = {
        'rules/file': [schema.object({ name: NAME, content: XML }), (d, b) => d.api.ruleSave(d.s, b)],
        group: [schema.object({ name: NAME, content: schema.maybe(XML), create: schema.maybe(schema.boolean()), remove: schema.maybe(schema.boolean()), agent: schema.maybe(schema.string({ maxLength: 8 })), member: schema.maybe(schema.boolean()),
          agents: schema.maybe(schema.arrayOf(schema.string({ maxLength: 8 }), { maxSize: 500 })),
          form: schema.maybe(schema.object({ freq_h: schema.maybe(schema.number()),
            dirs: schema.maybe(schema.arrayOf(schema.object({ path: schema.string({ maxLength: 260 }), realtime: schema.maybe(schema.boolean()), whodata: schema.maybe(schema.boolean()), changes: schema.maybe(schema.boolean()) }), { maxSize: 50 })),
            logs: schema.maybe(schema.arrayOf(schema.object({ path: schema.string({ maxLength: 260 }), format: schema.string({ maxLength: 20 }) }), { maxSize: 50 })),
            channels: schema.maybe(schema.arrayOf(schema.string({ maxLength: 90 }), { maxSize: 20 })) })) }),
          (d, b) => d.api.groupSave(d.s, b)],
        // chính sách = base64 của ĐÚNG các byte đã ký (không qua chuyển mã chữ); chữ ký = base64 64 byte
        settings: [schema.object({ seq: schema.maybe(schema.nullable(schema.string({ maxLength: 40 }))), values: schema.object({
          manager_addr: schema.maybe(schema.string({ maxLength: 253 })), default_hours: schema.maybe(schema.number()), alert_min: schema.maybe(schema.number()),
          urgent_min: schema.maybe(schema.number()), refresh_sec: schema.maybe(schema.number()), notice: schema.maybe(schema.string({ maxLength: 300 })),
          notice_kind: schema.maybe(schema.string({ maxLength: 8 })) }) }), (d, b) => d.api.settingsSave(d.s, b)],
        'ai-policy': [schema.object({ name: schema.maybe(schema.string({ maxLength: 120 })), policy: schema.string({ maxLength: 360 * 1024 }), sig: schema.string({ maxLength: 200 }), force: schema.maybe(schema.boolean()),
          base: schema.maybe(schema.nullable(schema.string({ maxLength: 64 }))) }), (d, b) => d.api.aiPolicySave(d.s, b)],
        pack: [schema.object({ id: schema.string({ maxLength: 40 }), agents: schema.maybe(schema.arrayOf(schema.string({ maxLength: 8 }), { maxSize: 500 })),
          member: schema.maybe(schema.boolean()), overwrite: schema.maybe(schema.boolean()) }), (d, b) => d.api.packApply(d.s, b)],
        // soạn bản từ biểu mẫu: KHÔNG ghi gì, chỉ trả đúng các byte để trình duyệt ký (giá trị kiểm trong aipolicy.applyForm)
        'ai-policy/draft': [schema.object({ form: schema.object({}, { unknowns: 'allow' }) }), (d, b) => d.api.aiPolicyDraft(d.s, b)],
      };
      for (const [name, [body, fn]] of Object.entries(POST)) {
        router.post({ path: '/api/vncybereye/' + name, validate: { body }, options: { body: { maxBytes: 1024 * 1024 } } }, async (ctx, request, res) => {
          const b = request.body || {};
          note(request, { target: String(b.name || b.id || '').slice(0, 90), detail: name === 'pack' ? `${b.member === false ? 'gỡ máy khỏi' : 'bật'} gói${Array.isArray(b.agents) ? ` (${b.agents.length} máy: ${b.agents.slice(0, 20).join(',').slice(0, 120)})` : ''}${b.overwrite ? ', thay cấu hình nhóm đã sửa tay' : ''}` : name === 'settings' ? 'đổi: ' + Object.keys(b.values || {}).join(', ').slice(0, 200) : name === 'ai-policy' ? `áp dụng chính sách (${Buffer.byteLength(String(b.policy), 'base64')} byte)${b.force ? ', bản không mới hơn' : ''}` : b.remove ? 'xoá nhóm' : b.create ? 'tạo nhóm' : b.agent !== undefined ? `${b.member ? 'thêm' : 'gỡ'} máy ${String(b.agent).slice(0, 8)}` : Array.isArray(b.agents) ? `${b.member ? 'thêm' : 'gỡ'} ${b.agents.length} máy: ${b.agents.slice(0, 20).join(',').slice(0, 120)}`
            : b.form !== undefined ? `sửa bằng biểu mẫu (${(b.form.dirs || []).length} thư mục, ${(b.form.logs || []).length} tệp nhật ký, ${(b.form.channels || []).length} kênh Windows)`
            : b.content !== undefined ? `sửa nội dung (${String(b.content).length} byte)` : '' });
          try { const d = await deps(ctx, request); return reply(res, await fn(d, b)); }
          catch (e) {
            console.error(new Date().toISOString(), 'VNCyberEye lỗi', name, e.message);
            return res.custom({ statusCode: 502, body: { message: 'Không kết nối được Wazuh. Thử lại sau ít phút.' } });
          }
        });
      }
      return {};
    },
    start() { return {}; },
    stop() { if (audit) audit.stop(); },
  };
};
