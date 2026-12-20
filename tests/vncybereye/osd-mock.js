// Giả lập phần OpenSearch Dashboards mà plugin VNCyberEye (phía máy chủ) dùng: router, context (asCurrentUser, wazuh_core), response.
// Cho phép chạy đúng vncybereye/server/index.js ngoài Wazuh dashboard để kiểm thử.
'use strict';
const Module = require('module');
const http = require('http'), https = require('https');

// @osd/config-schema chỉ có trong Wazuh dashboard: thay bằng bản ghi lại cấu trúc để kiểm tra route nào có kiểm tra đầu vào
const schema = {
  string: (o) => ({ t: 'string', o }), recordOf: (k, v) => ({ t: 'record', k, v }), object: (p, o) => ({ t: 'object', p, o }),
  arrayOf: (v, o) => ({ t: 'array', v, o }), maybe: (v) => ({ t: 'maybe', v }), oneOf: (v) => ({ t: 'oneOf', v }), literal: (v) => ({ t: 'literal', v }),
  boolean: () => ({ t: 'boolean' }), number: () => ({ t: 'number' }), nullable: (v) => ({ t: 'nullable', v }),
};
// kiểm tra như @osd/config-schema (đủ cho các kiểu plugin dùng): sai → OSD trả 400 trước khi vào handler
function check(sc, v) {
  switch (sc.t) {
    case 'string': return typeof v === 'string' && (!sc.o || !sc.o.maxLength || v.length <= sc.o.maxLength);
    case 'literal': return v === sc.v;
    case 'boolean': return typeof v === 'boolean';
    case 'number': return typeof v === 'number' && Number.isFinite(v);
    case 'nullable': return v === null || check(sc.v, v);
    case 'maybe': return v === undefined || check(sc.v, v);
    case 'oneOf': return sc.v.some(x => check(x, v));
    case 'array': return Array.isArray(v) && (!sc.o || ((sc.o.minSize || 0) <= v.length && v.length <= (sc.o.maxSize || Infinity))) && v.every(x => check(sc.v, x));
    case 'record': return v && typeof v === 'object' && Object.entries(v).every(([k, x]) => check(sc.k, k) && check(sc.v, x));
    case 'object': return v && typeof v === 'object' && !Array.isArray(v) && ((sc.o && sc.o.unknowns === 'allow') || Object.keys(v).every(k => k in sc.p)) && Object.entries(sc.p).every(([k, x]) => check(x, v[k]));
  }
  return false;
}
const origLoad = Module._load;
// js-yaml: đúng bản OSD 2.19.7 dùng (chép từ image wazuh-dashboard, tests/vncybereye/vendor/) — kiểm thử không cần mạng / npm
const YAML = require('path').join(__dirname, 'vendor', 'js-yaml.js');
Module._load = function (req, ...a) { return req === '@osd/config-schema' ? { schema } : req === 'js-yaml' ? origLoad.call(this, YAML, ...a) : origLoad.call(this, req, ...a); };

function loadPlugin() {
  delete require.cache[require.resolve('../../vncybereye/server/index.js')];
  delete require.cache[require.resolve('../../vncybereye/server/api.js')];
  delete require.cache[require.resolve('../../vncybereye/server/audit.js')];
  delete require.cache[require.resolve('../../vncybereye/server/download.js')];
  const routes = [];
  const router = { get: (o, h) => routes.push(Object.assign({ method: 'GET', h }, o)), post: (o, h) => routes.push(Object.assign({ method: 'POST', h }, o)) };
  // nhật ký hoạt động ghi vào thư mục tạm của lần chạy kiểm thử (không đụng /var/log)
  if (!process.env.VCE_AUDIT_DIR) process.env.VCE_AUDIT_DIR = require('fs').mkdtempSync(require('path').join(require('os').tmpdir(), 'vce-audit-'));
  const hooks = {};
  const http = { createRouter: () => router, registerOnPreRouting: (f) => { hooks.preRouting = f; }, registerOnPreResponse: (f) => { hooks.preResponse = f; },
    auth: { get: (rq) => (rq.__auth ? { status: 'authenticated', state: { authInfo: rq.__auth } } : { status: 'unknown' }) } };
  const p = require('../../vncybereye/server/index.js').plugin();
  p.setup({ http }, { wazuhCore: {} });
  routes.hooks = hooks; routes.plugin = p;
  return routes;
}

const res = {
  ok: (o) => ({ status: 200, body: o.body, headers: o.headers }),
  notFound: (o) => ({ status: 404, body: o.body }),
  unauthorized: (o) => ({ status: 401, body: o.body }),
  forbidden: (o) => ({ status: 403, body: o.body }),
  custom: (o) => {   // như OSD thật: lỗi phải có { message: chuỗi }, không thì OSD trả 500
    if (o.statusCode >= 400 && !(o.body && typeof o.body.message === 'string')) return { status: 500, body: { message: 'An internal server error occurred.' } };
    return { status: o.statusCode, body: o.body, headers: o.headers };
  },
};

// ctx: indexer = hàm (method, path, body) → {status, body}; wazuh = { request(method, path, params, token) → {status, data} | throw {response} }
function context({ indexer, wazuh, hosts = [{ id: 'default' }] }) {
  const calls = { internal: 0, authenticate: [], wz: [] };
  const transport = { request: async ({ method, path, body }) => {
    const r = await indexer(method, path, body);
    if (r.status >= 400) { const e = new Error('indexer ' + r.status); e.meta = { statusCode: r.status, body: r.body }; throw e; }
    return { statusCode: r.status, body: r.body };
  } };
  const ctx = {
    core: { opensearch: { client: { asCurrentUser: { transport } } } },
    wazuh_core: {
      manageHosts: { get: async () => hosts },
      serverAPIClient: {
        get asInternalUser() { calls.internal++; throw new Error('asInternalUser không được dùng'); },
        asScoped: () => ({ authenticate: async (id) => { calls.authenticate.push(id); return 'tok-run-as'; } }),
        _request: async (method, path, data, opts) => {
          calls.wz.push({ method, path, params: data.params, opts, body: data.body, headers: data.headers });
          const r = await wazuh(method, path, data.params, opts.token, data);
          if (r.status >= 400) { const e = new Error('wz ' + r.status); e.response = { status: r.status, data: r.data }; throw e; }
          return r;
        },
      },
    },
  };
  return { ctx, calls };
}

async function call(routes, ctx, method, url, { headers = {}, body } = {}) {
  const u = new URL(url, 'http://x');
  const r = routes.find(x => x.method === method && x.path === u.pathname);
  if (!r) return { status: 404, body: { error: 'không có route' } };
  const q = Object.fromEntries(u.searchParams);
  if ((r.validate.query && !check(r.validate.query, q)) || (r.validate.body && !check(r.validate.body, body))) return { status: 400, body: { message: 'đầu vào không hợp lệ' } };
  return r.h(ctx, { headers, query: Object.fromEntries(u.searchParams), body }, res);
}

// Cầu nối tới indexer giả (HTTP, Basic auth = người đang đăng nhập) và Wazuh API giả (HTTPS tự ký)
const httpIndexer = (url, auth) => (method, path, body) => new Promise((resolve, reject) => {
  const data = body ? JSON.stringify(body) : null;
  const r = http.request(new URL(url + path), { method, auth, headers: data ? { 'Content-Type': 'application/json' } : {} }, (x) => {
    let d = ''; x.on('data', c => { d += c; }); x.on('end', () => { let j = null; try { j = JSON.parse(d); } catch (e) { /* */ } resolve({ status: x.statusCode, body: j }); });
  });
  r.on('error', reject); if (data) r.write(data); r.end();
});
// body/content-type gửi nguyên dạng như axios; phản hồi không phải JSON (raw=true) trả về dạng chữ như axios
const httpsWazuh = (url) => (method, path, params, token, data = {}) => new Promise((resolve, reject) => {
  const u = new URL(url + path); for (const [k, v] of Object.entries(params || {})) u.searchParams.set(k, v);
  const go = (tok) => https.request(u, { method, rejectUnauthorized: false, headers: Object.assign({ Authorization: 'Bearer ' + tok }, data.headers || {}) }, (x) => {
    let d = ''; x.on('data', c => { d += c; }); x.on('end', () => { let j = d; try { j = JSON.parse(d); } catch (e) { /* chữ thô */ } resolve({ status: x.statusCode, data: j }); });
  }).on('error', reject).end(data.body === undefined ? undefined : data.body);
  go(token === 'tok-run-as' ? 'tok' : token);
});

module.exports = { loadPlugin, context, call, res, httpIndexer, httpsWazuh };
