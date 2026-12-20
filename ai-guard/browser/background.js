// CyberEye-aiguard (trình duyệt) — service worker: giữ cấu hình, gọi CyberEye-aiguard Gateway thay cho content script.
// Cấu hình do quản trị đặt qua chính sách Chrome/Edge (storage.managed): gatewayUrl, apiKey.
// Chưa có chính sách → đọc storage.local (trang Tuỳ chọn, chỉ dùng khi thử nghiệm).
'use strict';
importScripts('core.js');
const C = self.AIGuardCore;
const POLICY_TTL = 5 * 60 * 1000;
let policyMem = null, policyAt = 0;

async function config() {
  let m = {};
  try { m = await chrome.storage.managed.get(null); } catch (e) { /* không có chính sách */ }
  const l = await chrome.storage.local.get(['gatewayUrl', 'apiKey']);
  const managed = !!(m && m.gatewayUrl);
  return { gatewayUrl: (managed ? m.gatewayUrl : l.gatewayUrl) || '', apiKey: (managed ? m.apiKey : l.apiKey) || '', managed };
}

async function api(path, init = {}) {
  const c = await config();
  if (!c.gatewayUrl || !c.apiKey) throw new Error('extension chưa được cấu hình (gatewayUrl/apiKey)');
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 15000);
  try {
    const r = await fetch(c.gatewayUrl.replace(/\/+$/, '') + path, {
      ...init, signal: ctl.signal, cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-Api-Key': c.apiKey },
    });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.json();
  } finally { clearTimeout(t); }
}

async function policy(force) {
  if (!force && policyMem && Date.now() - policyAt < POLICY_TTL) return policyMem;
  try {
    policyMem = await api('/web/v1/policy'); policyAt = Date.now();
    await chrome.storage.local.set({ lastPolicy: policyMem, lastPolicyAt: policyAt });
    return policyMem;
  } catch (e) {
    const { lastPolicy } = await chrome.storage.local.get('lastPolicy');
    // Dùng chính sách gần nhất (vẫn chặn trang bị cấm khi mất mạng); chưa từng có → chặn theo mặc định an toàn.
    return Object.assign({ fail_closed: true, default_action: 'dlp', upload: 'scan', sites: [] }, lastPolicy || {}, { unreachable: String(e.message || e) });
  }
}

let lastUnreachableReport = 0;
async function report(kind, site, url) {
  try { await api('/web/v1/event', { method: 'POST', body: JSON.stringify({ kind, site, url }) }); } catch (e) { /* gateway không tới được: không báo được */ }
}

async function handle(msg, sender) {
  const url = (sender && sender.tab && sender.tab.url) || msg.url || '';
  switch (msg.t) {
    case 'policy': {
      const p = await policy(false);
      return { policy: p, site: C.siteFor(msg.host, p) };
    }
    case 'check': {
      const p = await policy(false);
      try {
        return await api('/web/v1/check', { method: 'POST', body: JSON.stringify({
          metadata: { site: msg.host, url, kind: msg.kind }, text: msg.text || '', files: msg.files || undefined }) });
      } catch (e) {
        if (Date.now() - lastUnreachableReport > 60000) { lastUnreachableReport = Date.now(); report('gateway_unreachable', msg.host, url); }
        return C.onGatewayError(p, String(e.message || e));
      }
    }
    case 'event':
      await report(msg.kind, msg.host, url);
      return { ok: true };
    case 'status': {
      const c = await config(), p = await policy(true);
      return { managed: c.managed, configured: !!(c.gatewayUrl && c.apiKey), gatewayUrl: c.gatewayUrl, user: p.user, unreachable: p.unreachable || '' };
    }
  }
  return { error: 'lệnh lạ' };
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  handle(msg, sender).then(reply, e => reply({ error: String((e && e.message) || e) }));
  return true; // trả lời bất đồng bộ
});

chrome.runtime.onInstalled.addListener(() => { policy(true).then(() => report('extension_started', 'browser', '')); });
chrome.storage.onChanged.addListener(() => { policyAt = 0; });
