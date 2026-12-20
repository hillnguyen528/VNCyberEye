// CyberEye-aiguard (trình duyệt) — logic thuần, không đụng DOM: dùng chung cho content script, service worker và test Node.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.AIGuardCore = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // Khớp trang giống hệt gateway (WebConfig.site trong gateway_web.go): tên miền + tên miền con, khớp dài nhất thắng.
  function siteFor(host, policy) {
    host = String(host || '').toLowerCase().replace(/\.$/, '').replace(/:\d+$/, '');
    const sites = (policy && policy.sites) || [];
    let best = null;
    for (const s of sites) {
      if ((host === s.match || host.endsWith('.' + s.match)) && (!best || s.match.length > best.match.length)) best = s;
    }
    if (best) return best;
    const dflt = (policy && policy.default_action) || 'dlp';
    return { match: host, name: host, action: dflt, upload: (policy && policy.upload) || 'scan' };
  }

  // FNV-1a 32 bit: khoá cache theo nội dung, không giữ văn bản gốc trong bộ nhớ lâu hơn cần thiết.
  function hash(s) {
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    return h.toString(16) + ':' + s.length;
  }

  function norm(s) { return String(s || '').replace(/ /g, ' ').trim(); }

  class VerdictCache {
    constructor(ttlMs = 10 * 60 * 1000, max = 300) { this.ttl = ttlMs; this.max = max; this.m = new Map(); }
    get(text) {
      const k = hash(norm(text)), v = this.m.get(k);
      if (!v) return null;
      if (Date.now() - v.at > this.ttl) { this.m.delete(k); return null; }
      return v.v;
    }
    set(text, v) {
      const k = hash(norm(text));
      this.m.delete(k); this.m.set(k, { v, at: Date.now() });
      while (this.m.size > this.max) this.m.delete(this.m.keys().next().value);
    }
  }

  // Quyết định lúc người dùng bấm gửi. hold = chưa có kết quả kiểm tra → chặn tạm, kiểm tra rồi gửi lại.
  function decide(cached) {
    if (!cached) return { action: 'hold' };
    switch (cached.verdict) {
      case 'allow': case 'alert': return { action: 'send' };
      case 'redact': return typeof cached.text === 'string' ? { action: 'redact', text: cached.text, message: cached.message } : { action: 'block', message: cached.message };
      default: return { action: 'block', message: cached.message || 'Nội dung bị chặn' };
    }
  }

  // Không liên lạc được gateway: theo chính sách fail_closed (mặc định chặn).
  function onGatewayError(policy, err) {
    const closed = !policy || policy.fail_closed !== false;
    return closed
      ? { verdict: 'block', reason: 'gateway_unreachable', message: 'Không kiểm tra được nội dung (không liên lạc được CyberEye-aiguard Gateway: ' + err + '). Nội dung chưa được gửi.' }
      : { verdict: 'allow', degraded: true };
  }

  // Phím gửi: Enter (hoặc Ctrl/⌘+Enter); Shift+Enter là xuống dòng; đang gõ IME (tiếng Việt Telex) thì không phải gửi.
  function isSendKey(e) {
    return e.key === 'Enter' && !e.shiftKey && !e.altKey && !e.isComposing && e.keyCode !== 229;
  }

  const SEND_RE = /(^|[\s_-])(send|submit|gửi|sent|prompt-submit|composer-submit|send-button)([\s_-]|$)/i;
  function looksLikeSend(attrs) {
    return ['aria-label', 'data-testid', 'title', 'name', 'id', 'class'].some(k => attrs[k] && SEND_RE.test(String(attrs[k]).replace(/([a-z])([A-Z])/g, '$1-$2')));
  }

  return { siteFor, hash, norm, VerdictCache, decide, onGatewayError, isSendKey, looksLikeSend };
});
