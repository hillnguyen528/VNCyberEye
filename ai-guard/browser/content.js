// CyberEye-aiguard (trình duyệt) — content script trên các trang chat AI.
// Chặn ở pha CAPTURE của window (chạy trước mã của trang): Enter / nút Gửi / submit, dán văn bản hoặc file,
// chọn file, kéo thả file. Nội dung được CyberEye-aiguard Gateway chấm bằng cùng bộ luật DLP với API:
//   allow/alert → gửi bình thường · redact → thay bằng bản đã che, người dùng xem rồi gửi lại · block → không gửi.
// Câu đang gõ được kiểm tra trước (debounce) nên lúc bấm gửi thường đã có kết quả, không phải chờ.
(() => {
  'use strict';
  if (window.__cyberEyeAIGuard) return;
  window.__cyberEyeAIGuard = true;
  const C = self.AIGuardCore;
  const host = location.hostname;
  const cache = new C.VerdictCache();
  const COMPOSER = 'textarea, [contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"]';
  let site = { action: 'dlp', upload: 'scan', match: host, name: host };
  let bypass = false, lastComposer = null, timer = 0;
  const inflight = new Map();

  const send = (m) => new Promise((res) => {
    try { chrome.runtime.sendMessage(m, (r) => res(r || { error: chrome.runtime.lastError && chrome.runtime.lastError.message })); }
    catch (e) { res({ error: String(e) }); } // extension vừa cập nhật: context cũ hết hiệu lực
  });

  // ---------- giao diện: thông báo nổi (shadow DOM, không lẫn CSS của trang) ----------
  let toastHost = null, toastBox = null, toastTimer = 0;
  function toast(kind, text) {
    if (!document.documentElement) return;
    if (!toastHost) {
      toastHost = document.createElement('cybereye-aiguard');
      const sh = toastHost.attachShadow({ mode: 'closed' });
      sh.innerHTML = `<style>
        .t{position:fixed;z-index:2147483647;top:16px;right:16px;max-width:420px;font:14px/1.45 system-ui,sans-serif;
           padding:12px 14px 12px 12px;border-radius:10px;box-shadow:0 6px 24px rgba(0,0,0,.25);color:#111;background:#fff;
           border-left:6px solid #888;display:none}
        .t.block{border-color:#c62828}.t.redact{border-color:#ef6c00}.t.info{border-color:#1565c0}.t.ok{border-color:#2e7d32}
        b{display:block;margin-bottom:2px}</style><div class="t" role="alert" aria-live="assertive"></div>`;
      toastBox = sh.querySelector('.t');
      document.documentElement.appendChild(toastHost);
    }
    const title = { block: 'CyberEye-aiguard đã chặn', redact: 'CyberEye-aiguard đã che dữ liệu', info: 'CyberEye-aiguard', ok: 'CyberEye-aiguard' }[kind];
    toastBox.className = 't ' + kind;
    toastBox.replaceChildren(Object.assign(document.createElement('b'), { textContent: title }), document.createTextNode(text));
    toastBox.dataset.kind = kind;
    toastBox.style.display = 'block';
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toastBox.style.display = 'none'; }, kind === 'info' ? 3000 : 9000);
  }
  // cho kiểm thử tự động đọc được thông báo (shadow DOM đóng)
  window.addEventListener('cybereye-aiguard-probe', () => {
    document.documentElement.dataset.cyberEyeAiGuard = toastBox && toastBox.style.display === 'block' ? toastBox.dataset.kind + '|' + toastBox.textContent : '';
  });

  // ---------- trang bị cấm ----------
  function blockPage(p) {
    const show = () => {
      window.stop();
      const msg = (p && p.site_message) || 'Đơn vị không cho phép dùng dịch vụ AI này.';
      const body = document.createElement('body');
      body.style.cssText = 'font:16px/1.5 system-ui,sans-serif;max-width:560px;margin:15vh auto;padding:0 20px;color:#222';
      const h = document.createElement('h2'); h.textContent = 'CyberEye-aiguard: trang AI bị chặn';
      const a = document.createElement('p'); a.textContent = msg;
      const b = document.createElement('p'); b.textContent = host + ' — sự việc đã được ghi nhận.';
      b.style.color = '#666';
      body.append(h, a, b);
      const head = document.createElement('head');
      head.append(Object.assign(document.createElement('title'), { textContent: 'CyberEye-aiguard: trang bị chặn' }));
      document.documentElement.replaceChildren(head, body); // gỡ toàn bộ trang (ô nhập, script, iframe)
      document.documentElement.dataset.cyberEyeAiGuardBlocked = '1';
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', show, { once: true }); else show();
    send({ t: 'event', kind: 'blocked_site', host });
  }

  // ---------- đọc / ghi ô nhập ----------
  const composerOf = (t) => (t && t.closest ? t.closest(COMPOSER) : null);
  function findComposer(from) {
    const scope = (from && from.closest && from.closest('form')) || document;
    const list = [...scope.querySelectorAll(COMPOSER)].filter((e) => e.offsetParent !== null || e === document.activeElement);
    return list.find((e) => C.norm(getText(e))) || list[0] || null;
  }
  const getText = (el) => (el.value !== undefined && (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') ? el.value : el.innerText || '');
  function setText(el, text) {
    el.focus();
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
      const d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value');
      d.set.call(el, text);
      el.dispatchEvent(new Event('input', { bubbles: true }));
      return;
    }
    const sel = window.getSelection(), r = document.createRange();
    r.selectNodeContents(el); sel.removeAllRanges(); sel.addRange(r);
    if (!document.execCommand('insertText', false, text)) el.textContent = text;
  }
  const insertAtCaret = (el, text) => {
    el.focus();
    if (!document.execCommand('insertText', false, text) && (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT')) {
      const s = el.selectionStart, e = el.selectionEnd, v = el.value;
      setText(el, v.slice(0, s) + text + v.slice(e));
    }
  };
  const stop = (e) => { e.preventDefault(); e.stopImmediatePropagation(); };
  const withBypass = (fn) => { bypass = true; try { fn(); } finally { setTimeout(() => { bypass = false; }, 0); } };

  // ---------- gọi gateway ----------
  function check(text, kind) {
    const k = kind + C.hash(C.norm(text));
    if (inflight.has(k)) return inflight.get(k);
    const p = send({ t: 'check', host, kind, text }).then((v) => {
      inflight.delete(k);
      if (!v || v.error) v = C.onGatewayError(null, (v && v.error) || 'lỗi');
      if (v.verdict !== 'block' || v.reason !== 'gateway_unreachable') cache.set(text, v); // lỗi mạng: không lưu, lần sau thử lại
      if (v.verdict === 'redact' && typeof v.text === 'string') cache.set(v.text, { verdict: 'allow' });
      return v;
    });
    inflight.set(k, p);
    return p;
  }

  function show(v) {
    const rules = v.rules && v.rules.length ? ' Luật: ' + v.rules.join(', ') + '.' : '';
    if (v.verdict === 'block') toast('block', (v.message || 'Nội dung bị chặn.') + rules);
    else if (v.verdict === 'redact') toast('redact', (v.message || 'Đã che dữ liệu nhạy cảm, hãy kiểm tra rồi gửi lại.') + rules);
  }

  // ---------- gửi câu hỏi ----------
  function guardSend(e, el, resend) {
    if (bypass || site.action === 'allow' || !el) return; // chưa nhận chính sách: site mặc định là dlp → vẫn kiểm tra
    const text = getText(el);
    if (!C.norm(text)) return;
    const d = C.decide(cache.get(text));
    if (d.action === 'send') return; // đường gửi gốc của trang, không can thiệp
    stop(e);
    const act = (dd, v) => {
      if (dd.action === 'block') show(v || { verdict: 'block', message: dd.message });
      else if (dd.action === 'redact') { setText(el, dd.text); show(v || { verdict: 'redact', message: dd.message }); }
      else if (dd.action === 'send') {
        withBypass(resend);
        setTimeout(() => { if (C.norm(getText(el)) === C.norm(text)) toast('ok', 'Đã kiểm tra nội dung. Nhấn Gửi để gửi.'); }, 400);
      }
    };
    if (d.action !== 'hold') return act(d, null);
    toast('info', 'Đang kiểm tra nội dung trước khi gửi…');
    check(text, 'prompt').then((v) => act(C.decide(v), v));
  }

  window.addEventListener('keydown', (e) => {
    if (!C.isSendKey(e)) return;
    const el = composerOf(e.target);
    if (!el) return;
    guardSend(e, el, () => el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true })));
  }, true);

  window.addEventListener('click', (e) => {
    const btn = e.target && e.target.closest && e.target.closest('button, [role="button"], input[type="submit"]');
    if (!btn) return;
    const attrs = {};
    for (const a of ['aria-label', 'data-testid', 'title', 'name', 'id', 'class']) attrs[a] = btn.getAttribute(a);
    if (!C.looksLikeSend(attrs) && !(btn.type === 'submit' && btn.form)) return;
    const el = (lastComposer && lastComposer.isConnected && C.norm(getText(lastComposer)) ? lastComposer : null) || findComposer(btn);
    guardSend(e, el, () => btn.click());
  }, true);

  window.addEventListener('submit', (e) => {
    const el = findComposer(e.target);
    guardSend(e, el, () => e.target.requestSubmit ? e.target.requestSubmit() : e.target.submit());
  }, true);

  // kiểm tra trước trong lúc gõ
  window.addEventListener('input', (e) => {
    const el = composerOf(e.target);
    if (!el || bypass) return;
    lastComposer = el;
    clearTimeout(timer);
    timer = setTimeout(() => {
      const t = getText(el);
      if (site.action !== 'allow' && C.norm(t) && !cache.get(t)) check(t, 'prompt');
    }, 500);
  }, true);

  // ---------- dán ----------
  window.addEventListener('paste', (e) => {
    if (bypass || site.action === 'allow') return;
    const dt = e.clipboardData;
    if (!dt) return;
    const files = [...(dt.files || [])];
    if (files.length) { stop(e); return guardFiles(files, e.target, (ok) => {
      const d2 = new DataTransfer(); ok.forEach((f) => d2.items.add(f));
      withBypass(() => e.target.dispatchEvent(new ClipboardEvent('paste', { clipboardData: d2, bubbles: true, cancelable: true })));
    }); }
    const text = dt.getData('text/plain');
    if (!C.norm(text)) return;
    const el = composerOf(e.target) || e.target;
    const v0 = cache.get(text);
    if (v0 && (v0.verdict === 'allow' || v0.verdict === 'alert')) return;
    stop(e); // giữ lại: văn bản chưa kiểm tra không được vào trang (trang có thể tự lưu nháp lên máy chủ)
    (v0 ? Promise.resolve(v0) : check(text, 'paste')).then((v) => {
      const d = C.decide(v);
      if (d.action === 'send') withBypass(() => insertAtCaret(el, text));
      else if (d.action === 'redact') { withBypass(() => insertAtCaret(el, d.text)); show(v); }
      else show(v);
    });
  }, true);

  // ---------- file ----------
  const MAX_FILE = 20 << 20;
  const readB64 = (f) => new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(String(r.result)); r.onerror = () => rej(r.error); r.readAsDataURL(f); });
  async function guardFiles(files, target, onAllow, onBlock) {
    if (site.upload === 'block') {
      const v = await send({ t: 'check', host, kind: 'file', text: '', files: files.map((f) => ({ filename: f.name })) });
      show(v && v.verdict ? v : { verdict: 'block', message: 'Đơn vị không cho phép tải file lên dịch vụ AI này' });
      return onBlock && onBlock();
    }
    toast('info', 'Đang kiểm tra ' + files.length + ' file trước khi tải lên…');
    try {
      if (files.some((f) => f.size > MAX_FILE)) throw new Error('file lớn hơn 20 MB, không kiểm tra được');
      const payload = await Promise.all(files.map(async (f) => ({ filename: f.name, file_data: await readB64(f) })));
      let v = await send({ t: 'check', host, kind: 'file', text: '', files: payload });
      if (!v || v.error) v = C.onGatewayError(null, (v && v.error) || 'lỗi');
      if (v.verdict === 'allow' || v.verdict === 'alert') { toast('ok', 'File hợp lệ, đang tải lên.'); return onAllow(files); }
      show(v.verdict === 'redact' ? { verdict: 'block', message: 'File chứa dữ liệu nhạy cảm (không che được trong file).', rules: v.rules } : v);
    } catch (err) {
      show({ verdict: 'block', message: 'Không tải file lên: ' + (err.message || err) });
    }
    onBlock && onBlock();
  }

  window.addEventListener('change', (e) => {
    const inp = e.target;
    if (bypass || site.action === 'allow' || !(inp instanceof HTMLInputElement) || inp.type !== 'file' || !inp.files || !inp.files.length) return;
    stop(e);
    const files = [...inp.files];
    guardFiles(files, inp, () => withBypass(() => { inp.dispatchEvent(new Event('input', { bubbles: true })); inp.dispatchEvent(new Event('change', { bubbles: true })); }),
      () => { inp.value = ''; });
  }, true);

  window.addEventListener('drop', (e) => {
    if (bypass || site.action === 'allow' || !e.dataTransfer || !e.dataTransfer.files.length) return;
    stop(e);
    const files = [...e.dataTransfer.files], target = e.target, x = e.clientX, y = e.clientY;
    guardFiles(files, target, (ok) => {
      const d2 = new DataTransfer(); ok.forEach((f) => d2.items.add(f));
      withBypass(() => target.dispatchEvent(new DragEvent('drop', { dataTransfer: d2, bubbles: true, cancelable: true, clientX: x, clientY: y })));
    });
  }, true);

  // ---------- khởi động ----------
  send({ t: 'policy', host }).then((r) => {
    if (r && r.site) site = r.site;
    if (site.action === 'block') blockPage(r.policy);
    document.documentElement && (document.documentElement.dataset.cyberEyeAiGuardReady = site.action);
  });
})();
