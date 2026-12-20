// "Dịch vụ AI bên ngoài" giả lập cho môi trường mô phỏng (thay api.anthropic.com / api.openai.com): trả lời kiểu Anthropic và OpenAI,
// và cho xem đúng nội dung nó NHẬN ĐƯỢC (GET /_last) — để thấy gateway đã che/chặn gì trước khi dữ liệu ra ngoài.
'use strict';
const http = require('http');
let last = [];
const send = (res, code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(obj)); };
function userText(b) {
  const m = (b.messages || []).filter((x) => x.role === 'user').pop();
  if (!m) return '';
  return typeof m.content === 'string' ? m.content : (m.content || []).map((p) => p.text || '').join(' ');
}
http.createServer((req, res) => {
  if (req.method === 'GET' && req.url === '/_last') return send(res, 200, last);
  if (req.method === 'GET' && req.url === '/healthz') return res.end('ok');
  let raw = '';
  req.on('data', (c) => { raw += c; if (raw.length > 40e6) req.destroy(); });
  req.on('end', () => {
    let b = {};
    try { b = JSON.parse(raw || '{}'); } catch (e) { return send(res, 400, { error: 'json' }); }
    const key = req.headers['x-api-key'] || (req.headers.authorization || '').replace(/^Bearer /, '');
    last = [{ path: req.url, key_seen: key ? key.slice(0, 6) + '…' : '', body: b }, ...last].slice(0, 10);
    const reply = 'Đã nhận: ' + userText(b).slice(0, 200);
    if (req.url.startsWith('/v1/messages')) return send(res, 200, { id: 'msg_vce', type: 'message', role: 'assistant', model: b.model,
      content: [{ type: 'text', text: reply }], stop_reason: 'end_turn', usage: { input_tokens: 10, output_tokens: 10 } });
    if (req.url.startsWith('/v1/chat/completions')) return send(res, 200, { id: 'chatcmpl-mophong', object: 'chat.completion', model: b.model,
      choices: [{ index: 0, message: { role: 'assistant', content: reply }, finish_reason: 'stop' }] });
    send(res, 404, { error: 'không hỗ trợ ' + req.url });
  });
}).listen(8080, () => console.log('AI giả lập :8080'));
