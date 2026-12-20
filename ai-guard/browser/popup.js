chrome.runtime.sendMessage({ t: 'status' }, (r) => {
  const s = document.getElementById('s');
  if (!r || r.error) { s.className = 'bad'; s.textContent = 'Lỗi: ' + ((r && r.error) || 'không phản hồi'); return; }
  s.replaceChildren();
  const line = (k, v, cls) => { const d = document.createElement('div'); d.innerHTML = '<b></b> '; d.firstChild.textContent = k; d.append(v); if (cls) d.className = cls; s.append(d); };
  if (!r.configured) return line('Trạng thái:', 'chưa cấu hình gateway — mọi nội dung gửi lên AI sẽ bị chặn', 'bad');
  line('Người dùng:', r.user || '(không rõ)');
  line('Gateway:', r.gatewayUrl);
  line('Cấu hình:', r.managed ? 'do đơn vị quản lý' : 'thủ công (thử nghiệm)');
  line('Kết nối:', r.unreachable ? 'mất kết nối (' + r.unreachable + ')' : 'hoạt động', r.unreachable ? 'bad' : 'ok');
});
