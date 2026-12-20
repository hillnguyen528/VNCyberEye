(async () => {
  let managed = {};
  try { managed = await chrome.storage.managed.get(null); } catch (e) { /* không có chính sách */ }
  const u = document.getElementById('u'), k = document.getElementById('k'), b = document.getElementById('b');
  if (managed.gatewayUrl) {
    document.getElementById('m').textContent = 'Cấu hình do đơn vị quản lý, không sửa được ở đây.';
    u.value = managed.gatewayUrl; u.disabled = k.disabled = b.disabled = true; return;
  }
  const l = await chrome.storage.local.get(['gatewayUrl', 'apiKey']);
  u.value = l.gatewayUrl || ''; k.value = l.apiKey || '';
  b.onclick = async () => {
    await chrome.storage.local.set({ gatewayUrl: u.value.trim(), apiKey: k.value.trim() });
    chrome.runtime.sendMessage({ t: 'status' }, (r) => { document.getElementById('r').textContent = r && !r.unreachable ? 'Đã kết nối' : 'Chưa kết nối được: ' + ((r && r.unreachable) || ''); });
  };
})();
