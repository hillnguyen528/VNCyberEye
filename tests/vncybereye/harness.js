// Khung giả lập Wazuh dashboard (phía trình duyệt) cho kiểm thử: nạp ĐÚNG bundle plugin vncybereye.plugin.js theo giao kèo của OSD
// (__osdBundles__, __osdPublicPath__, core.application/chrome/http/uiSettings), chuyển trang kiểu SPA như navigateToApp thật.
(function () {
  window.__osdPublicPath__ = { vncybereye: '/pub/' };
  var reg = {}, apps = {}, unmount = null;
  window.__osdBundles__ = { define: function (key, req, id) { reg[key] = function () { return req(id); }; } };
  var core = {
    http: { basePath: { prepend: function (p) { return p; } } },
    uiSettings: { get: function (k) { return k === 'theme:darkMode' ? false : undefined; } },
    chrome: { docTitle: { change: function (t) { document.title = t + ' - VNCyberEye'; } }, setBreadcrumbs: function (b) { window.__crumbs = b; } },
    application: {
      register: function (a) { apps[a.id] = a; },
      navigateToApp: function (id, o) { history.pushState({}, '', '/app/' + id + ((o && o.path) || '')); mountCurrent(); },
    },
    getStartServices: function () { return Promise.resolve([core, {}, {}]); },
  };
  async function mountCurrent() {
    if (unmount) { var u = unmount; unmount = null; u(); }
    var id = location.pathname.split('/')[2];
    window.__app = id;
    unmount = await apps[id].mount({ element: document.getElementById('app') });
  }
  window.addEventListener('popstate', mountCurrent);
  var s = document.createElement('script'); s.src = '/pub/vncybereye.plugin.js';
  s.onload = function () {
    reg['plugin/vncybereye/public']().plugin().setup(core);
    window.__apps = apps;
    mountCurrent();
  };
  document.head.appendChild(s);
})();
