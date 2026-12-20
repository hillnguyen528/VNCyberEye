#!/usr/bin/env python3
"""Dựng plugin VNCyberEye cho Wazuh dashboard: public/{vi.js,app.js,app.css,icons.svg} → target/public/.
Không cần Node/webpack: bundle tự viết theo đúng giao kèo nạp plugin của OpenSearch Dashboards
(__osdBundles__.define('plugin/<id>/public', require, id) trả về { plugin }). Chạy lại sau mỗi lần sửa public/.
Kiểm tra: `python3 vncybereye/build.py --check` (lỗi nếu target/public chưa khớp nguồn)."""
import gzip, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC, OUT = os.path.join(HERE, 'public'), os.path.join(HERE, 'target', 'public')
read = lambda f: open(os.path.join(SRC, f), encoding='utf-8').read()

# Trang = ứng dụng trong menu Wazuh (nhóm "VNCyberEye", đứng đầu menu). Ẩn = không có dòng riêng trong menu (mở từ trang khác).
PAGES = [('tong-quan', 'Tổng quan', False), ('canh-bao', 'Cảnh báo', False), ('may', 'Máy giám sát', False), ('bao-ve', 'Bảo vệ hệ thống', False), ('them-may', 'Thêm máy giám sát', True),
         ('lo-hong', 'Lỗ hổng', False), ('cau-hinh', 'Cấu hình an toàn', False), ('toan-ven-tep', 'Toàn vẹn tệp', False),
         ('ai', 'Kiểm soát AI', False), ('quy-tac', 'Quy tắc phát hiện', False), ('giam-sat', 'Cấu hình giám sát', False), ('nhat-ky', 'Nhật ký hoạt động', False), ('chinh-sach-ai', 'Chính sách AI', False), ('cai-dat', 'Cài đặt chung', False),
         ('he-thong', 'Tình trạng hệ thống', False), ('huong-dan', 'Hướng dẫn', False)]

# CSS chỉ áp trong .vce: không đụng giao diện gốc của Wazuh. Bỏ phần khung riêng cũ (đăng nhập, thanh bên) vì đã dùng khung của Wazuh.
DROP = re.compile(r'\.login|\.side\b|^\.app\b|\.nav-g|#full-ui|\.user\b|\.avatar|^main\b|\.bn\b|^\.vn\b|^\.eye\b')
def scope_sel(sel):
    sel = sel.strip()
    if sel in (':root', 'body'): return '.vce'
    if sel.startswith(':root[data-theme=dark]'): return '.vce[data-theme=dark]' + sel[len(':root[data-theme=dark]'):]   # giữ phần sau (vd ' .btn')
    if sel.startswith('.vce'): return sel   # đã nhắm sẵn gốc (vd .vce.nav-open .sh-n)
    if sel == '*': return '.vce *'
    return '.vce ' + sel
def scope(css):
    css = re.sub(r'/\*.*?\*/', '', css, flags=re.S)
    out, i = [], 0
    while i < len(css):
        j = css.find('{', i)
        if j < 0: break
        head = css[i:j].strip()
        if head.startswith('@media'):
            depth, k = 1, j + 1
            while depth: depth += {'{': 1, '}': -1}.get(css[k], 0); k += 1
            if 'prefers-color-scheme' not in head:   # sáng/tối theo cài đặt của Wazuh, không theo hệ điều hành
                inner = scope(css[j + 1:k - 1])
                if inner.strip(): out.append(head + '{' + inner + '}')
            i = k; continue
        k = css.index('}', j)
        sels = [s for s in head.split(',') if s.strip() and not DROP.search(s.strip())]
        if sels: out.append(','.join(scope_sel(s) for s in sels) + '{' + css[j + 1:k].strip() + '}')
        i = k + 1
    return '\n'.join(out)

EXTRA = """
.vce{min-height:100vh}
.vce h1,.vce h2,.vce h3{color:inherit;letter-spacing:0}
.vce .top h1{font-size:28px;line-height:36px;font-weight:400;margin:0}
.vce h3{font-size:14px;font-weight:600}
.vce b,.vce strong,.vce dt{font-weight:600}.vce dl.kv dt{font-weight:400}
.vce ul,.vce ol{margin-block:0}.vce ol{padding-left:20px;list-style:decimal}.vce .explain ol li{margin:4px 0}
.vce button{font-family:inherit}
/* CSS của các trang Wazuh gốc nạp vào rồi Ở LẠI khi quay về VNCyberEye (ứng dụng một trang): vài quy tắc của Wazuh dùng trùng tên lớp
   (.status{width:3%}, .card{height:183px}, .close{float;opacity}, .btn{height;shadow}, .count{margin}) → đặt lại đúng các thuộc tính đó.
   Danh sách lấy bằng cách quét bundle của Wazuh 4.14.11; kiểm thử LIVE đi Wazuh nâng cao rồi quay lại để bắt trường hợp mới. */
.vce .status{width:auto;float:none}
.vce .card{height:auto}
.vce .close{float:none;opacity:1;text-shadow:none;font-weight:400}
.vce .btn{box-shadow:none;height:auto}
.vce .count{margin:0}
.vce .head{padding:0;margin:0}
"""

LOADER = r"""/* VNCyberEye — plugin giao diện cho Wazuh dashboard. Tệp sinh bởi vncybereye/build.py: KHÔNG sửa tay. */
(function () {
  var PAGES = %(pages)s;
  var pub = function () { return (window.__osdPublicPath__ && window.__osdPublicPath__.vncybereye) || ''; };
  function css() {
    if (document.getElementById('vce-css')) return;
    var l = document.createElement('link'); l.id = 'vce-css'; l.rel = 'stylesheet'; l.href = pub() + 'vce.css?v=%(ver)s'; document.head.appendChild(l);
  }
  function libs() {
%(libs)s
  }
  var loaded = false;
  var mods = { 0: function (module, exports) {
    exports.plugin = function () { return {
      setup: function (core) {
        var cat = { id: 'vncybereye', label: 'VNCyberEye', order: -100, euiIconType: pub() + 'mark.svg' };   // đứng đầu menu
        PAGES.forEach(function (p, i) {
          // chromeless: ẩn khung gốc của Wazuh trên trang VNCyberEye (trang có khung riêng); rời sang trang Wazuh thì khung gốc hiện lại
          core.application.register({ id: 'vce-' + p[0], title: p[1], category: cat, order: i + 1, navLinkStatus: p[2] ? 3 : 0, chromeless: true,
            mount: function (params) {
              if (!loaded) { libs(); loaded = true; } css();
              return core.getStartServices().then(function (s) { return window.__VCE.mount(s[0], p[0], params.element, pub()); });
            } });
        });
        return {};
      },
      // Trên các trang gốc của Wazuh ("Wazuh nâng cao"): nút "Về VNCyberEye" ở thanh đầu để quay lại (trang VNCyberEye không có thanh này)
      start: function (core) {
        try {
          core.chrome.navControls.registerLeft({ order: 1, mount: function (el) {
            var a = document.createElement('a');
            a.href = core.http.basePath.prepend('/app/vce-tong-quan'); a.className = 'vce-back'; a.textContent = '\u2190 V\u1ec1 VNCyberEye';
            a.title = 'Quay l\u1ea1i giao di\u1ec7n VNCyberEye';
            a.style.cssText = 'display:inline-flex;align-items:center;height:32px;padding:0 12px;margin:0 8px;background:#0f62fe;color:#fff;font-weight:600;font-size:14px;text-decoration:none;white-space:nowrap';
            a.addEventListener('click', function (e) { if (e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey) { e.preventDefault(); core.application.navigateToApp('vce-tong-quan'); } });
            el.appendChild(a);
            return function () { if (a.parentNode) a.parentNode.removeChild(a); };
          } });
        } catch (e) { /* phiên bản OSD không có navControls: vẫn còn mục VNCyberEye trong menu trái */ }
        return {};
      }, stop: function () {} }; };
  } };
  function req(id) { var m = { exports: {} }; mods[id](m, m.exports); return m.exports; }
  __osdBundles__.define('plugin/vncybereye/public', req, 0);
})();
"""

def build():
    vi, app = read('vi.js'), read('app.js')
    import hashlib
    ver = hashlib.sha256((vi + app + read('app.css') + read('icons.svg') + read('mark.svg')).encode()).hexdigest()[:10]
    libs = '    ' + vi.replace('\n', '\n    ') + '\n    ' + app.replace('\n', '\n    ')
    files = {
        'vncybereye.plugin.js': LOADER % {'pages': json.dumps(PAGES, ensure_ascii=False), 'ver': ver, 'libs': libs},
        'vce.css': '/* sinh bởi vncybereye/build.py */\n' + scope(read('app.css')) + EXTRA,
        'icons.svg': read('icons.svg'),
        'mark.svg': read('mark.svg'),
    }
    return files

def main():
    files = build()
    if '--check' in sys.argv:
        bad = [f for f, c in files.items() if not os.path.exists(os.path.join(OUT, f)) or open(os.path.join(OUT, f), encoding='utf-8').read() != c]
        if bad: sys.exit('target/public chưa khớp nguồn, chạy: python3 vncybereye/build.py (' + ', '.join(bad) + ')')
        return
    os.makedirs(OUT, exist_ok=True)
    for f, c in files.items():
        p = os.path.join(OUT, f)
        open(p, 'w', encoding='utf-8').write(c)
        with open(p, 'rb') as r, gzip.GzipFile(p + '.gz', 'wb', mtime=0) as g: g.write(r.read())
        subprocess.run(['brotli', '-f', '-q', '11', '-o', p + '.br', p], check=True)
    print('đã dựng', ', '.join(files))

if __name__ == '__main__':
    main()
