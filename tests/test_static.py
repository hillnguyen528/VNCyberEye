#!/usr/bin/env python3
"""Kiểm thử tĩnh, không cần Docker. Chạy: python3 -m unittest discover -s tests -v"""
import datetime as dt, glob, gzip, json, os, re, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import backfill  # noqa: E402

BUNDLES = sorted(glob.glob(os.path.join(ROOT, 'i18n/bundles/*/*.js')))
VI = re.compile(r'\\u(00[c-fC-F][0-9a-fA-F]|01[0-9a-fA-F]{2}|1e[0-9a-fA-F]{2})')  # chữ có dấu, dạng escape ASCII


def read(p, mode='r'):
    with open(p, mode, **({} if 'b' in mode else {'encoding': 'utf-8'})) as f:
        return f.read()


LIT = re.compile(r'"((?:[^"\\\n]|\\.){1,300})"')


class Bundles(unittest.TestCase):
    def test_compressed_variants_match_js(self):
        """Dashboard phục vụ .br/.gz theo Accept-Encoding: bản nén lệch .js = mỗi trình duyệt thấy một giao diện khác."""
        self.assertTrue(BUNDLES)
        for js in BUNDLES:
            src = read(js, 'rb')
            self.assertEqual(gzip.decompress(read(js + '.gz', 'rb')), src, js + '.gz')
            if shutil.which('brotli'):
                br = subprocess.run(['brotli', '-dc', js + '.br'], capture_output=True, check=True).stdout
                self.assertEqual(br, src, js + '.br')

    def test_translated_strings_never_compared(self):
        """Hồi quy (widget mức độ lỗ hổng): chuỗi đã dịch không được nằm ở vị trí so sánh/khóa, nếu không logic UI hỏng."""
        hits = []
        for f in BUNDLES:
            t = read(f)
            for m in LIT.finditer(t):
                if not VI.search(m.group(1)):
                    continue
                pre, post = t[max(0, m.start() - 25):m.start()], t[m.end():m.end() + 6]
                if (re.search(r'[!=]==?\s*$', pre) or re.match(r'\s*[!=]==?', post) or re.search(r'case\s*$', pre)
                        or re.search(r'(includes|indexOf|startsWith|endsWith|has)\(\s*$', pre)):
                    hits.append(f'{os.path.basename(f)}: ...{pre}"{m.group(1)[:40]}"')
        self.assertEqual(hits, [])

    def test_severity_cards_fully_vietnamese(self):
        """Ô mức độ trên trang chủ Wazuh từng hiện "Nghiêm trọng severity", "Mức luật 15 or higher" (chuỗi ghép cứng)."""
        js = read(os.path.join(ROOT, 'i18n/bundles/wazuh/wazuh.chunk.2.js'))
        for bad in ['${severity.label} severity`', '" or higher"', '"between "+ruleLevelRange', 'Click to see rule.level']:
            self.assertNotIn(bad, js)
        for p in BUNDLES:   # nhãn trạng thái agent ("Active (4)", "Disconnected (0)") chỉ để hiển thị
            self.assertNotIn(':"Disconnected",', read(p), p)

    def test_inner_pages_english_defaults_gone(self):
        """Hồi quy (crawl 16 trang Wazuh, 12/2026): trang Wazuh dựng ngoài I18nProvider nên hiện chữ mặc định tiếng Anh
        ("Add filter", "Rows per page", "Sort fields", "Top 5 platforms", "Manage rules files"…) dù vi-VN.json đã dịch."""
        allj = {p: read(p) for p in BUNDLES}
        for p, t in allj.items():
            for bad in ['defaultMessage:"Add filter"', 'defaultMessage:"No results match your search criteria"',
                        'defaults:["Sort fields","fields sorted"]', 'token:"euiTablePagination.rowsPerPage",default:"Rows per page"',
                        '"Top 5 platforms"', '`Manage ${section} files`', '`Add new ${section} file`', '},"Generate report")',
                        '"Default API has been updated."', 'customLabel:"- Total -"', '"Export Formatted"']:
                self.assertNotIn(bad, t, f'{os.path.basename(p)}: {bad}')
        sys.path.insert(0, os.path.join(ROOT, 'i18n'))
        import patch_wazuh_i18n as W, patch_eui as E
        msgs, table = W.messages(), E.table()
        for p, t in allj.items():   # bundle đã vá khớp bảng dịch hiện tại (sửa vi-VN.json/eui-vi.json mà quên chạy lại script → lỗi)
            st = {'dm': 0, 'exact': 0}
            if '/osd-ui-shared-deps/' in p:
                self.assertEqual(E.patch(t, table)[0], t, p)
            else:
                self.assertEqual(W.translate_titles(W.translate_defaults(t, msgs, st), st), t, p)
        c2 = allj[os.path.join(ROOT, 'i18n/bundles/wazuh/wazuh.chunk.2.js')]
        self.assertTrue(c2.startswith(W.SEC_VI), 'thiếu hàm SEC_VI ở đầu chunk dùng nó')

    def test_login_page_clean_and_vietnamese(self):
        """Phản hồi người dùng 12/2026 "nhìn rối quá": logo + khẩu hiệu tiếng Anh của Wazuh, tiêu đề, phụ đề 2 dòng, nút "Log in"."""
        js = read(os.path.join(ROOT, 'i18n/bundles/securityDashboards/securityDashboards.chunk.5.js'))
        for bad in ['},"Log in")', 'placeholder:"Username"', 'placeholder:"Password"', '"Invalid username or password. Please try again."']:
            self.assertNotIn(bad, js)
        sys.path.insert(0, os.path.join(ROOT, 'i18n'))
        import login_brand as L
        once = L.apply('server.port: 5601\nopensearch_security.ui.basicauth.login.title: "cũ"\n')
        self.assertEqual(L.apply(once), once)                       # chạy lại không nhân đôi khoá
        self.assertEqual(once.count('basicauth.login.title:'), 1)
        self.assertIn('login.brandimage: "data:image/svg+xml;base64,', once)
        self.assertIn('login.title: ""', once)
        dep = read(os.path.join(ROOT, 'i18n/opensearch_dashboards.yml.deployed'))
        self.assertEqual(L.apply(dep), dep, 'bản mẫu cấu hình máy chủ chưa có logo mới')
        self.assertIn('i18n/login_brand.py', read(os.path.join(ROOT, 'setup.sh')))
        self.assertIn('i18n/login_brand.py', read(os.path.join(ROOT, 'deploy-update.sh')))

    def test_bundle_change_busts_browser_cache(self):
        """Hồi quy 12/2026: bundle phục vụ tại /<build.number>/bundles/… với cache 1 năm, không ETag → người đã mở trang
        vẫn thấy "Log in" tiếng Anh sau khi vá. build.number phải đổi theo nội dung bundle, CSS đăng nhập phải được ghép."""
        sys.path.insert(0, os.path.join(ROOT, 'i18n'))
        import dashboard_core as C
        want = C.render()
        for name, text in want.items():
            self.assertEqual(read(os.path.join(ROOT, 'i18n/dashboard-core', name)), text, f'{name} cũ — chạy python3 i18n/dashboard_core.py')
        self.assertNotEqual(json.loads(want['package.json'])['build']['number'],
                            json.load(open(os.path.join(ROOT, 'i18n/dashboard-core/package.json.orig')))['build']['number'])
        y = read(os.path.join(ROOT, 'compose.yml'))
        for m in ['./i18n/dashboard-core/package.json:/usr/share/wazuh-dashboard/package.json:ro',
                  './i18n/dashboard-core/legacy_light_theme.css:', './brand/login-bg.svg:']:
            self.assertIn(m, y)
        d = read(os.path.join(ROOT, 'deploy-update.sh'))
        for f in ['i18n/dashboard-core/package.json', 'i18n/dashboard-core/legacy_light_theme.css', 'brand/login-bg.svg']:
            self.assertIn(f, d)

    def test_dashboard_logos_are_vncybereye(self):
        """Phản hồi 12/2026: tải lại trang vẫn thấy logo Wazuh (màn hình chờ, góc trái, icon tab). Thư mục logos/favicons
        được mount nguyên khối nên phải đủ mọi tệp dashboard gọi, và không còn logo Wazuh."""
        sys.path.insert(0, os.path.join(ROOT, 'brand'))
        import build_dashboard as B
        logos = set(os.listdir(os.path.join(ROOT, 'brand/dashboard/logos')))
        self.assertEqual(logos, set(B.LOGOS) | {'google_groups.svg'})
        for n in B.LOGOS:
            self.assertEqual(read(os.path.join(ROOT, 'brand/dashboard/logos', n)), B.LOGOS[n], f'{n} cũ — chạy brand/build_dashboard.py')
        fav = set(os.listdir(os.path.join(ROOT, 'brand/dashboard/favicons')))
        self.assertEqual(fav, set(B.PNGS) | {'favicon.ico', 'manifest.json', 'browserconfig.xml', 'safari-pinned-tab.svg'})
        self.assertIn('VNCyberEye', read(os.path.join(ROOT, 'brand/dashboard/favicons/manifest.json')))
        y = read(os.path.join(ROOT, 'compose.yml'))
        self.assertIn('./brand/dashboard/logos:/usr/share/wazuh-dashboard/src/core/server/core_app/assets/logos:ro', y)
        self.assertIn('./brand/dashboard/favicons:/usr/share/wazuh-dashboard/src/core/server/core_app/assets/favicons:ro', y)
        self.assertIn('opensearchDashboards.branding.applicationTitle: "VNCyberEye"', read(os.path.join(ROOT, 'i18n/opensearch_dashboards.yml.deployed')))
        msgs = json.load(open(os.path.join(ROOT, 'i18n/vi-VN.json'), encoding='utf-8'))['messages']
        self.assertEqual(msgs['core.ui.welcomeMessage'], 'Đang tải…')   # chữ "Loading ..." trên màn hình chờ

    def test_icu_args_ignore_plural_bodies(self):
        sys.path.insert(0, os.path.join(ROOT, 'i18n'))
        import patch_wazuh_i18n as W
        self.assertEqual(W.args('{hits, plural, one {hit} other {hits}}'), {'hits'})
        self.assertEqual(W.args('{a} và {b, select, x {y}}'), {'a', 'b'})

    def test_patched_core_bundles_mounted(self):
        """Bundle lõi đã vá phải được mount đúng chỗ, và thư mục plugin data mount nguyên khối phải đủ file của image."""
        y = read(os.path.join(ROOT, 'compose.yml'))
        self.assertIn('./i18n/bundles/osd-data:/usr/share/wazuh-dashboard/src/plugins/data/target/public:ro', y)
        for ext in ['', '.br', '.gz']:
            self.assertIn(f'./i18n/bundles/osd-ui-shared-deps/osd-ui-shared-deps.@elastic.js{ext}:/usr/share/wazuh-dashboard/'
                          f'node_modules/@osd/ui-shared-deps/target/osd-ui-shared-deps.@elastic.js{ext}:ro', y)
        # bundle chép từ image wazuh-dashboard:4.14.11 (OSD 2.19.7): đổi phiên bản mà không sinh lại = dashboard hỏng trắng trang
        self.assertIn('image: wazuh/wazuh-dashboard:4.14.11', y, 'nâng cấp dashboard → chạy lại i18n/patch_*.py trên bundle mới')
        names = set(os.listdir(os.path.join(ROOT, 'i18n/bundles/osd-data')))
        self.assertIn('data.plugin.js', names)
        for n in names:
            if n.endswith('.js'):
                self.assertTrue({n + '.br', n + '.gz'} <= names, n)

    def test_severity_widget_fix_present(self):
        t = read(os.path.join(ROOT, 'i18n/bundles/wazuh/wazuh.chunk.2.js'))
        self.assertNotIn('v.key.toUpperCase()===severity.toUpperCase()', t)
        self.assertIn('"CRITICAL"', t)


def icu_args(msg):
    """Tập tên đối số ICU MessageFormat ({name}, {n, plural, one {...} other {...}}, {x, select, ...}).
    Ném ValueError nếu ngoặc không cân bằng — react-intl sẽ ném lỗi khi render chuỗi như vậy."""
    args, i, n = set(), 0, len(msg)

    def message(i, depth):
        while i < n:
            c = msg[i]
            if c == "'" and i + 1 < n and msg[i + 1] in "{}'":   # ICU escape: '{' hoặc ''
                j = msg.find("'", i + 1) if msg[i + 1] != "'" else i + 1
                i = (j if j > 0 else n) + 1
            elif c == '{':
                i = argument(i + 1, depth)
            elif c == '}':
                if depth == 0:
                    raise ValueError(f'"}}" thừa ở vị trí {i}')
                return i
            else:
                i += 1
        if depth:
            raise ValueError('thiếu "}"')
        return i

    def argument(i, depth):
        j = i
        while j < n and msg[j] not in ',}':
            j += 1
        if j >= n:
            raise ValueError('đối số không đóng')
        name = msg[i:j].strip()
        if not re.fullmatch(r'[A-Za-z_][\w.]*', name):
            raise ValueError(f'tên đối số lạ {name!r}')
        args.add(name)
        if msg[j] == '}':
            return j + 1
        k = msg.find(',', j + 1); e = msg.find('}', j + 1)
        typ = msg[j + 1:(k if 0 <= k < e else e)].strip()
        if typ in ('plural', 'select', 'selectordinal') and 0 <= k < e:
            i = k + 1
            while True:
                while i < n and msg[i].isspace():
                    i += 1
                if i < n and msg[i] == '}':
                    return i + 1
                m = re.compile(r'(offset:\d+\s+)?(=?[\w-]+)\s*\{').match(msg, i)
                if not m:
                    raise ValueError(f'nhánh {typ} hỏng ở vị trí {i}')
                i = message(m.end(), depth + 1)
                if i >= n or msg[i] != '}':
                    raise ValueError('nhánh không đóng')
                i += 1
        if e < 0:
            raise ValueError('đối số không đóng')
        return e + 1

    message(0, 0)
    return args


class Translations(unittest.TestCase):
    def setUp(self):
        self.vi = json.loads(read(os.path.join(ROOT, 'i18n/vi-VN.json')))['messages']
        self.en = json.loads(read(os.path.join(ROOT, 'i18n/src/all_messages.json')))

    def test_icu_parser(self):
        self.assertEqual(icu_args('{a} x {n, plural, one {# {b}} other {c}} {s, select, true {x} other {y}}'), {'a', 'n', 'b', 's'})
        for bad in ('{a', 'a}', '{n, plural, one {x} other {y}', '{n, plural, one x}'):
            self.assertRaises(ValueError, icu_args, bad)

    def test_translations_parse_and_use_only_known_args(self):
        """Bản dịch hỏng cú pháp ICU, hoặc dùng đối số mà mã không truyền vào, làm vỡ trang khi render."""
        self.assertGreater(len(self.vi), 5000)
        broken = []
        for k, v in self.vi.items():
            if not isinstance(v, str) or not isinstance(self.en.get(k), str):
                continue
            try:
                src = icu_args(self.en[k])
            except ValueError:
                continue  # chuỗi gốc không phải ICU chuẩn: bỏ qua
            try:
                extra = icu_args(v) - src
            except ValueError as e:
                broken.append(f'{k}: {e}'); continue
            if extra:
                broken.append(f'{k}: đối số lạ {sorted(extra)}')
        self.assertEqual(broken, [])


def alert(ts, rule, level, **data):
    return {'timestamp': ts.strftime('%Y-%m-%dT%H:%M:%S.123+0000'), 'rule': {'id': rule, 'level': level, 'groups': []},
            'agent': {'id': '000'}, 'data': data, 'full_log': ''}


class Backfill(unittest.TestCase):
    def test_shift_text_moves_every_timestamp_format(self):
        d = dt.timedelta(days=-3, hours=2)
        t = '2026-11-30T17:29:14.123+0000 | Nov 30 17:29:14 host | [30/Nov/2026:17:29:14 +0000]'
        self.assertEqual(backfill.shift_text(t, d, 2026),
                         '2026-11-27T19:29:14.123+0000 | Nov 27 19:29:14 host | [27/Nov/2026:19:29:14 +0000]')

    def test_generated_history_invariants(self):
        t0 = dt.datetime(2026, 11, 30, 10, 0, 0, tzinfo=dt.timezone.utc)
        rows = []
        for i in range(30):  # traffic nền của máy nhân viên
            rows.append(alert(t0 - dt.timedelta(minutes=60 - i), '100202', 3, id_orig_h='10.66.0.50', uid='Cabc123', id_orig_p='41000'))
        for i in range(5):   # một đợt tấn công
            rows.append(alert(t0 + dt.timedelta(seconds=i), '100213', 10, id_orig_h='10.66.0.200', id_resp_h='10.66.0.10'))
        rows.append(alert(t0 + dt.timedelta(seconds=9), '100216', 8, id_orig_h='10.66.0.50', host='10.66.0.201'))
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, 'alerts.jsonl')
            with open(p, 'w') as f:
                f.write('\n'.join(json.dumps(r) for r in rows) + '\n{broken\n')
            end = (t0 + dt.timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%S')
            start_bg = (t0 - dt.timedelta(hours=2)).strftime('%Y-%m-%dT%H:%M:%S')
            r = subprocess.run([sys.executable, os.path.join(ROOT, 'backfill.py'), p, t0.strftime('%Y-%m-%dT%H:%M:%S'), end, start_bg, '3'],
                               capture_output=True, text=True, check=True)
        lines = r.stdout.splitlines()
        self.assertEqual(len(lines) % 2, 0)
        today = dt.datetime.now(backfill.VN).replace(hour=0, minute=0, second=0, microsecond=0)
        n_attack = 0
        for meta, doc in zip(lines[::2], lines[1::2]):
            idx, a = json.loads(meta)['index']['_index'], json.loads(doc)
            ts = backfill.parse_ts(a['timestamp'])
            self.assertEqual(idx, 'wazuh-alerts-4.x-' + ts.strftime('%Y.%m.%d'))          # index đúng ngày UTC
            self.assertEqual(a['@timestamp'][:19], a['timestamp'][:19])
            self.assertTrue(today - dt.timedelta(days=4) <= ts < today + dt.timedelta(days=1), ts)  # chỉ quá khứ gần
            if a['rule']['id'] == '100213':
                n_attack += 1
                src = a['data']['id_orig_h']
                self.assertRegex(src, r'^10\.66\.0\.(1[3-9]\d|2\d\d)$')                 # vẫn là "Internet" mô phỏng
                self.assertNotEqual(src, '10.66.0.201')                                   # không đội lốt máy C2
            if a['rule']['id'] == '100216':
                self.assertEqual(a['data']['host'], '10.66.0.201')                        # IP C2 giữ nguyên
        self.assertGreater(n_attack, 0)


class ZeekLogFiles(unittest.TestCase):
    def test_run_sh_precreates_every_file_wazuh_reads(self):
        """Hồi quy: file log Zeek chưa có lúc manager khởi động → logcollector đọc từ cuối → mất cả loạt sự kiện đầu.
        zeek/run.sh phải tạo sẵn ĐÚNG các file mà wazuh/localfile.xml theo dõi, và compose phải chạy Zeek qua run.sh."""
        wanted = set(re.findall(r'/vce-logs/zeek/(\w+)\.log', read(os.path.join(ROOT, 'wazuh/localfile.xml'))))
        m = re.search(r'^LOGS="([^"]*)"', read(os.path.join(ROOT, 'zeek/run.sh')), re.M)
        self.assertTrue(wanted)
        self.assertEqual(set(m.group(1).split()), wanted)
        compose = read(os.path.join(ROOT, 'compose.yml'))
        zeek = compose[compose.index('\n  zeek:'):compose.index('\n  # ----', compose.index('\n  zeek:'))]
        self.assertIn('/cfg/run.sh', zeek)


def compose_service(name):
    c = read(os.path.join(ROOT, 'compose.yml'))
    i = c.index('\n  ' + name + ':')
    m = re.search(r'\n  (?:[\w.-]+:|# ----)', c[i + 3:])
    return c[i:i + 3 + m.start()] if m else c[i:]


class WazuhTuning(unittest.TestCase):
    def test_manager_uses_tuned_internal_options(self):
        """Hồi quy (đo bằng local/check-burst.sh): queue logcollector mặc định 1024 vứt 65% một đợt 20.000 dòng;
        khớp luật nhiều luồng làm 100407/100220 trượt khi sự kiện dồn. Hai tham số phải còn và phải được mount."""
        o = dict(re.findall(r'^([\w.]+)=(\S+)$', read(os.path.join(ROOT, 'wazuh/local_internal_options.conf')), re.M))
        self.assertEqual(o.get('analysisd.rule_matching_threads'), '1')
        self.assertGreaterEqual(int(o.get('logcollector.queue_size', 0)), 65536)
        self.assertLessEqual(int(o['logcollector.queue_size']), 220000)  # giới hạn của Wazuh
        self.assertIn('./wazuh/local_internal_options.conf:/wazuh-config-mount/etc/local_internal_options.conf', compose_service('wazuh.manager'))

    def test_manager_conf_idempotent(self):
        d = tempfile.mkdtemp()
        try:
            conf = os.path.join(d, 'ossec.conf')
            with open(conf, 'w') as f:
                f.write('<ossec_config>\n  <global>\n    <jsonout_output>yes</jsonout_output>\n    <alerts_log>yes</alerts_log>\n  </global>\n'
                        '  <vulnerability-detection>\n    <enabled>yes</enabled>\n  </vulnerability-detection>\n'
                        '  <localfile>\n    <log_format>json</log_format>\n    <location>/vce-logs/zeek/conn.log</location>\n  </localfile>\n</ossec_config>\n')
            env = {k: v for k, v in os.environ.items() if k != 'VULN_DETECTION'}
            env['SYSLOG_ALLOWED_IPS'] = ''   # không đọc .env của máy đang chạy kiểm thử
            env['VULN_DETECTION'] = ''       # mặc định: quét lỗ hổng BẬT
            run = lambda: subprocess.run([sys.executable, os.path.join(ROOT, 'wazuh/manager_conf.py'), conf],
                                         capture_output=True, text=True, check=True, env=env).stdout.strip()
            want = set(re.findall(r'<location>([^<]+)</location>', read(os.path.join(ROOT, 'wazuh/localfile.xml'))))
            self.assertEqual(int(run()), len(want) - 1 + 1)
            self.assertEqual(run(), '0')
            c = read(conf)
            self.assertEqual(sorted(re.findall(r'<location>([^<]+)</location>', c)), sorted(want))
            self.assertIn('<alerts_log>no</alerts_log>', c)
            self.assertIn('<jsonout_output>yes</jsonout_output>', c)   # alerts.json (nguồn của indexer) KHÔNG được tắt
            self.assertRegex(c, r'<vulnerability-detection>\s*<enabled>yes</enabled>')
            env['VULN_DETECTION'] = 'no'   # máy chủ ít đĩa: tắt được
            self.assertEqual(run(), '1')
            self.assertRegex(read(conf), r'<vulnerability-detection>\s*<enabled>no</enabled>')
            self.assertTrue(c.rstrip().endswith('</ossec_config>'))
        finally:
            shutil.rmtree(d)


    def test_manager_conf_syslog_receiver(self):
        """Gói Thiết bị mạng: SYSLOG_ALLOWED_IPS bật / cập nhật / gỡ đúng MỘT khối <remote> syslog; giá trị sai hoặc 0.0.0.0/0 bị từ chối, không ghi gì."""
        d = tempfile.mkdtemp()
        try:
            conf = os.path.join(d, 'ossec.conf')
            base = '<ossec_config>\n  <remote>\n    <connection>secure</connection>\n    <port>1514</port>\n  </remote>\n</ossec_config>\n'
            with open(conf, 'w') as f:
                f.write(base)
            def run(v, ok=True):
                env = dict(os.environ, SYSLOG_ALLOWED_IPS=v)
                p = subprocess.run([sys.executable, os.path.join(ROOT, 'wazuh/manager_conf.py'), conf], capture_output=True, text=True, env=env, cwd=d)
                self.assertEqual(p.returncode == 0, ok, p.stderr)
                return p.stdout.strip()
            run('192.168.1.0/24, 10.0.0.1 192.168.1.9/24')
            c = read(conf)
            self.assertEqual(re.findall(r'<allowed-ips>([^<]+)</allowed-ips>', c), ['192.168.1.0/24', '10.0.0.1'])
            self.assertRegex(c, r'<connection>syslog</connection>\s*<port>514</port>\s*<protocol>udp</protocol>')
            self.assertIn('<connection>secure</connection>', c)
            self.assertEqual(run('192.168.1.0/24,10.0.0.1'), '0')
            run('10.0.0.0/8')
            self.assertEqual(read(conf).count('<connection>syslog</connection>'), 1)
            for bad in ('0.0.0.0/0', 'abc', '10.0.0.0/8 ::/0'):
                run(bad, ok=False)
            self.assertIn('<allowed-ips>10.0.0.0/8</allowed-ips>', read(conf))
            run('')
            self.assertNotIn('<connection>syslog</connection>', read(conf))
            self.assertIn('<connection>secure</connection>', read(conf))
            with open(os.path.join(d, '.env'), 'w') as f:
                f.write('X=1\nSYSLOG_ALLOWED_IPS=10.1.1.0/24\nSYSLOG_ALLOWED_IPS="172.16.5.0/24"  # ghi chú\n')
            env = {k: v for k, v in os.environ.items() if k != 'SYSLOG_ALLOWED_IPS'}
            subprocess.run([sys.executable, os.path.join(ROOT, 'wazuh/manager_conf.py'), conf], check=True, capture_output=True, env=env, cwd=d)
            self.assertEqual(re.findall(r'<allowed-ips>([^<]+)</allowed-ips>', read(conf)), ['172.16.5.0/24'], 'deploy chạy trong docker không có biến môi trường: đọc .env (dòng cuối thắng)')
            with open(os.path.join(d, '.env'), 'w') as f:
                f.write('SYSLOG_ALLOWED_IPS=10.66.0.0/24   # mô phỏng\n')
            subprocess.run([sys.executable, os.path.join(ROOT, 'wazuh/manager_conf.py'), conf], check=True, capture_output=True, env=env, cwd=d)
            self.assertEqual(re.findall(r'<allowed-ips>([^<]+)</allowed-ips>', read(conf)), ['10.66.0.0/24'], 'bỏ chú thích cuối dòng')
        finally:
            shutil.rmtree(d)


class AIGatewayLab(unittest.TestCase):
    def test_gateway_wired_into_manager(self):
        m = compose_service('wazuh.manager')
        self.assertIn('./ai-guard/wazuh/cybereye_aiguard_rules.xml:/wazuh-config-mount/etc/rules/cybereye_aiguard_rules.xml', m)
        self.assertIn('/vce-logs/ai-gateway/events.json', read(os.path.join(ROOT, 'wazuh/localfile.xml')))
        g = compose_service('ai-gateway')
        self.assertIn('./logs/ai-gateway:/logs', g)
        self.assertIn('path: /logs/events.json', read(os.path.join(ROOT, 'mo-phong/ai-gateway/gateway.yml')))

    def test_sim_dlp_identical_to_product_sample(self):
        """mo-phong/ai-gateway/gateway.yml giữ nguyên phần dlp: của cấu hình mẫu sản phẩm — môi trường mô phỏng thể hiện đúng hành vi thật."""
        sec = lambda t: t[t.index('\ndlp:'):t.index('\n# ---------------- Chat AI trên WEB')]
        a = sec(read(os.path.join(ROOT, 'ai-guard/gateway/gateway.yml')))
        b = sec(read(os.path.join(ROOT, 'mo-phong/ai-gateway/gateway.yml')))
        self.assertEqual(re.sub(r'\s+#.*', '', a).strip(), re.sub(r'\s+#.*', '', b).strip())

    def test_scenario_key_and_addresses_match(self):
        import hashlib
        sc = read(glob.glob(os.path.join(ROOT, 'mo-phong/kich-ban/09-*.sh'))[0])
        key = re.search(r'^KEY=(\S+)', sc, re.M).group(1)
        self.assertIn(hashlib.sha256(key.encode()).hexdigest(), read(os.path.join(ROOT, 'mo-phong/ai-gateway/gateway.yml')))
        gw_ip = re.search(r'ipv4_address: ([\d.]+)', compose_service('ai-gateway')).group(1)
        ai_ip = re.search(r'ipv4_address: ([\d.]+)', compose_service('mophong-ai')).group(1)
        self.assertIn('http://%s:8443' % gw_ip, sc)
        self.assertIn('http://%s:8080' % ai_ip, read(os.path.join(ROOT, 'mo-phong/ai-gateway/gateway.yml')))
        self.assertIn('09)', re.search(r'host\(\).*', read(os.path.join(ROOT, 'mo-phong.sh'))).group(0).replace('|09)', '09)'))


class Installer(unittest.TestCase):
    def test_cron_lines_escape_percent(self):
        """Hồi quy: trong crontab, % chưa thoát = xuống dòng → lệnh cắt eve.json (stat -c%s) không bao giờ chạy đúng."""
        sh = read(os.path.join(ROOT, 'setup.sh'))
        cron = re.search(r"> /etc/cron.d/vncybereye <<'E'\n(.*?)\nE\n", sh, re.S).group(1)
        self.assertNotIn('/opt/', cron)   # thư mục cài lấy từ nơi chạy setup.sh (@DIR@), không gắn cứng
        dep = read(os.path.join(ROOT, 'deploy-update.sh'))
        self.assertEqual(len(re.findall(r'(?m)^(17 \* |23 3 )', sh)), 2, 'deploy-update.sh lấy đúng 2 dòng cron này')
        self.assertIn("grep -E '^(17 \\\\* |23 3 )' setup.sh", dep)
        for line in cron.splitlines():
            self.assertNotRegex(line, r'(?<!\\)%', line)

    def test_single_installer_applies_everything(self):
        """Một lệnh cài phải tái tạo đúng cấu hình máy chủ: manager_conf (quét lỗ hổng, mật khẩu đăng ký…), phân quyền, thư mục log gateway."""
        sh = read(os.path.join(ROOT, 'setup.sh'))
        for want in ['i18n/dashboard-overrides.yml', 'wazuh/manager_conf.py', './security-init.sh', 'logs/ai-gateway/events.json', 'SSO_SECRET', '--local']:
            self.assertIn(want, sh)
        self.assertFalse(os.path.exists(os.path.join(ROOT, 'local/up.sh')))  # đã gộp vào setup.sh --local

    def test_product_install_without_simulation(self):
        """Sản phẩm: môi trường mô phỏng là tuỳ chọn (profile mo-phong); cảm biến mạng và cổng agent dùng cho mạng thật."""
        y = read(os.path.join(ROOT, 'compose.yml'))
        svc = {m.group(1): m.group(2) for m in re.finditer(r'^  ([\w.-]+):[^\n]*\n((?:    .*\n|\n)+?)(?=  \S|\S|\Z)', y, re.M)}
        core = ['wazuh.manager', 'wazuh.indexer', 'wazuh.dashboard', 'sso', 'suricata', 'zeek']
        for name, body in svc.items():
            if name in core:
                self.assertNotIn('profiles:', body, name + ': lõi sản phẩm phải chạy mặc định')
                self.assertNotRegex(body, r'depends_on: \[[^\]]*mophong', name + ': lõi không phụ thuộc máy mô phỏng')
            elif name.startswith(('mophong-', 'agent-')) or name == 'ai-gateway':
                self.assertIn('profiles: [mo-phong]', body, name)
        m = svc['wazuh.manager']
        self.assertIn('"${AGENT_BIND:-0.0.0.0}:1514:1514"', m); self.assertIn('"${AGENT_BIND:-0.0.0.0}:1515:1515"', m)
        self.assertNotIn(':1514:1514', read(os.path.join(ROOT, 'local/compose.local.yml')), 'trùng cổng với compose.yml')
        for f in ('suricata/entrypoint.sh', 'zeek/run.sh'):
            t = read(os.path.join(ROOT, f))
            self.assertIn('${SENSOR_IFACE:?', t, f); self.assertNotIn('br-mophong', t, f + ': không gắn cứng giao diện mô phỏng')
        self.assertIn('HOME_NET=$NET', read(os.path.join(ROOT, 'suricata/entrypoint.sh')))
        sh = read(os.path.join(ROOT, 'setup.sh'))
        for want in ('--mo-phong', 'COMPOSE_PROFILES=mo-phong', 'SENSOR_IFACE=', 'HOME_NET=', 'AGENT_BIND=127.0.0.1'):
            self.assertIn(want, sh)



class SimAgents(unittest.TestCase):
    """Hồi quy (bản dùng thử local 12/2026): agent tạo lại mất client.keys → manager từ chối "Duplicate name" → 4 máy mất giám sát;
    container dừng ngang để lại start-script-lock → agent không bao giờ chạy lại dù container vẫn "Up"."""
    AGENTS = {'agent-web01': 'WEB01', 'agent-ssh01': 'SRV-SSH01', 'agent-dns01': 'DNS01', 'agent-ktpc07': 'KT-PC07'}

    def services(self):
        y = read(os.path.join(ROOT, 'compose.yml'))
        return {m.group(1): m.group(2) for m in re.finditer(r'^  ([\w.-]+):\n((?:    .*\n)+)', y, re.M)}

    def test_agents_keep_keys_and_clear_stale_lock(self):
        svc = self.services()
        y = read(os.path.join(ROOT, 'compose.yml'))
        for name, agent in self.AGENTS.items():
            body = svc[name]
            self.assertIn('WAZUH_AGENT_NAME=' + agent, body)
            vol = re.search(r'(agent_\w+_etc):/var/ossec/etc', body)
            self.assertTrue(vol, name + ': /var/ossec/etc (client.keys) phải nằm trên volume')
            self.assertRegex(y, r'\n  ' + vol.group(1) + r':\n', 'volume phải được khai báo')
            self.assertIn('./mo-phong/agent/00-clear-stale-lock:/etc/cont-init.d/00-clear-stale-lock:ro', body, name)
        self.assertEqual(len(set(re.findall(r'(agent_\w+_etc):/var/ossec/etc', y))), len(self.AGENTS), 'mỗi agent một volume riêng')

    def test_lock_script_runs_before_agent_start(self):
        f = os.path.join(ROOT, 'mo-phong/agent/00-clear-stale-lock')
        self.assertTrue(os.access(f, os.X_OK), 'phải có quyền chạy')
        self.assertLess('00-clear-stale-lock', '1-agent')   # s6 chạy cont-init.d theo thứ tự tên
        self.assertIn('rm -rf /var/ossec/var/start-script-lock', read(f))

    def test_restore_keys_covers_every_agent_and_is_wired(self):
        r = read(os.path.join(ROOT, 'mo-phong/agent/restore-keys.sh'))
        for name, agent in self.AGENTS.items():
            self.assertIn(f'{name}:{agent}', r)
        self.assertIn('test -s /var/ossec/etc/client.keys', r)   # chỉ đụng agent mất khoá
        self.assertIn('./mo-phong/agent/restore-keys.sh', read(os.path.join(ROOT, 'setup.sh')))
        self.assertIn('./mo-phong/agent/restore-keys.sh', read(os.path.join(ROOT, 'deploy-update.sh')))


class VNCyberEye(unittest.TestCase):
    """Các trang quản trị tiếng Việt nằm TRONG Wazuh dashboard (plugin vncybereye): một nền tảng, một lần đăng nhập."""
    def test_plugin_mounted_and_shipped(self):
        c = read(os.path.join(ROOT, 'compose.yml'))
        self.assertIn('./vncybereye:/usr/share/wazuh-dashboard/plugins/vncybereye:ro', c)
        self.assertNotIn('sso/console', c)
        d = read(os.path.join(ROOT, 'deploy-update.sh'))
        for f in ["$(find vncybereye -type f", 'mo-phong/agent/00-clear-stale-lock', 'mo-phong/agent/restore-keys.sh', '/api/vncybereye/me']:
            self.assertIn(f, d)

    def test_deploy_checks_every_plugin_script(self):
        d = read(os.path.join(ROOT, 'deploy-update.sh'))
        pre = re.search(r"-v \\\$PWD/vncybereye:/p:ro node:22-alpine sh -c 'for f in ([^;]+); do", d).group(1).split()
        js = sorted(os.path.relpath(f, os.path.join(ROOT, 'vncybereye')) for f in glob.glob(os.path.join(ROOT, 'vncybereye/*/*.js')) + glob.glob(os.path.join(ROOT, 'vncybereye/target/public/*.js')))
        self.assertEqual([f for f in js if f not in pre], [])

    def test_home_is_vncybereye_overview(self):
        """Đăng nhập (kể cả qua SSO) → Tổng quan VNCyberEye, không còn giao diện riêng thứ hai."""
        for f in ['config/wazuh_dashboard/opensearch_dashboards.yml', 'i18n/opensearch_dashboards.yml.deployed']:
            p = os.path.join(ROOT, f)
            if os.path.exists(p):
                self.assertRegex(read(p), r'defaultRoute"?\s*:\s*/app/vce-tong-quan', f)
        self.assertIn("HOME = '/app/vce-tong-quan'", read(os.path.join(ROOT, 'i18n/login_brand.py')))
        srv = read(os.path.join(ROOT, 'sso/server.js'))
        self.assertIn("const LANDING = '/app/vce-tong-quan';", srv)
        self.assertNotIn('console', re.sub(r'console\.(log|error)', '', srv))
        self.assertFalse(os.path.exists(os.path.join(ROOT, 'sso/console')))

    def test_shell_hides_wazuh_chrome_and_logs_out_safely(self):
        b = read(os.path.join(ROOT, 'vncybereye', 'build.py'))
        self.assertIn('chromeless: true', b)   # khung gốc Wazuh ẩn trên trang VNCyberEye
        a = read(os.path.join(ROOT, 'vncybereye', 'public', 'app.js'))
        self.assertIn("'/auth/logout'", a)       # đăng xuất qua plugin bảo mật (xoá phiên ở máy chủ)
        self.assertIn("'osd-xsrf': 'true'", a)
        self.assertIn('/^\\/(?![\\/\\\\])/.test(j.redirectURL)', a)   # chỉ chuyển tới đường dẫn nội bộ (không open redirect)
        self.assertIn("'/app/wz-home'", a)
        self.assertIn('navControls.registerLeft', b)   # trên trang Wazuh gốc có nút quay về VNCyberEye

    def test_agent_enrollment_needs_password_and_installers_are_local(self):
        """Thêm máy: manager bắt buộc mật khẩu đăng ký (setup.sh/deploy ghi config/authd.pass từ .env), dashboard + agent mô phỏng có mật khẩu,
        bộ cài agent tải về máy chủ (kiểm SHA-512 với Wazuh) và được gắn vào dashboard; deploy kiểm sau khi áp dụng."""
        c, d, st = read(os.path.join(ROOT, 'compose.yml')), read(os.path.join(ROOT, 'deploy-update.sh')), read(os.path.join(ROOT, 'setup.sh'))
        self.assertIn('./config/authd.pass:/wazuh-config-mount/etc/authd.pass:ro', c)
        self.assertIn('- AGENT_ENROLL_PASSWORD=${AGENT_ENROLL_PASSWORD:-}', c)
        self.assertEqual(c.count('- WAZUH_REGISTRATION_PASSWORD=${AGENT_ENROLL_PASSWORD:-}'), c.count('image: wazuh/wazuh-agent:'))
        self.assertIn('./data/agent-packages:/usr/share/wazuh-dashboard/data/vncybereye/agent-packages:ro', c)
        self.assertIn("('auth', 'use_password', 'yes')", read(os.path.join(ROOT, 'wazuh', 'manager_conf.py')))
        for x in ('AGENT_ENROLL_PASSWORD=', '> config/authd.pass', 'wazuh/fetch-agent-packages.sh'):
            self.assertIn(x, st)
        for x in ('wazuh/fetch-agent-packages.sh', 'config/authd.pass', 'server/download.js', '<use_password>yes</use_password>', '/api/vncybereye/tai/manifest.json'):
            self.assertIn(x, d)
        f = read(os.path.join(ROOT, 'wazuh', 'fetch-agent-packages.sh'))
        self.assertIn('checksums/wazuh/$V/$f.sha512', f); self.assertIn('SAI mã kiểm', f)
        self.assertEqual(subprocess.run(['sh', '-n', os.path.join(ROOT, 'wazuh', 'fetch-agent-packages.sh')]).returncode, 0)
        gi = read(os.path.join(ROOT, '.gitignore'))
        self.assertTrue(re.search(r'(?m)^/?data/?$', gi) and re.search(r'(?m)^/?config/?$', gi), 'bộ cài và mật khẩu không vào git')

    def test_protection_packs_are_wired_end_to_end(self):
        """Gói bảo vệ: luật 1007xx gắn vào manager, có trong deploy (kiểm cú pháp + đếm sau deploy), trong kiểm thử phát hiện;
        mã luật không trùng; số luật trong deploy-update.sh khớp tệp; mọi khoá vce_* của luật đều có trong script cài trên máy."""
        c, d = read(os.path.join(ROOT, 'compose.yml')), read(os.path.join(ROOT, 'deploy-update.sh'))
        self.assertIn('./wazuh/vncybereye_packs_rules.xml:/wazuh-config-mount/etc/rules/vncybereye_packs_rules.xml', c)
        for x in ('wazuh/vncybereye_packs_rules.xml', 'vncybereye_packs_rules.xml:/var/ossec/etc/rules/', 'server/packs.js', 'plugins/vncybereye/packs/host-setup.sh'):
            self.assertIn(x, d)
        self.assertIn('wazuh/vncybereye_packs_rules.xml', read(os.path.join(ROOT, 'tests', 'detection', 'run.py')))
        r = read(os.path.join(ROOT, 'wazuh', 'vncybereye_packs_rules.xml'))
        ids = re.findall(r'<rule id="(\d+)"', r)
        self.assertTrue(ids and all(100700 <= int(i) <= 100799 for i in ids), ids)
        self.assertIn('[ \\"\\$n\\" = %d ]' % len(ids), d, 'deploy-update.sh đếm đúng số luật gói')
        others = ''.join(read(os.path.join(ROOT, f)) for f in ('wazuh/vncybereye_rules.xml', 'ai-guard/wazuh/cybereye_aiguard_rules.xml', 'wazuh/vncybereye_audit_rules.xml'))
        self.assertFalse(set(ids) & set(re.findall(r'<rule id="(\d+)"', others)), 'trùng mã luật')
        sh = read(os.path.join(ROOT, 'vncybereye', 'packs', 'host-setup.sh'))
        self.assertEqual(set(re.findall(r'\^(vce_\w+)\$', r)), set(re.findall(r'\b(vce_[a-z]+)\b', sh)))
        # OS_Regex (không type=pcre2) không có nhóm (a|b) — lỗi này từng làm manager không nạp luật
        for m in re.finditer(r'<(field|regex|match|url)([^>]*)>([^<]*)</\1>', r):
            if 'pcre2' not in m.group(2):
                self.assertNotRegex(m.group(3), r'\([^)]*\|', m.group(0))
        cases = read(os.path.join(ROOT, 'tests', 'detection', 'cases.json'))
        # luật dựa trên toàn vẹn tệp (if_sid 550/554): wazuh-logtest không đưa được sự kiện syscheck (hàng đợi riêng) → kiểm trên hệ thống thật
        # (agent WEB01, thư mục web theo thời gian thực); các luật còn lại phải có ca kiểm thử phát hiện
        # 100784: tương quan trên 100783 (sửa tài liệu Windows) — cũng chỉ từ toàn vẹn tệp. Luật Windows: chưa thử trên máy Windows thật.
        fim = set(re.findall(r'<rule id="(\d+)"[^>]*>\s*<if_sid>(?:550|554|550,554)</if_sid>', r)) | {'100732', '100784'}
        self.assertEqual(fim, {'100717', '100730', '100731', '100732', '100733', '100781', '100782', '100783', '100784'})
        for i in fim:   # luật con không thừa hưởng nhóm của 550/554 → phải tự ghi, nếu không trang Toàn vẹn tệp / bảng FIM bỏ sót
            self.assertRegex(r, r'<rule id="%s"[\s\S]*?<group>ossec,syscheck,' % i)
        for i in ids:
            if i not in fim:
                self.assertIn('"rule": "%s"' % i, cases, 'luật %s chưa có ca kiểm thử phát hiện' % i)

    def test_claude_skills_rule_catalog_in_sync(self):
        """Skill vncybereye-xu-ly-canh-bao mang danh mục luật sinh sẵn (dùng khi không có mã nguồn, ví dụ Claude.ai): phải khớp tệp luật."""
        import subprocess
        sk = os.path.join(ROOT, '.claude', 'skills', 'vncybereye-xu-ly-canh-bao')
        out = subprocess.run([sys.executable, os.path.join(sk, 'scripts', 'tra_luat.py'), '--markdown'], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertEqual(out, read(os.path.join(sk, 'references', 'danh-muc-luat.md')),
                         'sửa luật rồi thì sinh lại: python3 .claude/skills/vncybereye-xu-ly-canh-bao/scripts/tra_luat.py --markdown > '
                         '.claude/skills/vncybereye-xu-ly-canh-bao/references/danh-muc-luat.md')
        for d in os.listdir(os.path.join(ROOT, '.claude', 'skills')):
            f = os.path.join(ROOT, '.claude', 'skills', d, 'SKILL.md')
            if os.path.exists(f):
                head = read(f).split('---')[1]
                self.assertRegex(head, r'\nname: %s\n' % re.escape(d), d)
                self.assertNotRegex(head.split('description:', 1)[1], r': ', d + ': mô tả có ": " làm hỏng YAML khi tải lên Claude.ai')

    def test_windows_fim_rule_patterns(self):
        """Luật toàn vẹn tệp Windows (100781–100783) không chạy được trong logtest: kiểm biểu thức trên đường dẫn THẬT (Wazuh viết thường
        đường dẫn Windows) — phải bắt và KHÔNG được bắt nhầm."""
        r = read(os.path.join(ROOT, 'wazuh', 'vncybereye_packs_rules.xml'))
        pat = lambda i: re.compile(re.search(r'<rule id="%s"[\s\S]*?<field name="file" type="pcre2">([^<]+)</field>' % i, r).group(1).replace('&amp;', '&'))
        cases = {
            '100781': (['c:\\programdata\\microsoft\\windows\\start menu\\programs\\startup\\upd.exe',
                        'c:\\users\\an\\appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup\\x.lnk'],
                       ['c:\\users\\an\\documents\\startup\\notes.txt']),
            '100782': (['c:\\users\\an\\documents\\bao-cao.docx.locked', 'c:\\users\\an\\desktop\\how_to_decrypt_files.txt',
                        'c:\\users\\an\\pictures\\readme_restore.html', 'c:\\users\\an\\documents\\a.xlsx.lockbit'],
                       ['c:\\users\\an\\documents\\readme.txt', 'c:\\users\\an\\documents\\encrypted-notes.docx', 'c:\\users\\an\\documents\\huong-dan.txt']),
            '100783': (['c:\\users\\an\\documents\\bao-cao.docx', 'c:\\users\\ke toan\\desktop\\so-sach.xlsx'],
                       ['c:\\users\\an\\appdata\\local\\temp\\x.tmp', 'c:\\windows\\system32\\drivers\\etc\\hosts']),
        }
        for i, (yes, no) in cases.items():
            p = pat(i)
            for f in yes:
                self.assertTrue(p.search(f), '%s phải bắt %s' % (i, f))
            for f in no:
                self.assertFalse(p.search(f), '%s bắt nhầm %s' % (i, f))
        conf = read(os.path.join(ROOT, 'vncybereye', 'packs', 'may-tinh-windows', 'agent.conf'))
        for d in ('documents', 'desktop', 'pictures', 'downloads'):
            self.assertIn('C:\\Users\\*\\' + d.capitalize(), conf, 'luật 100783 và agent.conf cùng một danh sách thư mục')

    def test_user_activity_audit_is_wired_end_to_end(self):
        """Nhật ký hoạt động: plugin ghi → manager đọc → luật 1006xx; triển khai mang theo đủ; không ghi thân yêu cầu / mật khẩu."""
        c, lf = read(os.path.join(ROOT, 'compose.yml')), read(os.path.join(ROOT, 'wazuh', 'localfile.xml'))
        self.assertIn('./wazuh/vncybereye_audit_rules.xml:/wazuh-config-mount/etc/rules/vncybereye_audit_rules.xml', c)
        self.assertIn('./logs/vncybereye:/var/log/vncybereye\n', c)   # dashboard ghi (không :ro); manager đọc qua ./logs:/vce-logs:ro
        self.assertIn('<location>/vce-logs/vncybereye/audit.json</location>', lf)
        d = read(os.path.join(ROOT, 'deploy-update.sh'))
        for x in ('wazuh/vncybereye_audit_rules.xml', 'vncybereye_audit_rules.xml:/var/ossec/etc/rules/', 'server/audit.js', 'logs/vncybereye/audit.json'):
            self.assertIn(x, d)
        self.assertIn('wazuh/vncybereye_audit_rules.xml', read(os.path.join(ROOT, 'tests', 'detection', 'run.py')))
        self.assertIn('logs/vncybereye/audit.json', read(os.path.join(ROOT, 'setup.sh')))
        r = read(os.path.join(ROOT, 'wazuh', 'vncybereye_audit_rules.xml'))
        ids = re.findall(r'<rule id="(\d+)"', r)
        self.assertTrue(ids and all(100600 <= int(i) <= 100649 for i in ids), ids)
        others = ''.join(read(os.path.join(ROOT, f)) for f in ('wazuh/vncybereye_rules.xml', 'ai-guard/wazuh/cybereye_aiguard_rules.xml'))
        self.assertFalse(set(ids) & set(re.findall(r'<rule id="(\d+)"', others)), 'trùng mã luật')
        i = read(os.path.join(ROOT, 'vncybereye', 'server', 'index.js'))
        # chỉ đọc đúng username (đăng nhập) và method/path (Wazuh API) từ thân yêu cầu gốc
        self.assertEqual(sorted(set(re.findall(r'pl\.(\w+)', i))), ['method', 'path', 'username'])
        self.assertNotIn('password', i)
        self.assertIn('registerOnPreResponse', i)
        au = read(os.path.join(ROOT, 'vncybereye', 'server', 'audit.js'))
        self.assertIn("fs.openSync(FILE, 'a', 0o640)", au)
        a = read(os.path.join(ROOT, 'vncybereye', 'server', 'api.js'))
        self.assertRegex(a, r"async function audit\(s, q\) \{\n    if \(!s\.admin\) return \{ status: 403")

    def test_ai_policy_upload_is_signed_and_scoped(self):
        """Chính sách AI: máy chủ chỉ có khoá CÔNG KHAI, chỉ ghi 2 tệp trong thư mục nhóm ai-guard, kiểm chữ ký + quyền trước khi ghi."""
        c = read(os.path.join(ROOT, 'compose.yml'))
        self.assertIn('./data/ai-guard-group:/var/ossec/etc/shared/ai-guard\n', c)
        self.assertIn('./data/ai-guard-group:/usr/share/wazuh-dashboard/data/vncybereye/ai-guard-group', c)
        self.assertIn('AIGUARD_PUBKEY=${AIGUARD_PUBKEY:-}', c)
        self.assertNotRegex(c, r'aiguard-policy\.key|AIGUARD_(PRIV|SECRET|KEY)\b')
        p = read(os.path.join(ROOT, 'vncybereye', 'server', 'aipolicy.js'))
        self.assertNotIn('createPrivateKey', p); self.assertNotIn('crypto.sign(', p)   # máy chủ không ký được
        self.assertEqual(re.findall(r"put\((\w+),", p), ['SIG', 'POLICY'])   # chỉ 2 tệp, chữ ký trước
        self.assertIn("const POLICY = 'aiguard-policy.yml', SIG = POLICY + '.sig';", p)
        a = read(os.path.join(ROOT, 'vncybereye', 'server', 'api.js'))
        self.assertRegex(a, r"async function aiPolicySave\(s, b\) \{\n    if \(!s\.admin\) return \{ status: 403")
        body = a[a.index('async function aiPolicySave'):a.index('// Khởi động lại agent')]
        self.assertLess(body.index('aip.check('), body.index('cfgLog('))
        self.assertLess(body.index('if (!logged)'), body.index('aip.write('))
        g = read(os.path.join(ROOT, 'ai-guard', 'agent', 'guard.go'))
        self.assertIn('sigMt.Equal(g.sigMtime)', g)   # agent nạp lại cả khi chữ ký về sau chính sách
        d = read(os.path.join(ROOT, 'deploy-update.sh'))
        self.assertIn('--exclude=merged.mg', d); self.assertIn('server/aipolicy.js', d)

    def test_naming_vncybereye_cybereye_aiguard(self):
        """Tên thống nhất: VNCyberEye / CyberEye-aiguard."""
        r = read(os.path.join(ROOT, 'ai-guard/wazuh/cybereye_aiguard_rules.xml'))
        self.assertIn('^cybereye-aiguard$', r)
        self.assertEqual(r.count('cybereye_aiguard,'), 3)
        self.assertIn('^cybereye_aiguard_exec$', r)
        pilot = read(os.path.join(ROOT, 'ai-guard/deploy/agent.conf.pilot.xml'))
        self.assertIn('/Library/Logs/VNCyberEye/aiguard-events.json', pilot)
        self.assertIn('const product = "cybereye-aiguard"', read(os.path.join(ROOT, 'ai-guard/agent/output.go')))
        # bản local: một địa chỉ https://vncybereye.localhost qua Traefik, dashboard dùng đúng cấu hình mẫu máy chủ
        loc = read(os.path.join(ROOT, 'local/compose.local.yml'))
        self.assertIn('./i18n/opensearch_dashboards.yml.deployed:/usr/share/wazuh-dashboard/config/opensearch_dashboards.yml:ro', loc)
        self.assertNotIn('5601:5601', loc)
        self.assertIn('Host(`vncybereye.localhost`)', read(os.path.join(ROOT, 'local/traefik/dynamic.yml')))
        self.assertIn('nameConstraints=critical,permitted;DNS:localhost', read(os.path.join(ROOT, 'local/tls.sh')))
        self.assertIn('server.ssl.enabled: false', read(os.path.join(ROOT, 'i18n/opensearch_dashboards.yml.deployed')))

    def test_ai_policy_form_signed_in_browser(self):
        a = read(os.path.join(ROOT, 'vncybereye', 'server', 'api.js'))
        self.assertRegex(a, r"async function aiPolicyDraft\(s, b\) \{\n    if \(!s\.admin\) return \{ status: 403")
        # máy chủ không có khoá bí mật: không ký, chỉ kiểm (crypto.sign chỉ có ở công cụ dòng lệnh / kiểm thử)
        for f in ('api.js', 'aipolicy.js', 'index.js'):
            self.assertNotIn('crypto.sign(', read(os.path.join(ROOT, 'vncybereye', 'server', f)), f)
        app = read(os.path.join(ROOT, 'vncybereye', 'public', 'app.js'))
        # khoá nhập vào trình duyệt dạng KHÔNG xuất ra được, kiểm khớp khoá công khai trước khi dùng
        self.assertIn("crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, false, ['sign'])", app)
        self.assertIn("crypto.subtle.verify('Ed25519', pub, sig, probe)", app)
        self.assertIn('aiguard-policy.mau.yml:ro', read(os.path.join(ROOT, 'compose.yml')))
        self.assertIn('ai-guard/policy/aiguard-policy.yml', read(os.path.join(ROOT, 'deploy-update.sh')))

    def test_group_form_and_bulk_membership(self):
        a = read(os.path.join(ROOT, 'vncybereye', 'server', 'api.js'))
        # Wazuh 4.x: ghi agent.conf qua /groups/{g}/configuration (files/agent.conf chỉ đọc → 405)
        self.assertIn("wz('PUT', `/groups/${g}/configuration`, content, 'application/xml')", a)
        self.assertNotIn("wz('PUT', `/groups/${g}/files/agent.conf`", a)
        # gỡ nhiều máy LUÔN kèm group_id (thiếu = gỡ khỏi mọi nhóm)
        self.assertIn('/agents/group?group_id=${encodeURIComponent(g)}&agents_list=', a)
        f = read(os.path.join(ROOT, 'vncybereye', 'server', 'groupform.js'))
        self.assertNotIn("'command'", f); self.assertNotIn("full_command", f)   # biểu mẫu không chạy lệnh trên máy trạm
        self.assertIn('server/groupform.js', read(os.path.join(ROOT, 'deploy-update.sh')))
        app = read(os.path.join(ROOT, 'vncybereye', 'public', 'app.js'))
        self.assertIn("['default', ...[...f.groups]", app)   # lệnh thêm máy luôn kèm default

    def test_settings_admin_only_versioned(self):
        a = read(os.path.join(ROOT, 'vncybereye', 'server', 'api.js'))
        self.assertRegex(a, r"async function settingsSave\(s, b\) \{\n    if \(!s\.admin\) return \{ status: 403")
        body = a[a.index('async function settingsSave'):a.index('// ---------- Quy tắc phát hiện + cấu hình giám sát')]
        self.assertLess(body.index('cfgLog('), body.index("idx('PUT', `/${SET}/_doc/"))   # lịch sử trước khi ghi
        self.assertIn('if_seq_no=', body)   # khoá lạc quan
        self.assertIn('LOOPBACK.test(v)', a)

    def test_config_edits_stay_safe(self):
        a = read(os.path.join(ROOT, 'vncybereye', 'server', 'api.js'))
        self.assertIn("const RULE_EDIT = 'local_rules.xml'", a)   # tệp của VNCyberEye (gắn từ mã nguồn) không sửa trên giao diện → không bị ghi đè âm thầm
        for f in ('ruleSave', 'groupSave'):
            body = a.split('async function ' + f, 1)[1]
            self.assertTrue(body.split('\n', 2)[1].strip().startswith('if (!s.admin)'), f + ': kiểm tra quản trị viên ngay dòng đầu')
            self.assertIn('VNCyberEye AUDIT', body.split('async function', 1)[0])
        self.assertIn("'/manager/analysisd/reload'", a)   # nạp lại quy tắc, không khởi động lại manager

    def test_admin_actions_are_gated(self):
        """Lệnh thay đổi qua plugin: chỉ quản trị viên + ghi nhật ký (xem tests/vncybereye/vncybereye.test.js)."""
        c = read(os.path.join(ROOT, 'vncybereye/server/api.js'))
        self.assertEqual(re.findall(r"wz\('(PUT|POST|DELETE)'", c), ['PUT', 'PUT', 'DELETE', 'POST', 'PUT', 'PUT'], 'thêm lệnh thay đổi mới → bổ sung kiểm thử phân quyền')
        # sửa quy tắc, nạp lại, xoá nhóm, tạo nhóm, sửa agent.conf (+ thêm/gỡ máy khỏi nhóm), khởi động lại agent: kiểm thử ở vncybereye.test.js
        body = c[c.index('async function restartAgent'):]
        self.assertIn('if (!s.admin) return { status: 403', body)
        self.assertIn('VNCyberEye AUDIT', body)
        self.assertNotIn('asInternalUser', read(os.path.join(ROOT, 'vncybereye/server/index.js')))
        t = c[c.index('async function triageSet'):]
        self.assertTrue(t.splitlines()[1].strip().startswith("if (!s.admin) return { status: 403"), 'kiểm quyền là dòng đầu tiên')
        self.assertIn('VNCyberEye AUDIT', t[:t.index('return { status: 200')])
        self.assertIn('"vncybereye-*"', read(os.path.join(ROOT, 'security-init.sh')), 'người xem đọc được trạng thái xử lý')


if __name__ == '__main__':
    unittest.main()
