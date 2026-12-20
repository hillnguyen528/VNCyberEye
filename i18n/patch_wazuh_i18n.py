#!/usr/bin/env python3
"""Việt hoá phần còn sót trong bundle plugin Wazuh (i18n/bundles/wazuh*/). Chạy lại được (idempotent).

1. Wazuh nhúng sẵn bản sao thanh lọc/truy vấn của OpenSearch Dashboards, gọi i18n.translate(id, {defaultMessage})
   nhưng KHÔNG nạp bản dịch → hiện defaultMessage tiếng Anh ("Add filter", "No results match…") dù vi-VN.json có.
   Sửa: defaultMessage := bản dịch của đúng id đó (chỉ khi giữ nguyên các biến {x}).
2. Chuỗi viết cứng ở vị trí CHỈ hiển thị (tên biểu đồ, nhãn cột, nút, thông báo): thay đúng đoạn mã (EXACT).
Sau khi chạy: nén lại .br/.gz cho file đổi (script tự làm).
"""
import glob, gzip, json, os, re, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
U = lambda s: json.dumps(s)[1:-1]   # chữ Việt dạng \uXXXX như phần còn lại của bundle

# (đoạn gốc, đoạn thay) — đoạn gốc đủ dài để chỉ khớp chỗ hiển thị
EXACT = [
    ('title:"Top 5 agent",type:"pie"', f'title:"{U("5 agent nhiều nhất")}",type:"pie"'),
    (' - Top 5 agent",type:"histogram"', f' - {U("5 agent nhiều nhất")}",type:"histogram"'),
    ('title:"Top 10 MITRE ATT&CK",type:"pie"', f'title:"{U("10 kỹ thuật MITRE ATT&CK nhiều nhất")}",type:"pie"'),
    ('title:"Top 5 image",type:"pie"', f'title:"{U("5 image nhiều nhất")}",type:"pie"'),
    ('params:{customLabel:"- Total -"}', f'params:{{customLabel:"{U("- Tổng -")}"}}'),
    ('"destination.port","Top 5 destination ports",', f'"destination.port","{U("5 cổng đích nhiều nhất")}",'),
    ('"source.port","Top 5 source ports",', f'"source.port","{U("5 cổng nguồn nhiều nhất")}",'),
    ('"process.start","Processes start time",', f'"process.start","{U("Thời điểm tiến trình khởi động")}",'),
    ('setUpCredentials("Default API has been updated.",', f'setUpCredentials("{U("Đã cập nhật API mặc định.")}",'),
    ('remoted:"Remoted statistics are cumulative, this means that the information shown is since the data exists."',
     f'remoted:"{U("Thống kê remoted là cộng dồn: số liệu tính từ khi bắt đầu có dữ liệu.")}"'),
    ('},"Generate report")', f'}},"{U("Tạo báo cáo")}")'),
    # trang Luật / Bộ giải mã / Danh sách CDB: ${section} là rules | decoders | lists
    ('showingFiles?`Manage ${section}`:`Manage ${section} files`',
     'showingFiles?`' + U('Quản lý') + ' ${SEC_VI(section)}`:`' + U('Quản lý tệp') + ' ${SEC_VI(section)}`'),
    ('`Add new ${section} file`', '`' + U('Thêm tệp') + ' ${SEC_VI(section)} ' + U('mới') + '`'),
    ('onClick:()=>this.showManageAgents()},"Manage agents")', f'onClick:()=>this.showManageAgents()}},"{U("Quản lý agent")}")'),
    ('onClick:()=>this.togglePopover()},"Add new group")', f'onClick:()=>this.togglePopover()}},"{U("Thêm nhóm mới")}")'),
    ('rel:"noopener noreferrer"},"documentation")', f'rel:"noopener noreferrer"}},"{U("tài liệu hướng dẫn")}")'),
    ('onClick:onClickExportResults},"Export Formatted")', f'onClick:onClickExportResults}},"{U("Xuất (đã định dạng)")}")'),
    ('{style:{paddingBottom:6}},"Groups")', f'{{style:{{paddingBottom:6}}}},"{U("Nhóm")}")'),
    ('{style:{paddingBottom:6}},"Path")', f'{{style:{{paddingBottom:6}}}},"{U("Đường dẫn")}")'),
    ('{style:{paddingBottom:6}},"File")', f'{{style:{{paddingBottom:6}}}},"{U("Tệp")}")'),
    ('{style:{paddingBottom:6}},"Level")', f'{{style:{{paddingBottom:6}}}},"{U("Mức")}")'),
    ('agent?`${agent.name} (${agent.id})`:"Explore agent")', 'agent?`${agent.name} (${agent.id})`:"' + U('Chọn agent') + '")'),
    ('iconType:"gear",iconSide:"left"},"Settings")', f'iconType:"gear",iconSide:"left"}},"{U("Cài đặt")}")'),
    ('error_handler_ErrorHandler.info("Connection success","Settings")', f'error_handler_ErrorHandler.info("{U("Kết nối thành công")}","{U("Cài đặt")}")'),
]
# hàm dịch tên mục, chèn một lần vào đầu bundle có dùng (chỉ để hiển thị)
SEC_VI = 'var SEC_VI=function(s){return({rules:"' + U('luật') + '",decoders:"' + U('bộ giải mã') + '",lists:"' + U('danh sách CDB') + '"})[s]||s};'
PH = re.compile(r'\{(\w+)[},]')


def args(msg):
    """Tên biến ICU ở cấp ngoài cùng: "{hits, plural, one {hit} other {hits}}" → {"hits"} (bỏ thân của plural/select)."""
    out, depth = set(), 0
    for i, ch in enumerate(msg):
        if ch == '{':
            if depth == 0:
                m = re.match(r'\{\s*(\w+)\s*[},]', msg[i:])
                if m: out.add(m.group(1))
            depth += 1
        elif ch == '}':
            depth = max(0, depth - 1)
    return out


# Tiêu đề biểu đồ "Top 5 <thứ>" ở IT hygiene / lỗ hổng: tham số tiêu đề (đứng sau tên trường) — chỉ hiển thị
TOPN = {'CPU cores': 'nhân CPU', 'CPU names': 'tên CPU', 'CPUs': 'CPU', 'OS': 'hệ điều hành', 'agents': 'agent',
        'browsers': 'trình duyệt', 'groups': 'nhóm', 'installed packages': 'gói đã cài', 'interface names': 'tên giao diện mạng',
        'operating systems': 'hệ điều hành', 'packages': 'gói phần mềm', 'platforms': 'nền tảng', 'processes': 'tiến trình',
        'running processes': 'tiến trình đang chạy', 'services': 'dịch vụ', 'user groups': 'nhóm người dùng',
        'user shells': 'shell người dùng', 'users': 'người dùng', 'vendors': 'nhà cung cấp', 'vulnerabilities': 'lỗ hổng'}
LABELS = {'Groups': 'Nhóm', 'User groups': 'Nhóm người dùng', 'User shells': 'Shell người dùng', 'Users': 'Người dùng',
          'Type': 'Loại', 'Package type': 'Loại gói', 'Host architecture': 'Kiến trúc máy', 'Interfaces state': 'Trạng thái giao diện mạng',
          'Transport protocols': 'Giao thức truyền tải', 'Top ports': 'Cổng nhiều nhất', 'DHCP enabled': 'Bật DHCP',
          'Host architecture count': 'Số máy theo kiến trúc', 'Interfaces state count': 'Số giao diện theo trạng thái',
          'Interfaces type count': 'Số giao diện theo loại', 'Network DHCP count': 'Số mạng theo DHCP',
          'Network type count': 'Số mạng theo loại', 'Package type count': 'Số gói theo loại', 'Package types count': 'Số gói theo loại',
          'Top ports count': 'Số cổng', 'Transport protocols count': 'Số theo giao thức', 'Other': 'Khác', 'Others': 'Khác',
          'Missing': 'Không có'}
# tiêu đề/nhãn truyền thẳng vào hàm dựng biểu đồ getVisState*(indexPatternId, …)
VIS = {'Package types': 'Loại gói phần mềm', 'Unique packages': 'Số gói khác nhau', 'Unique groups': 'Số nhóm khác nhau',
       'Interface states': 'Trạng thái giao diện mạng', 'Interface types': 'Loại giao diện mạng', 'Network types': 'Loại mạng',
       'Most common KBs': 'Bản vá KB phổ biến nhất', 'Least common KBs': 'Bản vá KB ít gặp nhất',
       'DHCP enabled': 'Bật DHCP', 'Transport protocols': 'Giao thức truyền tải'}
VIS_RE = re.compile(r'(getVisState\w*\(indexPatternId,[^()]*?)"(' + '|'.join(map(re.escape, VIS)) + r')"')
VULN_TITLES = {'Agent filter': 'Lọc theo agent', 'Top operating system vulnerabilities': 'Lỗ hổng theo hệ điều hành',
               'Top packages vulnerabilities': 'Lỗ hổng theo gói phần mềm', 'Top vulnerabilities': 'Lỗ hổng gặp nhiều nhất'}
VULN_RE = re.compile(r'(etVisStateFilter\("\w+",indexPatternId,)"(' + '|'.join(map(re.escape, VULN_TITLES)) + r'|)","Top (\d+) (\w+(?: \w+)?)"')
TOPN_RE = re.compile(r'(\w\(indexPatternId,"[\w.]+",)"Top (\d+) (' + '|'.join(sorted(map(re.escape, TOPN), key=len, reverse=True)) + r')"')
LABEL_RE = re.compile(r'((?:fieldCustomLabel|customLabel|seriesLabel|metricCustomLabel|otherBucket|otherBucketLabel|missingBucketLabel):)"(' + '|'.join(map(re.escape, LABELS)) + r')"')


def translate_titles(t, stats):
    def top(m):
        stats['exact'] += 1
        return f'{m.group(1)}"{U(m.group(2) + " " + TOPN[m.group(3)] + " nhiều nhất")}"'
    def lab(m):
        stats['exact'] += 1
        return f'{m.group(1)}"{U(LABELS[m.group(2)])}"'
    def vuln(m):
        if m.group(4) not in TOPN: return m.group(0)
        stats['exact'] += 1
        title = U(VULN_TITLES[m.group(2)]) if m.group(2) else ''
        return f'{m.group(1)}"{title}","{U(m.group(3) + " " + TOPN[m.group(4)] + " nhiều nhất")}"'
    def vis(m):
        stats['exact'] += 1
        return f'{m.group(1)}"{U(VIS[m.group(2)])}"'
    t = VULN_RE.sub(vuln, LABEL_RE.sub(lab, TOPN_RE.sub(top, t)))
    while True:   # một lời gọi có thể chứa nhiều chuỗi cần dịch
        t2 = VIS_RE.sub(vis, t)
        if t2 == t: return t
        t = t2


PAT = re.compile(r'"([\w.-]+)",\{defaultMessage:"((?:[^"\\]|\\.)*)"|id:"([\w.-]+)",((?:description:"(?:[^"\\]|\\.)*",)?)defaultMessage:"((?:[^"\\]|\\.)*)"')


def messages():
    vi = json.load(open(os.path.join(HERE, 'vi-VN.json'), encoding='utf-8'))
    return vi.get('messages', vi)


def translate_defaults(t, msgs, stats):
    """defaultMessage của i18n.translate / FormattedMessage := bản dịch cùng id (giữ nguyên biến {x})."""
    def dm(m):
        k, d = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(5))
        v = msgs.get(k)
        if v is None or v == json.loads('"' + d + '"') or args(v) != args(json.loads('"' + d + '"')):
            return m.group(0)
        new = json.dumps(v)
        if new == '"' + d + '"': return m.group(0)
        stats['dm'] += 1
        return f'"{k}",{{defaultMessage:{new}' if m.group(1) else f'id:"{k}",{m.group(4)}defaultMessage:{new}'
    return PAT.sub(dm, t)


def compress(f):
    with open(f, 'rb') as a, open(f + '.gz', 'wb') as b: b.write(gzip.compress(a.read(), 9, mtime=0))
    subprocess.run(['brotli', '-f', '-q', '11', '-o', f + '.br', f], check=True)


def run():
    msgs = messages()
    stats = {'dm': 0, 'exact': 0}
    changed = []
    for f in sorted(glob.glob(os.path.join(HERE, 'bundles/wazuh*/*.js'))):
        t = open(f, encoding='utf-8').read()
        t2 = translate_defaults(t, msgs, stats)
        t2 = translate_titles(t2, stats)
        for a, b in EXACT:
            c = t2.count(a)
            if c: t2 = t2.replace(a, b); stats['exact'] += c
        if 'SEC_VI(section)' in t2 and not t2.startswith(SEC_VI):
            t2 = SEC_VI + t2
        if t2 != t:
            open(f, 'w', encoding='utf-8').write(t2); changed.append(f); compress(f)
    print(f"defaultMessage đã dịch: {stats['dm']}, chuỗi viết cứng: {stats['exact']}, file đổi: {[os.path.basename(x) for x in changed]}")


if __name__ == '__main__':
    run()
