#!/usr/bin/env python3
"""Sinh dashboard "CyberEye-aiguard — Giám sát sử dụng AI" (saved objects NDJSON) cho Wazuh Dashboard 4.14 / OSD 2.19.

  python3 build_dashboard.py > cybereye-aiguard-dashboard.ndjson

Dùng visualization kiểu legacy (metric, bar, pie, table, line, markdown) + 1 saved search: ổn định giữa các bản OSD.
Mọi đối tượng tham chiếu index pattern có id "wazuh-alerts-*" (Wazuh tự tạo) — file KHÔNG chứa index pattern,
nên import với overwrite không đụng tới index pattern của Wazuh. ID cố định → import lại = cập nhật.
"""
import json, sys

IP = 'wazuh-alerts-*'
PFX = 'cybereye-aiguard-'   # tiền tố mã đối tượng (saved object id)
A = 'data.aiguard.'
objs, panels = [], []


def search_source(query, index=True):
    s = {'query': {'query': query, 'language': 'kuery'}, 'filter': []}
    if index:
        s['indexRefName'] = 'kibanaSavedObjectMeta.searchSourceJSON.index'
    return json.dumps(s, ensure_ascii=False)


def vis(vid, title, vtype, params, aggs, query='', desc='', colors=None):
    state = {'title': title, 'type': vtype, 'params': params, 'aggs': aggs}
    index = vtype != 'markdown'
    objs.append({
        'id': PFX + vid, 'type': 'visualization',
        'attributes': {
            'title': title, 'description': desc, 'version': 1,
            'uiStateJSON': json.dumps({'vis': {'colors': colors}}) if colors else '{}',
            'visState': json.dumps(state, ensure_ascii=False),
            'kibanaSavedObjectMeta': {'searchSourceJSON': search_source(query, index)},
        },
        'references': [{'id': IP, 'name': 'kibanaSavedObjectMeta.searchSourceJSON.index', 'type': 'index-pattern'}] if index else [],
        'migrationVersion': {'visualization': '7.10.0'},
    })
    return PFX + vid


# Màu cố định theo kết luận / chế độ — giống nhau trên mọi biểu đồ
VERDICT_COLORS = {'allowed': '#54B399', 'unlisted': '#D6BF57', 'denied': '#E7664C'}
MODE_COLORS = {'audit': '#6092C0', 'restricted': '#D6BF57', 'strict': '#E7664C'}
VIOLATION = 'rule.groups:ai_violation and not rule.groups:ai_inventory'

# ---------- khối agg dùng lại ----------
def count(i='1', label=None):
    p = {'customLabel': label} if label else {}
    return {'id': i, 'enabled': True, 'type': 'count', 'schema': 'metric', 'params': p}


def uniq(field, i='1', label=None):
    p = {'field': field}
    if label:
        p['customLabel'] = label
    return {'id': i, 'enabled': True, 'type': 'cardinality', 'schema': 'metric', 'params': p}


def terms(field, schema, i, size=10, label=None, order_by='1', missing=False, order='desc'):
    p = {'field': field, 'size': size, 'order': order, 'orderBy': order_by,
         'otherBucket': False, 'otherBucketLabel': 'Khác', 'missingBucket': missing, 'missingBucketLabel': '(trống)'}
    if label:
        p['customLabel'] = label
    return {'id': i, 'enabled': True, 'type': 'terms', 'schema': schema, 'params': p}


def histogram(i='2'):
    return {'id': i, 'enabled': True, 'type': 'date_histogram', 'schema': 'segment',
            'params': {'field': 'timestamp', 'useNormalizedOpenSearchInterval': True, 'scaleMetricValues': False,
                       'interval': 'auto', 'drop_partials': False, 'min_doc_count': 1, 'extended_bounds': {},
                       'customLabel': 'Thời gian'}}


def metric_params(color_from=None):
    p = {'addTooltip': True, 'addLegend': False, 'type': 'metric',
         'metric': {'percentageMode': False, 'useRanges': False, 'colorSchema': 'Green to Red',
                    'metricColorMode': 'None', 'colorsRange': [{'from': 0, 'to': 10000}],
                    'labels': {'show': True}, 'invertColors': False,
                    'style': {'bgFill': '#000', 'bgColor': False, 'labelColor': False, 'subText': '', 'fontSize': 48}}}
    if color_from is not None:  # đổi màu chữ khi giá trị ≥ ngưỡng
        p['metric']['metricColorMode'] = 'Labels'
        p['metric']['colorsRange'] = [{'from': 0, 'to': color_from}, {'from': color_from, 'to': 1e9}]
    return p


def bar_params(horizontal=False, stacked=True):
    cat_pos, val_pos = ('left', 'bottom') if horizontal else ('bottom', 'left')
    return {
        'type': 'histogram', 'addTooltip': True, 'addLegend': True, 'legendPosition': 'right', 'times': [],
        'addTimeMarker': False, 'labels': {'show': horizontal}, 'thresholdLine': {'show': False, 'value': 10, 'width': 1, 'style': 'full', 'color': '#E7664C'},
        'grid': {'categoryLines': False},
        'categoryAxes': [{'id': 'CategoryAxis-1', 'type': 'category', 'position': cat_pos, 'show': True, 'style': {},
                          'scale': {'type': 'linear'}, 'labels': {'show': True, 'filter': not horizontal, 'truncate': 200, 'rotate': 0}, 'title': {}}],
        'valueAxes': [{'id': 'ValueAxis-1', 'name': 'LeftAxis-1', 'type': 'value', 'position': val_pos, 'show': True, 'style': {},
                       'scale': {'type': 'linear', 'mode': 'normal'}, 'labels': {'show': True, 'rotate': 0, 'filter': False, 'truncate': 100}, 'title': {'text': ''}}],
        'seriesParams': [{'show': True, 'type': 'histogram', 'mode': 'stacked' if stacked else 'normal', 'data': {'label': '', 'id': '1'},
                          'valueAxis': 'ValueAxis-1', 'drawLinesBetweenPoints': True, 'lineWidth': 2, 'showCircles': True}],
    }


def hbar_params():
    p = bar_params(horizontal=True)
    p['type'] = 'horizontal_bar'
    return p


def line_params():
    p = bar_params()
    p['type'] = 'line'
    p['seriesParams'][0].update({'type': 'line', 'mode': 'normal', 'interpolate': 'linear'})
    p['legendPosition'] = 'top'
    return p


def pie_params():
    return {'type': 'pie', 'addTooltip': True, 'addLegend': True, 'legendPosition': 'right', 'isDonut': True,
            'labels': {'show': False, 'values': True, 'last_level': True, 'truncate': 100}}


def table_params(per_page=10):
    return {'perPage': per_page, 'showPartialRows': False, 'showMetricsAtAllLevels': False,
            'showTotal': False, 'totalFunc': 'sum', 'percentageCol': '', 'sort': {'columnIndex': None, 'direction': None}}


BOARDS = {}   # khoá dashboard → danh sách panel
CUR = 'endpoint'


def panel(vid, x, y, w, h, kind='visualization', raw=False, hide_title=False):
    BOARDS.setdefault(CUR, []).append((vid, kind, {'x': x, 'y': y, 'w': w, 'h': h}, {'hidePanelTitles': True} if hide_title else {}))


DASH = {  # khoá → (id, tiêu đề, mô tả)
    'endpoint': (PFX + 'dashboard', 'CyberEye-aiguard — Endpoint: công cụ AI trên máy trạm',
                 'Phát hiện, vi phạm, chặn, kết nối, kiểm kê công cụ AI, tình trạng agent'),
    'dataguard': (PFX + 'dataguard-dashboard', 'CyberEye-aiguard — Data Guard: dữ liệu mật',
                  'AI Agent truy cập dữ liệu mật, tài liệu mật phát hiện qua quét máy'),
    'gateway': (PFX + 'gateway-dashboard', 'CyberEye-aiguard — CyberEye-aiguard Gateway: nội dung gửi tới AI',
                'Câu hỏi gửi AI bị chặn / che dữ liệu, luật DLP, lượt dùng theo người dùng'),
}


def nav(cur):
    names = {'endpoint': 'Endpoint', 'dataguard': 'Data Guard', 'gateway': 'CyberEye-aiguard Gateway'}
    return ' · '.join(f'**{names[k]}**' if k == cur else f'[{names[k]}](/app/dashboards#/view/{DASH[k][0]})' for k in names)


def guide(key, text):
    panel(vis('guide' if key == 'endpoint' else key + '-guide', 'CyberEye-aiguard — Hướng dẫn đọc', 'markdown',
              {'fontSize': 11, 'openLinksInNewTab': False, 'markdown': 'Bảng điều khiển: ' + nav(key) + '  \n' + text},
              [], desc='Điều hướng + chú thích rule'), 0, 0, 48, 4)


# ================= Nội dung dashboard (lưới 48 cột) =================
ALL = 'rule.groups:cybereye_aiguard'

guide('endpoint',
      '**CyberEye-aiguard** — công cụ AI trên máy trạm Windows / macOS / Linux. '
      'Mức: **3** hợp lệ · **7** chưa phân loại · **10** vi phạm · **12** đã chặn · **13** chặn thất bại. '
      'Rule `100300–100381` · Lọc nhanh: `rule.groups:ai_violation`, `rule.groups:ai_blocked`, `rule.id:100322`.')

# ---- Hàng chỉ số ----
metrics = [
    ('m-endpoints', 'Endpoint được giám sát', [uniq(A + 'host', label='Endpoint được giám sát')], ALL, None),
    ('m-violations', 'Vi phạm chính sách AI', [count(label='Vi phạm chính sách AI')], VIOLATION, 1),
    ('m-allowed', 'Sử dụng AI hợp lệ', [count(label='Sử dụng AI hợp lệ')], 'rule.id:(100301 or 100320)', None),
    ('m-blocked', 'Ứng dụng AI bị chặn', [count(label='Ứng dụng AI bị chặn')], 'rule.groups:ai_blocked', 1),
    ('m-unknown', 'Ứng dụng lạ gọi API AI', [count(label='Ứng dụng lạ gọi API AI')], 'rule.id:100322', 1),
    ('m-tamper', 'Can thiệp / dừng agent', [count(label='Can thiệp / dừng agent')], 'rule.groups:(ai_guard_tamper or ai_block_failed)', 1),
]


def metric_row(items, y=4):
    w = 48 // len(items)
    for i, (vid, title, aggs, q, thr) in enumerate(items):
        panel(vis(vid, 'CyberEye-aiguard — ' + title, 'metric', metric_params(thr), aggs, q), i * w, y, w, 7, hide_title=True)


metric_row(metrics)

# ---- Công cụ & xu hướng ----
panel(vis('tools', 'CyberEye-aiguard — Công cụ AI được phát hiện (số máy)', 'horizontal_bar', hbar_params(),
          [uniq(A + 'host', label='Số máy'), terms(A + 'tool.name', 'segment', '2', 15, 'Công cụ AI'),
           terms(A + 'verdict', 'group', '3', 3, 'Kết luận')],
          'data.aiguard.event_type:(ai_process or ai_network)', colors=VERDICT_COLORS), 0, 12, 24, 15)
panel(vis('trend', 'CyberEye-aiguard — Diễn biến theo kết luận chính sách', 'line', line_params(),
          [count(label='Sự kiện'), histogram('2'), terms(A + 'verdict', 'group', '3', 3, 'Kết luận')],
          'data.aiguard.event_type:(ai_process or ai_network or ai_child_exec)', colors=VERDICT_COLORS), 24, 12, 24, 15)

# ---- Phân bố ----
panel(vis('verdict', 'CyberEye-aiguard — Phân bố kết luận', 'pie', pie_params(),
          [count(), terms(A + 'verdict', 'segment', '2', 5, 'Kết luận')],
          'data.aiguard.event_type:ai_process', colors=VERDICT_COLORS), 0, 27, 12, 12)
panel(vis('mode', 'CyberEye-aiguard — Chế độ triển khai (số máy)', 'pie', pie_params(),
          [uniq(A + 'host', label='Số máy'), terms(A + 'mode', 'segment', '2', 5, 'Chế độ')],
          'rule.id:(100340 or 100350)', colors=MODE_COLORS), 12, 27, 12, 12)
panel(vis('os', 'CyberEye-aiguard — Hệ điều hành (số máy)', 'pie', pie_params(),
          [uniq(A + 'host', label='Số máy'), terms(A + 'os', 'segment', '2', 5, 'Hệ điều hành')], ALL), 24, 27, 12, 12)
panel(vis('web', 'CyberEye-aiguard — Dịch vụ AI qua trình duyệt', 'pie', pie_params(),
          [count(), terms(A + 'network.domain', 'segment', '2', 10, 'Tên miền')], 'rule.id:100321'), 36, 27, 12, 12)

# ---- Bảng điều tra ----
panel(vis('top-hosts', 'CyberEye-aiguard — Máy & người dùng vi phạm nhiều nhất', 'table', table_params(),
          [count(label='Vi phạm'), terms(A + 'host', 'bucket', '2', 15, 'Máy'),
           terms(A + 'process.user', 'bucket', '3', 3, 'Người dùng', missing=True),
           terms(A + 'tool.name', 'bucket', '4', 3, 'Công cụ')],
          VIOLATION), 0, 39, 24, 14)
panel(vis('agent-exec', 'CyberEye-aiguard — Lệnh rủi ro cao do AI Agent thực thi', 'table', table_params(),
          [count(label='Số lần'), terms(A + 'tool.name', 'bucket', '2', 5, 'AI Agent'),
           terms(A + 'process.name', 'bucket', '3', 10, 'Lệnh'), terms(A + 'host', 'bucket', '4', 10, 'Máy')],
          'rule.id:100311'), 24, 39, 24, 14)
panel(vis('unknown', 'CyberEye-aiguard — Ứng dụng chưa nhận diện gọi API AI', 'table', table_params(),
          [count(label='Kết nối'), terms(A + 'process.name', 'bucket', '2', 10, 'Tiến trình'),
           terms(A + 'network.domain', 'bucket', '3', 5, 'Tên miền'), terms(A + 'host', 'bucket', '4', 10, 'Máy')],
          'rule.id:100322'), 0, 53, 24, 14)
panel(vis('inventory', 'CyberEye-aiguard — Kiểm kê công cụ AI đã cài', 'table', table_params(),
          [uniq(A + 'host', label='Số máy'), terms(A + 'tool.name', 'bucket', '2', 25, 'Công cụ'),
           terms(A + 'verdict', 'bucket', '3', 3, 'Kết luận')],
          'rule.groups:ai_inventory'), 24, 53, 24, 14)
panel(vis('health', 'CyberEye-aiguard — Tình trạng agent (máy lâu chưa báo về ở trên cùng)', 'table', table_params(),
          [{'id': '1', 'enabled': True, 'type': 'max', 'schema': 'metric', 'params': {'field': 'timestamp', 'customLabel': 'Heartbeat gần nhất'}},
           terms(A + 'host', 'bucket', '2', 50, 'Máy', order_by='1', order='asc'), terms(A + 'policy_version', 'bucket', '3', 2, 'Chính sách'),
           terms(A + 'mode', 'bucket', '4', 1, 'Chế độ')],
          'rule.id:100350'), 0, 67, 24, 14)
panel(vis('policy', 'CyberEye-aiguard — Sự kiện chính sách & can thiệp', 'table', table_params(),
          [count(label='Số lần'), terms('rule.description', 'bucket', '2', 20, 'Sự kiện')],
          'rule.groups:(ai_guard_policy or ai_guard_tamper or ai_block_failed) and not rule.id:100340'), 24, 67, 24, 14)

# ---- Saved search: sự kiện gần nhất ----
objs.append({
    'id': PFX + 'recent', 'type': 'search',
    'attributes': {
        'title': 'CyberEye-aiguard — Sự kiện AI gần nhất (mức ≥ 7)', 'description': '', 'version': 1, 'hits': 0,
        'columns': [A + 'host', A + 'tool.name', A + 'verdict', A + 'action', 'rule.level', 'rule.description'],
        'sort': [['timestamp', 'desc']],
        'kibanaSavedObjectMeta': {'searchSourceJSON': search_source(ALL + ' and rule.level >= 7')},
    },
    'references': [{'id': IP, 'name': 'kibanaSavedObjectMeta.searchSourceJSON.index', 'type': 'index-pattern'}],
    'migrationVersion': {'search': '7.9.3'},
})
panel(PFX + 'recent', 0, 81, 48, 16, kind='search')

# ================= Dashboard Data Guard =================
CUR = 'dataguard'
guide('dataguard',
      '**Data Guard** — AI Agent truy cập vùng dữ liệu mật (`100390–100393`) và tài liệu mật tìm thấy khi quét máy (`100395–100398`). '
      'Tài liệu mật **ngoài vùng bảo vệ** cần chuyển vào thư mục được bảo vệ; mỗi máy quét lại mỗi 24 giờ.')
metric_row([
    ('m-data-access', 'AI truy cập dữ liệu mật', [count(label='AI truy cập dữ liệu mật')], 'rule.groups:ai_data_access', 1),
    ('m-data-blocked', 'Đã chặn AI truy cập', [count(label='Đã chặn AI truy cập dữ liệu mật')], 'rule.id:100392', None),
    ('m-data-found', 'Tài liệu mật phát hiện', [uniq(A + 'data.path', label='Tài liệu mật phát hiện')], 'rule.groups:data_classified', None),
    ('m-data-exposed', 'Tài liệu mật ngoài vùng bảo vệ', [uniq(A + 'data.path', label='Tài liệu mật ngoài vùng bảo vệ')], 'rule.groups:data_exposure', 1),
])
LEVEL_COLORS = {'TUYỆT MẬT': '#BD271E', 'TỐI MẬT': '#E7664C', 'MẬT': '#D6BF57', 'NHÃN': '#6092C0', 'TỪ KHOÁ': '#9170B8'}
panel(vis('data-access', 'Data Guard — AI Agent truy cập dữ liệu mật', 'table', table_params(8),
          [count(label='Số lần'), terms(A + 'host', 'bucket', '2', 20, 'Máy'), terms(A + 'tool.name', 'bucket', '3', 3, 'AI Agent'),
           terms(A + 'data.path', 'bucket', '4', 5, 'Dữ liệu'), terms(A + 'data.access', 'bucket', '5', 3, 'Cách truy cập'),
           terms(A + 'result', 'bucket', '6', 2, 'Đã chặn', missing=True)],
          'rule.groups:ai_data_access'), 0, 11, 32, 14)
panel(vis('data-levels', 'Data Guard — Tài liệu mật phát hiện theo độ mật', 'pie', pie_params(),
          [uniq(A + 'data.path', label='Số tài liệu'), terms(A + 'data.level', 'segment', '2', 6, 'Độ mật')],
          'rule.groups:data_classified', colors=LEVEL_COLORS), 32, 11, 16, 14)
panel(vis('data-exposed', 'Data Guard — Tài liệu mật NGOÀI vùng bảo vệ (cần chuyển vào thư mục được bảo vệ)', 'table', table_params(8),
          [count(label='Lần phát hiện'), terms(A + 'data.path', 'bucket', '2', 50, 'Đường dẫn'), terms(A + 'data.level', 'bucket', '3', 1, 'Độ mật'),
           terms(A + 'host', 'bucket', '4', 1, 'Máy'), terms(A + 'data.owner', 'bucket', '5', 1, 'Người dùng', missing=True)],
          'rule.groups:data_exposure'), 0, 25, 48, 14)
panel(vis('data-scans', 'Data Guard — Lần quét gần nhất của từng máy (máy lâu chưa quét ở trên cùng)', 'table', table_params(10),
          [{'id': '1', 'enabled': True, 'type': 'max', 'schema': 'metric', 'params': {'field': 'timestamp', 'customLabel': 'Quét gần nhất'}},
           {'id': '3', 'enabled': True, 'type': 'max', 'schema': 'metric', 'params': {'field': A + 'scan.files', 'customLabel': 'Số file'}},
           {'id': '4', 'enabled': True, 'type': 'max', 'schema': 'metric', 'params': {'field': A + 'scan.classified', 'customLabel': 'Tài liệu mật'}},
           terms(A + 'host', 'bucket', '2', 100, 'Máy', order_by='1', order='asc')],
          'rule.id:100398'), 0, 39, 48, 14)


# ================= Dashboard CyberEye-aiguard Gateway =================
CUR = 'gateway'
guide('gateway',
      '**CyberEye-aiguard Gateway** — quét câu hỏi, kết quả công cụ và file đính kèm trước khi gửi tới AI (`100400–100409`). '
      'Mức: **5** ghi nhận · **7** đã che dữ liệu · **10** chặn · **13** chặn tài liệu TỐI/TUYỆT MẬT · **12** một người bị chặn nhiều lần.')
GW_COLORS = {'block': '#E7664C', 'redact': '#D6BF57', 'alert': '#6092C0', 'allow': '#54B399'}
GW = 'rule.groups:ai_gateway'
metric_row([
    ('gw-m-requests', 'Yêu cầu qua gateway', [{'id': '1', 'enabled': True, 'type': 'sum', 'schema': 'metric',
                                               'params': {'field': A + 'gateway.requests', 'customLabel': 'Yêu cầu gửi AI qua gateway'}}], 'rule.id:100409', None),
    ('gw-m-users', 'Người dùng', [uniq(A + 'gateway.user', label='Người dùng CyberEye-aiguard Gateway')], 'rule.id:100409', None),
    ('gw-m-blocked', 'Câu hỏi bị chặn', [count(label='Câu hỏi gửi AI bị chặn')], 'rule.id:(100403 or 100404)', 1),
    ('gw-m-redacted', 'Đã che dữ liệu', [count(label='Câu hỏi đã che dữ liệu')], 'rule.id:100402', None),
])
panel(vis('gw-blocked', 'CyberEye-aiguard Gateway — Câu hỏi bị CHẶN (người dùng · luật DLP)', 'table', table_params(8),
          [count(label='Số lần'), terms(A + 'gateway.user', 'bucket', '2', 30, 'Người dùng'),
           terms(A + 'gateway.department', 'bucket', '3', 1, 'Phòng ban', missing=True),
           terms(A + 'dlp.top_rule', 'bucket', '4', 5, 'Luật DLP'), terms(A + 'dlp.top_level', 'bucket', '5', 1, 'Độ mật', missing=True)],
          'rule.id:(100403 or 100404)'), 0, 11, 32, 14)
panel(vis('gw-rules', 'CyberEye-aiguard Gateway — Luật DLP khớp nhiều nhất', 'pie', pie_params(),
          [count(label='Số lần'), terms(A + 'dlp.top_rule', 'segment', '2', 10, 'Luật DLP')],
          GW + ' and data.aiguard.verdict:(block or redact)'), 32, 11, 16, 14)
panel(vis('gw-trend', 'CyberEye-aiguard Gateway — Kết quả kiểm tra câu hỏi theo thời gian', 'line', line_params(),
          [count(label='Câu hỏi'), histogram('2'), terms(A + 'verdict', 'group', '3', 4, 'Xử lý')],
          'data.aiguard.event_type:gateway_request', colors=GW_COLORS), 0, 25, 24, 14)
panel(vis('gw-usage', 'CyberEye-aiguard Gateway — Lượt dùng AI theo người dùng', 'table', table_params(8),
          [{'id': '1', 'enabled': True, 'type': 'sum', 'schema': 'metric', 'params': {'field': A + 'gateway.requests', 'customLabel': 'Yêu cầu'}},
           {'id': '5', 'enabled': True, 'type': 'sum', 'schema': 'metric', 'params': {'field': A + 'gateway.blocked', 'customLabel': 'Bị chặn'}},
           {'id': '6', 'enabled': True, 'type': 'sum', 'schema': 'metric', 'params': {'field': A + 'gateway.redacted', 'customLabel': 'Đã che'}},
           terms(A + 'gateway.user', 'bucket', '2', 50, 'Người dùng'), terms(A + 'gateway.department', 'bucket', '3', 1, 'Phòng ban', missing=True),
           terms(A + 'gateway.provider', 'bucket', '4', 3, 'Dịch vụ')],
          'rule.id:100409'), 24, 25, 24, 14)
panel(vis('gw-auth', 'CyberEye-aiguard Gateway — Khoá truy cập không hợp lệ (theo IP)', 'table', table_params(8),
          [count(label='Số lần'), terms(A + 'gateway.client_ip', 'bucket', '2', 20, 'IP')], 'rule.id:(100406 or 100407)'), 0, 39, 24, 12)
panel(vis('gw-denied', 'CyberEye-aiguard Gateway — Yêu cầu bị từ chối (không được dùng AI ngoài, quá lớn, không đọc được)', 'table', table_params(8),
          [count(label='Số lần'), terms(A + 'gateway.user', 'bucket', '2', 20, 'Người dùng'), terms(A + 'result', 'bucket', '3', 3, 'Lý do')],
          'rule.id:100405'), 24, 39, 24, 12)


# ---- Dashboard ----
for key, (did, title, desc) in DASH.items():
    pj, refs = [], []
    for i, (oid, kind, grid, emb) in enumerate(BOARDS[key]):
        pj.append({'version': '2.19.0', 'gridData': dict(grid, i=str(i + 1)), 'panelIndex': str(i + 1),
                   'embeddableConfig': emb, 'panelRefName': f'panel_{i}'})
        refs.append({'name': f'panel_{i}', 'type': kind, 'id': oid})
    objs.append({
        'id': did, 'type': 'dashboard',
        'attributes': {
            'title': title, 'description': desc,
            'hits': 0, 'version': 1, 'timeRestore': True, 'timeFrom': 'now-7d', 'timeTo': 'now',
            'refreshInterval': {'pause': False, 'value': 300000},
            'optionsJSON': json.dumps({'hidePanelTitles': False, 'useMargins': True}),
            'panelsJSON': json.dumps(pj, ensure_ascii=False),
            'kibanaSavedObjectMeta': {'searchSourceJSON': json.dumps({'query': {'query': '', 'language': 'kuery'}, 'filter': []})},
        },
        'references': refs,
        'migrationVersion': {'dashboard': '7.9.3'},
    })

for o in objs:
    sys.stdout.write(json.dumps(o, ensure_ascii=False) + '\n')
