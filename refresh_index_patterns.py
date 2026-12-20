#!/usr/bin/env python3
"""Ghi sẵn danh sách trường (fields) vào mọi index pattern bằng quyền admin.

Index pattern tạo qua API không có "fields"; khi đó dashboard tự làm mới rồi PUT lại saved object.
Tài khoản người xem chỉ đọc nên PUT bị 403 và các trang Sự kiện / chi tiết bị trống.
Chạy lại khi có trường mới (ví dụ thêm nguồn log): cd /opt/vncybereye && python3 refresh_index_patterns.py
"""
import json, os, ssl, base64, urllib.request, urllib.parse

ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env')) if '=' in l and not l.startswith('#'))
BASE = os.environ.get('DASH_URL', 'https://soc.example.com')
AUTH = 'Basic ' + base64.b64encode(('admin:' + ENV['INDEXER_ADMIN_PASSWORD']).encode()).decode()
CTX = ssl.create_default_context()


def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={'Authorization': AUTH, 'osd-xsrf': 'true', 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
        return json.loads(r.read())


META = ['_source', '_id', '_type', '_index', '_score']
pats = call('GET', '/api/saved_objects/_find?type=index-pattern&per_page=1000')['saved_objects']
for p in pats:
    a = p['attributes']
    # Wazuh tự tính trường cho index trạng thái (wazuh-states-*) chỉ với _index và _source; lệch là trình duyệt đòi PUT lại
    meta = ['_index', '_source'] if a['title'].startswith('wazuh-states-') else META
    q = urllib.parse.urlencode([('pattern', a['title'])] + [('meta_fields', m) for m in meta])
    try:
        live = call('GET', '/api/index_patterns/_fields_for_wildcard?' + q)['fields']
    except Exception as e:  # pattern chưa khớp index nào
        print('%-50s bỏ qua (%s)' % (a['title'], e)); continue
    old = {f['name']: f for f in json.loads(a.get('fields') or '[]')}
    fields = []
    for f in live:
        o = old.get(f['name'], {})
        fields.append(dict(f, count=o.get('count', 0), scripted=False))
    fields += [f for f in old.values() if f.get('scripted')]
    attrs = {k: v for k, v in a.items()}
    attrs['fields'] = json.dumps(fields)
    call('PUT', '/api/saved_objects/index-pattern/' + urllib.parse.quote(p['id'], safe=''), {'attributes': attrs})
    print('%-50s %d trường' % (a['title'], len(fields)))
