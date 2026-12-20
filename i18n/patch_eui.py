#!/usr/bin/env python3
"""Việt hoá nhãn của thư viện giao diện EUI dùng chung (osd-ui-shared-deps.@elastic.js).

Vì sao: các trang của plugin Wazuh dựng React NGOÀI I18nProvider của OpenSearch Dashboards → mọi
<EuiI18n token=… default=…> hiện thẳng chữ `default` tiếng Anh ("Refresh", "Add filter", "Rows per page"…),
dù vi-VN.json đã có bản dịch. Sửa: thay `default` bằng tiếng Việt (core.<token> trong vi-VN.json, rồi i18n/eui-vi.json).
Chỉ đụng tới cặp token/default của EuiI18n (chữ hiển thị), giữ nguyên biến {x}.

Dùng (khi nâng cấp Wazuh): docker compose cp wazuh.dashboard:/usr/share/wazuh-dashboard/node_modules/@osd/ui-shared-deps/target/osd-ui-shared-deps.@elastic.js /tmp/
                            python3 i18n/patch_eui.py /tmp/osd-ui-shared-deps.@elastic.js
"""
import json, os, re, subprocess, sys, gzip

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'bundles/osd-ui-shared-deps')
PH = re.compile(r'\{(\w+)\}')


def table():
    vi = json.load(open(os.path.join(HERE, 'vi-VN.json'), encoding='utf-8'))
    msgs = vi.get('messages', vi)
    t = {k[5:]: v for k, v in msgs.items() if k.startswith('core.eui')}
    t.update(json.load(open(os.path.join(HERE, 'eui-vi.json'), encoding='utf-8')))   # bản bổ sung/sửa thắng
    return t


def eui(tok):   # OUI (bản fork của EUI trong OpenSearch) dùng chung bản dịch: ouiX → euiX
    return 'eui' + tok[3:] if tok.startswith('oui') else tok


def patch(src, t):
    js = lambda s: json.dumps(s)   # chuỗi JS an toàn, ký tự Việt dạng \uXXXX
    stats = {'ok': 0, 'skip': []}

    def sub(m, fmt):
        tok, default = m.group(1), json.loads('"' + m.group(2) + '"')
        v = t.get(eui(tok))
        if v is None or set(PH.findall(v)) != set(PH.findall(default)):
            stats['skip'].append(tok); return m.group(0)
        stats['ok'] += 1
        return fmt(tok, js(v))
    s = re.sub(r'token:"([eo]ui[\w.]+)",default:"((?:[^"\\]|\\.)*)"', lambda m: sub(m, lambda k, v: f'token:"{k}",default:{v}'), src)
    s = re.sub(r'\("([eo]ui\w+\.[\w.]+)","((?:[^"\\]|\\.)*)"', lambda m: sub(m, lambda k, v: f'("{k}",{v}'), s)

    def many(m):   # <EuiI18n tokens={[…]} defaults={[…]}>
        toks, defs = json.loads('[' + m.group(1) + ']'), json.loads('[' + m.group(2) + ']')
        out = []
        for k, d in zip(toks, defs):
            v = t.get(eui(k))
            if v is None or set(PH.findall(v)) != set(PH.findall(d)):
                stats['skip'].append(k); out.append(d)
            else:
                stats['ok'] += 1; out.append(v)
        return 'tokens:[' + m.group(1) + '],defaults:[' + ','.join(js(x) for x in out) + ']'
    s = re.sub(r'tokens:\[([^\]]*)\],defaults:\[((?:"(?:[^"\\]|\\.)*",?)*)\]', many, s)
    return s, stats


if __name__ == '__main__':
    src = open(sys.argv[1], encoding='utf-8').read()
    out, st = patch(src, table())
    os.makedirs(OUT, exist_ok=True)
    f = os.path.join(OUT, 'osd-ui-shared-deps.@elastic.js')
    open(f, 'w', encoding='utf-8').write(out)
    with open(f, 'rb') as a, open(f + '.gz', 'wb') as b: b.write(gzip.compress(a.read(), 9, mtime=0))
    subprocess.run(['brotli', '-f', '-q', '11', '-o', f + '.br', f], check=True)
    print(f'đã dịch {st["ok"]} nhãn EUI; bỏ qua {len(set(st["skip"]))}: {sorted(set(st["skip"]))}')
