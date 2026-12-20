#!/usr/bin/env python3
"""Tra cứu luật phát hiện VNCyberEye theo mã, khoảng mã hoặc từ khoá — đọc THẲNG các tệp luật trong mã nguồn.

  python3 tra_luat.py 100404              # một luật: mức, mô tả, nhóm, luật cha, MITRE, tệp
  python3 tra_luat.py 100300-100419       # một khoảng
  python3 tra_luat.py "TỐI MẬT"           # tìm trong mô tả / nhóm
  python3 tra_luat.py --markdown > danh-muc-luat.md   # sinh lại danh mục đầy đủ

Tìm thư mục gốc dự án bằng cách đi ngược lên từ thư mục hiện tại (hoặc đặt VNCYBEREYE_ROOT).
Không thấy mã nguồn thì báo rõ: khi đó dùng references/danh-muc-luat.md đi kèm skill.
"""
import os, re, sys

FILES = [  # (tệp, nguồn hiển thị)
    ('wazuh/vncybereye_rules.xml', 'VNCyberEye: Suricata, Zeek, tương quan'),
    ('ai-guard/wazuh/cybereye_aiguard_rules.xml', 'CyberEye-aiguard (kiểm soát AI)'),
    ('wazuh/vncybereye_audit_rules.xml', 'Nhật ký hoạt động dashboard'),
    ('wazuh/vncybereye_packs_rules.xml', 'Gói bảo vệ'),
]


def find_root():
    cands = [os.environ.get('VNCYBEREYE_ROOT', ''), os.getcwd()]
    for c in cands:
        d = os.path.abspath(c) if c else ''
        while d and d != os.path.dirname(d):
            if os.path.exists(os.path.join(d, 'wazuh', 'vncybereye_packs_rules.xml')):
                return d
            d = os.path.dirname(d)
    return None


def load(root):
    """Đọc bằng regex (không cần expat: một số bản Python thiếu thư viện XML)."""
    rules = []
    for rel, src in FILES:
        p = os.path.join(root, rel)
        if not os.path.exists(p):
            continue
        text = re.sub(r'<!--.*?-->', '', open(p, encoding='utf-8').read(), flags=re.S)
        for gm in re.finditer(r'<group name="([^"]*)">(.*?)</group>\s*(?=<group name=|\Z)', text, re.S):
            outer = [g for g in gm[1].split(',') if g]
            for rm in re.finditer(r'<rule\s+([^>]*)>(.*?)</rule>', gm[2], re.S):
                attrs = dict(re.findall(r'(\w+)="([^"]*)"', rm[1])); body = rm[2]
                g = lambda t: ' '.join(re.sub(r'<[^>]+>', ' ', (re.search(r'<%s\b[^>]*>(.*?)</%s>' % (t, t), body, re.S) or [None, ''])[1]).split())
                rules.append({
                    'id': attrs.get('id'), 'level': int(attrs.get('level', 0)), 'desc': g('description').replace('&amp;', '&').replace('&lt;', '<').replace('&gt;', '>'),
                    'groups': outer + [x for x in g('group').split(',') if x],
                    'parent': g('if_sid') or g('if_matched_sid') or g('if_group') or g('if_matched_group'),
                    'freq': (attrs.get('frequency'), attrs.get('timeframe')) if attrs.get('frequency') else None,
                    'mitre': re.findall(r'<id>([^<]+)</id>', body), 'file': rel, 'src': src})
    return rules


def sev(l):
    return 'Nghiêm trọng' if l >= 15 else 'Cao' if l >= 12 else 'Trung bình' if l >= 7 else 'Thấp'


def show(r):
    out = [f"{r['id']}  mức {r['level']} ({sev(r['level'])})  — {r['src']}", f"  {r['desc']}"]
    if r['parent']:
        out.append(f"  luật cha / điều kiện trước: {r['parent']}")
    if r['freq']:
        out.append(f"  tương quan: ≥{r['freq'][0]} lần trong {r['freq'][1]} giây")
    if r['mitre']:
        out.append('  MITRE ATT&CK: ' + ', '.join(r['mitre']))
    out.append('  nhóm: ' + ', '.join(r['groups']) + f"   (tệp {r['file']})")
    return '\n'.join(out)


def main(a):
    root = find_root()
    if not root:
        sys.exit('Không thấy mã nguồn VNCyberEye (chạy trong thư mục dự án, hoặc đặt VNCYBEREYE_ROOT). Dùng references/danh-muc-luat.md.')
    rules = load(root)
    if a and a[0] == '--markdown':
        print('# Danh mục luật phát hiện VNCyberEye\n\nSinh tự động bằng `scripts/tra_luat.py --markdown` từ mã nguồn. '
              'Mức: Thấp 0–6, Trung bình 7–11, Cao 12–14, Nghiêm trọng 15+. Luật mức 0 là luật gốc (chỉ để nhóm, không thành cảnh báo).\n')
        for rel, src in FILES:
            rs = [r for r in rules if r['file'] == rel]
            if not rs:
                continue
            print(f'\n## {src}\n\n`{rel}`\n\n| Mã | Mức | Mô tả |\n|---|---|---|')
            for r in rs:
                extra = f" (≥{r['freq'][0]} lần / {r['freq'][1]} s)" if r['freq'] else ''
                print(f"| {r['id']} | {r['level']} | {r['desc'].replace('|', '/')}{extra} |")
        return
    if not a:
        sys.exit(__doc__)
    q = ' '.join(a)
    m = re.fullmatch(r'(\d+)\s*-\s*(\d+)', q)
    if m:
        lo, hi = int(m[1]), int(m[2]); hit = [r for r in rules if lo <= int(r['id']) <= hi]
    elif q.isdigit():
        hit = [r for r in rules if r['id'] == q]
        if not hit:
            print(f'{q}: không phải luật của VNCyberEye — có thể là luật gốc của Wazuh. '
                  'Xem trên dashboard: Thiết lập › Quy tắc phát hiện, hoặc /var/ossec/ruleset/rules trong wazuh.manager.')
            return
    else:
        ql = q.lower(); hit = [r for r in rules if ql in r['desc'].lower() or any(ql in g.lower() for g in r['groups'])]
    print('\n\n'.join(show(r) for r in hit) if hit else 'Không có luật nào khớp.')


if __name__ == '__main__':
    main(sys.argv[1:])
