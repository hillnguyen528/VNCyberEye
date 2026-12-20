"""Chạy BÊN TRONG container wazuh-manager. Bất biến: mỗi rule overwrite="yes" trong vi_overwrite_rules.xml
phải GIỐNG HỆT rule gốc trong /var/ossec/ruleset/rules (điều kiện, level, group, mitre, options...),
chỉ được khác <description>. Như vậy Việt hoá không thể làm đổi logic phát hiện, kể cả khi nâng cấp Wazuh
(rule gốc đổi điều kiện → kiểm thử này báo để sinh lại file overwrite).
"""
import glob, re, sys

RULE = re.compile(r'<rule\s[^>]*?\bid="(\d+)".*?</rule>', re.S)
GROUP = re.compile(r'<group\s+name="([^"]*)"')


def strip_comments(t):
    return re.sub(r'<!--.*?-->', '', t, flags=re.S)


def canon(block):
    b = re.sub(r'<description>.*?</description>', '', block, flags=re.S)
    b = re.sub(r'\s+overwrite="yes"', '', b)
    b = re.sub(r'\s+', ' ', b)
    return re.sub(r'> <', '><', b).strip()


def rules_of(paths):
    out = {}
    for path in paths:
        t = strip_comments(open(path, encoding='utf-8', errors='replace').read())
        for m in RULE.finditer(t):
            g = GROUP.findall(t[:m.start()])
            out[m.group(1)] = (g[-1] if g else None, m.group(0), path)
    return out


up = rules_of(sorted(glob.glob('/var/ossec/ruleset/rules/*.xml')))
mine = rules_of([sys.argv[1]])
bad = 0
for rid, (gname, block, _) in mine.items():
    if 'overwrite="yes"' not in block.split('>', 1)[0]:
        print(f'FAIL {rid}: thiếu overwrite="yes"'); bad += 1; continue
    if rid not in up:
        print(f'FAIL {rid}: không có trong ruleset gốc'); bad += 1; continue
    ugname, ublock, upath = up[rid]
    if canon(block) != canon(ublock):
        print(f'FAIL {rid}: khác rule gốc ({upath.rsplit("/", 1)[-1]})')
        print('       overwrite:', canon(block)); print('       gốc      :', canon(ublock)); bad += 1
    if block.count('<description>') != 1:   # gốc có thể chia mô tả làm 2 thẻ (Wazuh ghép lại): dịch thiếu thẻ sau thì đuôi tiếng Anh còn nguyên
        print(f'FAIL {rid}: phải có đúng 1 <description> (đang có {block.count("<description>")})'); bad += 1
    if gname != ugname:
        print(f'FAIL {rid}: nằm trong group "{gname}", gốc là "{ugname}"'); bad += 1
print(f'{len(mine) - bad}/{len(mine)} rule overwrite khớp rule gốc (trừ description)')
sys.exit(1 if bad else 0)
