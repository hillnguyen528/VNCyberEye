#!/usr/bin/env python3
"""Kiểm thử hồi quy phát hiện (detection regression) bằng chính engine Wazuh 4.14.11.

  python3 tests/detection/run.py            # chạy tất cả, mã thoát != 0 nếu có case hỏng
  python3 tests/detection/run.py -v         # in kết quả từng sự kiện
  python3 tests/detection/run.py -k sqli    # chỉ chạy case có tên chứa "sqli"

Cần Docker và image wazuh/wazuh-manager (cùng phiên bản với compose.yml). Không cần mạng, không đụng tới hệ thống đang chạy.

cases.json: mỗi case là một chuỗi sự kiện chạy trong MỘT phiên logtest.
  event.expect      — kiểm tra kết quả của lần lặp CUỐI của sự kiện đó
  event.expect_all  — kiểm tra MỌI lần lặp (dùng cho điều kiện phủ định, ví dụ ngưỡng chưa được vượt)
  khóa trong expect: rule, level, group (phải có trong groups), not_rule (danh sách id không được khớp), desc (regex mô tả)
  event.fixture     — thay cho log: lấy sự kiện THẬT do CyberEye-aiguard sinh, theo tag: fixtures/aiguard_gateway.jsonl (Gateway,
                      TestWazuhFixture) và fixtures/aiguard_endpoint.jsonl (máy trạm, TestWazuhEndpointFixture) — cả hai do test Go
                      trong ai-guard/agent sinh và giữ đồng bộ với mã. event.patch {"aiguard.result": "failed"}: đổi một trường.
  log {"win": …}    — sự kiện Windows (eventchannel); giải mã bằng decoders/0000-test-windows-eventchannel.xml
  case.differential — so sánh với ruleset gốc (không có rule tuỳ biến): rule/level/groups phải giống hệt.
                      Bảo đảm việc Việt hoá (vi_overwrite_rules.xml) không đổi logic phát hiện.
"""
import argparse, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
VCE_RULES = ['wazuh/vncybereye_rules.xml', 'wazuh/vi_overwrite_rules.xml', 'ai-guard/wazuh/cybereye_aiguard_rules.xml', 'wazuh/vncybereye_audit_rules.xml', 'wazuh/vncybereye_packs_rules.xml']


def image():
    m = re.search(r'image:\s*(wazuh/wazuh-manager:\S+)', open(os.path.join(ROOT, 'compose.yml')).read())
    return m.group(1)


def engine(cases, rules):
    cmd = ['docker', 'run', '--rm', '-i', '--network', 'none', '--entrypoint', '/var/ossec/framework/python/bin/python3',
           '-v', os.path.join(HERE, 'logtest_runner.py') + ':/t/runner.py:ro']
    for r in rules:
        cmd += ['-v', f'{os.path.join(ROOT, r)}:/var/ossec/etc/rules/{os.path.basename(r)}:ro']
    # bộ giải mã sự kiện Windows cho logtest (xem tệp): nạp trước bộ giải mã json của ruleset
    for d in sorted(os.listdir(os.path.join(HERE, 'decoders'))):
        cmd += ['-v', f"{os.path.join(HERE, 'decoders', d)}:/var/ossec/ruleset/decoders/{d}:ro"]
    cmd += [image(), '/t/runner.py']
    p = subprocess.run(cmd, input=json.dumps(cases), capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f'engine lỗi ({p.returncode}):\n{p.stdout[-2000:]}\n{p.stderr[-4000:]}')
    return {c['name']: c['results'] for c in json.loads(p.stdout)}


def overwrite_invariant():
    p = subprocess.run(['docker', 'run', '--rm', '--network', 'none', '--entrypoint', '/var/ossec/framework/python/bin/python3',
                        '-v', os.path.join(HERE, 'overwrite_check.py') + ':/t/o.py:ro',
                        '-v', os.path.join(ROOT, 'wazuh/vi_overwrite_rules.xml') + ':/t/v.xml:ro', image(), '/t/o.py', '/t/v.xml'],
                       capture_output=True, text=True)
    print(p.stdout.rstrip() or p.stderr[-2000:])
    return p.returncode == 0


def check(exp, r):
    errs = []
    if 'rule' in exp and r['rule'] != exp['rule']:
        errs.append(f"rule {r['rule']} ≠ {exp['rule']}")
    if 'level' in exp and r['level'] != exp['level']:
        errs.append(f"level {r['level']} ≠ {exp['level']}")
    if 'group' in exp and exp['group'] not in r['groups']:
        errs.append(f"thiếu group {exp['group']} (có {r['groups']})")
    if 'desc' in exp and not re.search(exp['desc'], r['description'] or ''):
        errs.append(f"mô tả {r['description']!r} không khớp {exp['desc']!r}")
    if r['rule'] in exp.get('not_rule', []):
        errs.append(f"không được khớp rule {r['rule']}")
    return errs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('-v', action='store_true')
    ap.add_argument('-k', default='')
    a = ap.parse_args()
    cases = [c for c in json.load(open(os.path.join(HERE, 'cases.json'))) if a.k in c['name']]
    fx = {}
    for name, loc in (('aiguard_gateway.jsonl', '/var/log/cybereye-aiguard-gateway/events.json'),
                      ('aiguard_endpoint.jsonl', '/var/log/cybereye-aiguard/events.json')):
        tags = {}
        for l in open(os.path.join(HERE, 'fixtures', name), encoding='utf-8'):
            d = json.loads(l); tags[d['tag']] = (d['log'], loc)
        assert not set(tags) & set(fx), 'trùng tag giữa hai tệp mẫu'
        fx.update(tags)
    for c in cases:
        for ev in c['events']:
            if 'fixture' in ev:
                log, loc = fx[ev['fixture']]
                log = json.loads(json.dumps(log))
                for path, v in ev.get('patch', {}).items():   # "aiguard.result": "failed" — biến thể chưa sinh được thật
                    *ks, last = path.split('.'); o = log
                    for k in ks: o = o[k]
                    o[last] = v
                ev['log'] = log
                ev.setdefault('location', loc)
    vce = engine(cases, VCE_RULES)
    diff_cases = [c for c in cases if c.get('differential')]
    base = engine(diff_cases, []) if diff_cases else {}

    failed = 0
    for c in cases:
        res, i, errs = vce[c['name']], 0, []
        for ev in c['events']:
            n = ev.get('repeat', 1)
            chunk = res[i:i + n]; i += n
            if 'expect_all' in ev:
                for k, r in enumerate(chunk):
                    errs += [f'lần {k + 1}/{n}: {e}' for e in check(ev['expect_all'], r)]
            if 'expect' in ev:
                errs += check(ev['expect'], chunk[-1])
        if c.get('differential'):
            for k, (x, y) in enumerate(zip(res, base[c['name']])):
                if (x['rule'], x['level'], sorted(x['groups'])) != (y['rule'], y['level'], sorted(y['groups'])):
                    errs.append(f"sự kiện {k + 1} lệch ruleset gốc: vce={x['rule']}/{x['level']} gốc={y['rule']}/{y['level']}")
        failed += bool(errs)
        print(('FAIL ' if errs else 'ok   ') + c['name'])
        for e in errs:
            print('       - ' + e)
        if a.v or errs:
            last = res[-1]
            print(f"       cuối: rule={last['rule']} level={last['level']} {last['description']}")
    print(f'\n{len(cases) - failed}/{len(cases)} case đạt')
    ok_overwrite = a.k or overwrite_invariant()
    sys.exit(1 if failed or not ok_overwrite else 0)


if __name__ == '__main__':
    main()
