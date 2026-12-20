#!/usr/bin/env python3
"""Sinh dữ liệu lịch sử cho VNCyberEye từ cảnh báo THẬT của các kịch bản.

  python3 backfill.py <alerts.jsonl> <mốc1,mốc2,...> <đến> <nền_từ> [số ngày=14] > bulk.ndjson

- mốc1..n: thời điểm UTC bắt đầu từng kịch bản (mo-phong.sh in ra); mỗi kịch bản là một "đợt tấn công" mẫu,
  cảnh báo được xếp vào đợt theo thời điểm sự kiện mạng (data.ts / data.timestamp), nên cảnh báo đến muộn vẫn đúng đợt.
- Traffic nền (máy nhân viên 10.66.0.50) lấy từ [nền_từ, đến); mỗi bản sao được đổi uid/cổng nguồn ngẫu nhiên.
- Mỗi ngày quá khứ: rải 3–9 đợt tấn công (đổi IP kẻ tấn công trong 10.66.0.128/25) và 1.000–1.800 sự kiện nền,
  dời toàn bộ dấu thời gian trong bản ghi (ISO, syslog, nginx) cho nhất quán.
- In ra NDJSON cho API _bulk (index wazuh-alerts-4.x-YYYY.MM.DD theo ngày UTC).
"""
import json, re, random, sys, datetime as dt

UTC = dt.timezone.utc
VN = dt.timezone(dt.timedelta(hours=7))
MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
SKIP_RULES = {'501', '502', '503', '504', '506', '530', '533', '591', '19003', '19004', '19005', '19007', '19008', '19009'}
ATTACKER = re.compile(r'(?<![\d.])10\.66\.0\.(1[3-9]\d|2[0-4]\d|25[0-4])(?![\d])')
C2 = '10.66.0.201'

def parse_ts(s):  # "2026-11-30T17:29:14.123+0000"
    return dt.datetime.strptime(s[:19], '%Y-%m-%dT%H:%M:%S').replace(tzinfo=UTC)

ISO = re.compile(r'(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?')
SYSLOG = re.compile(r'\b(' + '|'.join(MON) + r') ([ \d]\d) (\d{2}:\d{2}:\d{2})\b')
NGINX = re.compile(r'(\d{2})/(' + '|'.join(MON) + r')/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{4})')

def shift_text(t, delta, year):
    def iso(m):
        d = dt.datetime.strptime(m.group(1) + 'T' + m.group(2), '%Y-%m-%dT%H:%M:%S') + delta
        return d.strftime('%Y-%m-%dT%H:%M:%S') + (m.group(3) or '') + (m.group(4) or '')
    def sysl(m):
        d = dt.datetime.strptime(f'{year} {m.group(1)} {m.group(2).strip()} {m.group(3)}', '%Y %b %d %H:%M:%S') + delta
        return f'{MON[d.month - 1]} {d.day:2d} {d.strftime("%H:%M:%S")}'
    def ngx(m):
        d = dt.datetime.strptime(f'{m.group(1)}/{m.group(2)}/{m.group(3)}:{m.group(4)}', '%d/%b/%Y:%H:%M:%S') + delta
        return f'{d.day:02d}/{MON[d.month - 1]}/{d.year}:{d.strftime("%H:%M:%S")} {m.group(5)}'
    return NGINX.sub(ngx, SYSLOG.sub(sysl, ISO.sub(iso, t)))

def event_time(a):
    d = a.get('data', {})
    for v in (d.get('ts'), d.get('timestamp'), a.get('timestamp')):
        if isinstance(v, str) and len(v) >= 19:
            try: return parse_ts(v)
            except ValueError: pass
    return parse_ts(a['timestamp'])

UID = re.compile(r'"uid":\s*"C[A-Za-z0-9]+"')
OPORT = re.compile(r'"(id_orig_p|src_port)":\s*"?\d+"?')

def is_attack(a, raw):
    r = a['rule']
    if int(r.get('level', 0)) >= 6 or 'vce_alert' in r.get('groups', []):
        return True
    return bool(ATTACKER.search(raw))

def main():
    path = sys.argv[1]
    marks = sorted(parse_ts(x.strip() + '.000+0000') for x in sys.argv[2].split(','))
    t1, b0 = sys.argv[3], sys.argv[4]
    days = int(sys.argv[5]) if len(sys.argv) > 5 else 14
    t0 = marks[0].strftime('%Y-%m-%dT%H:%M:%S')
    rnd = random.Random(2026)
    attack, base = [], []
    for line in open(path, encoding='utf-8'):
        try:
            a = json.loads(line)
        except ValueError:
            continue
        ts = a.get('timestamp', '')[:19]
        if a['rule']['id'] in SKIP_RULES or ts >= t1:
            continue
        raw = line.strip()
        if ts >= t0 and is_attack(a, raw):
            attack.append((event_time(a), raw))
        elif ts >= b0 and '10.66.0.50' in raw and not ATTACKER.search(raw) and int(a['rule'].get('level', 0)) < 6:
            base.append((parse_ts(a['timestamp']), raw))
    attack.sort(key=lambda x: x[0])
    episodes = [[] for _ in marks]
    for t, raw in attack:
        i = max([k for k, m in enumerate(marks) if m <= t] or [0])
        episodes[i].append((t, raw))
    episodes = [e for e in episodes if len(e) >= 2]
    print(f'mẫu: {len(episodes)} đợt tấn công ({sum(map(len, episodes))} cảnh báo), {len(base)} sự kiện nền', file=sys.stderr)

    today_vn = dt.datetime.now(VN).replace(hour=0, minute=0, second=0, microsecond=0)
    out = sys.stdout; total = 0
    def emit(raw, delta, ipmap, jitter=False):
        nonlocal total
        if jitter:
            raw = UID.sub(lambda m: '"uid":"C' + ''.join(rnd.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789') for _ in range(17)) + '"', raw)
            raw = OPORT.sub(lambda m: f'"{m.group(1)}":"{rnd.randint(32768, 60999)}"' if '"' + m.group(1) + '":"' in m.group(0) else f'"{m.group(1)}":{rnd.randint(32768, 60999)}', raw)
        if ipmap:  # thay một lượt, tránh thay chồng khi IP mới trùng IP cũ khác
            pat = re.compile(r'(?<![\d.])(' + '|'.join(map(re.escape, ipmap)) + r')(?![\d])')
            raw = pat.sub(lambda m: ipmap[m.group(1)], raw)
        a = json.loads(shift_text(raw, delta, dt.datetime.now(UTC).year))
        t = parse_ts(a['timestamp'])
        a['@timestamp'] = t.strftime('%Y-%m-%dT%H:%M:%S.') + a['timestamp'][20:23] + 'Z'
        a['id'] = f'{int(t.timestamp())}.{rnd.randint(100000, 9999999)}'
        out.write(json.dumps({'index': {'_index': 'wazuh-alerts-4.x-' + t.strftime('%Y.%m.%d')}}) + '\n')
        out.write(json.dumps(a, ensure_ascii=False) + '\n'); total += 1

    def pick_time(day):
        h = rnd.choices(range(24), weights=[1, 1, 1, 1, 1, 1, 2, 4, 8, 9, 9, 8, 5, 8, 9, 9, 8, 6, 4, 3, 2, 2, 1, 1])[0]
        return day + dt.timedelta(hours=h, minutes=rnd.randint(0, 59), seconds=rnd.randint(0, 59))

    for k in range(days, 0, -1):
        day = today_vn - dt.timedelta(days=k)
        weekend = day.weekday() >= 5
        # traffic nền
        for _ in range(rnd.randint(500, 800) if weekend else rnd.randint(1000, 1800)):
            t, raw = rnd.choice(base)
            emit(raw, pick_time(day) - t, {}, jitter=True)
        # đợt tấn công
        for _ in range(rnd.randint(2, 5) if weekend else rnd.randint(3, 9)):
            ep = rnd.choice(episodes)
            start = pick_time(day) if rnd.random() < 0.7 else day + dt.timedelta(hours=rnd.randint(0, 23), minutes=rnd.randint(0, 59))
            ips = sorted({m.group(0) for _, raw in ep for m in ATTACKER.finditer(raw)} - {C2})
            ipmap = {ip: f'10.66.0.{rnd.randint(130, 250)}' for ip in ips}
            ipmap = {o: (n if n != C2 else '10.66.0.199') for o, n in ipmap.items()}
            for t, raw in ep:
                emit(raw, start - ep[0][0], ipmap, jitter=True)
    print(f'đã sinh {total} cảnh báo cho {days} ngày', file=sys.stderr)

if __name__ == '__main__':
    main()
