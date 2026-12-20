"""Chạy BÊN TRONG container wazuh/wazuh-manager (python của framework Wazuh).

Khởi động wazuh-db + wazuh-analysisd với rule của repo, gửi từng sự kiện mẫu qua socket logtest
(mỗi case một phiên riêng, nên trạng thái frequency/same_field không lẫn giữa các case),
rồi in kết quả JSON ra stdout để run.py ở máy chủ so khớp.

Giao thức socket logtest: khung = 4 byte độ dài (little-endian) + JSON.
"""
import json, os, socket, struct, subprocess, sys, time

SOCK = '/var/ossec/queue/sockets/logtest'


def start_engine():
    os.chdir('/var/ossec')
    subprocess.run(['cp', '-p', '/var/ossec/data_tmp/exclusion/var/ossec/etc/internal_options.conf', 'etc/'], check=True)
    subprocess.run(['bin/wazuh-db'], check=False, capture_output=True)
    for _ in range(40):
        if os.path.exists('queue/db/wdb'):
            break
        time.sleep(0.25)
    r = subprocess.run(['bin/wazuh-analysisd'], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit('wazuh-analysisd không khởi động được:\n' + r.stdout + r.stderr)
    for _ in range(240):
        if os.path.exists(SOCK):
            return
        time.sleep(0.25)
    sys.exit('Hết thời gian chờ socket logtest. ossec.log:\n' + open('logs/ossec.log').read()[-3000:])


def call(params):
    msg = json.dumps({'version': 1, 'origin': {'name': 'vncybereye-tests', 'module': 'tests'},
                      'command': 'log_processing', 'parameters': params}).encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(SOCK)
    s.sendall(struct.pack('<I', len(msg)) + msg)
    hdr = b''
    while len(hdr) < 4:
        hdr += s.recv(4 - len(hdr))
    n = struct.unpack('<I', hdr)[0]
    buf = b''
    while len(buf) < n:
        buf += s.recv(n - len(buf))
    s.close()
    r = json.loads(buf)
    if r.get('error'):
        raise RuntimeError(r)
    return r['data']


def main():
    cases = json.load(sys.stdin)
    start_engine()
    out = []
    for case in cases:
        token, results = None, []
        for ev in case['events']:
            # sự kiện Windows: dạng gọn {"win":…} như agent gửi (bộ giải mã windows_eventchannel so khớp ^{"win":)
            log = ev['log'] if isinstance(ev['log'], str) else json.dumps(ev['log'], ensure_ascii=False, separators=(',', ':') if 'win' in ev['log'] else None)
            for _ in range(ev.get('repeat', 1)):
                p = {'event': log, 'log_format': ev.get('log_format', case.get('log_format', 'json')),
                     'location': ev.get('location', case.get('location', 'stdin'))}
                if token:
                    p['token'] = token
                d = call(p)
                token = d.get('token', token)
                o = d.get('output', {})
                rule = o.get('rule', {})
                results.append({'rule': rule.get('id'), 'level': rule.get('level'), 'groups': rule.get('groups', []),
                                'description': rule.get('description'), 'decoder': o.get('decoder', {}).get('name')})
        out.append({'name': case['name'], 'results': results})
    json.dump(out, sys.stdout, ensure_ascii=False)


if __name__ == '__main__':
    main()
