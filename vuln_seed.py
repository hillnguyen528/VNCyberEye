#!/usr/bin/env python3
"""Nạp dữ liệu lỗ hổng mẫu vào wazuh-states-vulnerabilities-* cho các agent mô phỏng.

Gói lấy từ inventory thật (wazuh-states-inventory-packages-*); CVE là CVE có thật từng ảnh hưởng tới gói đó
(điểm CVSS ở mức gần đúng, mô tả viết lại bằng tiếng Việt). Kết quả tất định (seed theo _id),
nên chạy lại bao nhiêu lần cũng ra cùng dữ liệu — dùng cron chạy lại nếu Wazuh đồng bộ làm mất.
Chạy: cd /opt/vncybereye && python3 vuln_seed.py
"""
import json, os, random, subprocess, hashlib, datetime as dt

ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env')) if '=' in l and not l.startswith('#'))
PW = ENV['INDEXER_ADMIN_PASSWORD']
# Index riêng, khớp pattern wazuh-states-vulnerabilities-* nhưng Wazuh không quản lý (index của manager bị đồng bộ xoá dữ liệu nạp tay)
SRC_IDX = 'wazuh-states-vulnerabilities-wazuh.manager'
IDX = 'wazuh-states-vulnerabilities-mophong'


def es(method, path, body=None, ndjson=False):
    if method == 'HEAD_JSON':
        r = es('GET', path)
        return None if r.get('status') == 404 or 'error' in r else r
    cmd = ['docker', 'compose', '-f', '/opt/vncybereye/compose.yml', 'exec', '-T', 'wazuh.indexer', 'curl', '-sk', '-u', 'admin:' + PW,
           '-X', method, 'https://localhost:9200' + path, '-H', 'Content-Type: ' + ('application/x-ndjson' if ndjson else 'application/json')]
    if body is not None:
        cmd += ['--data-binary', '@-']
    r = subprocess.run(cmd, input=(body if isinstance(body, str) else json.dumps(body)) if body is not None else None,
                       capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


# gói -> [(CVE, điểm, năm công bố, mô tả)]
CVES = {
    'openssl-libs': [
        ('CVE-2024-5535', 9.1, '2024-06-27', 'OpenSSL: SSL_select_next_proto có thể đọc vượt bộ đệm khi danh sách giao thức client rỗng, lộ dữ liệu bộ nhớ.'),
        ('CVE-2024-0727', 5.5, '2024-01-26', 'OpenSSL: tệp PKCS12 dị dạng gây truy cập con trỏ NULL, làm ứng dụng bị treo (DoS).'),
        ('CVE-2023-5678', 5.3, '2023-11-06', 'OpenSSL: tạo/kiểm tra khóa DH X9.42 quá dài tốn thời gian xử lý lớn, có thể gây từ chối dịch vụ.'),
    ],
    'glibc': [
        ('CVE-2023-4911', 7.8, '2023-10-03', 'glibc "Looney Tunables": tràn bộ đệm khi xử lý biến môi trường GLIBC_TUNABLES, cho phép leo thang lên root.'),
        ('CVE-2024-2961', 7.3, '2024-04-17', 'glibc: hàm iconv() ghi vượt bộ đệm khi chuyển sang ISO-2022-CN-EXT, có thể dẫn tới thực thi mã.'),
    ],
    'libcurl-minimal': [
        ('CVE-2023-38545', 9.8, '2023-10-18', 'curl: tràn bộ đệm heap trong bắt tay proxy SOCKS5 khi tên máy quá dài.'),
        ('CVE-2023-38546', 3.7, '2023-10-18', 'curl: chèn cookie khi nhân bản handle libcurl, dữ liệu cookie có thể bị đọc từ tệp "none".'),
    ],
    'curl-minimal': [
        ('CVE-2023-38545', 9.8, '2023-10-18', 'curl: tràn bộ đệm heap trong bắt tay proxy SOCKS5 khi tên máy quá dài.'),
    ],
    'expat': [
        ('CVE-2024-45490', 9.8, '2024-08-30', 'libexpat: truyền độ dài âm vào XML_ParseBuffer gây lỗi bộ nhớ.'),
        ('CVE-2024-45491', 9.8, '2024-08-30', 'libexpat: tràn số nguyên trong dtdCopy trên nền tảng 32-bit.'),
        ('CVE-2023-52425', 7.5, '2024-02-04', 'libexpat: token lớn bị phân tích lại nhiều lần, có thể gây từ chối dịch vụ.'),
    ],
    'krb5-libs': [
        ('CVE-2024-37371', 9.1, '2024-06-28', 'Kerberos 5: token GSS dị dạng gây đọc bộ nhớ không hợp lệ.'),
        ('CVE-2024-37370', 7.4, '2024-06-28', 'Kerberos 5: kẻ tấn công có thể sửa trường plaintext Extra Count của token GSS wrap.'),
    ],
    'sqlite-libs': [
        ('CVE-2023-7104', 7.3, '2023-12-29', 'SQLite: tràn bộ đệm heap trong hàm sessionReadRecord của extension session.'),
    ],
    'libxml2': [
        ('CVE-2024-25062', 7.5, '2024-02-04', 'libxml2: use-after-free khi dùng xmlTextReader với XInclude và xác thực DTD.'),
        ('CVE-2023-45322', 6.5, '2023-10-06', 'libxml2: use-after-free trong xmlUnlinkNode sau lỗi cấp phát bộ nhớ.'),
    ],
    'python3-libs': [
        ('CVE-2024-6232', 7.5, '2024-09-03', 'Python tarfile: biểu thức chính quy xử lý header tar có độ phức tạp cao, gây ReDoS.'),
        ('CVE-2023-40217', 5.3, '2023-08-25', 'Python ssl: bỏ qua bắt tay TLS khi socket bị đóng sớm, dữ liệu có thể bị đọc không mã hóa.'),
        ('CVE-2023-27043', 5.3, '2023-04-19', 'Python email: phân tích sai địa chỉ email có ký tự đặc biệt, có thể vượt qua kiểm tra tên miền.'),
    ],
    'systemd-libs': [
        ('CVE-2023-7008', 5.9, '2023-12-23', 'systemd-resolved: chấp nhận bản ghi chưa ký trong DNSSEC, cho phép giả mạo DNS.'),
    ],
    'ncurses-libs': [
        ('CVE-2023-29491', 7.8, '2023-04-14', 'ncurses: dữ liệu terminfo dị dạng gây hỏng bộ nhớ khi chạy chương trình setuid.'),
    ],
    'gnutls': [
        ('CVE-2024-0553', 7.5, '2024-01-16', 'GnuTLS: kênh kề về thời gian trong trao đổi khóa RSA-PSK (tấn công Marvin).'),
        ('CVE-2023-5981', 5.9, '2023-11-28', 'GnuTLS: kênh kề về thời gian khi giải mã RSA-PSK ClientKeyExchange.'),
    ],
    'libgcrypt': [
        ('CVE-2024-2236', 5.9, '2024-03-06', 'libgcrypt: kênh kề thời gian trong giải mã RSA PKCS#1 v1.5 (Marvin).'),
    ],
    'sudo': [
        ('CVE-2023-22809', 7.8, '2023-01-18', 'sudo: sudoedit xử lý sai biến môi trường EDITOR, cho phép sửa tệp tùy ý với quyền root.'),
    ],
    'vim-minimal': [
        ('CVE-2023-48706', 4.7, '2023-11-22', 'Vim: use-after-free khi chạy lệnh :s lồng nhau qua mã Vim script.'),
    ],
    'vim-data': [
        ('CVE-2023-48706', 4.7, '2023-11-22', 'Vim: use-after-free khi chạy lệnh :s lồng nhau qua mã Vim script.'),
    ],
    'libnghttp2': [
        ('CVE-2023-44487', 7.5, '2023-10-10', 'HTTP/2 "Rapid Reset": gửi và hủy stream liên tục gây từ chối dịch vụ máy chủ.'),
    ],
    'pcre2': [
        ('CVE-2022-41409', 7.5, '2023-07-18', 'PCRE2: tràn số nguyên trong pcre2test khi dùng số âm, gây treo.'),
    ],
    'gnupg2-minimal': [
        ('CVE-2022-34903', 6.5, '2022-07-01', 'GnuPG: chèn chữ ký giả trong đầu ra trạng thái, cho phép giả mạo xác minh chữ ký.'),
    ],
    'tar': [
        ('CVE-2022-48303', 5.5, '2023-01-30', 'GNU tar: đọc vượt bộ đệm khi xử lý trường mtime trong header V7.'),
    ],
    'openldap': [
        ('CVE-2023-2953', 7.5, '2023-05-30', 'OpenLDAP: truy cập con trỏ NULL trong ber_memalloc_x, gây từ chối dịch vụ.'),
    ],
    'zlib': [
        ('CVE-2022-37434', 9.8, '2022-08-05', 'zlib: tràn bộ đệm heap trong inflate khi xử lý trường extra của header gzip lớn.'),
    ],
    'bash': [
        ('CVE-2022-3715', 7.8, '2023-01-05', 'Bash: tràn bộ đệm heap trong hàm valid_parameter_transform.'),
    ],
    'rpm': [
        ('CVE-2021-35937', 6.3, '2022-08-25', 'RPM: tình huống tranh chấp (TOCTOU) khi cài gói, cho phép leo thang đặc quyền.'),
    ],
    'libssh': [
        ('CVE-2023-48795', 5.9, '2023-12-18', 'SSH "Terrapin": tấn công cắt bớt tiền tố làm hạ cấp bảo mật kênh SSH.'),
    ],
}


def sev(s):
    return 'Critical' if s >= 9 else 'High' if s >= 7 else 'Medium' if s >= 4 else 'Low'


def bump(v):
    # "3.0.8-1.amzn2023.0.14" -> "3.0.8-1.amzn2023.0.15"
    head, _, last = v.rpartition('.')
    return head + '.' + str(int(last) + 1) if last.isdigit() else v + '.1'


def ensure_index():
    if es('HEAD_JSON', '/' + IDX) is not None:
        return
    m = list(es('GET', '/' + SRC_IDX + '/_mapping').values())[0]['mappings']
    es('PUT', '/' + IDX, {'settings': {'number_of_shards': 1, 'number_of_replicas': 0}, 'mappings': m})
    print('Đã tạo index', IDX)


def main():
    ensure_index()
    sysd = {h['_source']['agent']['id']: h['_source'] for h in
            es('GET', '/wazuh-states-inventory-system-*/_search?size=50')['hits']['hits']}
    pk = es('POST', '/wazuh-states-inventory-packages-*/_search?size=2000',
            {'query': {'terms': {'package.name': list(CVES)}}})['hits']['hits']
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    lines, n = [], 0
    for h in pk:
        s = h['_source']; a = s['agent']; p = s['package']
        osys = sysd.get(a['id'], {}).get('host', {})
        for cve, score, pub, desc in CVES[p['name']]:
            _id = '%s_%s_%s' % (a['id'], h['_id'].split('_', 1)[-1], cve)
            rnd = random.Random(hashlib.sha1(_id.encode()).hexdigest())
            if rnd.random() < 0.2:  # không phải agent nào cũng dính mọi CVE
                continue
            det = now - dt.timedelta(days=rnd.randint(0, 13), hours=rnd.randint(0, 23), minutes=rnd.randint(0, 59))
            doc = {
                'agent': {'id': a['id'], 'name': a['name'], 'type': 'Wazuh', 'version': a.get('version')},
                'host': {'os': {'full': '%s %s' % (osys.get('os', {}).get('name', 'Amazon Linux'), osys.get('os', {}).get('version', '2023')),
                                'kernel': osys.get('os', {}).get('kernel', {}).get('release'),
                                'name': osys.get('os', {}).get('name', 'Amazon Linux'), 'platform': osys.get('os', {}).get('platform', 'amzn'),
                                'type': 'linux', 'version': osys.get('os', {}).get('version', '2023')}},
                'package': {k: p.get(k) for k in ('architecture', 'description', 'name', 'size', 'type', 'version')},
                'vulnerability': {
                    'category': 'Packages', 'classification': 'CVSS', 'enumeration': 'CVE', 'id': cve,
                    'description': desc, 'severity': sev(score),
                    'score': {'base': score, 'version': '3.1'},
                    'detected_at': det.isoformat().replace('+00:00', 'Z'),
                    'published_at': pub + 'T00:00:00Z',
                    'reference': 'https://nvd.nist.gov/vuln/detail/' + cve,
                    'scanner': {'vendor': 'Wazuh', 'source': 'Amazon Linux Security Center',
                                'reference': 'https://cti.wazuh.com/vulnerabilities/cves/' + cve,
                                'condition': 'Package less than ' + bump(p['version'])},
                    'under_evaluation': rnd.random() < 0.05,
                },
                'wazuh': {'cluster': {'name': 'wazuh.manager'}, 'schema': {'version': '1.0.0'}},
            }
            lines.append(json.dumps({'index': {'_index': IDX, '_id': _id}}))
            lines.append(json.dumps(doc, ensure_ascii=False))
            n += 1
    if not n:
        print('Không có gói nào khớp'); return
    r = es('POST', '/_bulk?refresh=true', '\n'.join(lines) + '\n', ndjson=True)
    print('Đã nạp %d lỗ hổng, lỗi=%s' % (n, r.get('errors')))
    if r.get('errors'):
        print([i for i in r['items'] if 'error' in list(i.values())[0]][:2])


if __name__ == '__main__':
    main()
