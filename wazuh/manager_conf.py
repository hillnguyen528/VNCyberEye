#!/usr/bin/env python3
"""Áp cấu hình VNCyberEye vào ossec.conf của manager (config/wazuh_cluster/wazuh_manager.conf). Chạy lại nhiều lần không sao.
  python3 wazuh/manager_conf.py config/wazuh_cluster/wazuh_manager.conf
1. Thêm các <localfile> của wazuh/localfile.xml mà conf chưa có (so theo <location>), không sửa khối đã có.
2. <vulnerability-detection><enabled> theo VULN_DETECTION (mặc định yes: quét lỗ hổng thật trên mọi máy được giám sát).
   Feed CVE của Wazuh cần khoảng 13 GB đĩa; máy chủ ít đĩa đặt VULN_DETECTION=no trong .env.
3. <alerts_log>no — bản alert dạng chữ (alerts.log) trùng với alerts.json; Filebeat/indexer chỉ đọc alerts.json.
4. <auth><use_password>yes — máy mới phải có mật khẩu đăng ký (etc/authd.pass, setup.sh ghi từ AGENT_ENROLL_PASSWORD); máy đã đăng ký không ảnh hưởng.
5. Bộ nhận syslog của thiết bị mạng (gói "Thiết bị mạng", luật 10075x): SYSLOG_ALLOWED_IPS (biến môi trường, hoặc dòng trong .env
   ở thư mục đang chạy) = danh sách IP / dải mạng được gửi, cách nhau bằng dấu phẩy hoặc khoảng trắng, ví dụ 192.168.1.0/24,10.0.0.1.
   Có → thêm / cập nhật MỘT khối <remote> syslog 514/udp có đánh dấu; trống → gỡ khối đó. Không nhận 0.0.0.0/0 (mở cho mọi nơi).
   Wazuh bỏ qua (và ghi ossec.log) gói tin từ IP không nằm trong danh sách.
In: số thay đổi đã áp dụng."""
import ipaddress, os, re, sys

conf = sys.argv[1]
here = os.path.dirname(os.path.abspath(__file__))
s = open(conf, encoding='utf-8').read()
n = 0

have = set(re.findall(r'<location>\s*([^<]+?)\s*</location>', s))
blocks = re.findall(r'(?:[ \t]*<!--[^\n]*-->\n)?[ \t]*<localfile>.*?</localfile>\n?', open(os.path.join(here, 'localfile.xml'), encoding='utf-8').read(), re.S)
add = [b if b.endswith('\n') else b + '\n' for b in blocks if re.search(r'<location>\s*([^<]+?)\s*</location>', b).group(1) not in have]
if add:
    i = s.rindex('</ossec_config>')
    s = s[:i] + ''.join(add) + s[i:]
    n += len(add)


def set_tag(s, section, tag, value):
    """Đặt <tag> trong <section> đầu tiên; trả (s, đã đổi?)."""
    m = re.search(r'<%s>(.*?)</%s>' % (section, section), s, re.S)
    if not m:
        return s, False
    body = m.group(1)
    nb = re.sub(r'<%s>[^<]*</%s>' % (tag, tag), '<%s>%s</%s>' % (tag, value, tag), body, count=1)
    if nb == body:
        return s, False
    return s[:m.start(1)] + nb + s[m.end(1):], True


def env_value(name):
    """Biến môi trường, không có thì dòng CUỐI cùng tên trong .env (thêm dòng mới bằng echo >> .env là thắng dòng cũ, như docker compose)."""
    if name in os.environ:
        return os.environ[name]
    v = ''
    try:
        for line in open('.env', encoding='utf-8'):
            if line.startswith(name + '='):
                v = line.split('=', 1)[1].strip()
                q = re.match(r'(["\'])(.*?)\1', v)
                v = q.group(2) if q else re.sub(r'\s+#.*$', '', v)   # chú thích cuối dòng (như docker compose)
    except OSError:
        pass
    return v


vd = 'no' if env_value('VULN_DETECTION').lower() == 'no' else 'yes'
for sec, tag, val in [('vulnerability-detection', 'enabled', vd), ('global', 'alerts_log', 'no'), ('auth', 'use_password', 'yes')]:
    s, ch = set_tag(s, sec, tag, val)
    n += ch


def syslog_nets(raw):
    nets = []
    for tok in re.split(r'[\s,;]+', raw.strip()):
        if not tok:
            continue
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            sys.exit(f'SYSLOG_ALLOWED_IPS: "{tok}" không phải địa chỉ IP / dải mạng')
        if net.prefixlen == 0:
            sys.exit('SYSLOG_ALLOWED_IPS: không mở cho mọi địa chỉ (0.0.0.0/0); ghi dải mạng nội bộ của thiết bị')
        nets.append(str(net) if net.num_addresses > 1 else str(net.network_address))
    return list(dict.fromkeys(nets))


MARK = '<!-- VNCyberEye: syslog thiết bị mạng (wazuh/manager_conf.py, SYSLOG_ALLOWED_IPS) -->'
nets = syslog_nets(env_value('SYSLOG_ALLOWED_IPS'))
want = ('  %s\n  <remote>\n    <connection>syslog</connection>\n    <port>514</port>\n    <protocol>udp</protocol>\n%s  </remote>\n\n'
        % (MARK, ''.join('    <allowed-ips>%s</allowed-ips>\n' % x for x in nets))) if nets else ''
m = re.search(r'[ \t]*' + re.escape(MARK) + r'\n[ \t]*<remote>.*?</remote>\n(?:[ \t]*\n)?', s, re.S)
if m:
    if m.group(0) != want:
        s = s[:m.start()] + want + s[m.end():]
        n += 1
elif want:
    i = s.find('  <remote>')
    i = i if i >= 0 else s.rindex('</ossec_config>')
    s = s[:i] + want + s[i:]
    n += 1

open(conf, 'w', encoding='utf-8').write(s)
print(n)
