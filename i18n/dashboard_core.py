#!/usr/bin/env python3
"""Sinh tệp lõi của dashboard được mount đè (i18n/dashboard-core/):
- legacy_light_theme.css = bản gốc + i18n/dashboard-core/login.css (giao diện trang đăng nhập VNCyberEye);
- package.json = bản gốc, build.number đổi theo nội dung bundle đã vá.
Vì sao build.number: dashboard phục vụ bundle tại /<build.number>/bundles/… với cache 1 năm, không ETag
→ trình duyệt đã từng mở trang giữ bản cũ ("Log in" tiếng Anh) mãi. Số build đổi = URL đổi = mọi người nhận bản mới.
Chạy lại sau MỖI lần sửa i18n/bundles hoặc vncybereye/ (test tĩnh sẽ báo nếu quên).
"""
import glob, hashlib, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
D = os.path.join(HERE, 'dashboard-core')


def bundles_digest():
    h = hashlib.sha256()
    # bundle Wazuh đã Việt hoá + plugin VNCyberEye (vncybereye/build.py): cùng nằm dưới /<build.number>/bundles/
    pub = os.path.join(HERE, '..', 'vncybereye', 'target', 'public')
    for p in sorted(glob.glob(os.path.join(HERE, 'bundles/*/*.js')) + [f for f in glob.glob(os.path.join(pub, '*')) if not f.endswith(('.br', '.gz'))]):
        h.update(os.path.relpath(p, HERE).encode()); h.update(open(p, 'rb').read())
    return h.hexdigest()


def build_number():
    orig = json.load(open(os.path.join(D, 'package.json.orig')))['build']['number']
    return f'{orig}{int(bundles_digest()[:8], 16) % 1000:03d}'


def render():
    pkg = json.load(open(os.path.join(D, 'package.json.orig')))
    pkg['build']['number'] = build_number()
    css = open(os.path.join(D, 'legacy_light_theme.css.orig'), encoding='utf-8').read() + open(os.path.join(D, 'login.css'), encoding='utf-8').read()
    return {'package.json': json.dumps(pkg, indent=2) + '\n', 'legacy_light_theme.css': css}


if __name__ == '__main__':
    for name, text in render().items():
        open(os.path.join(D, name), 'w', encoding='utf-8').write(text)
    print('build.number =', build_number())
