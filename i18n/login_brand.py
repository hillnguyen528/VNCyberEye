#!/usr/bin/env python3
"""Trang đăng nhập Wazuh gọn + trang đầu tiên là VNCyberEye: logo VNCyberEye (thay logo + khẩu hiệu tiếng Anh của Wazuh), không chữ thừa (giao diện trong i18n/dashboard-core/login.css).
Ghi/cập nhật các khoá opensearch_security.ui.basicauth.login.* trong opensearch_dashboards.yml (chạy lại được).
Logo nhúng dạng data URI → không phụ thuộc đường dẫn /sso hay Traefik.
Dùng: python3 i18n/login_brand.py config/wazuh_dashboard/opensearch_dashboards.yml
"""
import base64, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = 'opensearch_security.ui.basicauth.login.'


def keys():
    logo = base64.b64encode(open(os.path.join(ROOT, 'brand/logo-login.svg'), 'rb').read()).decode()
    return {'showbrandimage': 'true',
            'brandimage': f'"data:image/svg+xml;base64,{logo}"',
            'title': '""',
            'subtitle': '""'}


OTHER = {'opensearchDashboards.branding.applicationTitle': '"VNCyberEye"'}   # tên tab trình duyệt thay "Wazuh"


HOME = '/app/vce-tong-quan'   # trang đầu tiên sau khi đăng nhập: Tổng quan của VNCyberEye (plugin vncybereye) thay trang chủ Wazuh


def apply(text):
    # defaultRoute có thể nằm dạng phẳng (uiSettings.overrides.defaultRoute: …) hoặc trong khối uiSettings.overrides → đổi giá trị tại chỗ
    text = re.sub(r'(defaultRoute"?\s*:\s*)/app/[\w-]+', lambda m: m.group(1) + HOME, text)
    ours = {P + k: v for k, v in keys().items()} | OTHER
    lines = [l for l in text.rstrip('\n').split('\n') if l.split(':', 1)[0].strip() not in ours]
    return '\n'.join(lines + [f'{k}: {v}' for k, v in ours.items()]) + '\n'


if __name__ == '__main__':
    for p in sys.argv[1:]:
        s = open(p, encoding='utf-8').read(); n = apply(s)
        if n != s: open(p, 'w', encoding='utf-8').write(n)
        print(p, 'đã cập nhật' if n != s else 'không đổi')
