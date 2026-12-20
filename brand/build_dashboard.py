#!/usr/bin/env python3
"""Sinh bộ logo VNCyberEye thay logo Wazuh trong dashboard (brand/dashboard/, compose.yml mount đè
src/core/server/core_app/assets/{logos,favicons}): màn hình chờ khi tải lại, logo góc trái, icon tab, PWA.
Tên tệp giữ nguyên như của Wazuh vì dashboard gọi thẳng theo tên. PNG/ICO do brand/render_png.mjs vẽ từ SVG.
"""
import os, re, struct

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'dashboard')
MARK = open(os.path.join(HERE, 'mark.svg'), encoding='utf-8').read()
INNER = MARK[MARK.index('<defs>'):MARK.rindex('</svg>')]


def mark(spin=False):
    inner = INNER
    if spin:   # màn hình chờ: cung radar quay quanh con ngươi
        inner = inner.replace('stroke="#38E1FF" stroke-width="3.5" stroke-linecap="round"/>',
                              'stroke="#38E1FF" stroke-width="3.5" stroke-linecap="round"><animateTransform attributeName="transform" '
                              'type="rotate" from="0 64 64" to="360 64 64" dur="1.2s" repeatCount="indefinite"/></path>')
    return inner


def wordmark(dark, spin=False):
    cyber = '#FFFFFF' if dark else '#0B2545'
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 500 128" role="img" aria-label="VNCyberEye">
  <defs><linearGradient id="cy2" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#0A84FF"/><stop offset="1" stop-color="#22C7F0"/></linearGradient></defs>
  <svg x="0" y="0" width="128" height="128" viewBox="0 0 128 128">{mark(spin)}</svg>
  <text x="144" y="84" font-family="Inter, 'Segoe UI', Roboto, Arial, sans-serif" font-size="60" font-weight="800" letter-spacing="-1.2"><tspan fill="#DA251D">VN</tspan><tspan fill="{cyber}">Cyber</tspan><tspan fill="url(#cy2)">Eye</tspan></text>
</svg>
'''


def mark_svg():
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" role="img" aria-label="VNCyberEye">{mark()}</svg>\n'


def pinned_svg():   # Safari pinned tab: một màu
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><path d="M64 6 112 22v38c0 30.5-20.3 53.6-48 62C36.3 '
            '113.6 16 90.5 16 60V22L64 6Zm0 31.3c-16.5 0-30.5 8.9-42 26.7 11.5 17.8 25.5 26.7 42 26.7s30.5-8.9 42-26.7C94.5 46.2 80.5 '
            '37.3 64 37.3Zm0 11.7a15 15 0 1 1 0 30 15 15 0 0 1 0-30Z" fill-rule="evenodd" fill="#000"/></svg>\n')


LOGOS = {n: mark_svg() for n in ['wazuh.svg', 'wazuh_mark.svg', 'wazuh_mark_on_light.svg', 'wazuh_mark_on_dark.svg',
                                 'wazuh_center_mark.svg', 'wazuh_center_mark_on_light.svg', 'wazuh_center_mark_on_dark.svg',
                                 'wazuh_on_light.svg', 'wazuh_on_dark.svg', 'icon_light.svg', 'icon_dark.svg']}
LOGOS.update({'spinner_on_light.svg': wordmark(False, spin=True), 'spinner_on_dark.svg': wordmark(True, spin=True),
              'wazuh_dashboards.svg': wordmark(False), 'wazuh_dashboards_on_light.svg': wordmark(False),
              'wazuh_dashboards_on_dark.svg': wordmark(True)})
PNGS = {'favicon-16x16.png': 16, 'favicon-32x32.png': 32, 'apple-touch-icon.png': 180, 'android-chrome-192x192.png': 192,
        'android-chrome-512x512.png': 512, 'mstile-70x70.png': 70, 'mstile-144x144.png': 144, 'mstile-150x150.png': 150,
        'mstile-310x310.png': 310, 'mstile-310x150.png': (310, 150)}
MANIFEST = '''{
    "name": "VNCyberEye",
    "short_name": "VNCyberEye",
    "icons": [
        {"src": "android-chrome-192x192.png", "sizes": "192x192", "type": "image/png"},
        {"src": "android-chrome-512x512.png", "sizes": "512x512", "type": "image/png"}
    ],
    "theme_color": "#0B2140",
    "background_color": "#0B2140",
    "display": "standalone"
}
'''
BROWSERCONFIG = '''<?xml version="1.0" encoding="utf-8"?>
<browserconfig><msapplication><tile><square150x150logo src="/ui/favicons/mstile-150x150.png"/><TileColor>#0B2140</TileColor></tile></msapplication></browserconfig>
'''


def ico(pngs):
    """favicon.ico chứa sẵn PNG (Windows Vista+ và mọi trình duyệt hiện đại đọc được)."""
    head = struct.pack('<HHH', 0, 1, len(pngs)); off = 6 + 16 * len(pngs); dirs = b''; data = b''
    for size, blob in pngs:
        dirs += struct.pack('<BBBBHHII', size % 256, size % 256, 0, 0, 1, 32, len(blob), off + len(data)); data += blob
    return head + dirs + data


if __name__ == '__main__':
    import sys
    if sys.argv[1:] == ['ico']:
        f = os.path.join(OUT, 'favicons')
        open(os.path.join(f, 'favicon.ico'), 'wb').write(ico([(s, open(os.path.join(f, f'favicon-{s}x{s}.png'), 'rb').read()) for s in (16, 32)]))
        print('favicon.ico'); sys.exit()
    for n, s in LOGOS.items():
        open(os.path.join(OUT, 'logos', n), 'w', encoding='utf-8').write(s)
    fav = os.path.join(OUT, 'favicons')
    open(os.path.join(fav, 'manifest.json'), 'w').write(MANIFEST)
    open(os.path.join(fav, 'browserconfig.xml'), 'w').write(BROWSERCONFIG)
    open(os.path.join(fav, 'safari-pinned-tab.svg'), 'w').write(pinned_svg())
    print(f'{len(LOGOS)} logo SVG; cần vẽ {len(PNGS)} PNG: node brand/render_png.mjs, rồi python3 brand/build_dashboard.py ico')
