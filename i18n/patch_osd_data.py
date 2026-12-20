#!/usr/bin/env python3
"""Việt hoá thanh lọc/truy vấn (plugin lõi `data` của OpenSearch Dashboards) khi hiện TRONG trang Wazuh.

Trang Wazuh dựng ngoài I18nProvider → <FormattedMessage> của plugin data hiện defaultMessage tiếng Anh ("Add filter"…).
Sửa: defaultMessage := bản dịch vi-VN.json cùng id (hàm dùng chung với patch_wazuh_i18n.py). Ghi CẢ thư mục
public của plugin vào i18n/bundles/osd-data/ (file không đổi chép nguyên) để compose.yml mount đè nguyên thư mục.
Dùng (khi nâng cấp): docker compose cp wazuh.dashboard:/usr/share/wazuh-dashboard/src/plugins/data/target/public /tmp/data-public
                     python3 i18n/patch_osd_data.py /tmp/data-public
"""
import glob, os, shutil, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from patch_wazuh_i18n import messages, translate_defaults, compress  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bundles/osd-data')
msgs, stats, changed = messages(), {'dm': 0}, []
shutil.rmtree(OUT, ignore_errors=True)
shutil.copytree(sys.argv[1], OUT)
for f in sorted(glob.glob(os.path.join(sys.argv[1], '*.js'))):
    t = open(f, encoding='utf-8').read()
    t2 = translate_defaults(t, msgs, stats)
    if t2 != t:
        o = os.path.join(OUT, os.path.basename(f))
        open(o, 'w', encoding='utf-8').write(t2); compress(o); changed.append(os.path.basename(f))
print(f"defaultMessage đã dịch: {stats['dm']}; file: {changed}")
