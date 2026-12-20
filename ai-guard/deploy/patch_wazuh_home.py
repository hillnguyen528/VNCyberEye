#!/usr/bin/env python3
"""Thêm nhóm "Giám sát AI" (3 thẻ) vào trang Home / Overview của Wazuh Dashboard 4.14 và menu bên trái.

  python3 patch_wazuh_home.py <thư mục bundle wazuh>   # vd. /opt/vncybereye/i18n/bundles/wazuh

Vá wazuh.plugin.js (bản đang được mount đè lên plugins/wazuh/target/public), rồi nén lại .br/.gz.
Chạy lại được nhiều lần (đã vá thì bỏ qua). Thẻ mở thẳng dashboard CyberEye-aiguard tương ứng.
Khi nâng cấp Wazuh: chạy lại sau khi tạo bundle mới (xem README gốc, mục Việt hoá).
"""
import gzip, json, shutil, subprocess, sys
from pathlib import Path

MARK = 'VCE_AI_APPS'
D = Path(sys.argv[1])
F = D / 'wazuh.plugin.js'
s = F.read_text(encoding='utf-8')
if MARK in s:
    print('đã vá trước đó — bỏ qua'); sys.exit(0)


def js(v):  # chuỗi JS an toàn (tiếng Việt dạng \\uXXXX như các chuỗi đã Việt hoá khác)
    return json.dumps(v, ensure_ascii=True)


apps = [
    ('cybereye-ai-endpoint', 'Công cụ AI trên máy trạm', 'Công cụ AI (Claude Code, Codex, Gemini CLI…) đang chạy, vi phạm chính sách, kết nối tới dịch vụ AI, kiểm kê.', 'compute', 'cybereye-aiguard-dashboard'),
    ('cybereye-ai-dataguard', 'Data Guard — dữ liệu mật', 'AI Agent truy cập vùng dữ liệu mật, tài liệu mật phát hiện khi quét máy trạm.', 'lock', 'cybereye-aiguard-dataguard-dashboard'),
    ('cybereye-aiguard-gateway', 'CyberEye-aiguard Gateway — nội dung gửi AI', 'Câu hỏi gửi tới AI bị chặn hoặc che dữ liệu nhạy cảm, lượt dùng theo người dùng.', 'globe', 'cybereye-aiguard-gateway-dashboard'),
]
defs = ','.join(
    '{category:"wz-category-ai-monitoring",id:%s,title:%s,breadcrumbLabel:%s,description:%s,euiIconType:%s,order:%d,'
    'showInOverviewApp:true,showInAgentMenu:false,redirectTo:()=>"/overview/",vceHref:%s}'
    % (js(i), js(t), js(t), js(d), js(ic), 250 + n, js('/app/dashboards#/view/' + did))
    for n, (i, t, d, ic, did) in enumerate(apps))


def rep(old, new):
    global s
    if s.count(old) != 1:
        sys.exit(f'không tìm thấy đúng 1 vị trí: {old[:70]}…')
    s = s.replace(old, new)


# 1) Nhóm mới, đứng sau "Endpoint security" (order 200)
rep('{id:"wz-category-threat-intelligence",',
    '{id:"wz-category-ai-monitoring",label:%s,order:250,euiIconType:"machineLearningApp"},{id:"wz-category-threat-intelligence",' % js('Giám sát AI'))
# 2) 3 ứng dụng
rep('const Applications=[fileIntegrityMonitoring,',
    'const %s=[%s];const Applications=[...%s,fileIntegrityMonitoring,' % (MARK, defs, MARK))
# 3) Đăng ký: mở ứng dụng = chuyển sang dashboard (không nạp giao diện Wazuh)
rep('applications["a"].forEach(app=>{const{category:category,id:id,title:title,redirectTo:redirectTo,order:order}=app;',
    'applications["a"].forEach(app=>{if(app.vceHref){core.application.register({id:app.id,title:app.title,order:app.order,'
    'category:applications["b"].find(c=>c.id===app.category),mount:async()=>{window.location.assign(core.http.basePath.prepend(app.vceHref));return()=>{}}});return}'
    'const{category:category,id:id,title:title,redirectTo:redirectTo,order:order}=app;')

shutil.copy2(F, F.with_suffix('.js.orig-before-cybereye-ai'))
F.write_text(s, encoding='utf-8')
subprocess.run(['brotli', '-f', '-q', '11', '-o', str(F) + '.br', str(F)], check=True)
with open(F, 'rb') as src, gzip.open(str(F) + '.gz', 'wb', compresslevel=9) as dst:
    shutil.copyfileobj(src, dst)
print('đã vá:', F, '(bản gốc: wazuh.plugin.js.orig-before-cybereye-ai)')
