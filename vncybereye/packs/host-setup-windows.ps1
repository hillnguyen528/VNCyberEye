# VNCyberEye — phần chạy TRÊN MÁY của gói "Máy tính Windows" (v1). Chạy bằng quyền quản trị, sau khi máy đã có Wazuh agent.
# Tệp cài .cmd ở trang Thêm máy tự tải tệp này từ máy chủ VNCyberEye, kiểm SHA-256 rồi chạy. Chạy lại nhiều lần không sao.
# Việc làm:
#   1. bật chính sách ghi nhận của Windows (auditpol, theo mã GUID nên đúng với mọi ngôn ngữ Windows): đăng nhập, khoá tài khoản,
#      kiểm tra mật khẩu, tạo / sửa tài khoản, nhóm, tác vụ lịch, cài dịch vụ, đổi chính sách ghi nhận, thiết bị gắn vào (USB)
#   2. bật ghi nhận khối lệnh PowerShell (sự kiện 4104) — Windows đã tự ghi khối lệnh đáng ngờ; bật hẳn để thấy mọi lệnh tải mã về chạy
#   3. tăng dung lượng nhật ký Security lên 256 MB nếu đang nhỏ hơn (để không bị ghi đè trước khi agent đọc)
#   4. ghi 1 sự kiện xác nhận vào nhật ký Application (nguồn VNCyberEye) → máy chủ thấy "Đã cài" ở trang Bảo vệ hệ thống (luật 100770)
# Không gửi dữ liệu đi đâu, không sửa cấu hình Wazuh agent (agent nhận cấu hình theo nhóm may-tinh-windows từ máy chủ).
# Gỡ: chạy với -Go (tắt ghi nhận khối lệnh PowerShell; chính sách ghi nhận để nguyên vì vô hại).
# Nguồn: vncybereye/packs/host-setup-windows.ps1 — luật tương ứng: wazuh/vncybereye_packs_rules.xml (10077x–10078x).
param([switch]$Go)
$ErrorActionPreference = 'Stop'
$VER = 1; $PACK = 'may-tinh-windows'
function Mark([bool]$ok, [string]$why) {
  $t = if ($ok) { "vncybereye-pack pack=$PACK version=$VER result=ok" } else { "vncybereye-pack pack=$PACK version=$VER result=loi why=$why" }
  & eventcreate.exe /T $(if ($ok) { 'INFORMATION' } else { 'ERROR' }) /ID $(if ($ok) { 100 } else { 101 }) /L APPLICATION /SO VNCyberEye /D $t 2>&1 | Out-Null
}
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host 'Cần chạy bằng quyền quản trị (chuột phải → Run as administrator).' -ForegroundColor Red; exit 1 }
$SBL = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'

if ($Go) {
  Remove-ItemProperty -Path $SBL -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue
  Write-Host 'Đã tắt ghi nhận khối lệnh PowerShell. Gỡ máy khỏi nhóm may-tinh-windows trên trang Bảo vệ hệ thống để agent thôi đọc thêm nhật ký.'
  exit 0
}
if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) { Write-Host 'Lưu ý: máy chưa có Wazuh agent. Cài agent trước (trang Thêm máy), nếu không nhật ký sẽ không về máy chủ.' -ForegroundColor Yellow }

try {
  # 1. chính sách ghi nhận nâng cao: buộc Windows dùng bản theo hạng mục con (nếu không, chính sách cũ dạng gộp có thể đè lên)
  New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value 1 -PropertyType DWord -Force | Out-Null
  $sub = [ordered]@{
    'Đăng nhập (4624, 4625)'                = '{0CCE9215-69AE-11D9-BED3-505054503030}'
    'Khoá tài khoản (4740)'                 = '{0CCE9217-69AE-11D9-BED3-505054503030}'
    'Kiểm tra mật khẩu (4776)'              = '{0CCE923F-69AE-11D9-BED3-505054503030}'
    'Tài khoản người dùng (4720, 4722…)'    = '{0CCE9235-69AE-11D9-BED3-505054503030}'
    'Nhóm bảo mật (4732…)'                  = '{0CCE9237-69AE-11D9-BED3-505054503030}'
    'Tác vụ lịch (4698)'                    = '{0CCE9227-69AE-11D9-BED3-505054503030}'
    'Cài dịch vụ (4697)'                    = '{0CCE9211-69AE-11D9-BED3-505054503030}'
    'Đổi chính sách ghi nhận (4719)'        = '{0CCE922F-69AE-11D9-BED3-505054503030}'
    'Thiết bị gắn vào (6416)'               = '{0CCE9248-69AE-11D9-BED3-505054503030}'
  }
  foreach ($k in $sub.Keys) {
    & auditpol.exe /set "/subcategory:$($sub[$k])" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol: $k" }
    Write-Host "  bật ghi nhận: $k"
  }
  # 2. ghi nhận khối lệnh PowerShell
  New-Item -Path $SBL -Force | Out-Null
  New-ItemProperty -Path $SBL -Name EnableScriptBlockLogging -Value 1 -PropertyType DWord -Force | Out-Null
  Write-Host '  bật ghi nhận khối lệnh PowerShell'
  # 3. nhật ký Security đủ lớn
  $cur = [int64]((& wevtutil.exe gl Security | Select-String 'maxSize:').ToString().Split(':')[1].Trim())
  if ($cur -lt 268435456) { & wevtutil.exe sl Security /ms:268435456; Write-Host '  nhật ký Security: 256 MB' }
  # 4. xác nhận
  Mark $true ''
  Write-Host "Xong: gói Máy tính Windows đã bật trên $env:COMPUTERNAME. Trang Bảo vệ hệ thống hiện 'Đã cài' sau ít phút (máy cần ở trong nhóm may-tinh-windows)." -ForegroundColor Green
} catch {
  $why = ($_.Exception.Message -replace '[^\w:.-]', '_')
  Mark $false $why
  Write-Host ('LỖI khi bật gói Máy tính Windows: ' + $_.Exception.Message) -ForegroundColor Red
  exit 1
}
