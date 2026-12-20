# CyberEye-aiguard — cài đặt trên Windows 10/11 (chạy PowerShell với quyền Administrator)
#   .\install.ps1 -Binary .\cybereye-aiguard-windows-amd64.exe [-PubKey <base64>] [-BlockNetwork]
# Agent chạy dưới tài khoản SYSTEM bằng Scheduled Task (khởi động cùng máy, tự chạy lại khi bị dừng).
param(
  [Parameter(Mandatory)] [string] $Binary,
  [string] $PubKey = "",
  [switch] $BlockNetwork   # tuỳ chọn: chặn tường lửa cho các file thực thi AI CLI đã biết (chế độ strict)
)
$ErrorActionPreference = "Stop"
$dir  = "$env:ProgramFiles\VNCyberEye\aiguard"
$data = "$env:ProgramData\VNCyberEye\aiguard"
New-Item -ItemType Directory -Force -Path $dir, $data | Out-Null
Copy-Item $Binary "$dir\cybereye-aiguard.exe" -Force

# Chỉ SYSTEM và Administrators được sửa binary / log (chống người dùng tự gỡ).
icacls $dir  /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null
# Log chứa thông tin mọi người dùng trên máy → người dùng thường không được đọc.
icacls $data /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null

$taskArgs = "run"
if ($PubKey) { $taskArgs += " -pubkey $PubKey" }
$action    = New-ScheduledTaskAction -Execute "$dir\cybereye-aiguard.exe" -Argument $taskArgs
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
               -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "CyberEye-aiguard" -Action $action -Trigger $trigger -Principal $principal `
  -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName "CyberEye-aiguard"
Write-Host "Đã cài CyberEye-aiguard. Sự kiện: $data\events.json"

if ($BlockNetwork) {
  # Chỉ chặn được các bản phát hành dạng .exe; bản npm chạy qua node.exe phải chặn ở DNS/proxy.
  $exes = Get-ChildItem -Path "C:\Users\*\.local\bin\claude.exe", "C:\Users\*\AppData\Roaming\npm\node_modules\@openai\codex\**\codex*.exe", `
           "C:\Users\*\AppData\Roaming\npm\node_modules\opencode-ai\**\opencode*.exe" -Recurse -ErrorAction SilentlyContinue
  foreach ($e in $exes) {
    New-NetFirewallRule -DisplayName "CyberEye-aiguard - chặn $($e.Name)" -Direction Outbound -Action Block `
      -Program $e.FullName -Profile Any | Out-Null
    Write-Host "Chặn mạng: $($e.FullName)"
  }
}
