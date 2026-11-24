# Installs the Uptight agent as a Windows service. Run from an elevated
# PowerShell, in the folder holding uptight-agent.exe and agent.example.yaml:
#   powershell -ExecutionPolicy Bypass -File install.ps1 -CentralUrl https://uptight.example.com:8090 -EnrollmentToken <token>
param(
  [Parameter(Mandatory = $true)][string]$CentralUrl,
  [Parameter(Mandatory = $true)][string]$EnrollmentToken
)
$ErrorActionPreference = 'Stop'
$dir = 'C:\Program Files\Uptight'
$data = 'C:\ProgramData\Uptight'
New-Item -ItemType Directory -Force -Path $dir, $data, "$data\logs", "$data\state" | Out-Null
Copy-Item -Force .\uptight-agent.exe "$dir\uptight-agent.exe"
$config = "$data\agent.yaml"
if (-not (Test-Path $config)) {
  "central_url: $CentralUrl`r`nenrollment_token: $EnrollmentToken`r`n" | Set-Content -Encoding UTF8 $config
}
# Only Administrators and SYSTEM may read the config (it holds the token).
icacls $data /inheritance:r /grant:r 'Administrators:(OI)(CI)F' 'SYSTEM:(OI)(CI)F' | Out-Null
& "$dir\uptight-agent.exe" service install -c $config
& "$dir\uptight-agent.exe" service start
Write-Host "Uptight agent installed. Logs: $data\logs\uptight-agent.log"
