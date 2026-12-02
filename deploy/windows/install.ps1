# Installs (or upgrades) the Uptight agent as a Windows service from a
# downloaded uptight-agent.exe. Run from an elevated PowerShell, in the
# folder holding uptight-agent.exe:
#   powershell -ExecutionPolicy Bypass -File install.ps1 -CentralUrl https://uptight.example.com -TokenFile C:\enroll.token
# The one-line installer (https://uptight.io/install-agent.ps1) downloads and
# checks the binary itself, then runs the same Install-UptightAgent.
# An existing agent.yaml is kept unless -Force is given, so running this
# again with a newer uptight-agent.exe upgrades the agent.
param(
  [string]$CentralUrl,
  [string]$EnrollmentToken,
  [string]$TokenFile,
  [string]$Tags,
  [switch]$AllowInsecureHttp,
  [string]$CaFile,
  [string]$UpgradeUrl,
  [switch]$Force,
  [string]$ExePath = (Join-Path $PSScriptRoot 'uptight-agent.exe')
)
$ErrorActionPreference = 'Stop'

# BEGIN Install-UptightAgent
# Shared with deploy/install/install-agent.ps1; scripts/check-installer.sh
# fails when the two copies differ.
function ConvertTo-UptightYamlString([string]$Value, [string]$What) {
  if ($Value -match '[\x00-\x1f\x7f]') { throw "$What must not contain control characters or newlines" }
  return '"' + ($Value -replace '\\', '\\' -replace '"', '\"') + '"'
}

function Install-UptightAgent {
  param(
    [Parameter(Mandatory = $true)][string]$ExePath,
    [string]$CentralUrl,
    [string]$EnrollmentToken,
    [string]$Tags,
    [switch]$AllowInsecureHttp,
    [string]$CaFile,
    [string]$UpgradeUrl,
    [switch]$Force,
    [switch]$DryRun
  )
  # The agent's built-in paths (internal/agent/paths_windows.go).
  $dir = 'C:\Program Files\Uptight'
  $data = 'C:\ProgramData\Uptight'
  $exe = "$dir\uptight-agent.exe"
  $config = "$data\agent.yaml"

  $writeConfig = $Force -or -not (Test-Path -LiteralPath $config)
  $yaml = $null
  if ($writeConfig) {
    if (-not $CentralUrl) { throw "-CentralUrl is required (there is no $config yet)" }
    if (-not $EnrollmentToken) { throw "-TokenFile (or -EnrollmentToken) is required (there is no $config yet)" }
    if ($EnrollmentToken.Length -lt 16) { throw 'the enrollment token is shorter than 16 characters' }
    if ($CentralUrl -match '^http://.') {
      if (-not $AllowInsecureHttp) { throw '-CentralUrl http:// needs -AllowInsecureHttp (labs only)' }
    } elseif ($CentralUrl -notmatch '^https://.') {
      throw '-CentralUrl must be an https:// URL'
    }
    $lines = @(
      '# Written by the Uptight installer. Options: https://uptight.io/docs/agent-config.html',
      ('central_url: ' + (ConvertTo-UptightYamlString $CentralUrl '-CentralUrl')),
      ('enrollment_token: ' + (ConvertTo-UptightYamlString $EnrollmentToken 'the enrollment token'))
    )
    if ($AllowInsecureHttp) { $lines += 'allow_insecure_http: true' }
    if ($CaFile) { $lines += 'ca_file: ' + (ConvertTo-UptightYamlString $CaFile '-CaFile') }
    if ($UpgradeUrl) { $lines += 'upgrade_url: ' + (ConvertTo-UptightYamlString $UpgradeUrl '-UpgradeUrl') }
    if ($Tags) {
      $lines += 'tags:'
      foreach ($t in ($Tags -split ',')) {
        if ($t -notmatch '^([A-Za-z0-9_.-]{1,63})=(.*)$') { throw "-Tags wants key=value[,key=value], not '$t'" }
        if (@('host', 'agent') -contains $Matches[1].ToLowerInvariant()) { throw 'tags "host" and "agent" are reserved' }
        $lines += '  ' + (ConvertTo-UptightYamlString $Matches[1] 'a tag') + ': ' + (ConvertTo-UptightYamlString $Matches[2] 'a tag')
      }
    }
    $yaml = ($lines -join "`r`n") + "`r`n"
  } else {
    Write-Host "Keeping the existing $config (-Force replaces it)"
  }

  if ($DryRun) {
    Write-Host "+ create $dir, $data, $data\logs, $data\state"
    Write-Host "+ restrict $data to Administrators and SYSTEM"
    if ($writeConfig) {
      Write-Host "+ write $config"
      Write-Host (($yaml -replace '(?m)^enrollment_token: .*$', 'enrollment_token: <redacted>') -replace '(?m)^', '    ')
    }
    Write-Host "+ install $exe and the uptight-agent service, then start it"
    return
  }

  New-Item -ItemType Directory -Force -Path $dir, $data, "$data\logs", "$data\state" | Out-Null
  # Only Administrators (S-1-5-32-544) and SYSTEM (S-1-5-18) may read the
  # data directory: agent.yaml holds the token. It is locked down before
  # agent.yaml is written, so the file is never readable by anyone else.
  & icacls.exe $data /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls failed on $data" }
  if ($writeConfig) {
    if (Test-Path -LiteralPath $config) { Copy-Item -Force -LiteralPath $config -Destination "$config.bak" }
    # UTF-8 without a byte order mark.
    [System.IO.File]::WriteAllText($config, $yaml, (New-Object System.Text.UTF8Encoding $false))
  }

  $svc = Get-Service -Name 'uptight-agent' -ErrorAction SilentlyContinue
  if ($svc) {
    # An upgrade: the running exe cannot be replaced.
    if ($svc.Status -ne 'Stopped') {
      Stop-Service -Name 'uptight-agent' -Force
      $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    Copy-Item -Force -LiteralPath $ExePath -Destination $exe
  } else {
    Copy-Item -Force -LiteralPath $ExePath -Destination $exe
    & $exe service install -c $config
    if ($LASTEXITCODE -ne 0) { throw 'uptight-agent service install failed' }
  }
  & $exe service start
  if ($LASTEXITCODE -ne 0) { throw 'uptight-agent service start failed' }
  Write-Host "Uptight agent installed ($(& $exe version)). Config: $config. Logs: $data\logs\uptight-agent.log"
}
# END Install-UptightAgent

if ($TokenFile) { $EnrollmentToken = (Get-Content -Raw -LiteralPath $TokenFile).Trim() }
if (-not (Test-Path -LiteralPath $ExePath)) { throw "${ExePath} is missing: run this next to uptight-agent.exe, or pass -ExePath" }
Install-UptightAgent -ExePath $ExePath -CentralUrl $CentralUrl -EnrollmentToken $EnrollmentToken -Tags $Tags `
  -AllowInsecureHttp:$AllowInsecureHttp -CaFile $CaFile -UpgradeUrl $UpgradeUrl -Force:$Force
