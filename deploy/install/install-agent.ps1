# Uptight agent installer for Windows (Windows PowerShell 5.1 or later, elevated).
#
#   & ([scriptblock]::Create((irm https://uptight.io/install-agent.ps1))) -CentralUrl https://uptight.example.com -TokenFile C:\enroll.token
#
# Downloads uptight-agent.exe for this machine's architecture, checks its
# SHA-256 against the value embedded below, and installs it as the
# uptight-agent service. Later upgrades are the agent's own signed
# self-update.
#
# The canonical copy is deploy/install/install-agent.ps1 in
# github.com/uptight-io/uptight. deploy/cloudflare-pages/deploy.sh fills the
# RELEASE DATA block from the release's GPG-signed SHA256SUMS and publishes
# the result as https://uptight.io/install-agent.ps1.
#
#   -CentralUrl URL       central's base URL (https://, or http:// with -AllowInsecureHttp)
#   -TokenFile FILE       file holding the enrollment token (preferred)
#   -EnrollmentToken T    the token itself (it stays in the PowerShell history)
#   -Tags k=v[,k=v]       static tags; "host" and "agent" are reserved
#   -AllowInsecureHttp    allow an http:// central; labs only
#   -CaFile PATH          extra CA certificate (PEM) the agent trusts for central
#   -Version X.Y.Z        another version than the embedded one: Windows has no
#                         Ed25519 check here, so it needs -SkipSignature
#   -UpgradeUrl URL       download from this mirror; also written to agent.yaml
#   -Force                replace an existing agent.yaml (the old one is kept as .bak)
#   -DryRun               print what would be done; change nothing
#   -Uninstall            remove the service and the exe (agent.yaml and state are kept)
param(
  [string]$CentralUrl,
  [string]$EnrollmentToken,
  [string]$TokenFile,
  [string]$Tags,
  [switch]$AllowInsecureHttp,
  [string]$CaFile,
  [string]$Version,
  [string]$UpgradeUrl,
  [switch]$SkipSignature,
  [switch]$Force,
  [switch]$DryRun,
  [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# BEGIN RELEASE DATA
# Filled in by deploy/install/fill-release-data.sh at site deploy. Empty in
# the repository: then only -Version with -SkipSignature works.
$ReleaseVersion = ''
$ReleaseKeys = ''
$ReleaseSha256 = @{
  'amd64' = ''
  'arm64' = ''
}
# END RELEASE DATA

$DownloadsUrl = 'https://downloads.uptight.io/uptight-agent'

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

function Get-UptightArch {
  # The OS architecture, not this process's: an x64 PowerShell on an ARM64
  # machine reports AMD64 in PROCESSOR_ARCHITECTURE.
  try {
    $os = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
  } catch {
    $os = $null
  }
  if (-not $os) {
    $os = $env:PROCESSOR_ARCHITEW6432
    if (-not $os) { $os = $env:PROCESSOR_ARCHITECTURE }
  }
  switch -Regex ($os) {
    '^(X64|AMD64)$' { return 'amd64' }
    '^ARM64$' { return 'arm64' }
    default { throw "no Uptight agent build for the $os architecture" }
  }
}

function Test-UptightAdmin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Windows PowerShell 5.1 may default to TLS 1.0.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$arch = Get-UptightArch
if (-not $Version) { $Version = $ReleaseVersion }
if (-not $Version) { throw 'this copy of the installer embeds no release; pass -Version x.y.z' }
if ($Version -notmatch '^\d{1,6}\.\d{1,6}\.\d{1,6}$') { throw '-Version must be x.y.z' }
if ($DryRun) { Write-Host 'Dry run: nothing is changed.' }
Write-Host "Platform: windows/$arch, version: $Version"
if (-not (Test-UptightAdmin)) {
  if (-not $DryRun) { throw 'run this from an elevated (Administrator) PowerShell' }
  Write-Warning 'not elevated: a real run needs an elevated PowerShell'
}

if ($Uninstall) {
  $exe = 'C:\Program Files\Uptight\uptight-agent.exe'
  if ($DryRun) {
    Write-Host "+ $exe service stop; $exe service uninstall; delete $exe"
  } else {
    if (Get-Service -Name 'uptight-agent' -ErrorAction SilentlyContinue) {
      Stop-Service -Name 'uptight-agent' -Force -ErrorAction SilentlyContinue
      & $exe service uninstall
    }
    Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $exe
  }
  Write-Host 'Uninstalled. Kept C:\ProgramData\Uptight (agent.yaml and the agent key); delete it to remove the host for good.'
  return
}

if ($TokenFile) { $EnrollmentToken = (Get-Content -Raw -LiteralPath $TokenFile).Trim() }
elseif (-not $EnrollmentToken -and $env:UPTIGHT_ENROLLMENT_TOKEN) { $EnrollmentToken = $env:UPTIGHT_ENROLLMENT_TOKEN }

$base = $DownloadsUrl
if ($UpgradeUrl) {
  if ($UpgradeUrl -match '^http://.') {
    if (-not $AllowInsecureHttp) { throw '-UpgradeUrl http:// needs -AllowInsecureHttp' }
  } elseif ($UpgradeUrl -notmatch '^https://.') { throw '-UpgradeUrl must be an https:// URL' }
  $base = $UpgradeUrl.TrimEnd('/')
}
$url = "$base/$Version/uptight-agent-$Version-windows-$arch.exe"
$want = $null
if ($Version -eq $ReleaseVersion) { $want = $ReleaseSha256[$arch] }
if (-not $want -and -not $SkipSignature) {
  $how = 'uptight-release verify -pub <release keys>'
  if ($ReleaseKeys) { $how = "uptight-release verify -pub '$ReleaseKeys'" }
  throw "$Version is not the version this installer embeds ('$ReleaseVersion'), and Windows has no built-in Ed25519 check for its signature. Check the .sig elsewhere ($how uptight-agent-$Version-windows-$arch.exe), then pass -SkipSignature; the agent checks every later update itself."
}

if ($DryRun) {
  Write-Host "+ download $url"
  if ($want) { Write-Host "+ check its SHA-256 is $want" } else { Write-Host '+ install it WITHOUT a check (-SkipSignature)' }
  Install-UptightAgent -ExePath 'uptight-agent.exe' -CentralUrl $CentralUrl -EnrollmentToken $EnrollmentToken -Tags $Tags `
    -AllowInsecureHttp:$AllowInsecureHttp -CaFile $CaFile -UpgradeUrl $UpgradeUrl -Force:$Force -DryRun
  Write-Host 'Dry run done.'
  return
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('uptight-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  $file = Join-Path $tmp 'uptight-agent.exe'
  Write-Host "Downloading $url"
  Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $file
  $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant()
  if ($want) {
    if ($got -ne $want) { throw "REFUSING: the download's SHA-256 is $got, not $want (the value this installer embeds for $Version windows/$arch)" }
    Write-Host "SHA-256 matches the release ($want)"
  } else {
    Write-Warning "installing $Version WITHOUT a check (-SkipSignature); its SHA-256 is $got"
  }
  Install-UptightAgent -ExePath $file -CentralUrl $CentralUrl -EnrollmentToken $EnrollmentToken -Tags $Tags `
    -AllowInsecureHttp:$AllowInsecureHttp -CaFile $CaFile -UpgradeUrl $UpgradeUrl -Force:$Force
  Write-Host 'The agent enrolls with central on its first push.'
} finally {
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue -LiteralPath $tmp
}
