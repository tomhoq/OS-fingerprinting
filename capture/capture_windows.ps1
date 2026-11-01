# Labeled traffic capture on a Windows machine or VM (see capture/README.md).
#
#   powershell -ExecutionPolicy Bypass -File capture_windows.ps1 win11-a windows11 3     (as Administrator)
#
# Captures inside the guest with Windows' built-in pktmon: TCP only, NICs only, first
# 128 bytes of each packet. Writes lab_capture\<instance-id>\ capture.pcapng, manifest.json, tool_log.tsv.
param(
    [Parameter(Mandatory = $true)][string]$InstanceId,
    [Parameter(Mandatory = $true)][string]$VersionLabel,
    [int]$Rounds = 3
)
$ErrorActionPreference = 'Continue'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as Administrator.' }
if (-not (Get-Command pktmon -ErrorAction SilentlyContinue)) { throw 'pktmon not found (needs Windows 10 2004 or newer, or Server 2019 with updates).' }

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path (Get-Location) "lab_capture\$InstanceId"
New-Item -ItemType Directory -Force -Path $out | Out-Null
$etl = Join-Path $out 'capture.etl'
$log = Join-Path $out 'tool_log.tsv'
"time`ttool`ttarget" | Set-Content $log
function Mark($tool, $target) { "$((Get-Date).ToUniversalTime().ToString('s'))Z`t$tool`t$target" | Add-Content $log }
$targets = Get-Content (Join-Path $here 'urls.txt') | Where-Object { $_ -and -not $_.StartsWith('#') }

$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
if (-not $route) { throw 'No default route.' }
$adapter = Get-NetAdapter -InterfaceIndex $route.InterfaceIndex

# IPv4 only: IPv6 is off for the capture and restored afterwards (window and MSS differ on IPv6)
$v6Was = (Get-NetAdapterBinding -Name $adapter.Name -ComponentID ms_tcpip6).Enabled
function Restore-IPv6 { if ($v6Was) { Enable-NetAdapterBinding -Name $adapter.Name -ComponentID ms_tcpip6 } }
Disable-NetAdapterBinding -Name $adapter.Name -ComponentID ms_tcpip6
Start-Sleep -Seconds 5
try { Invoke-WebRequest -Uri 'https://www.google.com/' -UseBasicParsing -TimeoutSec 15 | Out-Null }
catch { Restore-IPv6; throw 'No connectivity over IPv4: stopping.' }

pktmon stop 2>$null | Out-Null
pktmon filter remove | Out-Null
pktmon filter add tcp-only -t TCP | Out-Null
pktmon start --capture --comp nics --pkt-size 128 --file-name $etl --file-size 4096 | Out-Null
if ($LASTEXITCODE -ne 0) { Restore-IPv6; throw 'pktmon start failed.' }
$started = (Get-Date).ToUniversalTime().ToString('s') + 'Z'

$browserPath = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
                 "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
                 "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
                 "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
$profileDir = Join-Path $env:TEMP "capture_profile_$InstanceId"

function Browse($h) {
    if (-not $browserPath) { return }
    $p = Start-Process -FilePath $browserPath -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $env:TEMP 'capture_dom.txt') `
        -ArgumentList '--headless=new', '--disable-quic', '--no-first-run', "--user-data-dir=$profileDir", '--virtual-time-budget=8000', '--dump-dom', "https://$h/"
    if (-not $p.WaitForExit(40000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
}

try {
    for ($round = 1; $round -le $Rounds; $round++) {
        Write-Host "== round $round of $Rounds"
        foreach ($h in $targets) {
            Mark 'curl' $h; curl.exe -sS -L -o NUL -m 20 "https://$h/" 2>$null
            Mark 'browser' $h; Browse $h
        }
        foreach ($h in ($targets | Select-Object -First 25)) {
            Mark 'powershell' $h
            try { Invoke-WebRequest -Uri "https://$h/" -UseBasicParsing -TimeoutSec 15 -MaximumRedirection 3 | Out-Null } catch {}
            Mark 'dns-tcp' $h
            try { Resolve-DnsName -Name $h -TcpOnly -DnsOnly -ErrorAction Stop | Out-Null } catch {}
            if (Get-Command python -ErrorAction SilentlyContinue) {
                Mark 'python' $h
                python -c "import urllib.request as u; u.urlopen('https://$h/', timeout=15).read(2048)" 2>$null
            }
        }
        if (Get-Command git -ErrorAction SilentlyContinue) { Mark 'git' 'github.com'; git ls-remote https://github.com/git/git HEAD 2>$null | Out-Null }
        if (Get-Command ssh -ErrorAction SilentlyContinue) { Mark 'ssh' 'github.com'; ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 git@github.com 2>$null | Out-Null }
        if ($round -eq 1) {
            Mark 'packages' 'windows-update'; try { UsoClient.exe StartScan } catch {}
            Start-Sleep -Seconds 60
        }
    }
    Start-Sleep -Seconds 15
}
finally {
    pktmon stop | Out-Null
    pktmon filter remove | Out-Null
    Restore-IPv6
}
pktmon etl2pcap $etl --out (Join-Path $out 'capture.pcapng') | Out-Null
Remove-Item $profileDir -Recurse -Force -ErrorAction SilentlyContinue

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$ttl = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name DefaultTTL -ErrorAction SilentlyContinue).DefaultTTL
$tcp = Get-NetTCPSetting -SettingName Internet -ErrorAction SilentlyContinue
@{
    instance_id = $InstanceId; family = 'windows'; version = $VersionLabel
    os_pretty = "$($os.Caption) build $($os.BuildNumber)"; kernel = $os.Version; machine = $cs.Model
    virtualization = $(if ($cs.HypervisorPresent -and $cs.Model -match 'Virtual|VMware|KVM|HVM|OpenStack') { $cs.Model } else { 'none or unknown' })
    interface = $adapter.Name; mtu = (Get-NetIPInterface -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4).NlMtu
    addresses = @((Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex).IPAddress | ForEach-Object { ($_ -split '%')[0] })
    browser = $browserPath; ip_version = 'ipv4 only'; rounds = $Rounds; started = $started; finished = (Get-Date).ToUniversalTime().ToString('s') + 'Z'
    settings = @{ DefaultTTL = $ttl; AutoTuningLevel = "$($tcp.AutoTuningLevelLocal)"; Timestamps = "$($tcp.Timestamps)"
                  EcnCapability = "$($tcp.EcnCapability)"; ScalingHeuristics = "$($tcp.ScalingHeuristics)" }
} | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $out 'manifest.json') -Encoding ascii
Remove-Item $etl -ErrorAction SilentlyContinue
Write-Host "done: $out   (check the SYN count with scripts/ingest_lab.py; aim for at least 2000)"
