<#
.SYNOPSIS
    Rotate logs, capture packets and collect logs/pcaps from Ribbon SBC 1000/2000 (SBC Edge) via REST.

.DESCRIPTION
    For each SBC: login -> rotate log -> start packet capture -> (engineer makes test calls, presses Enter)
    -> stop capture -> rotate log again -> download pcaps and logs covering the capture window -> logout.

    Files are saved to -OutputFolder as "dd-mm HH-mm - <SBCName>.log|.pcap" (suffix _2, _3 for extras).

    Every setting is resolved in this order:
      1. Command line parameter
      2. Value set in the USER CONFIG block below (e.g. store the REST password there)
      3. Interactive prompt (interface is chosen from the SBC's logical interface list)

    Requires Windows PowerShell 5.1. TLS/certificate errors are ignored (SBCs use self-signed certs).

.PARAMETER SbcAddress     One or more SBC hostnames/IPs.
.PARAMETER Username       REST-level user created in the SBC WebUI.
.PARAMETER Password       String or SecureString.
.PARAMETER CaptureInterface   Logical IP interface name to capture on (prompted from SBC list if omitted).
.PARAMETER CaptureInterface2  Secondary interface for media captures (defaults to the primary).
.PARAMETER MaxCaptureMinutes  Safety limit; the SBC stops the capture automatically after this (default 10).
.PARAMETER SignallingOnly Do not capture media (RTP/RTCP).
.PARAMETER CapturePorts   Up to 4 comma separated ports.
.PARAMETER CaptureHost1   Optional host filter. Also CaptureHost2.
.PARAMETER OutputFolder   Where files are saved (default: current folder).
.PARAMETER AllLogs        Download every local log file, not just those overlapping the capture.
.PARAMETER SkipLogs       Do not rotate/download logs.
.PARAMETER RemovePcapsAfterDownload  Delete downloaded pcaps from the SBC.

.EXAMPLE
    .\Invoke-SbcCapture.ps1
    Prompts for anything not set in the script.
.EXAMPLE
    .\Invoke-SbcCapture.ps1 -SbcAddress 10.1.1.5,10.1.1.6 -Username rest -CaptureInterface 'Ethernet 1 IP'
#>
[CmdletBinding()]
param(
    [string[]]$SbcAddress,
    [string]$Username,
    [object]$Password,
    [string]$CaptureInterface,
    [string]$CaptureInterface2,
    [int]$MaxCaptureMinutes,
    [switch]$SignallingOnly,
    [string]$CapturePorts,
    [string]$CaptureHost1,
    [string]$CaptureHost2,
    [string]$OutputFolder = (Get-Location).Path,
    [switch]$AllLogs,
    [switch]$SkipLogs,
    [switch]$RemovePcapsAfterDownload
)

#region USER CONFIG - leave '' / 0 to be prompted (or defaulted)
$Config = @{
    SbcAddress         = @()          # e.g. @('10.1.1.5','10.1.1.6')
    Username           = ''
    Password           = ''           # stored in plain text - protect this file
    CaptureInterface   = ''           # ifName e.g. 'eth0' or 'vlan1.4031' (WebUI label also accepted)
    MaxCaptureMinutes  = 10
}
$FileNameFormat = 'dd-MM HH-mm'       # -> "01-12 14-30 - SBCNAME.pcap"
#endregion

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

function Initialize-Tls {
    $p = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls
    try { $p = $p -bor [Net.SecurityProtocolType]::Ssl3 } catch {}
    [Net.ServicePointManager]::SecurityProtocol = $p
    if (-not ('TrustAllCertsPolicy' -as [type])) {
        Add-Type @'
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAllCertsPolicy : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint sp, X509Certificate cert, WebRequest req, int problem) { return true; }
}
'@
    }
    [Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
    [Net.ServicePointManager]::Expect100Continue = $false
}

function Resolve-Setting {
    param([string]$Name, $CmdLine, $ConfigValue, [string]$Prompt, [switch]$Secret)
    if ($null -ne $CmdLine -and @($CmdLine).Count -gt 0 -and "$CmdLine" -ne '' -and "$CmdLine" -ne '0') { return $CmdLine }
    if ($null -ne $ConfigValue -and @($ConfigValue).Count -gt 0 -and "$ConfigValue" -ne '' -and "$ConfigValue" -ne '0') { return $ConfigValue }
    if ($Secret) { return (Read-Host $Prompt -AsSecureString) }
    return (Read-Host $Prompt)
}

function ConvertTo-PlainText($Value) {
    if ($Value -is [securestring]) {
        $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
        try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
    }
    return [string]$Value
}

function Invoke-SbcRest {
    # Returns the HTTP response. Throws if HTTP fails or the XML body reports a non-2xx http_code.
    param($Sbc, [string]$Path, [string]$Method = 'GET', $Body, [string]$OutFile)
    $uri = "https://$($Sbc.Address)/rest/$Path"
    $iwr = @{ Uri = $uri; Method = $Method; WebSession = $Sbc.Session; UseBasicParsing = $true; TimeoutSec = 120 }
    if ($null -ne $Body) { $iwr.Body = $Body; $iwr.ContentType = 'application/x-www-form-urlencoded' }
    elseif ($Method -eq 'POST') { $iwr.Body = ''; $iwr.ContentType = 'application/x-www-form-urlencoded' }
    if ($OutFile) { $iwr.OutFile = $OutFile }
    $r = Invoke-WebRequest @iwr
    if (-not $OutFile) { Assert-SbcXml $r.Content $uri }
    return $r
}

function Assert-SbcXml([string]$Text, [string]$What) {
    if ($Text -notmatch '^\s*<\?xml|^\s*<root') { return }
    try { $x = [xml]$Text } catch { return }
    $code = $x.SelectSingleNode('//status/http_code')
    if ($code -and $code.InnerText -notmatch '^2') {
        $detail = ($x.SelectSingleNode('//status').InnerXml -replace '\s+', ' ').Trim()
        throw "SBC returned http_code $($code.InnerText) for $What - status: $detail"
    }
}

function Get-SbcItems {
    # Generic parse of a list response: every element under <data> whose children are all plain values is one record.
    param([string]$Text)
    Write-Verbose ("List response: " + ($Text.Substring(0, [Math]::Min(1500, $Text.Length)) -replace '\s+', ' '))
    $x = [xml]$Text
    $items = @()
    $data = $x.SelectSingleNode('//data')
    if (-not $data) { return $items }
    foreach ($n in $data.SelectNodes('.//*')) {
        $kids = @($n.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
        if ($kids.Count -eq 0 -or @($kids | Where-Object { @($_.ChildNodes | Where-Object { $_.NodeType -eq 'Element' }).Count -gt 0 }).Count -gt 0) { continue }
        $h = @{}
        foreach ($c in $kids) { $h[$c.Name] = $c.InnerText }
        foreach ($a in $n.Attributes) { $h["@$($a.Name)"] = $a.Value }
        $id = $null
        if ($h.ContainsKey('@href')) { $id = ($h['@href'] -split '/')[-1] }
        elseif ($h.ContainsKey('@id')) { $id = $h['@id'] }
        $h['Id'] = $id
        $items += , $h
    }
    return $items
}

function Get-ItemSignature($Item) { ($Item.Keys | Sort-Object | ForEach-Object { "$_=$($Item[$_])" }) -join '|' }
function Get-ItemName($Item, [string[]]$Preferred) {
    foreach ($k in $Preferred) { $m = $Item.Keys | Where-Object { $_ -like $k } | Select-Object -First 1; if ($m -and $Item[$m]) { return $Item[$m] } }
    return $Item['Id']
}

function Connect-Sbc {
    param([string]$Address, [string]$User, [string]$Pass)
    $sbc = [pscustomobject]@{ Address = $Address; Name = $Address; Session = (New-Object Microsoft.PowerShell.Commands.WebRequestSession) }
    $body = 'Username={0}&Password={1}' -f [uri]::EscapeDataString($User), [uri]::EscapeDataString($Pass)
    $null = Invoke-SbcRest $sbc 'login' 'POST' $body
    try {
        $r = Invoke-SbcRest $sbc 'system'
        $n = ([xml]$r.Content).SelectSingleNode('//*[local-name()="HostName" or local-name()="Hostname"]')
        if ($n -and $n.InnerText) { $sbc.Name = $n.InnerText.Trim() }
    } catch { Write-Warning "[$Address] Could not read hostname, using address. $_" }
    $sbc.Name = ($sbc.Name -replace '[\\/:*?"<>|]', '_')
    return $sbc
}

function Select-CaptureInterface {
    # The API wants the ifName (eth0, eth2, vlan1.4031 ...), not the WebUI label ("Ethernet 1 IP").
    param($Sbc, [string]$Preset)
    $names = @(); $label = @{}
    try {
        $r = Invoke-SbcRest $Sbc 'logicalinterface'
        $items = @(Get-SbcItems $r.Content)
        foreach ($i in $items) {
            $n = Get-ItemName $i @('ifName', 'Name', 'InterfaceName')
            if (-not $n -or $names -contains $n) { continue }
            $names += $n
            $l = if ($i.ContainsKey('ifDescription')) { $i['ifDescription'] } else { '' }
            if (-not $l) { $l = switch -regex ($n) { '^eth0$' { 'Ethernet 1 IP (SBC1000) / Admin IP (SBC2000)' } '^eth2$' { 'Ethernet 2 IP' } '^vlan1\.403([1-4])$' { "Ethernet $($Matches[1]) IP" } '^vlan1\.(\d+)$' { "VLAN $($Matches[1]) IP" } default { '' } } }
            $label[$n] = $l
        }
    } catch { Write-Warning "[$($Sbc.Name)] Could not list interfaces: $_" }

    if ($Preset) {
        if ($names.Count -eq 0 -or $names -contains $Preset) { return $Preset }
        # Accept the WebUI label too, e.g. "Ethernet 1 IP"
        $hit = @($names | Where-Object { $label[$_] -and ($label[$_] -split ' / ' | ForEach-Object { $_ -replace ' \(.*$', '' }) -contains $Preset })
        if ($hit.Count -eq 1) { Write-Host "[$($Sbc.Name)] '$Preset' is interface '$($hit[0])'"; return $hit[0] }
        Write-Warning "[$($Sbc.Name)] '$Preset' is not a valid interface name on this SBC; please choose one."
    }
    if ($names.Count -eq 1) { Write-Host "[$($Sbc.Name)] Using interface '$($names[0])'"; return $names[0] }
    if ($names.Count -eq 0) { return (Read-Host "[$($Sbc.Name)] Capture interface name, e.g. Ethernet 1") }
    Write-Host "`n[$($Sbc.Name)] Logical interfaces:"
    for ($i = 0; $i -lt $names.Count; $i++) { Write-Host ("  {0}) {1}{2}" -f ($i + 1), $names[$i], $(if ($label[$names[$i]]) { "  ($($label[$names[$i]]))" })) }
    do { $c = Read-Host "[$($Sbc.Name)] Select interface number" } until ($c -match '^\d+$' -and [int]$c -ge 1 -and [int]$c -le $names.Count)
    return $names[[int]$c - 1]
}

function Get-FileList($Sbc, [string]$Resource, [string[]]$NamePatterns) {
    $r = Invoke-SbcRest $Sbc $Resource
    foreach ($i in (Get-SbcItems $r.Content)) {
        $i['FileName'] = Get-ItemName $i $NamePatterns
        if (-not $i['Id']) { $i['Id'] = $i['FileName'] }
        $i
    }
}

function Save-SbcFile {
    # POST ...?action=download; saves raw bytes, or decodes base64 if the SBC wrapped it in XML.
    param($Sbc, [string]$Resource, $Item, [string]$Dest)
    $tmp = [IO.Path]::GetTempFileName()
    try {
        $id = [uri]::EscapeDataString($Item['Id'])
        $null = Invoke-SbcRest $Sbc "$Resource/${id}?action=download" 'POST' -OutFile $tmp
        $bytes = [IO.File]::ReadAllBytes($tmp)
        $head = [Text.Encoding]::ASCII.GetString($bytes, 0, [Math]::Min(64, $bytes.Length))
        if ($head -match '^\s*<\?xml|^\s*<root') {
            $text = [Text.Encoding]::UTF8.GetString($bytes)
            Assert-SbcXml $text "$Resource download"
            $b64 = [regex]::Match($text, '>([A-Za-z0-9+/=\r\n]{200,})<')
            if ($b64.Success) { $bytes = [Convert]::FromBase64String(($b64.Groups[1].Value -replace '\s', '')) }
        }
        [IO.File]::WriteAllBytes($Dest, $bytes)
    } finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
}

function New-OutputPath([string]$Folder, [string]$Stamp, [string]$SbcName, [string]$Ext) {
    $base = Join-Path $Folder "$Stamp - $SbcName"
    $p = "$base.$Ext"; $n = 2
    while (Test-Path -LiteralPath $p) { $p = "${base}_$n.$Ext"; $n++ }
    return $p
}

function Get-OverlappingLogs($Logs, [datetime]$Start, [datetime]$End) {
    $tol = New-TimeSpan -Minutes 2
    foreach ($l in $Logs) {
        $times = @($l.Values | ForEach-Object {
            $d = [datetime]::MinValue
            if ("$_" -match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$' -and [datetime]::TryParse($_, [ref]$d)) { $d }
        } | Sort-Object)
        if ($times.Count -lt 2) { $l; continue }   # unparseable range: include rather than miss data
        if ($times[0] -le $End.Add($tol) -and $times[-1] -ge $Start.Add(-$tol)) { $l }
    }
}

function Get-CaptureState($Sbc) {
    $r = Invoke-SbcRest $Sbc 'packetcapture'
    $n = ([xml]$r.Content).SelectSingleNode('//CaptureStatus')
    if ($n) { return $n.InnerText } else { return $null }
}

#region Main
Initialize-Tls

$addresses = @(Resolve-Setting 'SbcAddress' $SbcAddress $Config.SbcAddress 'SBC address(es), comma separated')
$addresses = @($addresses | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ })
$user = Resolve-Setting 'Username' $Username $Config.Username 'REST username'
$passRaw = Resolve-Setting 'Password' $Password $Config.Password 'REST password' -Secret
$pass = ConvertTo-PlainText $passRaw
$ifacePreset = if ($CaptureInterface) { $CaptureInterface } else { $Config.CaptureInterface }
$minutes = if ($MaxCaptureMinutes -gt 0) { $MaxCaptureMinutes } elseif ($Config.MaxCaptureMinutes -gt 0) { [int]$Config.MaxCaptureMinutes } else { 10 }
if (-not (Test-Path -LiteralPath $OutputFolder)) { New-Item -ItemType Directory -Path $OutputFolder | Out-Null }

$sbcs = @(); $results = @(); $failed = @(); $sbc = $null
try {
    # Phase 1: connect, rotate, start capture
    foreach ($addr in $addresses) {
        try {
            Write-Host "`n=== $addr ==="
            $sbc = Connect-Sbc $addr $user $pass
            $sbc | Add-Member Interface $null; $sbc | Add-Member PcapsBefore @(); $sbc | Add-Member Started $false
            Write-Host "Logged in to $($sbc.Name)"
            $sbc.Interface = Select-CaptureInterface $sbc $ifacePreset
            if (-not $SkipLogs) {
                try { $null = Invoke-SbcRest $sbc 'systemlog?action=rotate' 'POST'; Write-Host "Log rotated" }
                catch { Write-Warning "[$($sbc.Name)] Log rotate failed (SBC 1000 without eUSB has no local logs?): $_" }
            }
            $sbc.PcapsBefore = @(Get-FileList $sbc 'pcapfiles' @('*Name*', '*File*') | ForEach-Object { Get-ItemSignature $_ })
            $iface2 = if ($CaptureInterface2) { $CaptureInterface2 } else { $sbc.Interface }
            try { $null = Invoke-SbcRest $sbc 'packetcapture?action=enablecapture' 'POST' } catch { Write-Verbose "enablecapture: $_" }
            $cap = [ordered]@{
                CaptureInterface = $sbc.Interface; CaptureInterface2 = $iface2; CaptureIPVersion = 2
                CaptureMedia = [int](-not $SignallingOnly); CaptureCSME = 0; CaptureHttpHttps = 0
                CaptureActiveDirectory = 0; CaptureOther = 0; CaptureOverwrite = 0; CaptureDuration = $minutes; CaptureMaxPacketSize = 1600
            }
            if ($CapturePorts) { $cap.CapturePorts = $CapturePorts }
            if ($CaptureHost1) { $cap.CaptureHost1 = $CaptureHost1 }
            if ($CaptureHost2) { $cap.CaptureHost2 = $CaptureHost2 }
            $body = ($cap.GetEnumerator() | ForEach-Object { '{0}={1}' -f $_.Key, [uri]::EscapeDataString("$($_.Value)") }) -join '&'
            Write-Verbose "startcapture body: $body"
            $null = Invoke-SbcRest $sbc 'packetcapture?action=startcapture' 'POST' $body
            $state = Get-CaptureState $sbc
            if ($state -and $state -ne '2' -and $state -notmatch 'InProgress') { Write-Warning "[$($sbc.Name)] Capture status is '$state', expected in progress" }
            $sbc.Started = $true
            Write-Host "Capture started on '$($sbc.Interface)'"
            $sbcs += $sbc
        } catch {
            Write-Warning "[$addr] FAILED: $_"
            $failed += $addr
            if ($sbc -and $sbc.Started) { $sbcs += $sbc } elseif ($sbc) { try { $null = Invoke-SbcRest $sbc 'logout' 'POST' } catch {} }
            $sbc = $null
        }
    }
    if ($sbcs.Count -eq 0) { throw 'No SBC could be prepared for capture.' }

    # Phase 2: test calls
    $capStart = Get-Date
    Write-Host "`nCapture running on $(($sbcs | ForEach-Object Name) -join ', '). Make your test calls now."
    Write-Host "Press ENTER to stop (SBC auto-stops after $minutes min)."
    while ($true) {
        try {
            if ([Console]::KeyAvailable) { $k = [Console]::ReadKey($true); if ($k.Key -eq 'Enter') { break } }
        } catch { $null = Read-Host 'Press ENTER to stop'; break }   # no real console (redirected/ISE)
        if (((Get-Date) - $capStart).TotalMinutes -ge $minutes) { Write-Host 'Time limit reached.'; break }
        Write-Host -NoNewline ("`r  elapsed {0:mm\:ss}   " -f ((Get-Date) - $capStart))
        Start-Sleep -Milliseconds 500
    }
    Write-Host ''
    $capEnd = Get-Date
    $stamp = $capEnd.ToString($FileNameFormat)

    # Phase 3: stop, collect
    foreach ($sbc in $sbcs) {
        try {
            Write-Host "`n=== $($sbc.Name) ==="
            try { $null = Invoke-SbcRest $sbc 'packetcapture?action=stopcapture' 'POST'; Write-Host 'Capture stopped' } catch { Write-Warning "stopcapture: $_" }
            for ($w = 0; $w -lt 15; $w++) { if ((Get-CaptureState $sbc) -notmatch '^2$|InProgress') { break }; Start-Sleep -Seconds 2 }
            Start-Sleep -Seconds 3
            $allPcaps = @(Get-FileList $sbc 'pcapfiles' @('*Name*', '*File*'))
            $pcaps = @($allPcaps | Where-Object { $sbc.PcapsBefore -notcontains (Get-ItemSignature $_) })
            if ($pcaps.Count -eq 0 -and $allPcaps.Count -gt 0) {
                # Fall back to the most recently written file (timestamp format: Dec-01-2026_14.30.05)
                $dt = [datetime]::MinValue; $newest = $null; $best = [datetime]::MinValue
                foreach ($c in $allPcaps) { foreach ($v in $c.Values) { if ("$v" -match '^[A-Za-z]{3}-\d{2}-\d{4}_\d{2}\.\d{2}\.\d{2}$' -and [datetime]::TryParseExact($v, 'MMM-dd-yyyy_HH.mm.ss', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$dt) -and $dt -gt $best) { $best = $dt; $newest = $c } } }
                if ($newest) { $pcaps = @($newest); Write-Warning "[$($sbc.Name)] No changed pcap list; using newest file ($($newest['FileName']))" }
            }
            if ($pcaps.Count -eq 0) { Write-Warning "[$($sbc.Name)] No new pcap files found (re-run with -Verbose to see the raw list)" }
            foreach ($p in $pcaps) {
                $dest = New-OutputPath $OutputFolder $stamp $sbc.Name 'pcap'
                Save-SbcFile $sbc 'pcapfiles' $p $dest
                $results += [pscustomobject]@{ SBC = $sbc.Name; Type = 'pcap'; Source = $p['FileName']; File = $dest; Bytes = (Get-Item $dest).Length }
                if ($RemovePcapsAfterDownload) { try { $null = Invoke-SbcRest $sbc "pcapfiles/$([uri]::EscapeDataString($p['Id']))" 'DELETE' } catch { Write-Warning "delete pcap: $_" } }
            }
            if (-not $SkipLogs) {
                try {
                    $null = Invoke-SbcRest $sbc 'systemlog?action=rotate' 'POST'   # flush in-memory log to a file
                    Start-Sleep -Seconds 2
                    $logs = @(Get-FileList $sbc 'locallogfile' @('*Name*', '*File*'))
                    if (-not $AllLogs) { $logs = @(Get-OverlappingLogs $logs $capStart $capEnd) }
                    foreach ($l in $logs) {
                        $dest = New-OutputPath $OutputFolder $stamp $sbc.Name 'log'
                        Save-SbcFile $sbc 'locallogfile' $l $dest
                        $results += [pscustomobject]@{ SBC = $sbc.Name; Type = 'log'; Source = $l['FileName']; File = $dest; Bytes = (Get-Item $dest).Length }
                    }
                } catch { Write-Warning "[$($sbc.Name)] Log download failed: $_" }
            }
        } catch {
            Write-Warning "[$($sbc.Name)] FAILED: $_"
            $failed += $sbc.Name
        }
    }
}
finally {
    foreach ($sbc in $sbcs) {
        try { $null = Invoke-SbcRest $sbc 'packetcapture?action=stopcapture' 'POST' } catch {}
        try { $null = Invoke-SbcRest $sbc 'logout' 'POST' } catch {}
    }
}

Write-Host "`nSaved files:"
if ($results) { $results | Format-Table SBC, Type, Source, File, Bytes -AutoSize | Out-String -Width 250 | Write-Host } else { Write-Host '  (none)' }
if ($failed) { Write-Warning "Failures: $($failed -join ', ')" }
#endregion



