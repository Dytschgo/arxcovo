#Requires -Version 7.0
<#
.SYNOPSIS
Exchange one G3 mailbox with the independent observer over outbound SSH.
.COMMANDS
Use -GateShim and -GateRoot only with a throwaway local test run.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Mailbox,
    [string] $Observer,
    [string] $IdentityFile,
    [string] $KnownHosts,
    [string] $LogFile,
    [ValidateRange(1, 3600)] [int] $StartTimeoutSec = 3600,
    [ValidateRange(1, 115)] [int] $ArmTimeoutSec = 115,
    [ValidateRange(1, 895)] [int] $CaptureTimeoutSec = 895,
    [string] $GateShim,
    [string] $GateRoot,
    [string] $Python = 'python'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Write-RelayLog([string] $Text) {
    $line = '{0:o} {1}' -f [DateTime]::UtcNow, $Text
    Write-Host $line
    if ($LogFile) { Add-Content -LiteralPath $LogFile -Value $line }
}

function Get-Sha256Hex([byte[]] $Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Get-Remaining([long] $Deadline) {
    $remaining = $Deadline - [Environment]::TickCount64
    if ($remaining -le 0) { throw 'Relay deadline expired' }
    return [int][Math]::Min($remaining, [int]::MaxValue)
}

function Assert-OrdinaryDirectory([string] $Path) {
    $folder = [IO.DirectoryInfo]::new($Path)
    while ($null -ne $folder) {
        if (-not $folder.Exists -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Mailbox and its parents must be ordinary directories'
        }
        $folder = $folder.Parent
    }
}

function Invoke-Gate([string] $Command, [byte[]] $Stdin, [long] $Deadline, [int] $Max = 0) {
    $Deadline = [Math]::Min($Deadline, [Environment]::TickCount64 + 30000)
    $null = Get-Remaining $Deadline
    $psi = [Diagnostics.ProcessStartInfo]::new()
    if ($GateShim) {
        $psi.FileName = $Python
        foreach ($arg in @('-I', '-B', $GateShim, '--root', $GateRoot)) { $psi.ArgumentList.Add($arg) }
        $psi.Environment['SSH_ORIGINAL_COMMAND'] = $Command
    } else {
        $psi.FileName = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
        foreach ($arg in @('-F', 'none', '-i', $IdentityFile, '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
                           '-o', 'StrictHostKeyChecking=yes', '-o', "UserKnownHostsFile=$knownHostsOption",
                           '-o', 'GlobalKnownHostsFile=none', '-o', 'ConnectTimeout=5',
                           '-o', 'ClearAllForwardings=yes', '-T', $Observer, $Command)) {
            $psi.ArgumentList.Add($arg)
        }
    }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($psi)
    try {
        $output = $process.StandardOutput.BaseStream
        $discardErrors = $process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        if ($Stdin.Length -gt 0) {
            $write = $process.StandardInput.BaseStream.WriteAsync($Stdin, 0, $Stdin.Length)
            if (-not $write.Wait((Get-Remaining $Deadline))) { throw 'Gate input timed out' }
        }
        $process.StandardInput.Close()
        $buffer = [byte[]]::new($Max + 1)
        $length = 0
        while ($length -le $Max) {
            $read = $output.ReadAsync($buffer, $length, $buffer.Length - $length)
            if (-not $read.Wait((Get-Remaining $Deadline))) { throw 'Gate output timed out' }
            if ($read.Result -eq 0) { break }
            $length += $read.Result
        }
        if ($length -gt $Max) { throw 'Gate output exceeds its bound' }
        if (-not $process.WaitForExit((Get-Remaining $Deadline)) -or
            -not $discardErrors.Wait((Get-Remaining $Deadline))) { throw 'Gate timed out' }
        $null = Get-Remaining $Deadline
        $bytes = [byte[]]::new($length)
        [Buffer]::BlockCopy($buffer, 0, $bytes, 0, $length)
        [pscustomobject]@{ Code = $process.ExitCode; Bytes = $bytes }
    } finally {
        try {
            if (-not $process.HasExited) { $process.Kill($true) }
        } finally { $process.Dispose() }
    }
}

function Wait-MailboxFile([string] $Name, [long] $Deadline, [int] $Max) {
    $path = Join-Path $Mailbox $Name
    while ((Get-Remaining $Deadline) -gt 0) {
        $item = [IO.FileInfo]::new($path)
        if ($item.Exists) {
            $now = [Environment]::TickCount64
            $age = [long][Math]::Ceiling(([DateTime]::UtcNow - $item.LastWriteTimeUtc).TotalMilliseconds)
            if ($age -lt 0 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Invalid mailbox file'
            }
            Assert-OrdinaryDirectory $Mailbox
            $file = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            try {
                if ($file.Length -lt 1 -or $file.Length -gt $Max) { throw 'Invalid mailbox file size' }
                $reader = [IO.BinaryReader]::new($file)
                $bytes = $reader.ReadBytes([int]$file.Length)
                if ($bytes.Length -ne $file.Length) { throw 'Incomplete mailbox file read' }
                $null = Get-Remaining $Deadline
                return [pscustomobject]@{ Bytes = $bytes; Published = $now - $age }
            } finally { $file.Dispose() }
        }
        Start-Sleep -Milliseconds ([Math]::Min(100, (Get-Remaining $Deadline)))
    }
}

function Publish-MailboxFile([string] $Name, [byte[]] $Bytes, [long] $Deadline) {
    $null = Get-Remaining $Deadline
    Assert-OrdinaryDirectory $Mailbox
    $final = Join-Path $Mailbox $Name
    $tmp = Join-Path $Mailbox (".$Name.relay-$PID.tmp")
    $file = [IO.FileStream]::new($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        try { $file.Write($Bytes, 0, $Bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
        $null = Get-Remaining $Deadline
        [IO.File]::Move($tmp, $final, $false)
    } finally {
        if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
    }
}

function Get-ClockSample([long] $Deadline) {
    $before = [Environment]::TickCount64
    $reply = Invoke-Gate 'clock' @() $Deadline 22
    $after = [Environment]::TickCount64
    $reading = [Text.Encoding]::ASCII.GetString($reply.Bytes).Trim()
    if ($reply.Code -ne 0 -or $reading -cnotmatch '^[0-9]{1,20}$') { throw 'Invalid gate clock response' }
    [ordered]@{ pc_before_ms = $before; observer_ms = [uint64]$reading; pc_after_ms = $after }
}

function Wait-ObserverFile([string] $Kind, [string] $Run, [long] $Deadline, [int] $Min, [int] $Max) {
    while ((Get-Remaining $Deadline) -gt 0) {
        $reply = Invoke-Gate "get $Kind $Run" @() $Deadline $Max
        if ($reply.Code -eq 0) {
            if ($reply.Bytes.Length -lt $Min) { throw "Invalid $Kind frame size" }
            return ,$reply.Bytes
        }
        if ($reply.Code -ne 3) { throw "Gate refused $Kind" }
        Start-Sleep -Milliseconds ([Math]::Min(250, (Get-Remaining $Deadline)))
    }
}

if ($GateShim) {
    if (-not $GateRoot -or $Observer -or $IdentityFile -or $KnownHosts) { throw 'Use a separate gate test root' }
} else {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ([Security.Principal.WindowsPrincipal]::new($id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run the relay from the non-elevated owner session'
    }
    if ($Observer -cnotmatch '^arxobs@([0-9.]+)$' -or -not $IdentityFile -or -not $KnownHosts) {
        throw 'Supply arxobs at its pinned LAN IPv4 address, a relay key and a pinned host-key file'
    }
    $ip = [Net.IPAddress]::Parse($Matches[1])
    if ($ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -cne $Matches[1]) {
        throw 'Observer address must be canonical IPv4'
    }
    $IdentityFile = [IO.Path]::GetFullPath($IdentityFile)
    $knownHostsPath = [IO.Path]::GetFullPath($KnownHosts)
    if ($knownHostsPath -match '["%\r\n]' -or -not [IO.File]::Exists($knownHostsPath)) {
        throw 'Invalid pinned host-key file'
    }
    $knownHostsOption = '"' + $knownHostsPath.Replace('\', '/') + '"'
}
$Mailbox = [IO.Path]::GetFullPath($Mailbox)
Assert-OrdinaryDirectory $Mailbox
if ($LogFile) {
    $LogFile = [IO.Path]::GetFullPath($LogFile)
    $mailboxPrefix = $Mailbox.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if ($LogFile.StartsWith($mailboxPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Relay log must be outside the mailbox'
    }
    Assert-OrdinaryDirectory ([IO.Path]::GetDirectoryName($LogFile))
    $logItem = [IO.FileInfo]::new($LogFile)
    if ($logItem.Exists -and ($logItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Relay log must be an ordinary file'
    }
}
if (@(Get-ChildItem -LiteralPath $Mailbox -Force).Count -ne 0) { throw 'Mailbox must start empty' }
$probe = Get-ClockSample ([Environment]::TickCount64 + 30000)
Write-RelayLog ("observer reachable; clock rtt_ms={0}" -f ($probe.pc_after_ms - $probe.pc_before_ms))

$request = Wait-MailboxFile 'request.json' ([Environment]::TickCount64 + 1000 * $StartTimeoutSec) (256 * 1024)
$armDeadline = $request.Published + 1000 * $ArmTimeoutSec
Write-RelayLog ("request.json size={0} sha256={1}" -f $request.Bytes.Length, (Get-Sha256Hex $request.Bytes))
$new = Invoke-Gate 'new' @() $armDeadline 34
$run = [Text.Encoding]::ASCII.GetString($new.Bytes).Trim()
if ($new.Code -ne 0 -or $run -cnotmatch '^[0-9a-f]{32}$') { throw 'Gate failed to create a run' }
$put = Invoke-Gate "put request $run" $request.Bytes $armDeadline
if ($put.Code -ne 0) { throw 'Gate refused request' }
$samples = [Collections.Generic.List[object]]::new()
1..3 | ForEach-Object { $samples.Add((Get-ClockSample $armDeadline)) }
$armed = Wait-ObserverFile 'armed' $run $armDeadline 64 64
Publish-MailboxFile 'armed.sig' $armed $armDeadline
Write-RelayLog ("armed.sig published sha256={0}" -f (Get-Sha256Hex $armed))

$started = Wait-MailboxFile 'started.json' ([Environment]::TickCount64 + 1000 * $CaptureTimeoutSec) 4096
$startRecord = [Text.Encoding]::UTF8.GetString($started.Bytes) | ConvertFrom-Json
$cutoff = [long]$startRecord.origin_uptime_ms + [long]$startRecord.cutoff_ms
$captureDeadline = [long][Math]::Min($started.Published + 1000 * $CaptureTimeoutSec, $cutoff)
$put = Invoke-Gate "put started $run" $started.Bytes $captureDeadline
if ($put.Code -ne 0) { throw 'Gate refused started record' }
1..5 | ForEach-Object { $samples.Add((Get-ClockSample $captureDeadline)) }
$clock = [Text.Encoding]::UTF8.GetBytes((@{ samples = $samples } | ConvertTo-Json -Compress -Depth 4))
$put = Invoke-Gate "put clock $run" $clock $captureDeadline
if ($put.Code -ne 0) { throw 'Gate refused clock samples' }
Write-RelayLog ("started.json relayed sha256={0}; clock samples={1}" -f (Get-Sha256Hex $started.Bytes), $samples.Count)
$challenged = [Text.Encoding]::UTF8.GetString($request.Bytes) | ConvertFrom-Json -AsHashtable
if ($challenged.Contains('profile') -and $challenged.profile -ceq 'open-minimal') {
    $regular = [Collections.Generic.List[int]]::new()
    $drift = [Collections.Generic.List[int]]::new()
    if ($challenged.targets.Count -lt 1 -or $challenged.targets.Count -gt 128) { throw 'Invalid fixture row count' }
    for ($i = 0; $i -lt $challenged.targets.Count; $i++) {
        if ($challenged.targets[$i].case -ceq 'RouteDrift') { $drift.Add($i) }
        else { $regular.Add($i) }
    }
    if ($drift.Count -eq 0) { throw 'Missing fixture drift rows' }
    $step = 0
    foreach ($row in ($regular.ToArray() + $drift.ToArray())) {
        $name = 'step-{0:D3}' -f $step++
        $ready = Wait-ObserverFile $name $run $captureDeadline 65 4096
        Publish-MailboxFile "$name.bin" $ready $captureDeadline
        if ($challenged.targets[$row].case -cne 'LanInbound') {
            $name = 'attempt-{0:D3}' -f $row
            $attempt = Wait-MailboxFile "$name.json" $captureDeadline 4096
            $put = Invoke-Gate "put $name $run" $attempt.Bytes $captureDeadline
            if ($put.Code -ne 0) { throw 'Gate refused fixture attempt' }
        }
        $name = 'step-{0:D3}' -f $step++
        $complete = Wait-ObserverFile $name $run $captureDeadline 65 4096
        Publish-MailboxFile "$name.bin" $complete $captureDeadline
    }
    foreach ($entry in @(@('lease', 'lease-ready.json', 4096), @('refusals', 'refusals.json', 65536))) {
        $record = Wait-MailboxFile $entry[1] $captureDeadline $entry[2]
        $put = Invoke-Gate "put $($entry[0]) $run" $record.Bytes $captureDeadline
        if ($put.Code -ne 0) { throw 'Gate refused fixture record' }
    }
    for ($row = 0; $row -lt $challenged.targets.Count; $row++) {
        if ($challenged.targets[$row].case -ceq 'LanInbound') { continue }
        $name = 'row-{0:D3}' -f $row
        $entry = Wait-ObserverFile $name $run $captureDeadline 2 4096
        Publish-MailboxFile "$name.json" $entry $captureDeadline
    }
}
$capture = Wait-ObserverFile 'capture' $run $captureDeadline 65 (64 + 65536)
Publish-MailboxFile 'capture.bin' $capture $captureDeadline
Write-RelayLog ("capture.bin published size={0} sha256={1}" -f $capture.Length, (Get-Sha256Hex $capture))
