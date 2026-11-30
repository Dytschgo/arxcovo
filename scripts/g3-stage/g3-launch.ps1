#Requires -Version 7.4
# Medium-integrity launcher for the G3 owner elevation steps. Each launch is one click-only
# `Start-Process -Verb RunAs` of the exact absolute pwsh with -NoProfile -NonInteractive and
# a fixed -EncodedCommand. The encoded wrapper runs either the exact generated Owner/Restore
# command (regenerated here from the hash-pinned g3-stage.ps1 and compared byte for byte) or
# the hash-pinned g3-route-drift.ps1. It records only G3_* progress markers and its own exit
# in D:\ArxcovoData\g3\<attempt>\scratch\launch\<nonce>.markers, which the agent watches at
# Medium. No elevated window reads input. Live use is unverified on real hardware.
[CmdletBinding()]
param(
    [ValidateSet('Owner','Restore','RouteApply','RouteRecover','Watch','Signal')][string]$Action,
    [ValidatePattern('^[0-9a-f]{16}$')][string]$Attempt,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$LayoutSha256,
    [string]$ExpectedCommand,
    [string]$RoutePlan,
    [string]$RoutePlanSha256,
    [string]$RouteScriptSha256,
    [string]$StartedJson,
    [string]$Launch,
    [string]$Marker,
    [ValidateRange(1,14400)][int]$TimeoutSeconds = 600,
    [ValidateSet('observed','abort')][string]$Signal
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$G3LaunchStartSeconds = 60
$G3OwnerUacSeconds = 600
$G3RouteUacSeconds = 120
$G3RouteRestoreSeconds = 60
$G3RoutePublishSeconds = 120
$G3CaptureWaitSeconds = 900
$G3MarkerLine = '\A(?<utc>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z) (?<token>G3_[A-Za-z0-9_]+)(?: (?<detail>pid=[0-9]{1,10} start=[0-9]{1,19}|expiry=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z|OK|ERR_[A-Z0-9_]+))?\z'

function Get-G3LaunchSha256([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Assert-G3NoReparseChain([string]$Path) {
    if (-not [IO.Path]::IsPathFullyQualified($Path) -or $Path.StartsWith('\\') -or $Path -match '\\\.\.?(\\|$)') {
        throw 'ERR_G3_LAUNCH_PATH'
    }
    $p = [IO.Path]::GetFullPath($Path)
    while ($p) {
        if (([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'ERR_G3_LAUNCH_PATH' }
        $p = [IO.Path]::GetDirectoryName($p)
    }
}

function Read-G3LaunchBytes([string]$Path,[int]$Max) {
    try { Assert-G3NoReparseChain $Path } catch { throw 'ERR_G3_LAUNCH_PATH' }
    $f = [IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($f.Length -lt 2 -or $f.Length -gt $Max) { throw 'ERR_G3_FILE_BOUND' }
        $b = [byte[]]::new($f.Length)
        $f.ReadExactly($b)
        ,$b
    } finally { $f.Dispose() }
}

function Get-G3LaunchFunctions([byte[]]$Bytes,[string[]]$Names) {
    # Parses verified bytes and returns only the named function definitions.
    $tokens = $null
    $errors = $null
    $text = [Text.UTF8Encoding]::new($false,$true).GetString($Bytes)
    $ast = [Management.Automation.Language.Parser]::ParseInput($text,[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw 'ERR_G3_LAUNCH_SCRIPT_PARSE' }
    $out = foreach ($name in $Names) {
        $node = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name },$true)
        if ($null -eq $node) { throw 'ERR_G3_LAUNCH_SCRIPT_PARSE' }
        $node.Extent.Text
    }
    $out -join "`n"
}

function Get-G3LaunchContext([string]$Root,[string]$Attempt,[string]$LayoutSha256) {
    $layoutBytes = Read-G3LaunchBytes "$Root\private\layout.json" 16384
    if ((Get-G3LaunchSha256 $layoutBytes) -cne $LayoutSha256) { throw 'ERR_G3_LAYOUT_HASH' }
    try {
        $layout = [Text.UTF8Encoding]::new($false,$true).GetString($layoutBytes) | ConvertFrom-Json -AsHashtable -Depth 8
        $pin = $layout.scripts['g3-stage.ps1']
    } catch { throw 'ERR_G3_SCHEMA' }
    if ($layout.attempt -cne $Attempt -or $pin -isnot [string] -or $pin -cnotmatch '^[0-9a-f]{64}$') { throw 'ERR_G3_SCHEMA' }
    $entry = "$Root\g3-stage.ps1"
    $stageBytes = Read-G3LaunchBytes $entry 262144
    if ((Get-G3LaunchSha256 $stageBytes) -cne $pin) { throw 'ERR_G3_SCRIPT_HASH' }
    $factory = [scriptblock]::Create("param(`$Attempt,`$LayoutSha256,`$Entry,`$EntryHash,`$Mode)`n" +
        (Get-G3LaunchFunctions $stageBytes @('Get-G3BootstrapCommand')) + "`nGet-G3BootstrapCommand `$Entry `$EntryHash `$Mode")
    @{ Root = $Root; Attempt = $Attempt; LayoutSha256 = $LayoutSha256; Entry = $entry; EntryHash = $pin; Factory = $factory }
}

function Get-G3GeneratedCommand($Context,[string]$Mode) {
    [string](& $Context.Factory $Context.Attempt $Context.LayoutSha256 $Context.Entry $Context.EntryHash $Mode)
}

function Assert-G3LaunchCommandText([string]$Command) {
    if ([string]::IsNullOrEmpty($Command) -or $Command.Length -gt 8192 -or $Command -cmatch '[^\x20-\x7e]') {
        throw 'ERR_G3_LAUNCH_COMMAND'
    }
}

function Resolve-G3OwnerCommand($Context,[string]$ExpectedCommand) {
    # The printed Prepare line must match the reviewed generator for this exact attempt.
    $generated = Get-G3GeneratedCommand $Context 'Owner'
    Assert-G3LaunchCommandText $generated
    if ($ExpectedCommand -cne $generated) { throw 'ERR_G3_LAUNCH_COMMAND' }
    $generated
}

function Resolve-G3RestoreCommand($Context) {
    $generated = Get-G3GeneratedCommand $Context 'Restore'
    Assert-G3LaunchCommandText $generated
    $bytes = Read-G3LaunchBytes "$($Context.Root)\private\commands.json" 65536
    try { $commands = [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json -AsHashtable -Depth 2 }
    catch { throw 'ERR_G3_SCHEMA' }
    $keys = @('Stage','Test','Status','Recover','Restore')
    if ($commands -isnot [Collections.IDictionary] -or $commands.Count -ne $keys.Count) { throw 'ERR_G3_SCHEMA' }
    foreach ($k in $keys) { if ($k -cnotin $commands.Keys -or $commands[$k] -isnot [string]) { throw 'ERR_G3_SCHEMA' } }
    if ($commands.Restore -cne $generated) { throw 'ERR_G3_LAUNCH_COMMAND' }
    @{ Restore = $generated; Status = $commands.Status }
}

function ConvertTo-G3SingleQuoted([string]$Value) {
    if ($Value -cmatch "[^\x20-\x7e]") { throw 'ERR_G3_LAUNCH_COMMAND' }
    "'" + $Value.Replace("'","''") + "'"
}

function New-G3ElevatedWrapper([string]$LaunchDir,[string]$Nonce,[string]$Command,[long]$NotAfterTicks) {
    Assert-G3LaunchCommandText $Command
    if ($Nonce -cnotmatch '^[0-9a-f]{32}$') { throw 'ERR_G3_LAUNCH_NONCE' }
    $template = @'
$ErrorActionPreference = 'Stop'
$g3LaunchDir = @DIR@
$g3LaunchMarkers = $g3LaunchDir + '\@NONCE@.markers'
$g3LaunchWalk = $g3LaunchDir
while ($g3LaunchWalk) {
    if (([IO.File]::GetAttributes($g3LaunchWalk) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { exit 3 }
    $g3LaunchWalk = [IO.Path]::GetDirectoryName($g3LaunchWalk)
}
$g3LaunchStream = [IO.FileStream]::new($g3LaunchMarkers,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
$g3LaunchWriter = [IO.StreamWriter]::new($g3LaunchStream,[Text.UTF8Encoding]::new($false))
$g3LaunchMark = {
    param([string]$Token)
    $g3LaunchWriter.Write([DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'",[Globalization.CultureInfo]::InvariantCulture) + ' ' + $Token + "`n")
    $g3LaunchWriter.Flush()
    $g3LaunchStream.Flush($true)
}
$g3LaunchExit = 'ERR_G3_LAUNCH_PAYLOAD'
try {
    & $g3LaunchMark ('G3_LAUNCH_STARTED pid=' + $PID + ' start=' + [Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().Ticks)
    if ([DateTime]::UtcNow.Ticks -gt @NOTAFTER@) { throw 'ERR_G3_LAUNCH_STALE' }
    $g3LaunchCommand = @COMMAND@
    & ([scriptblock]::Create($g3LaunchCommand)) *>&1 | ForEach-Object {
        $g3LaunchLine = [string]$_
        [Console]::Out.WriteLine($g3LaunchLine)
        if ($g3LaunchLine -cmatch '\AG3_[A-Za-z0-9_]+(?: expiry=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?\z' -and
            $g3LaunchLine -cnotmatch '\AG3_LAUNCH_') { & $g3LaunchMark $g3LaunchLine }
    }
    $g3LaunchExit = 'OK'
} catch {
    $g3LaunchCode = [regex]::Match([string]$_.Exception.Message,'\bERR_[A-Z0-9_]+\b')
    if ($g3LaunchCode.Success) { $g3LaunchExit = $g3LaunchCode.Value }
    [Console]::Out.WriteLine($g3LaunchExit)
} finally {
    & $g3LaunchMark ('G3_LAUNCH_EXIT ' + $g3LaunchExit)
    $g3LaunchWriter.Dispose()
}
if ($g3LaunchExit -cne 'OK') { exit 1 }
'@
    $template.Replace('@DIR@',(ConvertTo-G3SingleQuoted $LaunchDir)).Replace('@NONCE@',$Nonce).
        Replace('@NOTAFTER@',[string]$NotAfterTicks).Replace('@COMMAND@',(ConvertTo-G3SingleQuoted $Command))
}

function Get-G3ElevatedArguments([string]$Wrapper) {
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Wrapper))
    $arguments = @('-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$encoded)
    if (($arguments -join ' ').Length -gt 30000) { throw 'ERR_G3_LAUNCH_TOO_LONG' }
    ,$arguments
}

function Assert-G3TrustedPwsh([string]$Path,[string]$ProgramFiles) {
    if ([string]::IsNullOrEmpty($Path) -or -not [IO.Path]::IsPathFullyQualified($Path) -or
        [IO.Path]::GetFileName($Path) -cne 'pwsh.exe' -or
        -not $Path.StartsWith("$ProgramFiles\PowerShell\",[StringComparison]::OrdinalIgnoreCase)) { throw 'ERR_G3_LAUNCH_PWSH' }
    try { Assert-G3NoReparseChain $Path } catch { throw 'ERR_G3_LAUNCH_PWSH' }
    $Path
}

function Start-G3Elevated($Ops,[string]$Exe,[string[]]$Arguments) {
    try { [int](& $Ops.StartElevated $Exe $Arguments) }
    catch {
        $e = $_.Exception
        while ($null -ne $e) {
            if ($e -is [ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 1223) { throw 'ERR_G3_UAC_DENIED' }
            $e = $e.InnerException
        }
        throw 'ERR_G3_LAUNCH_FAILED'
    }
}

function ConvertFrom-G3MarkerText([string]$Text) {
    # Only newline-terminated lines count. A partially written tail is ignored until complete.
    $rows = [Collections.Generic.List[hashtable]]::new()
    if ([string]::IsNullOrEmpty($Text)) { return ,$rows }
    if ($Text.Length -gt 65536) { throw 'ERR_G3_MARKER_SCHEMA' }
    $lines = $Text.Split("`n")
    for ($i = 0; $i -lt $lines.Count - 1; $i++) {
        $m = [regex]::Match($lines[$i],$G3MarkerLine)
        if (-not $m.Success) { throw 'ERR_G3_MARKER_SCHEMA' }
        $rows.Add(@{ Utc = $m.Groups['utc'].Value; Token = $m.Groups['token'].Value
            Detail = if ($m.Groups['detail'].Success) { $m.Groups['detail'].Value } else { '' } })
    }
    if ($rows.Count -gt 0 -and ($rows[0].Token -cne 'G3_LAUNCH_STARTED' -or $rows[0].Detail -cnotmatch '^pid=')) {
        throw 'ERR_G3_MARKER_SCHEMA'
    }
    for ($i = 1; $i -lt $rows.Count; $i++) {
        if ($rows[$i].Token -ceq 'G3_LAUNCH_STARTED' -or $rows[$i - 1].Token -ceq 'G3_LAUNCH_EXIT') { throw 'ERR_G3_MARKER_SCHEMA' }
    }
    ,$rows
}

function Get-G3LaunchIdentity($Rows) {
    if ($Rows.Count -eq 0) { return $null }
    $m = [regex]::Match($Rows[0].Detail,'\Apid=([0-9]+) start=([0-9]+)\z')
    @{ Pid = [int]$m.Groups[1].Value; StartTicks = [long]$m.Groups[2].Value }
}

function Get-G3LaunchState($Rows,[string]$ProcessState,[string]$Target,[bool]$StartExpired) {
    # Pure decision over the parsed markers and the exact launch-process state.
    if ($Rows.Count -eq 0) {
        if ($StartExpired) { throw 'ERR_G3_LAUNCH_NO_START' }
        return @{ State = 'Waiting'; Detail = '' }
    }
    foreach ($row in $Rows) {
        if ($row.Token -ceq $Target) {
            if ($Target -ceq 'G3_LAUNCH_EXIT' -and $row.Detail -cne 'OK') { throw $row.Detail }
            return @{ State = 'Reached'; Detail = $row.Detail }
        }
    }
    $last = $Rows[$Rows.Count - 1]
    if ($last.Token -ceq 'G3_LAUNCH_EXIT') {
        if ($last.Detail -ceq 'OK') { throw 'ERR_G3_MARKER_MISSING' }
        throw $last.Detail
    }
    if ($ProcessState -ceq 'Absent') { throw 'ERR_G3_LAUNCH_LOST' }
    @{ State = 'Waiting'; Detail = $ProcessState }
}

function Read-G3LaunchMarkers($Ops,[string]$Path) {
    ConvertFrom-G3MarkerText (& $Ops.ReadMarkerText $Path)
}

function Get-G3LaunchProcessState($Ops,$Rows) {
    $id = Get-G3LaunchIdentity $Rows
    if ($null -eq $id) { return 'Absent' }
    try { [string](& $Ops.ProcessState $id.Pid $id.StartTicks) } catch { 'Inconclusive' }
}

function Wait-G3LaunchMarker($Ops,[string]$MarkerPath,[string]$Target,[int]$TimeoutSeconds,[int]$StartSeconds) {
    if ($Target -cnotmatch '\AG3_[A-Za-z0-9_]+\z') { throw 'ERR_G3_MARKER_TARGET' }
    $begin = & $Ops.Now
    while ($true) {
        $rows = Read-G3LaunchMarkers $Ops $MarkerPath
        $process = Get-G3LaunchProcessState $Ops $rows
        if ($process -ceq 'Absent') { $rows = Read-G3LaunchMarkers $Ops $MarkerPath }
        $elapsed = ((& $Ops.Now) - $begin).TotalSeconds
        $state = Get-G3LaunchState $rows $process $Target ($elapsed -ge $StartSeconds)
        if ($state.State -ceq 'Reached') { return $state }
        if ($elapsed -ge $TimeoutSeconds) { throw 'ERR_G3_LAUNCH_TIMEOUT' }
        & $Ops.Sleep 2000
    }
}

function Get-G3LaunchRecords($Ops,[string]$LaunchDir) {
    foreach ($path in @(& $Ops.ListLaunchRecords $LaunchDir)) {
        $leaf = [regex]::Match([IO.Path]::GetFileName($path),'\A([0-9a-f]{32})\.launch\.json\z')
        if (-not $leaf.Success) { throw 'ERR_G3_LAUNCH_RECORD' }
        try { $record = (& $Ops.ReadRecordText $path) | ConvertFrom-Json -AsHashtable -Depth 2 } catch { throw 'ERR_G3_LAUNCH_RECORD' }
        if ($record -isnot [Collections.IDictionary] -or $record.nonce -cne $leaf.Groups[1].Value) { throw 'ERR_G3_LAUNCH_RECORD' }
        $record
    }
}

function Assert-G3NoLiveLaunch($Ops,[string]$LaunchDir,[string[]]$Actions) {
    # Every earlier launch of these actions must have exited or be exactly absent.
    foreach ($record in @(Get-G3LaunchRecords $Ops $LaunchDir)) {
        if ($record.action -cnotin $Actions) { continue }
        $rows = Read-G3LaunchMarkers $Ops "$LaunchDir\$($record.nonce).markers"
        if ($rows.Count -eq 0 -or $rows[$rows.Count - 1].Token -ceq 'G3_LAUNCH_EXIT') { continue }
        switch (Get-G3LaunchProcessState $Ops $rows) {
            'Absent' { }
            'Running' { throw 'ERR_G3_LAUNCH_ACTIVE' }
            default { throw 'ERR_G3_LAUNCH_INCONCLUSIVE' }
        }
    }
}

function Assert-G3RestoreReady($Ops,[string]$Root,[string]$LaunchDir,[string]$StatusCommand) {
    Assert-G3NoLiveLaunch $Ops $LaunchDir @('Owner','Restore')
    if (-not (& $Ops.LeafExists "$Root\private\test-ended.json")) { throw 'ERR_G3_RECOVER_FIRST' }
    $status = try { [string](& $Ops.RunMedium $StatusCommand) } catch { 'Inconclusive' }
    if ($status -cne 'Absent') { throw 'ERR_G3_TEST_EXIT_UNCONFIRMED' }
}

function Get-G3RouteTiming([DateTimeOffset]$Now,[DateTimeOffset]$CaptureDeadline,[int]$ObserveSeconds) {
    # Fits UAC, observation, restore and the observer's capture publication inside the
    # 15-minute capture wait. RestoreBy leaves the publish margin after restoration.
    if ($CaptureDeadline -le $Now -or $CaptureDeadline -gt $Now.AddSeconds($G3CaptureWaitSeconds)) { throw 'ERR_G3_ROUTE_WINDOW' }
    $needed = $G3RouteUacSeconds + $ObserveSeconds + $G3RouteRestoreSeconds + $G3RoutePublishSeconds
    if ($Now.AddSeconds($needed) -gt $CaptureDeadline) { throw 'ERR_G3_ROUTE_WINDOW_SHORT' }
    @{
        ApplyNotAfter = $Now.AddSeconds($G3RouteUacSeconds)
        RestoreBy = $CaptureDeadline.AddSeconds(-($G3RouteRestoreSeconds + $G3RoutePublishSeconds))
    }
}

function Get-G3CaptureDeadline([byte[]]$StartedBytes,[DateTimeOffset]$StartedCreated,[DateTimeOffset]$Now,[long]$UptimeNowMs) {
    # Mirrors the qualifier mailbox: the capture reply must land before the earlier of
    # started.json + 900 s and origin + cutoff, both on GetTickCount64. Keeps 30 s slack.
    try {
        $text = [Text.UTF8Encoding]::new($false,$true).GetString($StartedBytes)
        $j = $text | ConvertFrom-Json -AsHashtable -Depth 3
    } catch { throw 'ERR_G3_ROUTE_STARTED' }
    $keys = @('request_sha256','origin_uptime_ms','window_start_ms','cutoff_ms')
    if ($j -isnot [Collections.IDictionary] -or $j.Count -ne $keys.Count) { throw 'ERR_G3_ROUTE_STARTED' }
    foreach ($k in $keys) { if ($k -cnotin $j.Keys) { throw 'ERR_G3_ROUTE_STARTED' } }
    foreach ($k in $keys[1..3]) { if ($j[$k] -isnot [long] -or $j[$k] -lt 0) { throw 'ERR_G3_ROUTE_STARTED' } }
    if ($j.window_start_ms -ge $j.cutoff_ms -or $j.origin_uptime_ms -gt $UptimeNowMs) { throw 'ERR_G3_ROUTE_STARTED' }
    $byWait = $StartedCreated.AddSeconds($G3CaptureWaitSeconds)
    $byCutoff = $Now.AddMilliseconds(($j.origin_uptime_ms + $j.cutoff_ms) - $UptimeNowMs)
    $deadline = if ($byWait -lt $byCutoff) { $byWait } else { $byCutoff }
    $deadline.AddSeconds(-30)
}

function New-G3RouteCommand([string]$ScriptPath,[string]$ScriptSha256,[string]$Mode,[byte[]]$PlanBytes,[string]$PlanSha256,
    [string]$LaunchDir,[string]$Nonce,[long]$ApplyNotAfterTicks,[long]$RestoreByTicks) {
    if ($ScriptPath -cnotmatch '\A[A-Za-z]:\\[A-Za-z0-9_.\\ -]+\z' -or $ScriptSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        $PlanSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $Mode -cnotin @('Apply','Recover') -or
        $LaunchDir -cnotmatch '\A[A-Za-z]:\\[A-Za-z0-9_.\\-]+\z' -or $Nonce -cnotmatch '\A[0-9a-f]{32}\z') { throw 'ERR_G3_LAUNCH_COMMAND' }
    $launcher = @'
& {
    $ErrorActionPreference = 'Stop';
    $p = '@SCRIPT@';
    if (([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'ERR_G3_ROUTE_SCRIPT_REPARSE' };
    $f = [IO.FileStream]::new($p,'Open','Read','Read');
    try {
        if ($f.Length -lt 2 -or $f.Length -gt 262144) { throw 'ERR_G3_ROUTE_SCRIPT_SIZE' };
        $b = [byte[]]::new($f.Length); $f.ReadExactly($b);
        if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant() -cne '@SHA@') { throw 'ERR_G3_ROUTE_SCRIPT_HASH' };
        & ([scriptblock]::Create([Text.UTF8Encoding]::new($false,$true).GetString($b))) -Mode @MODE@ -PlanBase64 '@PLAN@' -PlanSha256 @PLANSHA@ -LaunchDir '@DIR@' -Nonce @NONCE@ -ApplyNotAfterTicks @APPLY@ -RestoreByTicks @RESTORE@
    } finally { $f.Dispose() }
}
'@
    $launcher.Replace('@SCRIPT@',$ScriptPath).Replace('@SHA@',$ScriptSha256).Replace('@MODE@',$Mode).
        Replace('@PLAN@',[Convert]::ToBase64String($PlanBytes)).Replace('@PLANSHA@',$PlanSha256).Replace('@DIR@',$LaunchDir).
        Replace('@NONCE@',$Nonce).Replace('@APPLY@',[string]$ApplyNotAfterTicks).Replace('@RESTORE@',[string]$RestoreByTicks) -replace '\r?\n\s*',' '
}

function Assert-G3RouteRecoverReady($Ops,[string]$LaunchDir,[string]$ApplyNonce,[string]$PlanSha256) {
    if ($ApplyNonce -cnotmatch '\A[0-9a-f]{32}\z') { throw 'ERR_G3_LAUNCH_NONCE' }
    $record = @(Get-G3LaunchRecords $Ops $LaunchDir | Where-Object { $_.nonce -ceq $ApplyNonce })
    if ($record.Count -ne 1 -or $record[0].action -cne 'RouteApply' -or $record[0].route_plan_sha256 -cne $PlanSha256) {
        throw 'ERR_G3_ROUTE_ATTRIBUTION'
    }
    $rows = Read-G3LaunchMarkers $Ops "$LaunchDir\$ApplyNonce.markers"
    if ($rows.Count -eq 0) { throw 'ERR_G3_ROUTE_NOT_STARTED' }
    if (@($rows | Where-Object { $_.Token -cin @('G3_ROUTE_RESTORED','G3_ROUTE_ABSENT') }).Count -ne 0) {
        throw 'ERR_G3_ROUTE_ALREADY_RESTORED'
    }
    if ($rows[$rows.Count - 1].Token -cne 'G3_LAUNCH_EXIT') {
        switch (Get-G3LaunchProcessState $Ops $rows) {
            'Absent' { }
            'Running' { throw 'ERR_G3_LAUNCH_ACTIVE' }
            default { throw 'ERR_G3_LAUNCH_INCONCLUSIVE' }
        }
    }
}

function Start-G3Launch($Ops,[string]$LaunchDir,[string]$Pwsh,[hashtable]$Record,[string]$Nonce,[string]$Command,[DateTimeOffset]$NotAfter) {
    $nonce = $Nonce
    if ($nonce -cnotmatch '\A[0-9a-f]{32}\z') { throw 'ERR_G3_LAUNCH_NONCE' }
    $wrapper = New-G3ElevatedWrapper $LaunchDir $nonce $Command $NotAfter.UtcTicks
    $arguments = Get-G3ElevatedArguments $wrapper
    $Record.version = 1
    $Record.nonce = $nonce
    $Record.command_sha256 = Get-G3LaunchSha256 ([Text.UTF8Encoding]::new($false).GetBytes($Command))
    $Record.wrapper_sha256 = Get-G3LaunchSha256 ([Text.UTF8Encoding]::new($false).GetBytes($wrapper))
    $Record.not_after_utc = $NotAfter.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'",[Globalization.CultureInfo]::InvariantCulture)
    & $Ops.WriteRecord "$LaunchDir\$nonce.launch.json" (($Record | ConvertTo-Json -Compress -Depth 3) + "`n")
    & $Ops.Emit "G3_LAUNCH_PENDING launch=$nonce"
    $launchedPid = Start-G3Elevated $Ops $Pwsh $arguments
    $state = Wait-G3LaunchMarker $Ops "$LaunchDir\$nonce.markers" 'G3_LAUNCH_STARTED' $G3LaunchStartSeconds $G3LaunchStartSeconds
    $id = Get-G3LaunchIdentity (Read-G3LaunchMarkers $Ops "$LaunchDir\$nonce.markers")
    if ($launchedPid -gt 0 -and $id.Pid -ne $launchedPid) { throw 'ERR_G3_LAUNCH_IDENTITY' }
    @{ Nonce = $nonce; Pid = $launchedPid; Detail = $state.Detail }
}

function New-G3LaunchHostOps([string]$Pwsh) {
    @{
        Now = { [DateTimeOffset]::UtcNow }
        Sleep = { param([int]$Ms) Start-Sleep -Milliseconds $Ms }
        Emit = { param([string]$Line) Write-Host $Line }
        NewNonce = { [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16)).ToLowerInvariant() }
        StartElevated = {
            param([string]$Exe,[string[]]$Arguments)
            $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -Verb RunAs -WindowStyle Normal -PassThru -ErrorAction Stop
            try { $p.Id } finally { $p.Dispose() }
        }
        ProcessState = {
            param([int]$Id,[long]$StartTicks)
            try { $p = [Diagnostics.Process]::GetProcessById($Id) } catch [ArgumentException] { return 'Absent' }
            try { if ($p.StartTime.ToUniversalTime().Ticks -ne $StartTicks) { 'Absent' } else { 'Running' } }
            catch { 'Inconclusive' } finally { $p.Dispose() }
        }
        ReadMarkerText = {
            param([string]$Path)
            if (-not [IO.File]::Exists($Path)) { return '' }
            Assert-G3NoReparseChain $Path
            $f = [IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
            try {
                if ($f.Length -gt 65536) { throw 'ERR_G3_MARKER_SCHEMA' }
                $b = [byte[]]::new($f.Length); $f.ReadExactly($b)
                [Text.UTF8Encoding]::new($false,$true).GetString($b)
            } finally { $f.Dispose() }
        }
        ListLaunchRecords = { param([string]$Dir) @([IO.Directory]::EnumerateFiles($Dir,'*.launch.json')) }
        ReadRecordText = { param([string]$Path) [Text.UTF8Encoding]::new($false,$true).GetString((Read-G3LaunchBytes $Path 4096)) }
        WriteRecord = {
            param([string]$Path,[string]$Text)
            $f = [IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try { $f.Write([Text.UTF8Encoding]::new($false).GetBytes($Text)); $f.Flush($true) } finally { $f.Dispose() }
        }
        LeafExists = { param([string]$Path) [IO.File]::Exists($Path) }
        RunMedium = {
            param([string]$Command)
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Command))
            $out = @(& $Pwsh -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded)
            if ($LASTEXITCODE -ne 0 -or $out.Count -eq 0) { throw 'ERR_G3_STATUS' }
            [string]$out[-1]
        }
    }
}

if (-not $Action) { return }
try {
    if (-not $Attempt -or -not $LayoutSha256) { throw 'ERR_G3_LAUNCH_INPUT' }
    $isAdmin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isAdmin) { throw 'ERR_G3_TOKEN_ELEVATION' }
    $root = "D:\ArxcovoData\g3\$Attempt"
    $launchDir = "$root\scratch\launch"
    $pwsh = Assert-G3TrustedPwsh ([Environment]::ProcessPath) ([Environment]::GetFolderPath('ProgramFiles'))
    $ops = New-G3LaunchHostOps $pwsh
    Assert-G3NoReparseChain "$root\scratch"
    if ($Action -in @('Owner','Restore','RouteApply','RouteRecover') -and -not [IO.Directory]::Exists($launchDir)) {
        $null = [IO.Directory]::CreateDirectory($launchDir)
    }
    Assert-G3NoReparseChain $launchDir
    $context = Get-G3LaunchContext $root $Attempt $LayoutSha256
    $record = @{ action = $Action; attempt = $Attempt; layout_sha256 = $LayoutSha256; route_plan_sha256 = $null }
    switch ($Action) {
        'Owner' {
            $command = Resolve-G3OwnerCommand $context $ExpectedCommand
            Assert-G3NoLiveLaunch $ops $launchDir @('Owner','Restore')
            $started = Start-G3Launch $ops $launchDir $pwsh $record (& $ops.NewNonce) $command ((& $ops.Now).AddSeconds($G3OwnerUacSeconds))
            "G3_LAUNCH_STARTED launch=$($started.Nonce)"
        }
        'Restore' {
            $resolved = Resolve-G3RestoreCommand $context
            Assert-G3RestoreReady $ops $root $launchDir $resolved.Status
            $started = Start-G3Launch $ops $launchDir $pwsh $record (& $ops.NewNonce) $resolved.Restore ((& $ops.Now).AddSeconds($G3OwnerUacSeconds))
            "G3_LAUNCH_STARTED launch=$($started.Nonce)"
        }
        { $_ -in @('RouteApply','RouteRecover') } {
            $scriptPath = Join-Path $PSScriptRoot 'g3-route-drift.ps1'
            $scriptBytes = Read-G3LaunchBytes $scriptPath 262144
            if ($RouteScriptSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or (Get-G3LaunchSha256 $scriptBytes) -cne $RouteScriptSha256) {
                throw 'ERR_G3_ROUTE_SCRIPT_HASH'
            }
            . ([scriptblock]::Create((Get-G3LaunchFunctions $scriptBytes @('Test-G3RouteIpv4','ConvertFrom-G3RoutePlan'))))
            if (-not [IO.Path]::IsPathFullyQualified($RoutePlan) -or
                -not [IO.Path]::GetFullPath($RoutePlan).StartsWith("D:\Temp\arx-g3-$Attempt\",[StringComparison]::OrdinalIgnoreCase)) {
                throw 'ERR_G3_ROUTE_PLAN'
            }
            $planBytes = Read-G3LaunchBytes ([IO.Path]::GetFullPath($RoutePlan)) 4096
            $plan = ConvertFrom-G3RoutePlan $planBytes $RoutePlanSha256
            if ($plan.Attempt -cne $Attempt) { throw 'ERR_G3_ROUTE_PLAN' }
            $record.route_plan_sha256 = $RoutePlanSha256
            $now = & $ops.Now
            if ($Action -ceq 'RouteApply') {
                Assert-G3NoLiveLaunch $ops $launchDir @('RouteApply','RouteRecover')
                if (-not $StartedJson -or -not [IO.Path]::IsPathFullyQualified($StartedJson) -or
                    [IO.Path]::GetFileName($StartedJson) -cne 'started.json') { throw 'ERR_G3_ROUTE_STARTED' }
                $startedBytes = Read-G3LaunchBytes $StartedJson 4096
                $deadline = Get-G3CaptureDeadline $startedBytes ([DateTimeOffset][IO.File]::GetCreationTimeUtc($StartedJson)) `
                    $now ([Environment]::TickCount64)
                $timing = Get-G3RouteTiming $now $deadline $plan.ObserveSeconds
                $mode = 'Apply'
            } else {
                Assert-G3RouteRecoverReady $ops $launchDir $Launch $RoutePlanSha256
                $timing = @{ ApplyNotAfter = $now.AddSeconds($G3RouteUacSeconds); RestoreBy = $now.AddSeconds($G3RouteUacSeconds) }
                $mode = 'Recover'
            }
            # The nonce is fixed before the command so the route script polls this launch's signals.
            $nonce = & $ops.NewNonce
            $command = New-G3RouteCommand $scriptPath $RouteScriptSha256 $mode $planBytes $RoutePlanSha256 $launchDir $nonce `
                $timing.ApplyNotAfter.UtcTicks $timing.RestoreBy.UtcTicks
            $started = Start-G3Launch $ops $launchDir $pwsh $record $nonce $command $timing.ApplyNotAfter
            "G3_LAUNCH_STARTED launch=$($started.Nonce)"
        }
        'Watch' {
            if ($Launch -cnotmatch '\A[0-9a-f]{32}\z' -or -not [IO.File]::Exists("$launchDir\$Launch.launch.json")) { throw 'ERR_G3_LAUNCH_NONCE' }
            $state = Wait-G3LaunchMarker $ops "$launchDir\$Launch.markers" $Marker $TimeoutSeconds $G3LaunchStartSeconds
            if ($state.Detail) { "$Marker $($state.Detail)" } else { $Marker }
        }
        'Signal' {
            $match = @(Get-G3LaunchRecords $ops $launchDir | Where-Object { $_.nonce -ceq $Launch })
            if ($match.Count -ne 1 -or $match[0].action -cne 'RouteApply' -or -not $Signal) { throw 'ERR_G3_LAUNCH_NONCE' }
            & $ops.WriteRecord "$launchDir\$Launch.$Signal" "$Signal`n"
            "G3_ROUTE_SIGNAL $Signal"
        }
    }
} catch {
    $code = [regex]::Match($_.Exception.Message,'\bERR_[A-Z0-9_]+\b')
    if ($code.Success) { throw $code.Value }
    throw 'ERR_G3_LAUNCH_FAILED'
}
