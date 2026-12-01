#Requires -Version 7.4
# Start the exact Prepare-generated G3 command with one UAC click.
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidateSet('Owner','Restore','Watch','Signal','RouteApply','RouteRecover')][string]$Action,
    [ValidatePattern('\A[0-9a-f]{16}\z')][string]$Attempt,
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$LayoutSha256,
    [string]$ExpectedCommand,
    [string]$Launch,
    [string]$Marker,
    [ValidateSet('observed','abort')][string]$Signal,
    [string]$RoutePlan,
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$RoutePlanSha256,
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$RouteScriptSha256,
    [string]$Mailbox,
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$CaptureRequestSha256,
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$CaptureStartedSha256,
    [ValidateRange(1,14400)][int]$TimeoutSeconds = 600
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/elevation-bootstrap.ps1"
. "$PSScriptRoot/g3-launch-session.ps1"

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
        $nativePin = $layout.scripts['storage-native.ps1']
        $ownerSid = $layout.owner_sid
    } catch { throw 'ERR_G3_SCHEMA' }
    if ($layout.attempt -cne $Attempt -or $pin -isnot [string] -or $pin -cnotmatch '^[0-9a-f]{64}$' -or
        $nativePin -isnot [string] -or $nativePin -cnotmatch '\A[0-9a-f]{64}\z' -or
        $ownerSid -isnot [string] -or $ownerSid -cnotmatch '\AS-1-(5-21|12-1)(-[0-9]+){3,}\z') { throw 'ERR_G3_SCHEMA' }
    $entry = "$Root\g3-stage.ps1"
    $stageBytes = Read-G3LaunchBytes $entry 262144
    if ((Get-G3LaunchSha256 $stageBytes) -cne $pin) { throw 'ERR_G3_SCRIPT_HASH' }
    $factory = [scriptblock]::Create("param(`$Attempt,`$LayoutSha256,`$Entry,`$EntryHash,`$Mode)`n" +
        (Get-G3LaunchFunctions $stageBytes @('Get-G3BootstrapCommand')) + "`nGet-G3BootstrapCommand `$Entry `$EntryHash `$Mode")
    @{ Root = $Root; Attempt = $Attempt; LayoutSha256 = $LayoutSha256; Entry = $entry; EntryHash = $pin; Factory = $factory; OwnerSid = $ownerSid; NativeHash = $nativePin }
}

function Get-G3GeneratedCommand($Context,[string]$Mode) {
    $line = [string](& $Context.Factory $Context.Attempt $Context.LayoutSha256 $Context.Entry $Context.EntryHash $Mode)
    Assert-G3LaunchCommandText $line
    $line
}

function Assert-G3LaunchCommandText([string]$Command) {
    if ([string]::IsNullOrEmpty($Command) -or $Command.Length -gt 8192 -or $Command -cmatch '[^\x20-\x7e]') {
        throw 'ERR_G3_LAUNCH_COMMAND'
    }
}

function Resolve-G3OwnerCommand($Context,[string]$ExpectedCommand) {
    # The printed Prepare line must match the reviewed generator for this exact attempt.
    $generated = Get-G3GeneratedCommand $Context 'Owner'
    if ($ExpectedCommand -cne $generated) { throw 'ERR_G3_LAUNCH_COMMAND' }
    $generated
}

function Resolve-G3RestoreCommand($Context) {
    # Restore and the Status gate are regenerated with their pins and must equal the stored lines.
    $restore = Get-G3GeneratedCommand $Context 'Restore'
    $status = Get-G3GeneratedCommand $Context 'Status'
    $bytes = Read-G3LaunchBytes "$($Context.Root)\private\commands.json" 65536
    try { $commands = [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json -AsHashtable -Depth 2 }
    catch { throw 'ERR_G3_SCHEMA' }
    $keys = @('Stage','Test','Status','Recover','Restore')
    if ($commands -isnot [Collections.IDictionary] -or $commands.Count -ne $keys.Count) { throw 'ERR_G3_SCHEMA' }
    foreach ($k in $keys) { if ($k -cnotin $commands.Keys -or $commands[$k] -isnot [string]) { throw 'ERR_G3_SCHEMA' } }
    if ($commands.Restore -cne $restore -or $commands.Status -cne $status) { throw 'ERR_G3_LAUNCH_COMMAND' }
    @{ Restore = $restore; Status = $status }
}

function Start-G3Elevated([scriptblock]$StartElevated,$Launch) {
    try { & $StartElevated $Launch.FilePath $Launch.Arguments $PSHOME }
    catch {
        $e = $_.Exception
        while ($null -ne $e) {
            if ($e -is [ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 1223) { throw 'ERR_G3_UAC_DENIED' }
            $e = $e.InnerException
        }
        throw 'ERR_G3_LAUNCH_FAILED'
    }
}

function Get-G3LaunchState($Rows,[string]$ProcessState,[string]$Target,[bool]$StartExpired) {
    # Pure decision over authenticated markers and the exact launch-process state.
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


function Wait-G3LaunchMarker($Ops,[string]$EvidenceDir,[string]$LaunchId,$Context,
    [string]$Target,[long]$Deadline,[long]$StartBy,[Diagnostics.Process]$Child) {
    if ($Target -cnotmatch '\AG3_[A-Za-z0-9_]+\z') { throw 'ERR_G3_MARKER_TARGET' }
    if ($LaunchId -cnotmatch '\A[0-9a-f]{32}\z') { throw 'ERR_G3_LAUNCH_NONCE' }
    $path = [IO.Path]::Combine($EvidenceDir, "$LaunchId.markers")
    while ($true) {
        $rows = & $Ops.ReadMarkers $path $LaunchId $Context.Attempt $Context.LayoutSha256 $Context.OwnerSid
        $process = if ($rows.Count) { & $Ops.ProcessState $rows[0].ProcessId $rows[0].StartTicks } else { 'Absent' }
        if ($rows.Count -and $process -ceq 'Absent') {
            $rows = & $Ops.ReadMarkers $path $LaunchId $Context.Attempt $Context.LayoutSha256 $Context.OwnerSid
        }
        if (-not $rows.Count -and $null -ne $Child) {
            $exited = try { $Child.HasExited } catch { $false }
            if ($exited) {
                $rows = & $Ops.ReadMarkers $path $LaunchId $Context.Attempt $Context.LayoutSha256 $Context.OwnerSid
                if (-not $rows.Count) { throw 'ERR_G3_LAUNCH_NO_START' }
            }
        }
        $now = [long](& $Ops.Tick)
        $state = Get-G3LaunchState $rows $process $Target ($now -ge $StartBy)
        if ($state.State -ceq 'Reached') { return $state }
        if ($now -ge $Deadline) { throw 'ERR_G3_LAUNCH_TIMEOUT' }
        & $Ops.Sleep 1000
    }
}


function Get-G3OwnerModulePaths {
    $systemModules = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\Modules')
    $psModules = [IO.Path]::Combine($PSHOME, 'Modules')
    @(
        [IO.Path]::Combine($psModules, 'Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')
        [IO.Path]::Combine($psModules, 'CimCmdlets\CimCmdlets.psd1')
        [IO.Path]::Combine($systemModules, 'ScheduledTasks\ScheduledTasks.psd1')
        [IO.Path]::Combine($systemModules, 'NetAdapter\NetAdapter.psd1')
        [IO.Path]::Combine($systemModules, 'NetTCPIP\NetTCPIP.psd1')
        [IO.Path]::Combine($systemModules, 'DnsClient\DnsClient.psd1')
        [IO.Path]::Combine($systemModules, 'Storage\Disk.cdxml')
        [IO.Path]::Combine($systemModules, 'Storage\Partition.cdxml')
        [IO.Path]::Combine($systemModules, 'Storage\Volume.cdxml')
        [IO.Path]::Combine($systemModules, 'Storage\StorageCmdlets.cdxml')
    )
}

function Assert-G3OwnerModuleCustody([string[]]$Modules) {
    # $PSHOME (including its Modules tree) has already passed the shared check.
    $systemTrees = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($path in $Modules) {
        if (-not [IO.File]::Exists($path)) { throw 'ERR_G3_LAUNCH_MODULE' }
        if ($path.StartsWith("$PSHOME\", [StringComparison]::OrdinalIgnoreCase)) { continue }
        $tree = [IO.Path]::GetDirectoryName($path)
        if (-not $systemTrees.Add($tree)) { continue }
        $drive = [IO.Path]::GetPathRoot($tree)
        for ($dir = $tree; $dir; $dir = [IO.Path]::GetDirectoryName($dir)) {
            Assert-BundleLaunchNode ([IO.DirectoryInfo]::new($dir)) -VolumeRoot:($dir -eq $drive)
        }
        Assert-G3ElevationTree $tree
    }
}

$g3OwnerBootstrap = {
    param($pins)
    foreach ($path in $pins.modules) { Import-Module -Name $path }
    & (Read-BundleScript $pins.entry $pins.entryHash) $pins
}

function New-G3LaunchPins($Context,[string]$Mode,[string]$Command,[string]$Nonce,[long]$NotAfter,[string[]]$Modules) {
    if ($Mode -cin @('Owner','Restore')) { Assert-G3LaunchCommandText $Command }
    $entry = [IO.Path]::Combine($PSScriptRoot, 'g3-launch-session.ps1')
    @{
        entry = $entry
        entryHash = Get-G3LaunchSha256 (Read-G3LaunchBytes $entry 262144)
        native = [IO.Path]::Combine($Context.Root, 'storage-native.ps1')
        nativeHash = $Context.NativeHash
        action = $Mode
        attempt = $Context.Attempt
        layout = $Context.LayoutSha256
        owner = $Context.OwnerSid
        nonce = $Nonce
        notAfter = $NotAfter
        command = $Command
        modules = $Modules
    }
}

function New-G3LaunchHostOps {
    @{
        Tick = { [Environment]::TickCount64 }
        Sleep = { param([int]$Ms) Start-Sleep -Milliseconds $Ms }
        ProcessState = ${function:Get-G3ExactProcessState}
        ReadMarkers = ${function:Read-G3LaunchMarkers}
        StartElevated = {
            param($Exe,$Arguments,$Directory)
            Start-G3RunAs -FilePath $Exe -ArgumentList $Arguments -WorkingDirectory $Directory
        }
    }
}

function Start-G3Launch($Ops,$Context,[hashtable]$Pins,[string]$EvidenceDir) {
    # RemoteSigned is needed for Windows' inbox CDXML modules. Their
    # installation and dependencies are checked before this call.
    $launch = @{
        FilePath = [IO.Path]::Combine($PSHOME, 'pwsh.exe')
        Arguments = New-BundleChildArguments $g3OwnerBootstrap $Pins -Policy RemoteSigned
    }
    Write-Host "G3_LAUNCH_PENDING launch=$($Pins.nonce)"
    $child = Start-G3Elevated $Ops.StartElevated $launch
    if ($null -eq $child) { throw 'ERR_G3_LAUNCH_FAILED' }
    try {
        $state = Wait-G3LaunchMarker $Ops $EvidenceDir $Pins.nonce $Context 'G3_LAUNCH_STARTED' $Pins.notAfter $Pins.notAfter $child
        if ($state.Detail -cnotmatch "\Apid=$($child.Id) ") { throw 'ERR_G3_EVIDENCE' }
        "G3_LAUNCH_STARTED launch=$($Pins.nonce)"
    } finally { $child.Dispose() }
}


function Get-G3RouteSignalsDir([string]$Root) {
    [IO.Path]::Combine($Root, 'scratch\launch')
}

function Write-G3RouteSignal($Context,[string]$EvidenceDir,[string]$Id,[string]$Signal) {
    if ($Id -cnotmatch '\A[0-9a-f]{32}\z' -or $Signal -cnotin @('observed','abort')) { throw 'ERR_G3_ROUTE_SIGNAL' }
    $rows = Read-G3LaunchMarkers "$EvidenceDir\$Id.markers" $Id $Context.Attempt $Context.LayoutSha256 $Context.OwnerSid
    if ($rows.Count -eq 0 -or $rows[0].Action -cne 'RouteApply' -or
        $rows.Token -cnotcontains 'G3_ROUTE_APPLIED' -or $rows.Token -ccontains 'G3_LAUNCH_EXIT') { throw 'ERR_G3_ROUTE_SIGNAL' }
    $dir = Get-G3RouteSignalsDir $Context.Root
    Assert-G3NoReparseChain $dir
    $file = [IO.FileStream]::new("$dir\$Id.$Signal",'CreateNew','Write','None')
    try { $file.WriteByte(10); $file.Flush($true) }
    finally { $file.Dispose() }
    "G3_ROUTE_SIGNAL $Signal"
}

if (-not $Action) { return }
try {
    if (-not $Attempt -or -not $LayoutSha256) { throw 'ERR_G3_LAUNCH_INPUT' }
    if (-not $IsWindows -or (Test-G3LaunchElevated)) { throw 'ERR_G3_TOKEN_ELEVATION' }
    $root = "D:\ArxcovoData\g3\$Attempt"
    $context = Get-G3LaunchContext $root $Attempt $LayoutSha256
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne $context.OwnerSid) { throw 'ERR_G3_OWNER_TOKEN' }
    $ops = New-G3LaunchHostOps
    $evidenceDir = Get-G3LaunchEvidenceDir $Attempt
    if ($Action -ceq 'Watch') {
        $begin = [Environment]::TickCount64
        $deadline = $begin + $TimeoutSeconds * 1000L
        $state = Wait-G3LaunchMarker $ops $evidenceDir $Launch $context $Marker $deadline ($begin + 60000L)
        if ($state.Detail) { "$Marker $($state.Detail)" } else { $Marker }
        return
    }

    if ($Action -ceq 'Signal') {
        Write-G3RouteSignal $context $evidenceDir $Launch $Signal
        return
    }

    Assert-G3ElevationHost ([IO.Path]::Combine($PSHOME, 'pwsh.exe'))
    $modules = Get-G3OwnerModulePaths
    Assert-G3OwnerModuleCustody $modules
    $nonce = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16)).ToLowerInvariant()
    if ($Action -cin @('RouteApply','RouteRecover')) {
        $scriptPath = [IO.Path]::Combine($PSScriptRoot, 'g3-route-drift.ps1')
        $scriptBytes = Read-G3LaunchBytes $scriptPath 262144
        if ((Get-G3LaunchSha256 $scriptBytes) -cne $RouteScriptSha256) { throw 'ERR_G3_ROUTE_SCRIPT_HASH' }
        . ([scriptblock]::Create([Text.UTF8Encoding]::new($false,$true).GetString($scriptBytes)))
        Initialize-G3RouteClock
        $boot = [ArxG3RouteClock]::BootId()
        if (-not [IO.Path]::IsPathFullyQualified($RoutePlan)) { throw 'ERR_G3_ROUTE_PLAN' }
        $planPath = [IO.Path]::GetFullPath($RoutePlan)
        if (-not $planPath.StartsWith("D:\Temp\arx-g3-$Attempt\",[StringComparison]::OrdinalIgnoreCase)) { throw 'ERR_G3_ROUTE_PLAN' }
        $planBytes = Read-G3LaunchBytes $planPath 4096
        $plan = ConvertFrom-G3RoutePlan $planBytes $RoutePlanSha256
        if ($plan.Attempt -cne $Attempt) { throw 'ERR_G3_ROUTE_PLAN' }
        $signalDir = Get-G3RouteSignalsDir $root
        $route = @{
            script = $scriptPath; scriptHash = $RouteScriptSha256; boot = $boot
            plan = [Convert]::ToBase64String($planBytes); planHash = $RoutePlanSha256
            signals = $signalDir
        }
        $now = [ArxG3RouteClock]::GetTickCount64()
        if ($Action -ceq 'RouteApply') {
            $deadline = Read-G3RouteDeadline $Mailbox $CaptureRequestSha256 $CaptureStartedSha256 $now
            $notAfter = Get-G3RouteWindow $now $deadline $plan.ObserveSeconds
            $route.mailbox = $Mailbox
            $route.requestHash = $CaptureRequestSha256
            $route.startedHash = $CaptureStartedSha256
            $route.readyHash = Read-G3FixtureLeaseReady $Mailbox $CaptureRequestSha256 $CaptureStartedSha256 $RoutePlanSha256
            Assert-G3NoReparseChain "$root\scratch"
            $null = [IO.Directory]::CreateDirectory($signalDir)
            Assert-G3NoReparseChain $signalDir
        } else {
            if ($Launch -cnotmatch '\A[0-9a-f]{32}\z') { throw 'ERR_G3_ROUTE_ATTRIBUTION' }
            $route.apply = $Launch
            $notAfter = $now + $G3RouteUacMs
        }
        $ops.Tick = { [ArxG3RouteClock]::GetTickCount64() }
        $pins = New-G3LaunchPins $context $Action '' $nonce $notAfter $modules
        $pins.route = $route
        Start-G3Launch $ops $context $pins $evidenceDir
        return
    }

    $command = if ($Action -ceq 'Owner') {
        Resolve-G3OwnerCommand $context $ExpectedCommand
    } else {
        $resolved = Resolve-G3RestoreCommand $context
        if (-not [IO.File]::Exists("$root\private\test-ended.json")) { throw 'ERR_G3_RECOVER_FIRST' }
        # Status is generated from held, pinned bytes. The elevated Restore
        # repeats TEST absence under the existing run lock.
        $out = @(& ([scriptblock]::Create($resolved.Status)))
        if ($out.Count -ne 1 -or $out[0] -cne 'Absent') { throw 'ERR_G3_TEST_EXIT_UNCONFIRMED' }
        $resolved.Restore
    }
    $pins = New-G3LaunchPins $context $Action $command $nonce ([Environment]::TickCount64 + 600000L) $modules
    Start-G3Launch $ops $context $pins $evidenceDir
} catch {
    $code = [regex]::Match($_.Exception.Message,'\bERR_[A-Z0-9_]+\b')
    if ($code.Success) { throw $code.Value }
    throw 'ERR_G3_LAUNCH_FAILED'
}
