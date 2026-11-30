#Requires -Version 7.4
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ScratchRoot)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$testRoot = $PSScriptRoot
$testScratch = $ScratchRoot
. "$testRoot/g3-launch.ps1"
. "$testRoot/storage-native.ps1"

$count = 0
function Check([bool]$Condition,[string]$Case) {
    if (-not $Condition) { throw "FAIL $Case" }
    $script:count++
    Write-Host "PASS $Case"
}

function Refuses([scriptblock]$Run,[string]$Code,[string]$Case) {
    try { $null = & $Run }
    catch {
        if (-not $_.Exception.Message.Contains($Code,[StringComparison]::Ordinal)) { throw "FAIL $Case (got $($_.Exception.Message))" }
        Check $true $Case
        return
    }
    throw "FAIL $Case (accepted)"
}

function Get-FunctionText([string]$Leaf,[string]$Name) {
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile("$testRoot/$Leaf",[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw "FAIL parsing $Leaf" }
    $node = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Name },$true)
    if ($null -eq $node) { throw "Fixture function missing: $Name" }
    $node.Extent.Text
}

function Write-Utf8([string]$Path,[string]$Text) {
    [IO.File]::WriteAllBytes($Path,[Text.UTF8Encoding]::new($false).GetBytes($Text))
}

function Hex([byte[]]$Bytes) { Get-G3LaunchSha256 $Bytes }


$fx = [IO.Path]::Combine([IO.Path]::GetFullPath($testScratch), "g3-launch-$([guid]::NewGuid().ToString('N'))")
Assert-G3NoReparseChain $testScratch
$null = New-Item -ItemType Directory -Path $fx,"$fx\private"
$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$adminsSid = 'S-1-5-32-544'
$nativePath = [IO.Path]::Combine($testRoot,'storage-native.ps1')
$nativeHash = Hex ([IO.File]::ReadAllBytes($nativePath))
$sessionPath = [IO.Path]::Combine($testRoot,'g3-launch-session.ps1')
$sessionHash = Hex ([IO.File]::ReadAllBytes($sessionPath))
$volume = [ArxG3StorageNative]::ResolveFixedDriveGuid([IO.Path]::GetPathRoot($fx))

# --- Exact generated Owner, Restore and Status commands --------------------------------------
$Attempt = 'fedcba9876543210'
. ([scriptblock]::Create((Get-FunctionText 'g3-stage.ps1' 'Get-G3BootstrapCommand')))
$stageBytes = [IO.File]::ReadAllBytes("$testRoot/g3-stage.ps1")
[IO.File]::WriteAllBytes("$fx\g3-stage.ps1",$stageBytes)
$stagePin = Hex $stageBytes
$layoutText = ([ordered]@{ version = 1; attempt = $Attempt; owner_sid = 'S-1-5-21-42-431-157-1111'
    scripts = [ordered]@{ 'g3-stage.ps1' = $stagePin; 'storage-native.ps1' = $nativeHash } } | ConvertTo-Json -Compress) + "`n"
Write-Utf8 "$fx\private\layout.json" $layoutText
$LayoutSha256 = Hex ([Text.UTF8Encoding]::new($false).GetBytes($layoutText))
$ownerLine = Get-G3BootstrapCommand "$fx\g3-stage.ps1" $stagePin 'Owner'
$restoreLine = Get-G3BootstrapCommand "$fx\g3-stage.ps1" $stagePin 'Restore'
$commands = [ordered]@{}
foreach ($commandMode in @('Stage','Test','Status','Recover','Restore')) { $commands[$commandMode] = Get-G3BootstrapCommand "$fx\g3-stage.ps1" $stagePin $commandMode }
function Save-Commands { Write-Utf8 "$fx\private\commands.json" ($commands | ConvertTo-Json -Compress) }
Save-Commands

$ctx = Get-G3LaunchContext $fx $Attempt $LayoutSha256
Check ($ctx.OwnerSid -ceq 'S-1-5-21-42-431-157-1111') 'layout owner SID is carried to the elevated token check'
Check ((Resolve-G3OwnerCommand $ctx $ownerLine) -ceq $ownerLine) 'printed Owner line matches the reviewed generator byte for byte'
Refuses { Resolve-G3OwnerCommand $ctx $restoreLine } 'ERR_G3_LAUNCH_COMMAND' 'Restore line offered as Owner refuses'
Refuses { Resolve-G3OwnerCommand $ctx ($ownerLine + ' ') } 'ERR_G3_LAUNCH_COMMAND' 'altered Owner line refuses'
Refuses { Resolve-G3OwnerCommand $ctx $ownerLine.Replace("'Stop'",'"Stop"') } 'ERR_G3_LAUNCH_COMMAND' 'changed quoting refuses'
Refuses { Resolve-G3OwnerCommand $ctx $ownerLine.Replace($Attempt,'0123456789abcdef') } 'ERR_G3_LAUNCH_COMMAND' 'another attempt line refuses'
Refuses { Resolve-G3OwnerCommand $ctx '' } 'ERR_G3_LAUNCH_COMMAND' 'missing Owner line refuses'
Refuses { Get-G3LaunchContext $fx $Attempt ('0' * 64) } 'ERR_G3_LAYOUT_HASH' 'wrong layout digest refuses'
Refuses { Get-G3LaunchContext $fx '0123456789abcdef' $LayoutSha256 } 'ERR_G3_SCHEMA' 'layout for another attempt refuses'
$resolved = Resolve-G3RestoreCommand $ctx
Check ($resolved.Restore -ceq $restoreLine -and $resolved.Status -ceq $commands.Status) 'Restore and Status are regenerated with their pins'
$commands.Status = $commands.Status.Replace('-Action Status','-Action Recover')
Save-Commands
Refuses { Resolve-G3RestoreCommand $ctx } 'ERR_G3_LAUNCH_COMMAND' 'tampered stored Status refuses before it runs'
$commands.Status = Get-G3BootstrapCommand "$fx\g3-stage.ps1" $stagePin 'Status'
$commands.Restore = $restoreLine.Replace('-Action Restore','-Action Owner')
Save-Commands
Refuses { Resolve-G3RestoreCommand $ctx } 'ERR_G3_LAUNCH_COMMAND' 'tampered stored Restore refuses'
$commands.Restore = $restoreLine
$commands.Extra = 'x'
Save-Commands
Refuses { Resolve-G3RestoreCommand $ctx } 'ERR_G3_SCHEMA' 'commands.json with an extra entry refuses'
$commands.Remove('Extra')
Save-Commands
[IO.File]::AppendAllText("$fx\g3-stage.ps1",'# drift')
Refuses { Get-G3LaunchContext $fx $Attempt $LayoutSha256 } 'ERR_G3_SCRIPT_HASH' 'changed entry bytes refuse'
[IO.File]::WriteAllBytes("$fx\g3-stage.ps1",$stageBytes)


# The same verified runtime and exact absolute module paths are used for
# both the launcher preflight and the actual Medium child process.
Assert-BundlePowerShellInstall $PSHOME
$medium = -not (Test-G3LaunchElevated)
if ($medium) { Assert-G3ElevationHost ([IO.Path]::Combine($PSHOME, 'pwsh.exe')) }
$modules = Get-G3OwnerModulePaths
Assert-G3OwnerModuleCustody $modules
Check $true 'actual PowerShell dependency trees and Windows modules pass custody readback'
Refuses { Assert-G3ElevationHost "$fx\pwsh.exe" } 'ERR_BUNDLE_PWSH_PATH' 'checkout-local PowerShell cannot be elevated'
$fakeTree = "$fx\writable-modules"
$null = [IO.Directory]::CreateDirectory($fakeTree)
Refuses { Assert-G3ElevationTree $fakeTree } 'ERR_BUNDLE_PWSH_ACL' 'a Medium-owned module tree refuses'
foreach ($var in 'DOTNET_HOST_TRACE','COREHOST_TRACEFILE','CORECLR_PROFILER','COR_ENABLE_PROFILING','COMPlus_Example','DEVPATH','APPDOMAIN_MANAGER_ASM') {
    $case = "$var refuses before any child starts"
    if ($medium) {
        $old = [Environment]::GetEnvironmentVariable($var)
        try {
            [Environment]::SetEnvironmentVariable($var,'fixture')
            Refuses { Assert-G3ElevationHost ([IO.Path]::Combine($PSHOME, 'pwsh.exe')) } 'ERR_BUNDLE_STARTUP_ENV' $case
        } finally { [Environment]::SetEnvironmentVariable($var,$old) }
    } else {
        # Hosted runners can start with their own .NET settings. Isolate
        # each case so an ambient override cannot make the assertion pass.
        Refuses { Assert-BundleStartupVariables @{ $var = 'fixture' } } 'ERR_BUNDLE_STARTUP_ENV' $case
    }
}

$moduleRoot = "$fx\usermods"
$null = [IO.Directory]::CreateDirectory("$moduleRoot\G3Canary")
Write-Utf8 "$moduleRoot\G3Canary\G3Canary.psm1" 'function Get-G3Canary { "loaded" }'
$poison = @{
    PSModulePath = $moduleRoot
    Path = $fx
    PSExecutionPolicyPreference = 'Bypass'
    windir = $fx
}

function Start-FixtureProcess([string]$File,[string[]]$Arguments,[string]$Directory) {
    $start = [Diagnostics.ProcessStartInfo]::new($File)
    $start.UseShellExecute = $false
    $start.WorkingDirectory = $Directory
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($arg in $Arguments) { $start.ArgumentList.Add($arg) }
    # The harmless child represents a launch that passed the startup gate.
    foreach ($key in @($start.Environment.Keys)) {
        try { Assert-BundleStartupVariables @{ $key = $start.Environment[$key] } }
        catch {
            if ($_.Exception.Message -cne 'ERR_BUNDLE_STARTUP_ENV') { throw }
            $null = $start.Environment.Remove($key)
        }
    }
    foreach ($key in $poison.Keys) { $start.Environment[$key] = $poison[$key] }
    $process = [Diagnostics.Process]::Start($start)
    @{ Process = $process; Out = $process.StandardOutput.ReadToEndAsync(); Err = $process.StandardError.ReadToEndAsync() }
}

function Complete-Fixture($Fixture) {
    try {
        if (-not $Fixture.Process.WaitForExit(20000)) {
            $Fixture.Process.Kill()
            throw 'fixture child timed out'
        }
        @{ Code = $Fixture.Process.ExitCode; Out = $Fixture.Out.GetAwaiter().GetResult(); Err = $Fixture.Err.GetAwaiter().GetResult() }
    } finally { $Fixture.Process.Dispose() }
}

function Start-Fixture($Pins) {
    $args = New-BundleChildArguments $g3OwnerBootstrap $Pins -Policy RemoteSigned
    Start-FixtureProcess ([IO.Path]::Combine($PSHOME, 'pwsh.exe')) $args $fx
}

$probe = "$fx\probe.ps1"
Write-Utf8 $probe @'
param($Pins)
$blocked = $false
try { $null = Get-G3Canary } catch [Management.Automation.CommandNotFoundException] { $blocked = $true }
$required = @('Get-Acl','Get-CimInstance','Get-ScheduledTask','Register-ScheduledTask','Get-NetAdapter',
    'Get-NetIPAddress','Set-DnsClientServerAddress','Initialize-Disk','New-Partition','Get-Partition',
    'Set-Partition','Get-Volume','Format-Volume')
$resolved = @(Get-Command -Name $required)
@{
    blocked = $blocked; resolved = $resolved.Count; expected = $required.Count
    modulePath = $env:PSModulePath; path = $env:Path; cwd = [IO.Directory]::GetCurrentDirectory()
    policy = $env:PSExecutionPolicyPreference; windows = $env:windir
    command = $Pins.command; modules = @($resolved.Source)
} | ConvertTo-Json -Compress
'@
$probePins = @{ entry = $probe; entryHash = Hex ([IO.File]::ReadAllBytes($probe)); modules = $modules; command = $ownerLine }
$result = Complete-Fixture (Start-Fixture $probePins)
Check ($result.Code -eq 0) "shared bootstrap imports every Owner module at Medium ($($result.Err))"
$state = $result.Out | ConvertFrom-Json -AsHashtable
Check ($state.blocked -and $state.modulePath -ceq "$PSHOME\Modules") 'inherited module search and autoload stay disabled'
Check ($state.resolved -eq $state.expected -and $state.modules -contains 'ScheduledTasks') 'real task, CIM, DNS and storage commands resolve'
Check ($state.cwd -ceq $PSHOME -and $state.path -ceq "$PSHOME;$([Environment]::SystemDirectory)") 'child resets working directory and PATH'
Check ($state.policy -ceq 'RemoteSigned' -and $state.windows -ceq [IO.Path]::GetDirectoryName([Environment]::SystemDirectory)) 'child resets inherited script policy and windir'
Check ($state.command -ceq $ownerLine) 'original generated line survives the encoded argument without reconstruction'
[IO.File]::AppendAllText($probe,'# changed after pin')
$result = Complete-Fixture (Start-Fixture $probePins)
Check ($result.Code -eq 1 -and $result.Err.Contains('ERR_BUNDLE_SCRIPT_HASH')) 'child refuses changed held entry bytes'

# Run the real production entry at Medium and verify its token fence.
$realPins = New-G3LaunchPins $ctx 'Owner' $ownerLine ('1' * 32) ([Environment]::TickCount64 + 60000) $modules
Check ($realPins.command -ceq $ownerLine -and $realPins.entryHash -ceq $sessionHash) 'production pins select the real checked session entry and exact Owner line'
if ($medium) {
    $result = Complete-Fixture (Start-Fixture $realPins)
    Check ($result.Code -eq 1 -and $result.Err.Contains('ERR_G3_TOKEN_ELEVATION')) 'production entry cannot create authoritative evidence at Medium'
}

# Substitute the UAC boundary only. The same session implementation runs
# against the current user's SID in test scratch, with harmless payloads.
$fixture = "$fx\session.ps1"
Write-Utf8 $fixture @'
param($Pins)
. (Read-BundleScript $Pins.native $Pins.nativeHash)
. (Read-BundleScript $Pins.session $Pins.sessionHash)
Invoke-G3ElevatedSession $Pins $Pins.directory $Pins.volume $Pins.owner
if ($Pins.ContainsKey('linger')) {
    [IO.File]::WriteAllText($Pins.lingering, 'lock released')
    $until = [Environment]::TickCount64 + 90000
    while (-not [IO.File]::Exists($Pins.linger) -and [Environment]::TickCount64 -lt $until) {
        [Threading.Thread]::Sleep(50)
    }
}
'@
$fixtureHash = Hex ([IO.File]::ReadAllBytes($fixture))
$context = @{ Attempt = $attempt; LayoutSha256 = $layoutSha256; OwnerSid = $userSid }
$evidenceDir = "$fx\evidence"
function FixturePins([string]$Action,[string]$Command,[string]$Dir = $evidenceDir) {
    @{ entry = $fixture; entryHash = $fixtureHash; native = $nativePath; nativeHash = $nativeHash
        session = $sessionPath; sessionHash = $sessionHash; action = $Action; attempt = $attempt
        layout = $layoutSha256; owner = $userSid; nonce = [guid]::NewGuid().ToString('N')
        notAfter = [Environment]::TickCount64 + 60000; command = $Command
        modules = @(); directory = $Dir; volume = $volume }
}

$ops = New-G3LaunchHostOps
$ops.ReadMarkers = {
    param($Path,$Nonce,$Attempt,$Hash,$Sid)
    Read-G3LaunchMarkers $Path $Nonce $Attempt $Hash $Sid $Sid
}
$ops.StartElevated = {
    param($Exe,$Arguments,$Directory)
    $script:ownerChild = Start-FixtureProcess $Exe $Arguments $Directory
    [Diagnostics.Process]::GetProcessById($script:ownerChild.Process.Id)
}
function Watch-Fixture($Pins,[string]$Marker,[int]$Seconds = 10) {
    $now = [Environment]::TickCount64
    Wait-G3LaunchMarker $ops $Pins.directory $Pins.nonce $context $Marker ($now + $Seconds * 1000) ($now + $Seconds * 1000)
}

$restore = FixturePins 'Restore' "Write-Host 'G3_DNS_SETTLED'"
$result = Complete-Fixture (Start-Fixture $restore)
Check ($result.Code -eq 1 -and $result.Err.Contains('ERR_G3_OWNER_NOT_STARTED')) 'Restore cannot overtake an Owner whose approval is pending'

$hold = "$fx\hold"
$ownerCommand = "Write-Host 'G3_VOLUMES_READY'; while (-not [IO.File]::Exists('$hold')) { [Threading.Thread]::Sleep(50) }; " +
    "Write-Host 'G3_DNS_ENTERED expiry=2026-01-01T15:00:00Z'; Write-Host 'G3_DNS_RESTORE_Idempotent'; Write-Host 'G3_DNS_SETTLED'"
$owner = FixturePins 'Owner' $ownerCommand
$owner.linger = "$fx\release-process"
$owner.lingering = "$fx\lock-released"
try {
    Check ((Start-G3Launch $ops $context $owner $evidenceDir) -ceq "G3_LAUNCH_STARTED launch=$($owner.nonce)") 'launcher verifies the real child PID with only UAC substituted'
    Check ((Watch-Fixture $owner 'G3_VOLUMES_READY').State -ceq 'Reached') 'same Owner process forwards step 2 readiness'
    $ownerMarkers = "$evidenceDir\$($owner.nonce).markers"
    Refuses { Read-G3LaunchMarkers $ownerMarkers $owner.nonce $attempt $layoutSha256 $userSid } 'ERR_G3_EVIDENCE' 'production reader refuses Medium-owned marker bytes'
    Refuses { Read-G3LaunchMarkers $ownerMarkers $owner.nonce '0123456789abcdef' $layoutSha256 $userSid $userSid } 'ERR_G3_MARKER_SCHEMA' 'protected marker header is bound to the attempt'
    Refuses { Read-G3LaunchMarkers $ownerMarkers $owner.nonce $attempt ('0' * 64) $userSid $userSid } 'ERR_G3_MARKER_SCHEMA' 'protected marker header is bound to the layout'
    Refuses { Read-G3LaunchMarkers $ownerMarkers ('0' * 32) $attempt $layoutSha256 $userSid $userSid } 'ERR_G3_MARKER_SCHEMA' 'protected marker header is bound to the launch ID'

    $restore = FixturePins 'Restore' "Write-Host 'G3_DNS_SETTLED'"
    $result = Complete-Fixture (Start-Fixture $restore)
    Check ($result.Code -eq 1 -and $result.Err.Contains('ERR_G3_LAUNCH_BUSY')) 'Restore cannot acquire the real Owner lock during step 2'
    Refuses { Watch-Fixture $restore 'G3_DNS_SETTLED' } 'ERR_G3_LAUNCH_BUSY' 'failed Restore publishes no DNS settlement'

    Write-Utf8 $hold 'continue'
    Check ((Watch-Fixture $owner 'G3_DNS_ENTERED').Detail -ceq 'expiry=2026-01-01T15:00:00Z') 'same Owner process forwards step 4 DNS expiry'
    Check ((Watch-Fixture $owner 'G3_DNS_RESTORE_Idempotent').State -ceq 'Reached') 'same Owner process forwards watchdog restoration evidence'
    Check ((Watch-Fixture $owner 'G3_DNS_SETTLED').State -ceq 'Reached') 'same Owner process forwards step 7 DNS settlement'
    Check ((Watch-Fixture $owner 'G3_LAUNCH_EXIT').Detail -ceq 'OK') 'authenticated exit is visible before process termination'

    $end = [Environment]::TickCount64 + 10000
    while (-not [IO.File]::Exists($owner.lingering) -and [Environment]::TickCount64 -lt $end) { Start-Sleep -Milliseconds 50 }
    Check ([IO.File]::Exists($owner.lingering) -and -not $ownerChild.Process.HasExited) 'regression setup has a live Owner with the exclusive lock released'
    $rows = Read-G3LaunchMarkers $ownerMarkers $owner.nonce $attempt $layoutSha256 $userSid $userSid
    Check ((Get-G3ExactProcessState $rows[0].ProcessId $rows[0].StartTicks) -ceq 'Running') 'kernel identity confirms the exact original Owner is still running'
    Check ((Get-G3ExactProcessState $rows[0].ProcessId ($rows[0].StartTicks + 1)) -ceq 'Absent') 'the same PID with another creation time is a different process'

    $null = [IO.Directory]::CreateDirectory("$fx\scratch\launch")
    Write-Utf8 "$fx\scratch\launch\$($owner.nonce).launch.json" '{"action":"Restore"}'
    $sentinel = "$fx\restore-ran"
    $restore = FixturePins 'Restore' "[IO.File]::WriteAllText('$sentinel','ran'); Write-Host 'G3_DNS_SETTLED'"
    $result = Complete-Fixture (Start-Fixture $restore)
    Check ($result.Code -eq 1 -and $result.Err.Contains('ERR_G3_LAUNCH_ACTIVE') -and
        -not [IO.File]::Exists($sentinel)) 'disguised Medium launch record and authenticated exit cannot bypass the locked PID recheck'
} finally {
    Write-Utf8 $hold 'continue'
    Write-Utf8 $owner.linger 'exit'
    if ($null -ne (Get-Variable -Name ownerChild -ErrorAction SilentlyContinue)) {
        $ownerExit = Complete-Fixture $ownerChild
    }
}
Check ($ownerExit.Code -eq 0) 'original Owner process exits cleanly'
Check ((Get-G3ExactProcessState $rows[0].ProcessId $rows[0].StartTicks) -ceq 'Absent') 'original Owner identity is now absent'
$restore = FixturePins 'Restore' "[IO.File]::WriteAllText('$sentinel','ran'); Write-Host 'G3_DNS_SETTLED'"
$result = Complete-Fixture (Start-Fixture $restore)
Check ($result.Code -eq 0 -and [IO.File]::Exists($sentinel)) 'Restore proceeds after the exact original Owner exits'
Check ((Watch-Fixture $restore 'G3_DNS_SETTLED').State -ceq 'Reached') 'successful Restore forwards DNS settlement'
$ownerAgain = FixturePins 'Owner' "throw 'ERR_FIXTURE_RAN'"
$result = Complete-Fixture (Start-Fixture $ownerAgain)
Check ($result.Code -eq 1 -and $result.Err.Contains('ERR_G3_OWNER_CLAIMED')) 'a delayed second Owner cannot claim an already used attempt'

$stale = FixturePins 'Owner' "throw 'ERR_FIXTURE_RAN'" "$fx\stale"
$stale.notAfter = [Environment]::TickCount64 - 1
$result = Complete-Fixture (Start-Fixture $stale)
Check ($result.Code -eq 1 -and $result.Err.Contains('ERR_G3_LAUNCH_STALE') -and
    -not [IO.File]::Exists("$($stale.directory)\owner.lock")) 'an expired approval cannot claim Owner or enter its payload'
$occupied = "$fx\medium-owned"
$null = [IO.Directory]::CreateDirectory($occupied)
$result = Complete-Fixture (Start-Fixture (FixturePins 'Owner' "throw 'ERR_FIXTURE_RAN'" $occupied))
Check ($result.Code -eq 1 -and $result.Err.Contains('ERR_G3_EVIDENCE')) 'a pre-planted directory with inherited ACLs cannot serve as lock custody'
$junction = "$fx\reparse"
$null = New-Item -ItemType Junction -Path $junction -Target $evidenceDir
$result = Complete-Fixture (Start-Fixture (FixturePins 'Restore' "throw 'ERR_FIXTURE_RAN'" $junction))
Check ($result.Code -eq 1 -and $result.Err.Contains('ERR_G3_EVIDENCE')) 'a reparse evidence directory cannot stand in for the protected one'

$ops.StartElevated = { throw [ComponentModel.Win32Exception]::new(1223) }
$pending = FixturePins 'Owner' "throw 'ERR_FIXTURE_RAN'"
Refuses { Start-G3Launch $ops $context $pending $evidenceDir } 'ERR_G3_UAC_DENIED' 'UAC denial is reported distinctly'
$ops.StartElevated = { throw [ComponentModel.Win32Exception]::new(2) }
Refuses { Start-G3Launch $ops $context $pending $evidenceDir } 'ERR_G3_LAUNCH_FAILED' 'launch failure is reported distinctly'
$missing = FixturePins 'Owner' "throw 'ERR_FIXTURE_RAN'"
$missing.notAfter = [Environment]::TickCount64
Refuses { Watch-Fixture $missing 'G3_LAUNCH_STARTED' 0 } 'ERR_G3_LAUNCH_NO_START' 'missing start evidence fails closed'

$docs = Join-Path $testRoot '..\..\docs'
foreach ($doc in @('g3-staging-run-sheet.md','dev-host-setup.md')) {
    $text = [IO.File]::ReadAllText((Join-Path $docs $doc))
    foreach ($block in [regex]::Matches($text,'(?ms)^[ \t]*```powershell\r?\n(.*?)^[ \t]*```')) {
        $tokens = $null
        $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseInput($block.Groups[1].Value,[ref]$tokens,[ref]$errors)
        if ($errors.Count) { throw "FAIL $doc PowerShell block at offset $($block.Index): $($errors[0].Message)" }
    }
}
Check $true 'run sheet and host setup PowerShell blocks parse'

"$count deterministic G3 launch checks passed"
