#Requires -Version 7.4
# Unprivileged checks for the click-only G3 launchers and route drift. UAC, route
# inventory and process state are mocked. The encoded wrapper runs for real in a
# non-elevated child pwsh. Nothing here elevates or changes host networking.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ScratchRoot)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$testRoot = $PSScriptRoot
$testScratch = $ScratchRoot
. "$testRoot/g3-launch.ps1"
. "$testRoot/g3-route-drift.ps1"
$ErrorActionPreference = 'Stop'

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

function Select-Function([string]$Leaf,[string]$Name) {
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile("$testRoot/$Leaf",[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw "FAIL parsing $Leaf" }
    $node = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Name },$true)
    if ($null -eq $node) { throw "Fixture function missing: $Name" }
    [scriptblock]::Create($node.Extent.Text)
}

function Write-Utf8([string]$Path,[string]$Text) {
    [IO.File]::WriteAllBytes($Path,[Text.UTF8Encoding]::new($false).GetBytes($Text))
}

$fx = [IO.Path]::GetFullPath((Join-Path $testScratch ('g3l' + [guid]::NewGuid().ToString('N').Substring(0,12))))
if ((Get-Item -LiteralPath $testScratch -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe test scratch' }
$null = New-Item -ItemType Directory -Path $fx,"$fx\private","$fx\launch"
$pwsh = [Environment]::ProcessPath

# --- Exact generated Owner and Restore commands --------------------------------------
$Attempt = 'fedcba9876543210'
. (Select-Function 'g3-stage.ps1' 'Get-G3BootstrapCommand')
$stageBytes = [IO.File]::ReadAllBytes("$testRoot/g3-stage.ps1")
[IO.File]::WriteAllBytes("$fx\g3-stage.ps1",$stageBytes)
$stagePin = Get-G3LaunchSha256 $stageBytes
$layoutText = ([ordered]@{ version = 1; attempt = $Attempt; scripts = [ordered]@{ 'g3-stage.ps1' = $stagePin } } | ConvertTo-Json -Compress) + "`n"
Write-Utf8 "$fx\private\layout.json" $layoutText
$LayoutSha256 = Get-G3LaunchSha256 ([Text.UTF8Encoding]::new($false).GetBytes($layoutText))
$ownerLine = Get-G3BootstrapCommand "$fx\g3-stage.ps1" $stagePin 'Owner'
$restoreLine = Get-G3BootstrapCommand "$fx\g3-stage.ps1" $stagePin 'Restore'
$commands = [ordered]@{}
foreach ($commandMode in @('Stage','Test','Status','Recover','Restore')) { $commands[$commandMode] = Get-G3BootstrapCommand "$fx\g3-stage.ps1" $stagePin $commandMode }
Write-Utf8 "$fx\private\commands.json" ($commands | ConvertTo-Json -Compress)

$ctx = Get-G3LaunchContext $fx $Attempt $LayoutSha256
Check ((Resolve-G3OwnerCommand $ctx $ownerLine) -ceq $ownerLine) 'printed Owner line matches the reviewed generator byte for byte'
Refuses { Resolve-G3OwnerCommand $ctx $restoreLine } 'ERR_G3_LAUNCH_COMMAND' 'Restore line offered as Owner refuses'
Refuses { Resolve-G3OwnerCommand $ctx ($ownerLine + ' ') } 'ERR_G3_LAUNCH_COMMAND' 'altered Owner line refuses'
Refuses { Resolve-G3OwnerCommand $ctx $ownerLine.Replace("'Stop'",'"Stop"') } 'ERR_G3_LAUNCH_COMMAND' 'changed quoting refuses'
Refuses { Resolve-G3OwnerCommand $ctx $ownerLine.Replace($Attempt,'0123456789abcdef') } 'ERR_G3_LAUNCH_COMMAND' 'another attempt line refuses'
Refuses { Resolve-G3OwnerCommand $ctx '' } 'ERR_G3_LAUNCH_COMMAND' 'missing Owner line refuses'
Refuses { Get-G3LaunchContext $fx $Attempt ('0' * 64) } 'ERR_G3_LAYOUT_HASH' 'wrong layout digest refuses'
Refuses { Get-G3LaunchContext $fx '0123456789abcdef' $LayoutSha256 } 'ERR_G3_SCHEMA' 'layout for another attempt refuses'
$resolved = Resolve-G3RestoreCommand $ctx
Check ($resolved.Restore -ceq $restoreLine -and $resolved.Status -ceq $commands.Status) 'Restore matches commands.json and the generator'
$commands.Restore = $restoreLine.Replace('-Action Restore','-Action Owner')
Write-Utf8 "$fx\private\commands.json" ($commands | ConvertTo-Json -Compress)
Refuses { Resolve-G3RestoreCommand $ctx } 'ERR_G3_LAUNCH_COMMAND' 'tampered stored Restore refuses'
$commands.Restore = $restoreLine
$commands.Extra = 'x'
Write-Utf8 "$fx\private\commands.json" ($commands | ConvertTo-Json -Compress)
Refuses { Resolve-G3RestoreCommand $ctx } 'ERR_G3_SCHEMA' 'commands.json with an extra entry refuses'
$commands.Remove('Extra')
Write-Utf8 "$fx\private\commands.json" ($commands | ConvertTo-Json -Compress)
[IO.File]::AppendAllText("$fx\g3-stage.ps1",'# drift')
Refuses { Get-G3LaunchContext $fx $Attempt $LayoutSha256 } 'ERR_G3_SCRIPT_HASH' 'changed entry bytes refuse'
[IO.File]::WriteAllBytes("$fx\g3-stage.ps1",$stageBytes)

# --- Encoded wrapper, run for real without elevation -------------------------------------
function Invoke-Wrapper([string]$Nonce,[string]$Command,[long]$NotAfterTicks,[string]$Dir = "$fx\launch") {
    $arguments = Get-G3ElevatedArguments (New-G3ElevatedWrapper $Dir $Nonce $Command $NotAfterTicks)
    $null = & $pwsh @arguments 2>&1
    $LASTEXITCODE
}
$fileOps = New-G3LaunchHostOps $pwsh
$entry = "$fx\entry.ps1"
$entryText = @'
param($Action,$Attempt,$LayoutSha256)
Write-Host 'G3_VOLUMES_READY'
Write-Host 'progress D:\ArxcovoData\private-detail 12.000 GiB'
Write-Host 'G3_LAUNCH_EXIT OK'
Write-Output 'G3_DNS_ENTERED expiry=2026-01-01T15:00:00Z'
Write-Host 'G3_DNS_RESTORE_Restored'
Write-Host 'G3_DNS_SETTLED'
'@
Write-Utf8 $entry $entryText
$entryCommand = Get-G3BootstrapCommand $entry (Get-G3LaunchSha256 ([IO.File]::ReadAllBytes($entry))) 'Owner'
$args1 = Get-G3ElevatedArguments (New-G3ElevatedWrapper "$fx\launch" ('a' * 32) $entryCommand 0)
Check ('-NoProfile' -cin $args1 -and '-NonInteractive' -cin $args1 -and $args1[-2] -ceq '-EncodedCommand' -and $args1.Count -eq 5) 'launch arguments are fixed and non-interactive'
$future = [DateTime]::UtcNow.AddMinutes(10).Ticks
Check ((Invoke-Wrapper ('1' * 32) $entryCommand $future) -eq 0) 'wrapper runs the exact hash-pinned command'
$markerText = & $fileOps.ReadMarkerText "$fx\launch\$('1' * 32).markers"
$rows = ConvertFrom-G3MarkerText $markerText
Check ((($rows | ForEach-Object Token) -join ',') -ceq 'G3_LAUNCH_STARTED,G3_VOLUMES_READY,G3_DNS_ENTERED,G3_DNS_RESTORE_Restored,G3_DNS_SETTLED,G3_LAUNCH_EXIT') 'markers record progress in order'
Check ($markerText -notmatch 'private-detail|GiB' -and @($rows | Where-Object Token -ceq 'G3_LAUNCH_EXIT').Count -eq 1) 'only marker lines are recorded and a forged exit is dropped'
$entered = Wait-G3LaunchMarker $fileOps "$fx\launch\$('1' * 32).markers" 'G3_DNS_ENTERED' 5 5
Check ($entered.Detail -ceq 'expiry=2026-01-01T15:00:00Z') 'agent observes DNS entry and expiry at Medium'
Check ((Wait-G3LaunchMarker $fileOps "$fx\launch\$('1' * 32).markers" 'G3_LAUNCH_EXIT' 5 5).Detail -ceq 'OK') 'agent observes a clean exit'

Write-Utf8 $entry "param(`$Action,`$Attempt,`$LayoutSha256)`nWrite-Host 'G3_VOLUMES_READY'`nthrow 'ERR_G3_AGENT_READY_TIMEOUT'`n"
$entryCommand = Get-G3BootstrapCommand $entry (Get-G3LaunchSha256 ([IO.File]::ReadAllBytes($entry))) 'Owner'
Check ((Invoke-Wrapper ('2' * 32) $entryCommand $future) -eq 1) 'payload error exits non-zero'
Check ((Wait-G3LaunchMarker $fileOps "$fx\launch\$('2' * 32).markers" 'G3_VOLUMES_READY' 5 5).State -ceq 'Reached') 'volumes ready is visible before Stage'
Refuses { Wait-G3LaunchMarker $fileOps "$fx\launch\$('2' * 32).markers" 'G3_DNS_ENTERED' 5 5 } 'ERR_G3_AGENT_READY_TIMEOUT' 'missed Stage readiness surfaces the owner error code'

$sentinel = "$fx\stale-ran"
Write-Utf8 $entry "param(`$Action,`$Attempt,`$LayoutSha256)`n[IO.File]::WriteAllText('$sentinel','x')`n"
$entryCommand = Get-G3BootstrapCommand $entry (Get-G3LaunchSha256 ([IO.File]::ReadAllBytes($entry))) 'Owner'
Check ((Invoke-Wrapper ('3' * 32) $entryCommand ([DateTime]::UtcNow.AddMinutes(-1).Ticks)) -eq 1 -and -not [IO.File]::Exists($sentinel)) 'stale late UAC approval runs nothing'
Refuses { Wait-G3LaunchMarker $fileOps "$fx\launch\$('3' * 32).markers" 'G3_LAUNCH_EXIT' 5 5 } 'ERR_G3_LAUNCH_STALE' 'stale launch reports its code'
$before = [IO.File]::ReadAllText("$fx\launch\$('3' * 32).markers")
Check ((Invoke-Wrapper ('3' * 32) $entryCommand $future) -ne 0 -and [IO.File]::ReadAllText("$fx\launch\$('3' * 32).markers") -ceq $before -and -not [IO.File]::Exists($sentinel)) 'reused launch nonce refuses without overwriting markers'

Write-Utf8 $entry "param(`$Action,`$Attempt,`$LayoutSha256)`n`$null = Read-Host 'owner input'`n"
$entryCommand = Get-G3BootstrapCommand $entry (Get-G3LaunchSha256 ([IO.File]::ReadAllBytes($entry))) 'Owner'
Check ((Invoke-Wrapper ('4' * 32) $entryCommand $future) -eq 1) 'a console prompt fails instead of waiting for input'
Refuses { Wait-G3LaunchMarker $fileOps "$fx\launch\$('4' * 32).markers" 'G3_LAUNCH_EXIT' 5 5 } 'ERR_G3_LAUNCH_PAYLOAD' 'prompt failure is reported'

$jtarget = "$fx\jtarget"
$null = New-Item -ItemType Directory -Path $jtarget
$null = New-Item -ItemType Junction -Path "$fx\jlaunch" -Target $jtarget
Check ((Invoke-Wrapper ('5' * 32) $entryCommand $future "$fx\jlaunch") -eq 3 -and
    @(Get-ChildItem -LiteralPath $jtarget -Force).Count -eq 0) 'elevated wrapper refuses a reparse launch directory'

# --- Launch, denied UAC and launch failure (mocked) ----------------------------------
$clock = @{ T = [DateTimeOffset]::new(2026,1,1,12,0,0,[TimeSpan]::Zero) }
$mock = @{ Markers = @{}; Records = @{}; Process = @{}; Lines = [Collections.Generic.List[string]]::new(); Started = $null
    Leaves = @{}; Status = 'Absent' }
function New-MockOps {
    @{
        Now = { $clock.T }
        Sleep = { param([int]$Ms) $clock.T = $clock.T.AddMilliseconds($Ms) }
        Emit = { param([string]$Line) $mock.Lines.Add($Line) }
        NewNonce = { 'e' * 32 }
        StartElevated = { param([string]$Exe,[string[]]$Arguments) & $mock.Started $Exe $Arguments }
        ProcessState = { param([int]$Id,[long]$StartTicks) $s = $mock.Process[$Id]; if ($s -is [scriptblock]) { & $s } else { $s } }
        ReadMarkerText = { param([string]$Path) if ($mock.Markers.ContainsKey($Path)) { $mock.Markers[$Path] } else { '' } }
        ListLaunchRecords = { param([string]$Dir) @($mock.Records.Keys | Sort-Object) }
        ReadRecordText = { param([string]$Path) $mock.Records[$Path] }
        WriteRecord = { param([string]$Path,[string]$Text) if ($mock.Records.ContainsKey($Path)) { throw 'exists' }; $mock.Records[$Path] = $Text }
        LeafExists = { param([string]$Path) $mock.Leaves.ContainsKey($Path) }
        RunMedium = { param([string]$Command) if ($mock.Status -ceq 'THROW') { throw 'status' }; $mock.Status }
    }
}
function Line([string]$Token) { "2026-01-01T12:00:00.000Z $Token`n" }
$ld = 'D:\ArxcovoData\g3\fedcba9876543210\scratch\launch'
$ops = New-MockOps
$mock.Started = { throw [InvalidOperationException]::new('denied',[ComponentModel.Win32Exception]::new(1223)) }
Refuses { Start-G3Launch $ops $ld 'C:\pwsh.exe' @{ action = 'Owner' } ('e' * 32) $ownerLine $clock.T.AddMinutes(10) } 'ERR_G3_UAC_DENIED' 'denied UAC is reported distinctly'
Check ($mock.Records.ContainsKey("$ld\$('e' * 32).launch.json") -and $mock.Lines[0] -ceq "G3_LAUNCH_PENDING launch=$('e' * 32)") 'launch record and nonce precede the UAC prompt'
$mock.Records.Clear()
$mock.Started = { throw [ComponentModel.Win32Exception]::new(2) }
Refuses { Start-G3Launch $ops $ld 'C:\pwsh.exe' @{ action = 'Owner' } ('e' * 32) $ownerLine $clock.T.AddMinutes(10) } 'ERR_G3_LAUNCH_FAILED' 'launch failure is reported'
$mock.Records.Clear()
$mock.Started = { 4242 }
Refuses { Start-G3Launch $ops $ld 'C:\pwsh.exe' @{ action = 'Owner' } ('e' * 32) $ownerLine $clock.T.AddMinutes(10) } 'ERR_G3_LAUNCH_NO_START' 'elevated process that never starts the wrapper times out'
$mock.Records.Clear()
$mock.Markers["$ld\$('e' * 32).markers"] = Line 'G3_LAUNCH_STARTED pid=4243 start=7'
$mock.Process[4243] = 'Running'
Refuses { Start-G3Launch $ops $ld 'C:\pwsh.exe' @{ action = 'Owner' } ('e' * 32) $ownerLine $clock.T.AddMinutes(10) } 'ERR_G3_LAUNCH_IDENTITY' 'markers from another process refuse'
$mock.Records.Clear()
$captured = @{}
$mock.Started = { param($Exe,$Arguments) $captured.Exe = $Exe; $captured.Args = $Arguments; 4243 }
$started = Start-G3Launch $ops $ld 'C:\pwsh.exe' @{ action = 'Owner' } ('e' * 32) $ownerLine $clock.T.AddMinutes(10)
$record = $mock.Records["$ld\$('e' * 32).launch.json"] | ConvertFrom-Json -AsHashtable
$decoded = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($captured.Args[-1]))
Check ($started.Nonce -ceq ('e' * 32) -and $captured.Exe -ceq 'C:\pwsh.exe' -and
    $record.command_sha256 -ceq (Get-G3LaunchSha256 ([Text.Encoding]::UTF8.GetBytes($ownerLine))) -and
    $decoded.Contains((ConvertTo-G3SingleQuoted $ownerLine),[StringComparison]::Ordinal)) 'successful launch embeds the exact Owner line'

$pf = "$fx\pf"
$null = New-Item -ItemType Directory -Path "$pf\PowerShell\7"
Write-Utf8 "$pf\PowerShell\7\pwsh.exe" 'x'
Check ((Assert-G3TrustedPwsh "$pf\PowerShell\7\pwsh.exe" $pf) -ceq "$pf\PowerShell\7\pwsh.exe") 'trusted absolute pwsh accepted'
foreach ($bad in @('pwsh.exe',"$fx\pwsh.exe","$pf\PowerShell\7\powershell.exe","$pf\PowerShell\7\missing\pwsh.exe")) {
    Refuses { Assert-G3TrustedPwsh $bad $pf } 'ERR_G3_LAUNCH_PWSH' 'untrusted PowerShell executable refuses'
}

# --- Progress, loss and timeout -------------------------------------------------------------
$mp = "$ld\$('f' * 32).markers"
$mock.Markers[$mp] = (Line 'G3_LAUNCH_STARTED pid=77 start=9') + (Line 'G3_VOLUMES_READY') + '2026-01-01T12:00:00.000Z G3_DNS_ENT'
$mock.Process[77] = 'Running'
Check ((Wait-G3LaunchMarker $ops $mp 'G3_VOLUMES_READY' 10 10).State -ceq 'Reached') 'partially written tail is ignored'
Refuses { Wait-G3LaunchMarker $ops $mp 'G3_DNS_ENTERED' 10 10 } 'ERR_G3_LAUNCH_TIMEOUT' 'marker wait times out while the session runs'
$mock.Process[77] = 'Inconclusive'
Refuses { Wait-G3LaunchMarker $ops $mp 'G3_DNS_ENTERED' 10 10 } 'ERR_G3_LAUNCH_TIMEOUT' 'inconclusive process state never counts as loss'
$mock.Process[77] = 'Absent'
Refuses { Wait-G3LaunchMarker $ops $mp 'G3_DNS_ENTERED' 10 10 } 'ERR_G3_LAUNCH_LOST' 'exact process absence without an exit marker is a lost console'
$mock.Markers[$mp] = (Line 'G3_LAUNCH_STARTED pid=77 start=9') + (Line 'G3_VOLUMES_READY')
$mock.Process[77] = { $mock.Markers[$mp] += (Line 'G3_DNS_ENTERED expiry=2026-01-01T15:00:00Z') + (Line 'G3_LAUNCH_EXIT OK'); 'Absent' }
Check ((Wait-G3LaunchMarker $ops $mp 'G3_DNS_ENTERED' 10 10).Detail -ceq 'expiry=2026-01-01T15:00:00Z') 'final markers are re-read after the process exits'
$mock.Process[77] = 'Absent'
$mock.Markers[$mp] = (Line 'G3_LAUNCH_STARTED pid=77 start=9') + (Line 'G3_LAUNCH_EXIT OK')
Refuses { Wait-G3LaunchMarker $ops $mp 'G3_DNS_ENTERED' 10 10 } 'ERR_G3_MARKER_MISSING' 'clean exit without the expected marker refuses'
$mock.Markers[$mp] = (Line 'G3_LAUNCH_STARTED pid=77 start=9') + (Line 'G3_LAUNCH_EXIT OK') + (Line 'G3_DNS_SETTLED')
Refuses { Wait-G3LaunchMarker $ops $mp 'G3_DNS_SETTLED' 10 10 } 'ERR_G3_MARKER_SCHEMA' 'marker after exit refuses'
$mock.Markers[$mp] = (Line 'G3_VOLUMES_READY')
Refuses { Wait-G3LaunchMarker $ops $mp 'G3_VOLUMES_READY' 10 10 } 'ERR_G3_MARKER_SCHEMA' 'markers without the launch identity refuse'
$mock.Markers[$mp] = (Line 'G3_LAUNCH_STARTED pid=77 start=9') + "2026-01-01T12:00:00.000Z G3_DNS_ENTERED D:\private`n"
Refuses { Wait-G3LaunchMarker $ops $mp 'G3_DNS_ENTERED' 10 10 } 'ERR_G3_MARKER_SCHEMA' 'marker detail outside the closed grammar refuses'

# --- Restore after a lost console -----------------------------------------------------------
$root = 'D:\ArxcovoData\g3\fedcba9876543210'
$mock.Records.Clear()
$mock.Records["$ld\$('f' * 32).launch.json"] = (@{ nonce = 'f' * 32; action = 'Owner' } | ConvertTo-Json -Compress)
$mock.Markers[$mp] = (Line 'G3_LAUNCH_STARTED pid=77 start=9') + (Line 'G3_DNS_ENTERED expiry=2026-01-01T15:00:00Z')
$mock.Process[77] = 'Running'
$mock.Leaves["$root\private\test-ended.json"] = $true
Refuses { Assert-G3RestoreReady $ops $root $ld 'status' } 'ERR_G3_LAUNCH_ACTIVE' 'Restore refuses while the Owner session runs'
$mock.Process[77] = 'Inconclusive'
Refuses { Assert-G3RestoreReady $ops $root $ld 'status' } 'ERR_G3_LAUNCH_INCONCLUSIVE' 'Restore refuses when Owner absence is unproven'
$mock.Process[77] = 'Absent'
Assert-G3RestoreReady $ops $root $ld 'status'
Check $true 'Restore proceeds after exact Owner absence, Recover and TEST absence'
$mock.Status = 'Active'
Refuses { Assert-G3RestoreReady $ops $root $ld 'status' } 'ERR_G3_TEST_EXIT_UNCONFIRMED' 'Restore refuses while TEST is active'
$mock.Status = 'THROW'
Refuses { Assert-G3RestoreReady $ops $root $ld 'status' } 'ERR_G3_TEST_EXIT_UNCONFIRMED' 'Restore refuses when TEST status fails'
$mock.Status = 'Absent'
$mock.Leaves.Clear()
Refuses { Assert-G3RestoreReady $ops $root $ld 'status' } 'ERR_G3_RECOVER_FIRST' 'Restore requires Medium Recover first'
$mock.Leaves["$root\private\test-ended.json"] = $true
$mock.Markers[$mp] += Line 'G3_LAUNCH_EXIT ERR_G3_CONFIRM_WATCHDOG_RESTORE'
$mock.Process[77] = 'Running'
Assert-G3RestoreReady $ops $root $ld 'status'
Check $true 'an Owner session with an exit marker no longer blocks Restore'
$mock.Records["$ld\zz.launch.json"] = '{}'
Refuses { Assert-G3RestoreReady $ops $root $ld 'status' } 'ERR_G3_LAUNCH_RECORD' 'unexpected launch record refuses'
$mock.Records.Remove("$ld\zz.launch.json")

# --- Route plan -------------------------------------------------------------------------
function PlanBytes($Plan) { ,([Text.UTF8Encoding]::new($false).GetBytes(($Plan | ConvertTo-Json -Compress))) }
function NewPlan {
    [ordered]@{ version = 1; attempt = $Attempt; receiver_ipv4 = '198.51.100.7'; drift_interface_index = 23
        drift_next_hop_ipv4 = '192.0.2.1'; baseline_interface_index = 7; baseline_next_hop_ipv4 = '203.0.113.1'; observe_seconds = 240 }
}
$planBytes = PlanBytes (NewPlan)
$planSha = Get-G3LaunchSha256 $planBytes
$plan = ConvertFrom-G3RoutePlan $planBytes $planSha
Check ($plan.Prefix -ceq '198.51.100.7/32' -and $plan.DriftIf -eq 23 -and $plan.BaseHop -ceq '203.0.113.1') 'closed route plan parses'
Refuses { ConvertFrom-G3RoutePlan $planBytes ('0' * 64) } 'ERR_G3_ROUTE_PLAN_HASH' 'route plan digest mismatch refuses'
foreach ($case in @(
    @{ k = 'extra'; v = 1 }, @{ k = 'drift_interface_index'; v = 7 }, @{ k = 'observe_seconds'; v = 10 },
    @{ k = 'observe_seconds'; v = 600 }, @{ k = 'receiver_ipv4'; v = '198.051.100.7' }, @{ k = 'drift_next_hop_ipv4'; v = '0.0.0.0' },
    @{ k = 'drift_interface_index'; v = '23' }, @{ k = 'attempt'; v = 'ABCDEF9876543210' })) {
    $p = NewPlan
    $p[$case.k] = $case.v
    $b = PlanBytes $p
    Refuses { ConvertFrom-G3RoutePlan $b (Get-G3LaunchSha256 $b) } 'ERR_G3_ROUTE_PLAN' "route plan refuses bad $($case.k)"
}
$dup = [Text.Encoding]::UTF8.GetBytes(([Text.Encoding]::UTF8.GetString($planBytes)).TrimEnd('}') + ',"version":1}')
Refuses { ConvertFrom-G3RoutePlan $dup (Get-G3LaunchSha256 $dup) } 'ERR_G3_ROUTE_PLAN' 'duplicate route plan member refuses'

# --- Route apply/restore against a mocked route inventory -------------------------------
$net = @{}
function Reset-Net {
    $net.Routes = [Collections.Generic.List[hashtable]]::new()
    $net.Routes.Add(@{ Prefix = '0.0.0.0/0'; InterfaceIndex = 7; NextHop = '203.0.113.1'; Store = 'ActiveStore' })
    $net.Removed = [Collections.Generic.List[hashtable]]::new()
    $net.Emitted = [Collections.Generic.List[string]]::new()
    $net.Signals = @{}
    $net.SignalAfterPolls = -1
    $net.Polls = 0
    $net.NewCalls = 0
    $net.NewRoute = { param($Prefix,$If,$Hop) $r = @{ Prefix = $Prefix; InterfaceIndex = $If; NextHop = $Hop; Store = 'ActiveStore' }; $net.Routes.Add($r); $r }
    $net.RemoveRoute = { param($Route) $null = $net.Routes.Remove($Route); $net.Removed.Add($Route) }
    $net.Select = $null
    $net.InventoryFails = $false
    $net.RestoredAt = $null
    $clock.T = [DateTimeOffset]::new(2026,1,1,12,0,0,[TimeSpan]::Zero)
}
$routeOps = @{
    Now = { $clock.T }
    Sleep = { param([int]$Ms) $clock.T = $clock.T.AddMilliseconds($Ms) }
    SelectRoute = {
        param([string]$Receiver)
        if ($net.Select) { return (& $net.Select $Receiver) }
        $exact = @($net.Routes | Where-Object { $_.Prefix -ceq "$Receiver/32" -and $_.Store -ceq 'ActiveStore' })
        if ($exact.Count) { $exact[0] } else { $net.Routes[0] }
    }
    GetPrefixRoutes = { param([string]$Prefix) if ($net.InventoryFails) { throw 'cim' }; @($net.Routes | Where-Object { $_.Prefix -ceq $Prefix }) }
    NewRoute = { param($Prefix,$If,$Hop) $net.NewCalls++; & $net.NewRoute $Prefix $If $Hop }
    RemoveRoute = { param($Route) & $net.RemoveRoute $Route }
    SignalPresent = {
        param([string]$Name)
        if ($Name -ceq 'observed') { $net.Polls++ }
        if ($net.SignalAfterPolls -ge 0 -and $net.Polls -gt $net.SignalAfterPolls -and $net.Signals.ContainsKey($Name)) { return $true }
        $false
    }
    Emit = { param([string]$Marker) if ($Marker -ceq 'G3_ROUTE_RESTORED') { $net.RestoredAt = $clock.T }; $net.Emitted.Add($Marker) }
}
$notAfter = [DateTimeOffset]::new(2026,1,1,12,2,0,[TimeSpan]::Zero)
$restoreBy = [DateTimeOffset]::new(2026,1,1,12,12,0,[TimeSpan]::Zero)
function Emitted { $net.Emitted -join ',' }

Reset-Net
$other = @{ Prefix = '198.51.100.8/32'; InterfaceIndex = 23; NextHop = '192.0.2.1'; Store = 'ActiveStore' }
$net.Routes.Add($other)
$net.Signals.observed = $true
$net.SignalAfterPolls = 3
Check ((Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy) -ceq 'RESTORED') 'observed drift applies and restores'
Check ((Emitted) -ceq 'G3_ROUTE_BASELINE_OK,G3_ROUTE_APPLIED,G3_ROUTE_OBSERVED,G3_ROUTE_RESTORED') 'route markers are ordered for the observer'
Check ($net.Removed.Count -eq 1 -and $net.Removed[0].Prefix -ceq '198.51.100.7/32' -and $net.Routes.Contains($other) -and $net.Routes.Count -eq 2) 'exact restore removes only the created route'

Reset-Net
$net.Select = { param($r) @{ Prefix = '0.0.0.0/0'; InterfaceIndex = 9; NextHop = '203.0.113.1' } }
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_BASELINE' 'baseline interface mismatch refuses before mutation'
Check ($net.NewCalls -eq 0 -and (Emitted) -ceq '') 'no route is created on baseline mismatch'
Reset-Net
$net.Select = { param($r) @{ Prefix = '0.0.0.0/0'; InterfaceIndex = 7; NextHop = '203.0.113.9' } }
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_BASELINE' 'baseline next-hop mismatch refuses'
Reset-Net
$net.Routes.Add(@{ Prefix = '198.51.100.7/32'; InterfaceIndex = 23; NextHop = '192.0.2.1'; Store = 'PersistentStore' })
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_EXISTS' 'pre-existing route for the prefix refuses'
Check ($net.NewCalls -eq 0 -and $net.Removed.Count -eq 0) 'a pre-existing route is never removed'
Reset-Net
$net.InventoryFails = $true
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_INVENTORY' 'route inventory failure refuses'

Reset-Net
$net.NewRoute = { param($Prefix,$If,$Hop) throw 'New-NetRoute failed' }
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_APPLY' 'apply failure refuses'
Check ((Emitted) -ceq 'G3_ROUTE_BASELINE_OK,G3_ROUTE_ABSENT' -and $net.Removed.Count -eq 0) 'apply failure verifies the baseline without removing anything'
Reset-Net
$net.NewRoute = { param($Prefix,$If,$Hop) $net.Routes.Add(@{ Prefix = $Prefix; InterfaceIndex = $If; NextHop = $Hop; Store = 'ActiveStore' }); throw 'late failure' }
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_APPLY' 'apply failure after partial creation refuses'
Check ($net.Removed.Count -eq 1 -and (Emitted) -ceq 'G3_ROUTE_BASELINE_OK,G3_ROUTE_RESTORED') 'partially created exact route is removed'

Reset-Net
$net.Select = { param($r) $net.Routes[0] }
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_READBACK' 'readback refuses when Windows does not select the drift route'
Check ($net.Removed.Count -eq 1 -and (Emitted) -ceq 'G3_ROUTE_BASELINE_OK,G3_ROUTE_RESTORED') 'readback failure restores before reporting'
Reset-Net
$net.NewRoute = { param($Prefix,$If,$Hop) $r = @{ Prefix = $Prefix; InterfaceIndex = $If; NextHop = '192.0.2.99'; Store = 'ActiveStore' }; $net.Routes.Add($r); $r }
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_RESTORE_DRIFT' 'readback mismatch on the created row refuses blind removal'
Check ($net.Removed.Count -eq 0) 'a route that does not match the plan is left for owner reconciliation'

Reset-Net
$timing = Get-G3RouteTiming $clock.T $clock.T.AddMinutes(15) 240
Check ($timing.ApplyNotAfter -eq $clock.T.AddSeconds(120) -and $timing.RestoreBy -eq $clock.T.AddMinutes(12)) 'route timing reserves UAC, restore and publish margins'
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_OBSERVE_TIMEOUT' 'missing observation signal times out'
Check ((Emitted) -ceq 'G3_ROUTE_BASELINE_OK,G3_ROUTE_APPLIED,G3_ROUTE_DEADLINE,G3_ROUTE_RESTORED' -and
    $net.RestoredAt -le $clock.T -and $net.Routes.Count -eq 1) 'observation timeout restores the route'
Reset-Net
$p = NewPlan
$p.observe_seconds = 480
$b = PlanBytes $p
$longPlan = ConvertFrom-G3RoutePlan $b (Get-G3LaunchSha256 $b)
$captureDeadline = $clock.T.AddSeconds(900)
$timing = Get-G3RouteTiming $clock.T $captureDeadline 480
$clock.T = $clock.T.AddSeconds(110)
Refuses { Invoke-G3RouteApply $longPlan $routeOps $timing.ApplyNotAfter $timing.RestoreBy } 'ERR_G3_ROUTE_OBSERVE_TIMEOUT' 'latest admissible apply still times out inside the window'
Check ($null -ne $net.RestoredAt -and $net.RestoredAt -le $timing.RestoreBy -and $net.RestoredAt.AddSeconds(180) -le $captureDeadline -and
    (Emitted) -ceq 'G3_ROUTE_BASELINE_OK,G3_ROUTE_APPLIED,G3_ROUTE_DEADLINE,G3_ROUTE_RESTORED') 'restore lands before the capture publication margin'
Reset-Net
$cap = $clock.T.AddSeconds(60)
Refuses { Invoke-G3RouteApply $longPlan $routeOps $notAfter $cap } 'ERR_G3_ROUTE_OBSERVE_TIMEOUT' 'hard restore deadline caps a longer observe window'
Check ($null -ne $net.RestoredAt -and $net.RestoredAt -le $cap -and $net.RestoredAt -ge $cap.AddSeconds(-1)) 'restore happens at the hard deadline, not after the observe window'
function StartedBytes($Origin,$Start,$Cutoff,$Extra) {
    $o = [ordered]@{ request_sha256 = @(1..32); origin_uptime_ms = $Origin; window_start_ms = $Start; cutoff_ms = $Cutoff }
    if ($Extra) { $o.extra = 1 }
    ,([Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Compress)))
}
$t0 = [DateTimeOffset]::new(2026,1,1,12,0,0,[TimeSpan]::Zero)
$d = Get-G3CaptureDeadline (StartedBytes 900000 1000 1000000) $t0 $t0.AddSeconds(10) 1000000
Check ($d -eq $t0.AddSeconds(870)) 'capture deadline follows the 900 s mailbox wait less slack'
$d = Get-G3CaptureDeadline (StartedBytes 900000 1000 200000) $t0 $t0.AddSeconds(10) 1000000
Check ($d -eq $t0.AddSeconds(80)) 'capture deadline follows an earlier trial cutoff'
Refuses { Get-G3RouteTiming $t0.AddSeconds(10) $d 240 } 'ERR_G3_ROUTE_WINDOW_SHORT' 'an early trial cutoff refuses the drift launch'
Refuses { Get-G3CaptureDeadline (StartedBytes 900000 1000 1000000 $true) $t0 $t0 1000000 } 'ERR_G3_ROUTE_STARTED' 'started.json with an extra member refuses'
Refuses { Get-G3CaptureDeadline (StartedBytes 900000 5000 5000) $t0 $t0 1000000 } 'ERR_G3_ROUTE_STARTED' 'empty capture window refuses'
Refuses { Get-G3CaptureDeadline (StartedBytes 2000000 1000 5000) $t0 $t0 1000000 } 'ERR_G3_ROUTE_STARTED' 'origin from another boot refuses'
Refuses { Get-G3CaptureDeadline ([Text.Encoding]::UTF8.GetBytes('{"request_sha256":[],"origin_uptime_ms":"1","window_start_ms":1,"cutoff_ms":2}')) $t0 $t0 1000000 } 'ERR_G3_ROUTE_STARTED' 'non-integer started field refuses'
Reset-Net
Refuses { Get-G3RouteTiming $clock.T $clock.T.AddSeconds(500) 240 } 'ERR_G3_ROUTE_WINDOW_SHORT' 'too little capture time left refuses before UAC'
Refuses { Get-G3RouteTiming $clock.T $clock.T.AddSeconds(901) 240 } 'ERR_G3_ROUTE_WINDOW' 'deadline beyond the 15-minute capture wait refuses'
Refuses { Get-G3RouteTiming $clock.T $clock.T.AddSeconds(-1) 240 } 'ERR_G3_ROUTE_WINDOW' 'past capture deadline refuses'
Refuses { Invoke-G3RouteApply $plan $routeOps $clock.T.AddSeconds(-1) $restoreBy } 'ERR_G3_ROUTE_LAUNCH_STALE' 'late UAC approval refuses before inventory'
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $clock.T.AddSeconds(29) } 'ERR_G3_ROUTE_WINDOW_SHORT' 'restore deadline too close refuses'
Check ($net.NewCalls -eq 0) 'early refusals never mutate routes'

Reset-Net
$net.Signals.abort = $true
$net.SignalAfterPolls = 0
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_ABORTED' 'abort signal ends the window'
Check ($net.Removed.Count -eq 1 -and $net.Emitted[-1] -ceq 'G3_ROUTE_RESTORED') 'abort restores immediately'
Reset-Net
$net.Signals.observed = $true
$net.SignalAfterPolls = 0
$net.RemoveRoute = { param($Route) }
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_RESTORE_VERIFY' 'restore readback refuses when the route remains'
Reset-Net
$net.Signals.observed = $true
$net.SignalAfterPolls = 0
$net.RemoveRoute = { param($Route) throw 'Remove-NetRoute failed' }
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_REMOVE' 'remove failure is reported'
Reset-Net
$net.Signals.observed = $true
$net.SignalAfterPolls = 0
$net.RemoveRoute = { param($Route) $null = $net.Routes.Remove($Route); $net.Select = { param($r) @{ Prefix = '0.0.0.0/0'; InterfaceIndex = 23; NextHop = '192.0.2.1' } } }
Refuses { Invoke-G3RouteApply $plan $routeOps $notAfter $restoreBy } 'ERR_G3_ROUTE_RESTORE_VERIFY' 'restore requires the original route to be selected again'

# --- Lost-console route recovery ---------------------------------------------------------
Reset-Net
$net.Routes.Add(@{ Prefix = '198.51.100.7/32'; InterfaceIndex = 23; NextHop = '192.0.2.1'; Store = 'ActiveStore' })
$net.Routes.Add($other)
Check ((Invoke-G3RouteRecover $plan $routeOps) -ceq 'RESTORED' -and $net.Removed.Count -eq 1 -and $net.Routes.Contains($other)) 'recovery removes only the exact drift route'
Reset-Net
Check ((Invoke-G3RouteRecover $plan $routeOps) -ceq 'ABSENT' -and (Emitted) -ceq 'G3_ROUTE_ABSENT') 'recovery after reboot confirms absence and baseline'
Reset-Net
$net.Select = { param($r) @{ Prefix = '0.0.0.0/0'; InterfaceIndex = 23; NextHop = '192.0.2.1' } }
Refuses { Invoke-G3RouteRecover $plan $routeOps } 'ERR_G3_ROUTE_BASELINE' 'recovery refuses an unexpected selected route'
Reset-Net
$net.Routes.Add(@{ Prefix = '198.51.100.7/32'; InterfaceIndex = 23; NextHop = '192.0.2.50'; Store = 'ActiveStore' })
Refuses { Invoke-G3RouteRecover $plan $routeOps } 'ERR_G3_ROUTE_RECOVER_AMBIGUOUS' 'recovery refuses a non-matching route'
Check ($net.Removed.Count -eq 0) 'non-matching route is not removed'
Reset-Net
$net.Routes.Add(@{ Prefix = '198.51.100.7/32'; InterfaceIndex = 23; NextHop = '192.0.2.1'; Store = 'ActiveStore' })
$net.Routes.Add(@{ Prefix = '198.51.100.7/32'; InterfaceIndex = 23; NextHop = '192.0.2.1'; Store = 'PersistentStore' })
Refuses { Invoke-G3RouteRecover $plan $routeOps } 'ERR_G3_ROUTE_RECOVER_AMBIGUOUS' 'recovery refuses duplicate stores'

$mock.Records.Clear()
$an = 'a' * 32
$am = "$ld\$an.markers"
Refuses { Assert-G3RouteRecoverReady $ops $ld $an $planSha } 'ERR_G3_ROUTE_ATTRIBUTION' 'recovery needs the apply launch record'
$mock.Records["$ld\$an.launch.json"] = (@{ nonce = $an; action = 'RouteApply'; route_plan_sha256 = '0' * 64 } | ConvertTo-Json -Compress)
Refuses { Assert-G3RouteRecoverReady $ops $ld $an $planSha } 'ERR_G3_ROUTE_ATTRIBUTION' 'recovery refuses a different plan'
$mock.Records["$ld\$an.launch.json"] = (@{ nonce = $an; action = 'RouteApply'; route_plan_sha256 = $planSha } | ConvertTo-Json -Compress)
$mock.Markers.Remove($am)
Refuses { Assert-G3RouteRecoverReady $ops $ld $an $planSha } 'ERR_G3_ROUTE_NOT_STARTED' 'recovery refuses a launch that never started'
$mock.Markers[$am] = (Line 'G3_LAUNCH_STARTED pid=88 start=1') + (Line 'G3_ROUTE_BASELINE_OK') + (Line 'G3_ROUTE_APPLIED')
$mock.Process[88] = 'Running'
Refuses { Assert-G3RouteRecoverReady $ops $ld $an $planSha } 'ERR_G3_LAUNCH_ACTIVE' 'recovery waits for the live apply session'
$mock.Process[88] = 'Inconclusive'
Refuses { Assert-G3RouteRecoverReady $ops $ld $an $planSha } 'ERR_G3_LAUNCH_INCONCLUSIVE' 'recovery refuses unproven absence'
$mock.Process[88] = 'Absent'
Assert-G3RouteRecoverReady $ops $ld $an $planSha
Check $true 'recovery proceeds after the exact apply process is absent'
$mock.Markers[$am] += (Line 'G3_ROUTE_OBSERVED') + (Line 'G3_ROUTE_RESTORED') + (Line 'G3_LAUNCH_EXIT OK')
Refuses { Assert-G3RouteRecoverReady $ops $ld $an $planSha } 'ERR_G3_ROUTE_ALREADY_RESTORED' 'no recovery click after a confirmed restore'

# --- Route bootstrap command -------------------------------------------------------------
$routeStub = "$fx\route-stub.ps1"
Write-Utf8 $routeStub 'param($Mode,$PlanBase64,$PlanSha256,$LaunchDir,$Nonce,$ApplyNotAfterTicks,$RestoreByTicks) "$Mode|$PlanBase64|$PlanSha256|$LaunchDir|$Nonce|$ApplyNotAfterTicks|$RestoreByTicks"'
$stubSha = Get-G3LaunchSha256 ([IO.File]::ReadAllBytes($routeStub))
$routeCommand = New-G3RouteCommand $routeStub $stubSha 'Apply' $planBytes $planSha "$fx\launch" ('b' * 32) 11 22
$parts = (& ([scriptblock]::Create($routeCommand))).Split('|')
Check ($routeCommand -cnotmatch '[\r\n]' -and $parts[0] -ceq 'Apply' -and
    [Convert]::FromBase64String($parts[1]).Length -eq $planBytes.Length -and $parts[2] -ceq $planSha -and $parts[5] -ceq '11' -and $parts[6] -ceq '22') 'route command passes the exact plan and deadlines'
[IO.File]::AppendAllText($routeStub,' # drift')
Refuses { & ([scriptblock]::Create($routeCommand)) } 'ERR_G3_ROUTE_SCRIPT_HASH' 'route command refuses changed script bytes'
Refuses { New-G3RouteCommand $routeStub $stubSha 'Apply' $planBytes $planSha "$fx\la'unch" ('b' * 32) 11 22 } 'ERR_G3_LAUNCH_COMMAND' 'route command refuses a quoted launch directory'
Refuses { New-G3RouteCommand $routeStub $stubSha 'Delete' $planBytes $planSha "$fx\launch" ('b' * 32) 11 22 } 'ERR_G3_LAUNCH_COMMAND' 'route command refuses an unknown mode'
$routeScript = [scriptblock]::Create([IO.File]::ReadAllText("$testRoot/g3-route-drift.ps1"))
Refuses { & $routeScript -Mode Apply -PlanBase64 'x' -PlanSha256 $planSha -LaunchDir 'C:\Windows' -Nonce ('b' * 32) } 'ERR_G3_ROUTE_LAUNCH' 'route script refuses a launch directory outside the attempt'
Refuses { & $routeScript -Mode Apply -PlanBase64 '!!' -PlanSha256 $planSha -LaunchDir 'D:\ArxcovoData\g3\fedcba9876543210\scratch\launch' -Nonce ('b' * 32) } 'ERR_G3_ROUTE_PLAN' 'route script refuses an unreadable plan before touching routes'
$wrongAttempt = 'D:\ArxcovoData\g3\0123456789abcdef\scratch\launch'
Refuses { & $routeScript -Mode Apply -PlanBase64 ([Convert]::ToBase64String($planBytes)) -PlanSha256 $planSha -LaunchDir $wrongAttempt -Nonce ('b' * 32) } 'ERR_G3_ROUTE_LAUNCH' 'route script refuses another attempt'

# --- Run sheet blocks stay parseable ------------------------------------------------------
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

Write-Host "$count deterministic G3 launch checks passed"
# Child pwsh runs above exit non-zero on purpose. Any failed check throws before this line.
exit 0
