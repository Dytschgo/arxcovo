#Requires -Version 7.4
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ScratchRoot)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/g3-common.ps1"
. "$PSScriptRoot/storage-native.ps1"

$count = 0
function Check([bool]$Condition,[string]$Case) {
    if (-not $Condition) { throw "FAIL $Case" }
    $script:count++
    Write-Host "PASS $Case"
}

function Refuses([scriptblock]$Run,[string]$Code,[string]$Case) {
    try { $null = & $Run }
    catch { Check ($_.Exception.Message.Contains($Code,[StringComparison]::Ordinal)) $Case; return }
    throw "FAIL $Case (accepted)"
}

function ScriptAst([string]$Leaf) {
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot/$Leaf",[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw "FAIL parsing $Leaf" }
    $ast
}

function Select-Function($Tree,[string]$Name) {
    $node = $Tree.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Name },$true)
    if ($null -eq $node) { throw "Fixture function missing: $Name" }
    [scriptblock]::Create($node.Extent.Text)
}

foreach ($name in $G3ScriptNames) { $null = ScriptAst $name }
$entry = ScriptAst 'g3-stage.ps1'
$runner = ScriptAst 'run-test.ps1'
$dns = ScriptAst 'dns-window.ps1'
$owner = ScriptAst 'new-volumes.ps1'
foreach ($name in @('Get-LaunchAdmission','Get-LaunchGateSample','Write-G3RamPreflight','Invoke-LaunchGate',
    'Invoke-QualifierWithDeadline','Stop-SuspendedChild')) {
    . (Select-Function $runner $name)
}
foreach ($name in @('Invoke-DnsWindowRestore','Wait-DnsRestored','Parse-RegistryIpv4ServerList','Test-StringArrayEqual','Test-ValidIpv4Address',
    'Test-WatchdogTaskMatches','Get-OptionalTaskProp','Get-WatchdogTaskSpec','New-PinnedLauncherScript')) {
    . (Select-Function $dns $name)
}
. (Select-Function $entry 'Get-G3BootstrapCommand')
. (Select-Function $owner 'Assert-LiveThreeBackingCapHard')

class FakeG3OwnerToken {
    static [IntPtr] OpenLinkedMediumOwnerToken([string]$Sid) {
        if ($Sid -cne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { throw 'wrong fixture owner SID' }
        return [IntPtr]42
    }
    static [void] CloseToken([IntPtr]$Token) {
        if ($Token -ne [IntPtr]42) { throw 'wrong fixture token' }
    }
}

# Execute the real strict-mode preamble and token probe. The intervening disk custody
# block and all later provisioning statements are excluded, and native token calls are stubbed.
& {
    function Test-G3Elevated { $true }
    function Get-G3Reserves($Layout, [long]$ExternalBytes) {
        if ($Layout.FreeRamFloorBytes -ne 16GB -or $ExternalBytes -ne 272GB) { throw 'wrong fixture reserve' }
    }
    $statements = $owner.EndBlock.Statements
    $ownerTry = $statements[-1]
    $probe = @($ownerTry.Body.Statements | Where-Object {
        $_.Extent.Text -match '\[ArxG3StorageNative\]::(?:OpenLinkedMediumOwnerToken|CloseToken)\('
    })
    if ($probe.Count -ne 2) { throw 'Fixture token probe is missing or changed' }
    $body = ($statements[0..($statements.Count - 2)].Extent.Text -join "`n") + "`n" +
        (($probe.Extent.Text -join "`n").Replace('[ArxG3StorageNative]', '[FakeG3OwnerToken]'))
    $fixtureLayout = @{ Root = [IO.Path]::GetFullPath($ScratchRoot); ExternalBytes = 2GB; FreeRamFloorBytes = 16GB
        OwnerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    & ([scriptblock]::Create("param(`$Layout)`n$body")) -Layout $fixtureLayout
    Check $true 'owner preamble uses the layout reserve and probes the linked token with the layout owner SID'
}

$Attempt = 'fedcba9876543210'
$LayoutSha256 = '1' * 64
$plan = [ordered]@{
    version = 1; attempt = $Attempt; owner_sid = 'S-1-5-21-42-431-157-1111'
    release_commit = 'a' * 40; aggregate_backing_cap_bytes = 289910292480L
    drive_letters = [ordered]@{ trial = 'V'; recipe = 'W'; production = 'X' }
    external_reserve_bytes = 2GB; adapter_guid = '44000000-0000-4000-8000-000000000003'
    dns_witness_ipv4 = '192.0.2.9'; test_inputs_sha256 = 'b' * 64
    scripts = [ordered]@{}
}
foreach ($name in $G3ScriptNames) { $plan.scripts[$name] = 'c' * 64 }
function LayoutBytes { ,([Text.Encoding]::UTF8.GetBytes(($plan | ConvertTo-Json -Compress -Depth 8))) }
function ParseLayout { $b = LayoutBytes; ConvertTo-G3Layout $b $Attempt (Get-G3Sha256 $b) }
$layout = ParseLayout
Check ((($layout.Volumes.VirtualBytes) -join ',') -ceq '1073741824,143881404416,143881404416') 'fixed 1/134/134 GiB layout'
Check ($layout.Root -ceq "D:\ArxcovoData\g3\$Attempt" -and $layout.Volumes[2].RootDir -ceq 'X:\arx-g3-production') 'derived disjoint roots'
$encoded = LayoutBytes
Refuses { ConvertTo-G3Layout $encoded $Attempt ('0' * 64) } 'ERR_G3_LAYOUT_HASH' 'layout digest mismatch'
$plan.drive_letters.recipe = 'V'
Refuses { ParseLayout } 'ERR_G3_LETTER_COLLISION' 'duplicate drive letters'
$plan.drive_letters.recipe = 'W'
$plan.virtual_bytes = 0
Refuses { ParseLayout } 'ERR_G3_SCHEMA' 'closed layout refuses override'
$plan.Remove('virtual_bytes')
Refuses { ConvertFrom-G3Json ([Text.Encoding]::UTF8.GetBytes('{"a":1,"a":3}')) } 'ERR_G3_SCHEMA' 'duplicate JSON members'
Refuses { Get-G3Root '..\qualify' } 'ERR_G3_ATTEMPT' 'path traversal absent from attempt namespace'
Assert-G3AssetPath "$($layout.Root)\inputs\media\sample.iso" "$($layout.Root)\inputs"
foreach ($path in @('D:\Temp\arx-m4-stage\sample.iso','D:\ArxcovoData\qualify\sample.iso','D:\ArxcovoData\qualify-static\sample.iso',
    'D:\ArxcovoData\interim-dashboard-g2a\sample.iso',"$($layout.Root)\backup\sample.iso","$($layout.Root)\inputs-other\sample.iso",
    "$($layout.Root)\inputs\..\release\sample.iso","$($layout.Root)\inputs\aux.txt")) {
    Refuses { Assert-G3AssetPath $path "$($layout.Root)\inputs" } 'ERR_G3_ASSET_SCOPE' 'input path outside closed scope'
}

Check ((Get-G3Allocation @(1GB,134GB,135GB)) -eq $G3Cap) 'exact cap allowed'
Refuses { Get-G3Allocation @(1GB,134GB,(135GB+1)) } 'ERR_G3_BACKING_CAP' 'one-byte measured overrun'
Refuses { Get-G3Allocation @(1GB,[long]::MaxValue) } 'ERR_G3_BACKING_CAP' 'oversized allocation without overflow'
$DiskCapBytes = $G3Cap
$GiB = 1GB
function Measure-HeldAggregate { $G3Cap + 1L }
function Invoke-ExactNewBackingRollback($Spec,$PhaseLabel,$OverSum) {
    if ($Spec.Name -ceq 'recipe' -and $OverSum -eq ($G3Cap+1)) { throw 'FIXTURE_EXACT_ROLLBACK' }
    throw 'FIXTURE_WRONG_ROLLBACK'
}
Refuses { Assert-LiveThreeBackingCapHard 'post-create-recipe' ([ordered]@{ Name = 'recipe' }) } 'FIXTURE_EXACT_ROLLBACK' 'overrun reaches exact rollback before attach'
Refuses { Assert-LiveThreeBackingCapHard 'publish' } 'ERR_CAP_EXCEEDED' 'no late rollback against an attached disk'
$sample = @{
    c_free_bytes = 20000000001L; d_free_bytes = 52GB; free_ram_bytes = 24GB
    free_commit_bytes = 10GB; logical_cpus = 5; owner_cpu_reserve = 3
    owner_ram_reserve_bytes = 16GB; owner_sid = $plan.owner_sid; login = 'fixture_login'
}
Assert-G3Reserves $sample $layout
$sample.owner_cpu_reserve = 2
Refuses { Assert-G3Reserves $sample $layout } 'ERR_G3_RESERVES' 'odd CPU half reserve rounds up'
$sample.owner_cpu_reserve = 3
$sample.d_free_bytes--
Refuses { Assert-G3Reserves $sample $layout } 'ERR_G3_RESERVES' 'D free floor includes expected external writes'
$sample.d_free_bytes++
$receipt = New-G3Receipt $layout $sample @(1GB,134GB,134GB) ('d' * 64) | ConvertTo-Json -Depth 8
Check ($receipt -notmatch 'S-1-|fixture_login|192\.0\.2|[A-Z]:\\' -and $receipt -match '"qualification_contract": 5') 'receipt redacts all private keys and paths'
$defaultReceipt = $receipt | ConvertFrom-Json -AsHashtable
Check ($defaultReceipt.free_ram_floor_bytes -eq 24GB -and $null -eq $defaultReceipt.owner_waiver) 'default receipt records the 24 GiB floor'

$sample.free_ram_bytes = 18GB
Refuses { Assert-G3Reserves $sample $layout } 'ERR_G3_RESERVES' 'default 24 GiB floor refuses 18 GiB free'
$waiverNow = 1796169600L
function Get-G3UtcSeconds { $script:waiverNow }
$plan.owner_waiver = @{
    valid_from = 1796083200L; valid_until = 1796688000L
    reason = 'owner-approved-16-gib-reserve'; free_ram_floor_bytes = 16GB
}
Refuses { ConvertTo-G3Layout (LayoutBytes) $Attempt (Get-G3Sha256 $encoded) } 'ERR_G3_LAYOUT_HASH' 'waiver cannot be added without updating the layout pin'
$waivedLayout = ParseLayout
Assert-G3Reserves $sample $waivedLayout
Check ($waivedLayout.FreeRamFloorBytes -eq 16GB) 'pinned 16 GiB floor accepts 18 GiB free'
$sample.free_ram_bytes = [long](15.9GB)
Refuses { Assert-G3Reserves $sample $waivedLayout } 'ERR_G3_RESERVES' 'waiver refuses 15.9 GiB free'
$plan.owner_waiver.free_ram_floor_bytes = 16GB - 1L
Refuses { ParseLayout } 'ERR_G3_OWNER_WAIVER' 'waiver requesting even one byte below 16 GiB is malformed'
$plan.owner_waiver.free_ram_floor_bytes = 16GB
$plan.owner_waiver.extra = $false
Refuses { ParseLayout } 'ERR_G3_SCHEMA' 'waiver refuses extra fields'
$plan.owner_waiver.Remove('extra')
$plan.owner_waiver.valid_until = '1796688000'
Refuses { ParseLayout } 'ERR_G3_OWNER_WAIVER' 'waiver requires an integer expiry'
$plan.owner_waiver.valid_until = 1796688000L
$plan.owner_waiver.reason = 'fixture_login'
Refuses { ParseLayout } 'ERR_G3_OWNER_WAIVER' 'waiver receipt cannot carry arbitrary private text'
$plan.owner_waiver.reason = 'owner-approved-16-gib-reserve'
$sample.free_ram_bytes = 18GB
$vectors = ConvertFrom-G3Json ([IO.File]::ReadAllBytes("$PSScriptRoot/waiver-vectors.json"))
foreach ($vector in $vectors.cases) {
    $plan.owner_waiver.valid_from = $vector.valid_from
    $plan.owner_waiver.valid_until = $vector.valid_until
    $waiverNow = $vector.now
    if (-not $vector.well_formed) {
        Refuses { ParseLayout } 'ERR_G3_OWNER_WAIVER' "waiver vector $($vector.name)"
    } elseif ($vector.accept) {
        Assert-G3Reserves $sample (ParseLayout)
        Check $true "waiver vector $($vector.name)"
    } else {
        Refuses { Assert-G3Reserves $sample (ParseLayout) } 'ERR_G3_OWNER_WAIVER_WINDOW' "waiver vector $($vector.name)"
    }
}
$waiverNow = 1796169600L
$plan.Remove('owner_waiver')
$sample.free_commit_bytes = 10GB - 1L
Refuses { Assert-G3Reserves $sample $waivedLayout } 'ERR_G3_RESERVES' 'waiver still refuses below 10 GiB of free commit'
$sample.free_commit_bytes = 10GB
$waivedReceipt = New-G3Receipt $waivedLayout $sample @(1GB,134GB,134GB) ('d' * 64) |
    ConvertTo-Json -Depth 8 | ConvertFrom-Json -AsHashtable
Check ($waivedReceipt.free_ram_floor_bytes -eq 16GB -and $waivedReceipt.owner_waiver.free_ram_floor_bytes -eq 16GB -and
    $waivedReceipt.owner_waiver.valid_from -eq 1796083200L -and $waivedReceipt.owner_waiver.valid_until -eq 1796688000L -and
    $waivedReceipt.owner_waiver.reason -ceq 'owner-approved-16-gib-reserve') 'receipt records the applied floor and owner waiver'

& {
    function Get-G3Reserves($Layout, [switch]$MeasureOnly) {
        if (-not $MeasureOnly) { throw 'expected measurement-only sample' }
        $sample
    }
    Check (-not (Get-LaunchGateSample).Ok) 'TEST launch refuses 18 GiB without a waiver'
    $Layout = $waivedLayout
    Check (Get-LaunchGateSample).Ok 'TEST launch accepts 18 GiB with a pinned waiver'
    $sample.free_commit_bytes = 10GB - 1L
    Check (-not (Get-LaunchGateSample).Ok) 'TEST launch still refuses insufficient commit with a waiver'
    $sample.free_commit_bytes = 10GB
    $script:waiverNow = 1796688000L
    Check (-not (Get-LaunchGateSample).Ok) 'TEST launch rechecks expiry after admission'
    $script:waiverNow = 1796169600L
}
& {
    function Add-Fail([string]$Message) { "failure: $Message" }
    function Add-Warn([string]$Message) { "warning: $Message" }
    function Add-Pass([string]$Message) { "pass: $Message" }
    Check ((Write-G3RamPreflight $layout 18 32 10) -like 'failure:*') 'default TEST preflight refuses 18 GiB'
    Check (@(Write-G3RamPreflight $layout 23 32 10)[1] -like 'warning:*') 'default TEST preflight warns at 23 GiB'
    Check (@(Write-G3RamPreflight $waivedLayout 18 32 10).Count -eq 1 -and
        (Write-G3RamPreflight $waivedLayout 18 32 10) -like 'pass:*') 'waived TEST preflight clears the 23 GiB warning'
    Check ((Write-G3RamPreflight $waivedLayout 15.9 32 10) -like 'failure:*') 'waived TEST preflight refuses below 16 GiB'
    $script:waiverNow = 1796083199L
    Check ((Write-G3RamPreflight $waivedLayout 18 32 10) -like 'failure:*') 'TEST preflight refuses before waiver starts'
    $script:waiverNow = 1796169600L
}

$qual = "$($layout.Root)\release\arx-vm-qualify.exe"
$enroll = "$($layout.Root)\private\test-enrollment.json"
$testRoot = "$($layout.Root)\test"
$evidence = "$testRoot\full-test-20261129-151500Z-01234567"
$exact = [pscustomobject]@{ ExecutablePath = $qual; CommandLine = '"' + $qual + '" --full-test ' + $enroll + ' ' + $evidence }
$pin = 'ab' * 32
$waivedMode = Get-G3TestMode @{ OwnerWaiver = @{} } $pin
Check ((Get-G3TestMode @{} $pin) -ceq '--full-test') 'unwaived TEST uses the legacy arguments'
Check ($waivedMode -ceq "--full-test=$pin") 'waived TEST forwards the reviewed enrollment digest'
Refuses { Get-G3TestMode @{ OwnerWaiver = @{} } '16' } 'ERR_G3_DIGEST' 'waived TEST requires a digest'
$pinned = [pscustomobject]@{ ExecutablePath = $qual; CommandLine = $exact.CommandLine.Replace(' --full-test ', " $waivedMode ") }
$malformedPin = [pscustomobject]@{ ExecutablePath = $qual; CommandLine = $pinned.CommandLine.Replace($pin, '16') }
Check ((Get-G3ProcessStatus @($pinned) $qual $enroll $testRoot) -ceq 'Active') 'status recognizes a digest-pinned TEST'
Check ((Get-G3ProcessStatus @($malformedPin) $qual $enroll $testRoot) -ceq 'Inconclusive') 'status rejects a malformed pin without inferring absence'
$other = [pscustomobject]@{ ExecutablePath = $qual; CommandLine = $exact.CommandLine.Replace($Attempt, '0123456789abcdef') }
$extra = [pscustomobject]@{ ExecutablePath = $qual; CommandLine = $exact.CommandLine + ' extra' }
$unreadable = [pscustomobject]@{ ExecutablePath = $null; CommandLine = $null }
Check ((Get-G3ProcessStatus @($exact,$other) $qual $enroll $testRoot) -ceq 'Active') 'exact path and argv identify active TEST'
Check ((Get-G3ProcessStatus @($other) $qual $enroll $testRoot) -ceq 'Absent') 'another attempt is outside status scope'
Check ((Get-G3ProcessStatus @($extra) $qual $enroll $testRoot) -ceq 'Inconclusive') 'noncanonical arguments referring to this evidence root fail attribution'
Check ((Get-G3ProcessStatus @($unreadable) $qual $enroll $testRoot) -ceq 'Inconclusive') 'unreadable process does not prove absence'
Check ((Get-G3ProcessStatus @($exact,$exact) $qual $enroll $testRoot) -ceq 'Inconclusive') 'multiple exact instances fail attribution'
Refuses { Assert-G3DnsTaskAbsent { [pscustomobject]@{ State = 'Ready' } } } 'ERR_G3_DNS_TASK_COLLISION' 'task collision refuses'
Refuses { Assert-G3DnsTaskAbsent { throw 'provider unavailable' } } 'ERR_G3_DNS_TASK_LOOKUP' 'task lookup failure is inconclusive'

$now = [DateTimeOffset]::new(2026,1,1,12,0,0,[TimeSpan]::Zero)
$margin = [TimeSpan]::FromMinutes(5)
Check (-not (Get-LaunchAdmission $now.AddMinutes(149.99) $now 150 $margin).Ok) 'minimum DNS window refusal'
$admit = Get-LaunchAdmission $now.AddMinutes(150) $now 150 $margin
Check ($admit.Ok -and $admit.CutoffUtc -eq $now.AddMinutes(145)) 'deadline is five minutes before watchdog'
$clock = [Collections.Generic.Queue[TimeSpan]]::new()
$clock.Enqueue([TimeSpan]::Zero)
$clock.Enqueue([TimeSpan]::FromSeconds(1))
Refuses {
    Invoke-LaunchGate ([TimeSpan]::FromSeconds(1)) { @{ Ok = $true; Text = 'fixture' } } { $clock.Dequeue() } { throw 'UNEXPECTED_SLEEP' }
} 'TIMEOUT' 'sample completing at the deadline is refused'

class FakeG3Child {
    [bool]$Resumed
    [bool]$Terminated
    [bool]$Disposed
    [bool]$InterruptWait
    [long]$KernelExit
    [hashtable]$Clock
    [string] ImageNativePath() { return 'fixture-image' }
    [bool] Resume() { $this.Resumed = $true; return $true }
    [bool] WaitExit([int]$ignored) {
        if ($this.InterruptWait) { throw 'fixture interrupt' }
        if ($this.Clock) { $this.Clock.Elapsed = [TimeSpan]::FromSeconds(11); return $false }
        return $true
    }
    [long] ExitTimeUtc() { return $this.KernelExit }
    [int] ExitCode() { return 0 }
    [bool] TerminateSuspendedAndConfirm([int]$ignored) { $this.Terminated = $true; return $true }
    [void] Dispose() { $this.Disposed = $true }
}
$watch = @{ Elapsed = [TimeSpan]::Zero }
$launchParams = @{
    ApplicationPath = $qual; Arguments = @('--full-test',$enroll,$evidence); WorkingDirectory = $ScratchRoot
    ExpectedImageNtPath = 'fixture-image'; EvidenceDir = $evidence; Budget = [TimeSpan]::FromSeconds(10)
    MinWindowSlack = [TimeSpan]::FromSeconds(5); CutoffUtc = $admit.CutoffUtc; Watch = $watch
    Starter = { $child }
}
$child = [FakeG3Child]::new()
$child.KernelExit = $admit.CutoffUtc.ToFileTime()
$outcome = Invoke-QualifierWithDeadline @launchParams
Check ($outcome.State -ceq 'exited' -and $outcome.ExitCode -eq 0 -and $child.Resumed -and $child.Disposed -and -not $child.Terminated) 'timely kernel exit can pass'
$child = [FakeG3Child]::new()
$child.KernelExit = $admit.CutoffUtc.AddSeconds(1).ToFileTime()
Check ((Invoke-QualifierWithDeadline @launchParams).State -ceq 'late') 'late kernel exit ineligible'
$child = [FakeG3Child]::new()
$child.InterruptWait = $true
Check ((Invoke-QualifierWithDeadline @launchParams).State -ceq 'unknown' -and $child.Resumed -and -not $child.Terminated -and $child.Disposed) 'interrupted wait releases handles without ending TEST'
$child = [FakeG3Child]::new()
$child.Clock = $watch
Check ((Invoke-QualifierWithDeadline @launchParams).TimedOut -and $child.Resumed -and -not $child.Terminated) 'deadline leaves running TEST to own cleanup'
$watch.Elapsed = [TimeSpan]::Zero
$child = [FakeG3Child]::new()
Refuses { Invoke-QualifierWithDeadline @launchParams -CheckBeforeResume { $false } } 'ERR_DNS_WINDOW_SHORT' 'pre-resume task drift refuses launch'
Check ($child.Terminated -and -not $child.Resumed -and $child.Disposed) 'only the suspended child is terminated'

$restored = '192.0.2.8'
$watchdogData = @{
    receipt_id = '9' * 32; script_sha256 = 'e' * 64; witness_ipv4 = '192.0.2.9'
    watchdog_start_boundary_utc = '2026-01-01T12:00:00Z'
    was_dhcp = $false; baseline_had_dns = $true; previous_static_ipv4_servers = @($restored)
}
$TaskName = "ArxcovoG3Dns-$Attempt"
$ScriptPinnedPath = "$($layout.Root)\dns-window.ps1"
$RuntimeScriptPath = "D:\$TaskName\dns-window.ps1"
$Adapter = $layout.Adapter
$spec = Get-WatchdogTaskSpec 'C:\Program Files\PowerShell\7\pwsh.exe' $watchdogData.script_sha256 $watchdogData.receipt_id $watchdogData.witness_ipv4 $watchdogData.watchdog_start_boundary_utc
$task = [pscustomobject]@{
    TaskName = $TaskName; TaskPath = '\'; Description = $spec.Description; State = 'Ready'
    Actions = @([pscustomobject]@{ Execute = $spec.Execute; Arguments = $spec.Arguments })
    Principal = [pscustomobject]@{ UserId = 'SYSTEM'; LogonType = 'ServiceAccount'; RunLevel = 'Highest' }
    Settings = [pscustomobject]@{
        Enabled = $true; StartWhenAvailable = $true; ExecutionTimeLimit = 'PT5M'; RestartCount = 3; RestartInterval = 'PT1M'
        DisallowStartIfOnBatteries = $false; StopIfGoingOnBatteries = $false; RunOnlyIfIdle = $false
        RunOnlyIfNetworkAvailable = $false; IdleSettings = [pscustomobject]@{ StopOnIdleEnd = $false }
    }
    Triggers = @(
        [pscustomobject]@{ TriggerKind = 'MSFT_TaskBootTrigger'; Enabled = $true }
        [pscustomobject]@{
            TriggerKind = 'MSFT_TaskTimeTrigger'; Enabled = $true; StartBoundary = $spec.StartBoundaryUtc
            Repetition = [pscustomobject]@{ Interval = 'PT5M'; Duration = '' }
        }
    )
}
Check (Test-WatchdogTaskMatches $task $spec) 'fresh watchdog matches exact action, principal and triggers'
$task.TaskPath = '\different\'
Check (-not (Test-WatchdogTaskMatches $task $spec)) 'watchdog in a different task folder refuses'
$task.TaskPath = '\'
$task.Actions[0].Arguments += ' -Other'
Check (-not (Test-WatchdogTaskMatches $task $spec)) 'watchdog restore argument drift refuses'
$task.Actions[0].Arguments = $spec.Arguments
$task.Triggers[1].Repetition.Interval = 'PT10M'
Check (-not (Test-WatchdogTaskMatches $task $spec)) 'watchdog repetition drift refuses'
$dnsState = @{ Value = $watchdogData.witness_ipv4; Settled = $false; Removed = $false; Unregistered = $false }
$dnsOps = @{
    IsBackupAbsent = { $dnsState.Removed }; TestAnyTaskExists = { -not $dnsState.Unregistered }
    ReadBackup = { @{ Handle = [IO.MemoryStream]::new(); Data = $watchdogData; Identity = @{} } }
    ReadSettled = { @{ Handle = [IO.MemoryStream]::new(); Data = $watchdogData } }
    GetNetworkParamsIpv4 = { $dnsState.Value }; GetTargetIpv4Dns = { $dnsState.Value }
    GetRegistryDnsState = { @{ NameServer = $dnsState.Value } }
    SetTargetIpv4Dns = { param($value,$unused) $dnsState.Value = $value[0] }
    SleepMs = {}; ResetTargetIpv4Dns = { throw 'UNEXPECTED_RESET' }
    UnregisterMatchingTask = { if (-not $dnsState.Settled) { throw 'MISSING_SETTLEMENT' }; $dnsState.Unregistered = $true }
    PublishSettled = { $dnsState.Settled = $true }
    RemoveBackupByIdentity = { $dnsState.Removed = $true }
}
$dnsCtx = @{ FromWatchdog = $true; ReceiptId = $watchdogData.receipt_id; ExpectedStartUtc = $watchdogData.watchdog_start_boundary_utc
    WitnessIpv4 = $watchdogData.witness_ipv4; VerifiedScriptSha256 = $watchdogData.script_sha256 }
$wrong = $dnsCtx.Clone()
$wrong.ReceiptId = 'f' * 32
Refuses { Invoke-DnsWindowRestore $wrong $dnsOps } 'ERR_RECEIPT_ID_MISMATCH' 'stale watchdog cannot restore a different receipt'
Check ((Invoke-DnsWindowRestore $dnsCtx $dnsOps).Status -ceq 'Restored' -and $dnsState.Removed) 'watchdog restores the baseline and settles the exact task'
$dnsCtx.FromWatchdog = $false
Check ((Invoke-DnsWindowRestore $dnsCtx $dnsOps).Status -ceq 'AlreadyRestored') 'owner can confirm prior watchdog restoration'
$dnsState.Value = $watchdogData.witness_ipv4
Refuses { Invoke-DnsWindowRestore $dnsCtx $dnsOps } 'ERR_RESTORE_VERIFY' 'settlement refuses later resolver drift'

$fixture = [IO.Path]::GetFullPath((Join-Path $ScratchRoot ([guid]::NewGuid().ToString('N'))))
if ((Get-Item -LiteralPath $ScratchRoot -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe test scratch' }
$drive = [IO.Path]::GetPathRoot($fixture)
Check ([ArxG3StorageNative]::ResolveFixedDriveGuid($drive) -match '^\\\\\?\\Volume\{[0-9a-f-]{36}\}\\$') 'scratch drive resolves to a real volume GUID'
New-G3Directory $fixture
try { New-G3Directory $fixture; throw 'FAIL create collision accepted' }
catch { Check ($_.Exception.InnerException.NativeErrorCode -eq 183) 'native directory create refuses collision' }
& {
    $nativeSourceAssignment = $runner.EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -ceq '$NativeSource'
    }
    . ([scriptblock]::Create($nativeSourceAssignment.Extent.Text))
    Add-Type -TypeDefinition $NativeSource -Language CSharp
    $Native = [ArxG3TestFs]
    $CurrentUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $SystemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $AdminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    foreach ($name in @('New-EvidenceDirName','New-PrivateEvidenceDir','Get-PrivateSdProblem','New-PrivateDirectorySd',
        'Get-ExactPrivateDirSdProblem','Assert-HandleKind','Close-HandleList','Format-NtStatus')) {
        . (Select-Function $runner $name)
    }
    $EvidenceRoot = Join-Path $fixture 'test'
    $EnrollmentPath = $enroll
    $EnrollmentSha256 = $pin
    $Layout = @{ OwnerWaiver = @{} }
    New-G3Directory $EvidenceRoot
    # Hosted scratch can be on C:. Replace the D: root walk with a held, isolated fixture
    # parent. Directory creation, ACL verification and the collision use the real NT API.
    function Open-DDirectory([string]$Path, [uint32]$LeafExtraAccess) {
        if ($Path -cne $EvidenceRoot) { throw 'fixture path outside evidence root' }
        $parent = [ArxG3StorageNative]::OpenHeldDirGuard($fixture)
        $child = $null
        try {
            $status = $Native::OpenDir($parent, 'test', $LeafExtraAccess, [ref]$child)
            if ($status -ne 0) { throw (Format-NtStatus $status) }
        } finally { $parent.Dispose() }
        return , @($child)
    }
    $prepare = $runner.Find({
        param($node)
        $node -is [Management.Automation.Language.ScriptBlockExpressionAst] -and
            $node.ScriptBlock.EndBlock.Statements[0].Extent.Text -like '$d = New-PrivateEvidenceDir *'
    }, $true).ScriptBlock.GetScriptBlock()
    $first = & $prepare
    $second = & $prepare
    $leaf = [IO.Path]::GetFileName($first.EvidenceDir)
    Check ($first.EvidenceDir -cne $second.EvidenceDir -and $leaf -cmatch $G3EvidenceNamePattern -and
        [IO.Directory]::Exists($first.EvidenceDir) -and [IO.Directory]::Exists($second.EvidenceDir)) 'TEST preparation creates fresh timestamped evidence'
    $row = [pscustomobject]@{ ExecutablePath = $qual; CommandLine = '"' + $qual + '" ' + ($first.Arguments -join ' ') }
    Check ((Get-G3ProcessStatus @($row) $qual $enroll $EvidenceRoot) -ceq 'Active') 'status recognizes the exact argv from TEST preparation'
    Refuses { New-PrivateEvidenceDir -Root $EvidenceRoot -Name $leaf } 'ERR_EVIDENCE_NAME_COLLISION' 'TEST evidence creation refuses reuse'
    Refuses { New-PrivateEvidenceDir -Root $EvidenceRoot -Name 'full-test-g3' } 'Evidence directory name is malformed' 'TEST evidence guard rejects the old fixed name'
}
$protected = New-G3Acl -Directory
$aclBytes = $protected.GetSecurityDescriptorBinaryForm()
Assert-G3Acl $aclBytes
$protected.SetAccessRuleProtection($false,$false)
Refuses { Assert-G3Acl ($protected.GetSecurityDescriptorBinaryForm()) } 'ERR_G3_ACL' 'ACL inheritance drift refuses'
$protected.SetAccessRuleProtection($true,$false)
$world = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$protected.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($world,'Read','Allow'))
Refuses { Assert-G3Acl ($protected.GetSecurityDescriptorBinaryForm()) } 'ERR_G3_ACL' 'world-readable private path refuses'
$junction = Join-Path $fixture 'junction'
$target = Join-Path $fixture 'target'
New-G3Directory $target
$null = New-Item -ItemType Junction -Path $junction -Target $target
$handle = [ArxG3StorageNative]::OpenHeldDirGuard($junction)
try {
    $facts = [ArxG3StorageNative]::QueryHeldFileFacts($handle)
    Refuses { Assert-G3Facts $facts $facts.FinalGuidPath -Directory } 'ERR_G3_CUSTODY' 'held reparse point refuses'
} finally { $handle.Dispose() }

$harmless = Join-Path $fixture 'entry.ps1'
$content = 'param($Action,$Attempt,$LayoutSha256) "$Action-window"'
[IO.File]::WriteAllText($harmless,$content)
$digest = Get-G3Sha256 ([Text.Encoding]::UTF8.GetBytes($content))
$command = Get-G3BootstrapCommand $harmless $digest 'Owner'
Check ((& ([scriptblock]::Create($command))) -ceq 'Owner-window' -and $command -notmatch '[\r\n]') 'single pasted command executes only the exact hash'
[IO.File]::AppendAllText($harmless,' # changed')
Refuses { & ([scriptblock]::Create($command)) } 'ERR_G3_SCRIPT_HASH' 'single command refuses changed bytes'
Write-Host "$count deterministic G3 checks passed"
& "$PSScriptRoot/test-protected-bundle.ps1" -ScratchRoot $ScratchRoot
