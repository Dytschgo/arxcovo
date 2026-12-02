#Requires -Version 7.4
param([Parameter(Mandatory)][string]$ScratchRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/evidence.ps1"

function Assert-G2Test([bool]$Passed, [string]$Label) {
    if (-not $Passed) { throw "G2 fixture failed: $Label" }
}

$root = Join-Path $ScratchRoot ('g2-fixture-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$path = 'C:\Program Files\Arxcovo\arxd.exe'
$bootTime = [datetime]'2026-12-01T10:00:00Z'
function New-ProcessFixture([int]$Id, [int]$Parent, [int]$Session, [datetime]$Created) {
    [pscustomobject]@{
        ProcessId = $Id; ParentProcessId = $Parent; SessionId = $Session; CreationDate = $Created
        CommandLine = 'PRIVATE_WORKER_NONCE'
    }
}

function New-ServingFixture([int]$ServiceId, [int]$WorkerId, [datetime]$Boot, $Previous) {
    $service = [pscustomobject]@{
        State = 'Running'; ProcessId = $ServiceId; PathName = ('"{0}" service run' -f $path)
        StartName = 'LocalSystem'; ExitCode = 0; ServiceSpecificExitCode = 0
    }
    $processes = @(
        (New-ProcessFixture $ServiceId 4 0 $Boot.AddSeconds(1))
        (New-ProcessFixture $WorkerId $ServiceId 9 $Boot.AddSeconds($WorkerId))
        (New-ProcessFixture 540 42 9 $Boot.AddSeconds(5))
    )
    ConvertTo-G2Observation $service $processes @([pscustomobject]@{ OwningProcess = $ServiceId }) 9 200 401 $Boot $path $Previous
}

$phases = @{
    Started = New-ServingFixture 123 136 $bootTime.AddDays(-1) $null
    Boot = New-ServingFixture 123 137 $bootTime $null
}
$phases.SignedIn = New-ServingFixture 123 138 $bootTime $phases.Boot
$phases.Restarted = New-ServingFixture 124 139 $bootTime $phases.SignedIn
$phases.Stopped = ConvertTo-G2Observation ([pscustomobject]@{
    State = 'Stopped'; ProcessId = 0; PathName = ('"{0}" service run' -f $path)
    StartName = 'LocalSystem'; ExitCode = 0; ServiceSpecificExitCode = 0
}) @() @() 9 0 0 $bootTime $path $phases.Restarted
$phases.Restored = New-ServingFixture 125 140 $bootTime $null
$lifecycle = Get-G2Lifecycle $phases
Assert-G2Test ($false -notin $lifecycle.Values) 'healthy lifecycle and unrelated foreground process'
Assert-G2Test ($phases.Boot.service_instance -ne $phases.Started.service_instance) 'PID reuse across boot'
Assert-G2Test (-not (Get-G2Lifecycle @{}).started) 'missing sample is never a pass'

$bad = @{} + $phases.SignedIn
$bad.listener_is_scm_process = $false
Assert-G2Test (-not (Test-G2Serving $bad)) 'unattributed listener'
$bad = @{} + $phases.SignedIn
$bad.worker_instance = $phases.Boot.worker_instance
Assert-G2Test (-not (Get-G2Lifecycle @{ Boot = $phases.Boot; SignedIn = $bad }).new_worker_same_service) 'same worker'
$bad.worker_instance = $phases.SignedIn.worker_instance
$bad.previous_worker_alive = $true
Assert-G2Test (-not (Get-G2Lifecycle @{ Boot = $phases.Boot; SignedIn = $bad }).new_worker_same_service) 'old worker still exists'
$bad = @{} + $phases.Stopped
$bad.listener_present = $true
Assert-G2Test (-not (Get-G2Lifecycle @{ Restarted = $phases.Restarted; Stopped = $bad }).stopped) 'listener survived stop'

$absent = ConvertTo-G2Observation $null @() @() 9 0 0 $bootTime $path $null
Assert-G2Test ($absent.state -eq 'Absent' -and -not (Test-G2Serving $absent)) 'missing SCM service'
Assert-G2Test (($phases | ConvertTo-Json -Depth 6) -notmatch 'PRIVATE_WORKER_NONCE|Program Files|SessionId|ProcessId') 'privacy allowlist'

# Execute the actual capture function with fake CIM and HTTP. Extract the
# function only, leaving the live collector entry point unreachable.
& {
    $errors = $null
    $tokens = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot/collect.ps1", [ref]$tokens, [ref]$errors)
    Assert-G2Test (-not $errors) 'collector parses'
    $function = $ast.Find({ param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-G2Snapshot'
    }, $false)
    . ([scriptblock]::Create($function.Extent.Text))
    $port = 47613
    $fixtureSession = [Diagnostics.Process]::GetCurrentProcess().SessionId
    $running = $true
    function Get-CimInstance($ClassName, $Filter, $OperationTimeoutSec, $Property, $Namespace) {
        switch ($ClassName) {
            'Win32_Service' {
                if ($running) {
                    [pscustomobject]@{ State = 'Running'; ProcessId = 123; PathName = ('"{0}" service run' -f $path)
                        StartName = 'NT AUTHORITY\SYSTEM'; ExitCode = 0; ServiceSpecificExitCode = 0 }
                }
            }
            'Win32_Process' {
                if ($running) {
                    New-ProcessFixture 123 4 0 $bootTime
                    New-ProcessFixture 139 123 $fixtureSession $bootTime.AddSeconds(1)
                }
            }
            'MSFT_NetTCPConnection' { if ($running) { [pscustomobject]@{ OwningProcess = 123 } } }
            'Win32_OperatingSystem' { [pscustomobject]@{ LastBootUpTime = $bootTime } }
            default { throw 'Unexpected CIM query' }
        }
    }
    $calls = [Collections.Generic.List[string]]::new()
    function Get-G2HttpStatus($Client, [string]$Url) {
        $calls.Add($Url)
        switch ($Url) {
            'http://127.0.0.1:47613/' { 200 }
            'http://127.0.0.1:47613/api/v1/session' { 401 }
            default { throw 'Unexpected HTTP request' }
        }
    }
    $live = Get-G2Snapshot $path $null
    Assert-G2Test ($live.state -eq 'Running' -and $live.registered_system -and $live.listener_is_scm_process -and
        $live.home_status -eq 200 -and $live.anonymous_session_status -eq 401 -and $calls.Count -eq 2) 'live snapshot HTTP evidence'
    $running = $false
    $idle = Get-G2Snapshot $path $null
    Assert-G2Test ($idle.state -eq 'Absent' -and $idle.home_status -eq 0 -and
        $idle.anonymous_session_status -eq 0 -and $calls.Count -eq 2) 'absent service skips HTTP'
}

$source = 'a' * 40
$binary = 'b' * 64
$manifest = 'c' * 64
$pin = @{ source = $source; binary = $binary; ui_manifest = $manifest; port = 47613 }
$record = [Text.Encoding]::UTF8.GetBytes((@{ pin = $pin; result = 'Unverified' } | ConvertTo-Json))
$file = Join-Path $root 'logged-off-operations.json'
Write-G2NewFile $file $record
try {
    Write-G2NewFile $file $record
    throw 'G2 fixture failed: overwrite'
} catch [IO.IOException] {}
$bundle = New-G2Bundle $root $source $binary $manifest 47613
Assert-G2Test ($bundle.files.Count -eq 1 -and $bundle.missing.Count -eq ($G2Phases.Count + $G2Checks.Count - 1)) 'only declared files and missing list'
Assert-G2Test ($bundle.recorded['logged-off-operations'] -ceq 'Unverified') 'manual uncertainty survives'
Assert-G2Test ($bundle.files[0].sha256 -ceq (Get-FileHash $file).Hash.ToLowerInvariant()) 'content hash'
Assert-G2Test ([Convert]::ToBase64String($record) -ceq $bundle.files[0].bytes_base64) 'exact recorded bytes'
try {
    $null = New-G2Bundle $root $source $binary $manifest 47614
    throw 'G2 fixture failed: mixed pins'
} catch {
    if ($_.Exception.Message -ne 'G2_PIN_MISMATCH') { throw }
}
Write-G2NewFile (Join-Path $root 'native-ipc.json') ([byte[]]::new(8193))
try {
    $null = New-G2Bundle $root $source $binary $manifest 47613
    throw 'G2 fixture failed: oversized record'
} catch {
    if ($_.Exception.Message -ne 'G2_RECORD_SIZE') { throw }
}
if ($IsWindows) {
    $link = Join-Path $root 'linked'
    New-Item -ItemType Junction -Path $link -Target $root | Out-Null
    try {
        Assert-G2OrdinaryPath $link
        throw 'G2 fixture failed: accepted junction'
    } catch {
        if ($_.Exception.Message -ne 'G2_REPARSE_POINT') { throw }
    } finally { [IO.Directory]::Delete($link) }
}

$runId = '0123456789ab'
$batchPin = 'd' * 64
$fixturePin = 'e' * 64
$installLines = @(
    'G2_NATIVE_EXIT icacls-install-dacl 0'
    'G2_NATIVE_EXIT icacls-install-owner 0'
    'G2_NATIVE_EXIT icacls-dashboard-dacl 0'
    'G2_NATIVE_EXIT icacls-dashboard-owner 0'
    'G2_NATIVE_EXIT arxd-install 0'
    'G2_NATIVE_EXIT arxd-configure 0'
    'G2_NATIVE_EXIT arxd-configure-refusal 3'
    'G2_CONFIGURE_TOKEN_REFUSED'
    'G2_NATIVE_EXIT sc-qc 0'
    'G2_NATIVE_EXIT arxd-dashboard-password 0'
    'G2_PROVISIONING_VERIFIED'
    'G2_WAIT initial-denial'
    'G2_NATIVE_EXIT arxd-start 0'
    'G2_SUPERVISOR_ATTRIBUTED'
    'G2_WAIT initial-complete'
    'G2_OWNER_BATCH_COMPLETE'
)
$rotateBeforeRecovery = @(
    'G2_SUPERVISOR_ATTRIBUTED'
    'G2_NATIVE_EXIT sc-qfailure 0'
    'G2_NATIVE_EXIT sc-qfailureflag 0'
    'G2_WAIT pre-rotation-session'
    'G2_NATIVE_EXIT arxd-stop 0'
    'G2_NATIVE_EXIT arxd-dashboard-password 0'
    'G2_PROVISIONING_VERIFIED'
    'G2_WAIT rotation-denial'
    'G2_NATIVE_EXIT arxd-start 0'
    'G2_SUPERVISOR_ATTRIBUTED'
    'G2_ROTATE_RESTORE_VERIFIED'
    'G2_WAIT rotation-complete'
    'G2_NATIVE_EXIT arxd-stop 0'
    'G2_WAIT clean-stop'
)
$recoveryLines = @(
    'G2_NATIVE_EXIT arxd-collision-start 1'
    foreach ($sample in 1..24) { "G2_RECOVERY_SAMPLE $sample win32=1066 service=6" }
    'G2_NATIVE_EXIT arxd-stop 0'
)
$rotateAfterRecovery = @(
    'G2_NATIVE_EXIT arxd-start 0'
    'G2_SUPERVISOR_ATTRIBUTED'
    'G2_ROTATE_RESTORE_VERIFIED'
    'G2_WAIT restored'
    'G2_OWNER_BATCH_COMPLETE'
)

function New-G2LogFixture([string]$Batch, [string]$Mode, [string[]]$Markers, [string]$Footer = 'G2_OWNER_BATCH_EXIT 0 OK') {
    (@("G2_OWNER_BATCH_START 2 $runId $Batch $batchPin $binary $manifest $Mode") + $Markers + $Footer + '') -join "`n"
}

function Assert-G2InvalidLog([string]$Text, [string]$Batch, [string]$Label) {
    try { $null = ConvertFrom-G2BatchLog $Text $runId $Batch $batchPin $binary $manifest }
    catch {
        Assert-G2Test ($_.Exception.Message -ceq 'G2_OWNER_LOG_FORMAT') $Label
        return
    }
    throw "G2 fixture accepted invalid log: $Label"
}

$rotateLines = $rotateBeforeRecovery + $rotateAfterRecovery
$rotateRecoveryLines = $rotateBeforeRecovery + $recoveryLines + $rotateAfterRecovery
foreach ($case in @(
    @{ Batch = 'install'; Mode = 'fixture=none'; Markers = $installLines }
    @{ Batch = 'install'; Mode = "fixture=$fixturePin"; Markers = @('G2_VM_FIXTURE_VERIFIED') + $installLines }
    @{ Batch = 'rotate'; Mode = 'recovery=0'; Markers = $rotateLines }
    @{ Batch = 'rotate'; Mode = 'recovery=1'; Markers = $rotateRecoveryLines }
)) {
    $logText = New-G2LogFixture $case.Batch $case.Mode $case.Markers
    $outcome = ConvertFrom-G2BatchLog $logText $runId $case.Batch $batchPin $binary $manifest
    Assert-G2Test ($outcome.exit_code -eq 0 -and $outcome.mode -ceq $case.Mode) "full $($case.Batch) $($case.Mode) transcript"
}

$installLog = New-G2LogFixture install 'fixture=none' $installLines
$waitsOnly = New-G2LogFixture install 'fixture=none' @('G2_WAIT initial-denial', 'G2_WAIT initial-complete', 'G2_OWNER_BATCH_COMPLETE')
Assert-G2InvalidLog $waitsOnly install 'review fixture with only waits and completion'
Assert-G2InvalidLog ($installLog.Replace('G2_NATIVE_EXIT arxd-install 0', 'G2_NATIVE_EXIT arxd-install 1')) install 'review fixture with failed install and success footer'
Assert-G2InvalidLog ($installLog.Replace("G2_PROVISIONING_VERIFIED`n", '')) install 'missing required verification'
Assert-G2InvalidLog ($installLog.Replace("G2_NATIVE_EXIT sc-qc 0`nG2_NATIVE_EXIT arxd-dashboard-password 0",
    "G2_NATIVE_EXIT arxd-dashboard-password 0`nG2_NATIVE_EXIT sc-qc 0")) install 'reordered required native outcomes'
Assert-G2InvalidLog ($installLog.Replace('G2_CONFIGURE_TOKEN_REFUSED', "G2_CONFIGURE_TOKEN_REFUSED`nG2_CONFIGURE_TOKEN_REFUSED")) install 'duplicate verification'
Assert-G2InvalidLog ($installLog.Replace('G2_OWNER_BATCH_COMPLETE', "unexpected`nG2_OWNER_BATCH_COMPLETE")) install 'unexpected line'
Assert-G2InvalidLog ($installLog.Replace('G2_OWNER_BATCH_COMPLETE', "G2_OWNER_BATCH_FAILED ERR_BUNDLE_G2_CLI`nG2_OWNER_BATCH_COMPLETE")) install 'failure marker before successful completion'
Assert-G2InvalidLog ($installLog.Replace($runId, 'fedcba987654')) install 'mixed run'
Assert-G2InvalidLog ($installLog.TrimEnd()) install 'unterminated record'
Assert-G2InvalidLog (New-G2LogFixture install "fixture=$fixturePin" $installLines) install 'selected fixture lacked verification'
Assert-G2InvalidLog (New-G2LogFixture rotate 'recovery=1' $rotateLines) rotate 'selected recovery lacked results'
$recoveryLog = New-G2LogFixture rotate 'recovery=1' $rotateRecoveryLines
Assert-G2InvalidLog ($recoveryLog.Replace('G2_RECOVERY_SAMPLE 12 ', 'G2_RECOVERY_SAMPLE 11 ')) rotate 'repeated recovery sample'
Assert-G2InvalidLog ($recoveryLog.Replace('arxd-collision-start 1', 'arxd-collision-start 0')) rotate 'unexpected collision start success'
$failedLog = New-G2LogFixture rotate 'recovery=0' @(
    'G2_ROTATE_INTERRUPTED ERR_BUNDLE_G2_SIGNAL_TIMEOUT'
    'G2_ROTATE_RESTORE_VERIFIED'
    'G2_OWNER_BATCH_FAILED ERR_BUNDLE_G2_SIGNAL_TIMEOUT'
) 'G2_OWNER_BATCH_EXIT 1 ERR_BUNDLE_G2_SIGNAL_TIMEOUT'
$outcome = ConvertFrom-G2BatchLog $failedLog $runId rotate $batchPin $binary $manifest
Assert-G2Test ($outcome.exit_code -eq 1 -and $outcome.error -ceq 'ERR_BUNDLE_G2_SIGNAL_TIMEOUT') 'derived interrupted outcome'
Assert-G2InvalidLog ($failedLog.Replace('G2_OWNER_BATCH_EXIT 1 ERR_BUNDLE_G2_SIGNAL_TIMEOUT', 'G2_OWNER_BATCH_EXIT 0 OK')) rotate 'success footer conflicts with recorded failure'
Assert-G2InvalidLog ($installLog.Replace('G2_OWNER_BATCH_EXIT 0 OK', 'G2_OWNER_BATCH_EXIT 1 ERR_BUNDLE_G2_CLI')) install 'failure footer conflicts with completed markers'

"G2 evidence fixtures passed"
