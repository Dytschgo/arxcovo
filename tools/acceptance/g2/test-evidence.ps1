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
"G2 evidence fixtures passed"
