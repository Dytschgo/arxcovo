#Requires -Version 7.4
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../../../scripts/g3-stage/elevation-bootstrap.ps1"
$path = [IO.Path]::Combine($PSScriptRoot, 'owner-batch.ps1')
$sha256 = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()
$runbook = Get-Content -LiteralPath "$PSScriptRoot/../../../docs/g2-acceptance.md" -Raw
if (-not $runbook.Contains("BatchSha256 = '$sha256'")) { throw 'G2 runbook batch pin does not match' }

# Use the real bootstrap in a fresh process at the caller's integrity.
# VerifyCommands returns before any SCM, credential, or socket operation.
$argsForChild = New-BundleChildArguments {
    param($pins)
    $script = Read-BundleScript $pins.script $pins.sha256
    & $script -Action VerifyCommands
} @{ script = $path; sha256 = $sha256 } -Policy RemoteSigned
if ($argsForChild[0] -ne '-NoProfile' -or $argsForChild[1] -ne '-NonInteractive') {
    throw 'G2 bootstrap is interactive'
}
$result = & (Join-Path $PSHOME 'pwsh.exe') @argsForChild
if ($LASTEXITCODE -ne 0 -or "$result" -cne 'G2_OWNER_COMMANDS_READY') {
    throw 'G2 restricted command-set fixture failed'
}
'G2 restricted command-set fixture passed'

# Import only the batch functions exercised here. All SCM, native commands
# and console prompts in the Rotate path below are replaced with fixtures.
. "$PSScriptRoot/evidence.ps1"
$tokens = $parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'G2 owner batch parse failed' }
$names = 'Open-G2PinnedVmFixture', 'New-G2BatchLogAcl', 'Write-G2BatchLine', 'Get-G2BatchErrorCode',
    'Wait-G2Signal', 'Assert-G2Stopped', 'Invoke-G2RotateStopped', 'Invoke-G2Rotate'
foreach ($definition in $ast.FindAll({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -cin $names
}, $false)) { . ([scriptblock]::Create($definition.Extent.Text)) }

function Assert-G2OwnerTest([bool]$Condition, [string]$Label) {
    if (-not $Condition) { throw "G2 owner fixture failed: $Label" }
}

function Assert-G2OwnerRefusal([scriptblock]$Operation, [string]$Expected) {
    try {
        $null = & $Operation
    } catch {
        Assert-G2OwnerTest ($_.Exception.Message -ceq $Expected) "expected $Expected, got $_"
        return
    }
    throw "G2 owner fixture accepted case expected to fail with $Expected"
}

function Assert-BundleBootstrapPath([string]$Path) { Assert-G2OrdinaryPath $Path }

$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('g2-owner-fixture-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $fixtureRoot
$fixture = Join-Path $fixtureRoot 'vm-fixture.json'
[IO.File]::WriteAllText($fixture, '{"fixture":true}')
$fixtureHash = (Get-FileHash -LiteralPath $fixture).Hash.ToLowerInvariant()
$held = Open-G2PinnedVmFixture $fixture $fixtureHash
try {
    Assert-G2OwnerTest ($held.Name -ceq $fixture) 'pinned fixture is held open for configure'
    try {
        [IO.File]::WriteAllText($fixture, '{"fixture":false}')
        throw 'G2 fixture writer unexpectedly opened a pinned file'
    } catch [IO.IOException] {}
} finally { $held.Dispose() }
[IO.File]::WriteAllText($fixture, '{"fixture":false}')
Assert-G2OwnerRefusal { Open-G2PinnedVmFixture $fixture $fixtureHash } 'ERR_BUNDLE_G2_VM_FIXTURE_PIN'
Assert-G2OwnerRefusal { Open-G2PinnedVmFixture $fixture '' } 'ERR_BUNDLE_G2_VM_FIXTURE_PIN'
'G2 VM fixture hash and write-lock fixtures passed'

$ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$security = New-G2BatchLogAcl $ownerSid
Assert-G2BatchLogAcl $security.GetSecurityDescriptorBinaryForm() $ownerSid
$security.SetSecurityDescriptorSddlForm("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;${ownerSid})")
Assert-G2OwnerRefusal { Assert-G2BatchLogAcl $security.GetSecurityDescriptorBinaryForm() $ownerSid } 'G2_OWNER_LOG_ACL'
$security.SetSecurityDescriptorSddlForm("O:${ownerSid}D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;${ownerSid})")
Assert-G2OwnerRefusal { Assert-G2BatchLogAcl $security.GetSecurityDescriptorBinaryForm() $ownerSid } 'G2_OWNER_LOG_ACL'

$runId = '0123456789ab'
$binary = 'a' * 64
$manifest = 'b' * 64
$header = "G2_OWNER_BATCH_START 1 $runId install $sha256 $binary $manifest"
$batchLogPath = Join-Path $fixtureRoot 'owner-install.log'
Assert-G2OwnerRefusal {
    Read-G2BatchLog $fixtureRoot $runId install $sha256 $binary $manifest $ownerSid
} 'G2_OWNER_LOG_MISSING'
$batchLog = [IO.File]::Open($batchLogPath, 'CreateNew', 'Write', 'None')
try {
    Write-G2BatchLine $header
    Write-G2BatchLine 'G2_WAIT initial-denial'
    Write-G2BatchLine 'G2_NATIVE_EXIT arxd-start 0'
    Write-G2BatchLine 'G2_WAIT initial-complete'
    Write-G2BatchLine 'G2_OWNER_BATCH_COMPLETE'
    Write-G2BatchLine 'G2_OWNER_BATCH_EXIT 0 OK'
} finally { $batchLog.Dispose() }
$logText = [IO.File]::ReadAllText($batchLogPath)
$outcome = ConvertFrom-G2BatchLog $logText $runId install $sha256 $binary $manifest
Assert-G2OwnerTest ($outcome.exit_code -eq 0 -and 'G2_NATIVE_EXIT arxd-start 0' -cin $outcome.markers) 'completed log'
Assert-G2OwnerRefusal {
    Read-G2BatchLog $fixtureRoot $runId install $sha256 $binary $manifest $ownerSid
} 'G2_OWNER_LOG_ACL'
Assert-G2OwnerRefusal {
    ConvertFrom-G2BatchLog $logText 'fedcba987654' install $sha256 $binary $manifest
} 'G2_OWNER_LOG_FORMAT'
Assert-G2OwnerRefusal {
    ConvertFrom-G2BatchLog ($logText.TrimEnd()) $runId install $sha256 $binary $manifest
} 'G2_OWNER_LOG_FORMAT'
Assert-G2OwnerRefusal {
    ConvertFrom-G2BatchLog ($logText.Replace('G2_WAIT initial-complete', 'G2_WAIT clean-stop')) $runId install $sha256 $binary $manifest
} 'G2_OWNER_LOG_FORMAT'
$outcome = ConvertFrom-G2BatchLog "$header`nG2_OWNER_BATCH_EXIT 1 ERR_BUNDLE_G2_VM_FIXTURE_PIN`n" `
    $runId install $sha256 $binary $manifest
Assert-G2OwnerTest ($outcome.exit_code -eq 1 -and $outcome.error -ceq 'ERR_BUNDLE_G2_VM_FIXTURE_PIN') 'early failure log'
'G2 owner log custody and format fixtures passed'

$realWait = ${function:Wait-G2Signal}
function Wait-G2Signal([string]$Name) {
    $timeout = if ($Name -ceq $trial.Missed) { [timespan]::Zero } else { [timespan]::FromSeconds(1) }
    & $realWait $Name $timeout
}
function Write-G2Marker([string]$Line) { $trial.Events.Add($Line) }
function Get-G2Service {
    $stopped = $trial.State -ceq 'Stopped'
    [pscustomobject]@{ State = $trial.State; ProcessId = [int](-not $stopped); ExitCode = 0; ServiceSpecificExitCode = 0 }
}
function Invoke-G2Cli([string[]]$Arguments) {
    $trial.Events.Add($Arguments[1])
    switch ($Arguments[1]) {
        'stop' { if (-not $trial['UnverifiedStop']) { $trial.State = 'Stopped' } }
        'start' {
            if ($trial['FailedStart']) { throw 'ERR_BUNDLE_G2_CLI' }
            $trial.State = 'Running'
        }
    }
}
function Confirm-G2Supervisor {
    Assert-G2OwnerTest ($trial.State -ceq 'Running') 'supervisor is running'
    Write-G2Marker 'G2_SUPERVISOR_ATTRIBUTED'
}
function Invoke-G2Sc([string]$Query) { $trial.Events.Add($Query) }
function Confirm-G2Provisioning { Assert-G2OwnerTest ($trial.State -ceq 'Stopped') 'rotation happens while stopped' }
function Invoke-G2Recovery {
    Assert-G2OwnerTest ($trial.State -ceq 'Stopped') 'recovery probe starts while stopped'
    $trial.Events.Add('recovery')
}

$waits = 'pre-rotation-session', 'rotation-denial', 'rotation-complete', 'clean-stop', 'restored'
$Pins = @{ recovery = $true }
foreach ($scenario in @(
    @{ Label = 'successful rotation'; Missed = ''; Invalid = ''; Error = '' },
    @{ Label = 'missed rotation wait'; Missed = 'rotation-denial'; Invalid = ''; Error = 'ERR_BUNDLE_G2_SIGNAL_TIMEOUT' },
    @{ Label = 'missed clean-stop wait'; Missed = 'clean-stop'; Invalid = ''; Error = 'ERR_BUNDLE_G2_SIGNAL_TIMEOUT' },
    @{ Label = 'invalid clean-stop signal'; Missed = ''; Invalid = 'clean-stop'; Error = 'ERR_BUNDLE_G2_SIGNAL' },
    @{ Label = 'unverified stop'; Missed = ''; Invalid = ''; UnverifiedStop = $true; Error = 'ERR_BUNDLE_G2_STOP_VERIFICATION' },
    @{ Label = 'failed restoration'; Missed = 'rotation-denial'; Invalid = ''; FailedStart = $true; Error = 'ERR_BUNDLE_G2_RESTORE' }
)) {
    $trial = @{ State = 'Running'; Events = [Collections.Generic.List[string]]::new() } + $scenario
    $run = Join-Path $fixtureRoot ([guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $run
    foreach ($name in $waits) {
        if ($name -cne $trial.Missed) {
            $contents = if ($name -ceq $trial.Invalid) { 'unexpected content' } else { '' }
            [IO.File]::WriteAllText((Join-Path $run "$name.ready"), $contents)
        }
    }
    if ($trial.Error) { Assert-G2OwnerRefusal { Invoke-G2Rotate } $trial.Error }
    else { Invoke-G2Rotate }
    Assert-G2OwnerTest ('start' -cin $trial.Events) "$($trial.Label) attempted start"
    if ($trial['FailedStart']) {
        Assert-G2OwnerTest ('G2_ROTATE_RESTORE_FAILED ERR_BUNDLE_G2_CLI' -cin $trial.Events) 'failed start was reported'
    } else {
        Assert-G2OwnerTest ($trial.State -ceq 'Running' -and 'G2_ROTATE_RESTORE_VERIFIED' -cin $trial.Events) $trial.Label
    }
    Assert-G2OwnerTest (('recovery' -cin $trial.Events) -eq (-not $trial.Error)) "$($trial.Label) recovery probe selection"
}
'G2 Rotate wait and restoration fixtures passed'
