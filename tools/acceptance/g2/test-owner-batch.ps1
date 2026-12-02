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
$names = 'Open-G2PinnedVmFixture', 'Save-G2PinnedVmFixture', 'New-G2VmFixtureAcl', 'New-G2BatchAcl', 'Get-G2OrdinaryDirectoryAcl',
    'Assert-G2OutputParentAcl', 'Assert-G2BatchDirectoryAcl', 'Get-G2BatchDirectory', 'Open-G2BatchLog', 'Open-G2BatchOutput',
    'Write-G2BatchLine', 'Get-G2BatchErrorCode',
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

function Test-G2MediumFixtureToken([string[]]$GroupRows) {
    $labels = @($GroupRows | ConvertFrom-Csv -Header Name, Type, Sid, Attributes |
        Where-Object { $_.Sid -match '\AS-1-16(?:-|\z)' })
    if ($labels.Count -ne 1) { throw 'G2 fixture expected exactly one token integrity label' }
    $sid = $labels[0].Sid
    $invalidSid = 'G2 fixture received an unsupported or malformed token integrity SID'
    if ($sid -cmatch '[^0-9S-]') { throw $invalidSid }

    $ordinal = [StringComparison]::Ordinal
    if ([string]::Equals($sid, 'S-1-16-8192', $ordinal) -or
        [string]::Equals($sid, 'S-1-16-8448', $ordinal)) { return $true }  # Medium or Medium Plus
    if ([string]::Equals($sid, 'S-1-16-12288', $ordinal) -or
        [string]::Equals($sid, 'S-1-16-16384', $ordinal)) { return $false } # High or System
    throw $invalidSid
}

$groupRow = '"Fixture Group","Group","S-1-5-32-545",""'
$labelRow = '"Fixture Label","Label","{0}",""'
foreach ($sid in 'S-1-16-8192', 'S-1-16-8448') {
    Assert-G2OwnerTest (Test-G2MediumFixtureToken @($groupRow, ($labelRow -f $sid))) "run for $sid"
}
foreach ($sid in 'S-1-16-12288', 'S-1-16-16384') {
    Assert-G2OwnerTest (-not (Test-G2MediumFixtureToken @($groupRow, ($labelRow -f $sid)))) "skip for $sid"
}
$invalidSids = @(
    'S-1-16-0', 'S-1-16-4096', 'S-1-16-20480', 'S-1-16-4294967296', 'S-1-16-High', 'S-1-16-'
    "S-1-16-12`u{200B}288"  # High with a zero-width space
    "S-1-16-16`u{00AD}384"  # System with a soft hyphen
    "S-1-16-81`u{200B}92"   # Medium with a zero-width space
    "S-1-16-84`u{00AD}48"   # Medium Plus with a soft hyphen
    "S-1-16-819`u{FF12}"    # Full-width digit two
    'S-1-16-8192 '          # Trailing space
)
foreach ($sid in $invalidSids) {
    Assert-G2OwnerRefusal {
        Test-G2MediumFixtureToken @($groupRow, ($labelRow -f $sid))
    } 'G2 fixture received an unsupported or malformed token integrity SID'
}
Assert-G2OwnerRefusal { Test-G2MediumFixtureToken @($groupRow) } 'G2 fixture expected exactly one token integrity label'
Assert-G2OwnerRefusal {
    Test-G2MediumFixtureToken @($groupRow, ($labelRow -f 'S-1-16-8192'), ($labelRow -f 'S-1-16-8192'))
} 'G2 fixture expected exactly one token integrity label'
'G2 fixture token integrity parser cases passed'

function Assert-BundleBootstrapPath([string]$Path) { Assert-G2OrdinaryPath $Path }

$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('g2-owner-fixture-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $fixtureRoot
$fixture = Join-Path $fixtureRoot 'vm-fixture.json'
[IO.File]::WriteAllText($fixture, '{"fixture":true}')
$fixtureHash = (Get-FileHash -LiteralPath $fixture).Hash.ToLowerInvariant()
$held = Open-G2PinnedVmFixture $fixture $fixtureHash
try {
    Assert-G2OwnerTest ($held.Name -ceq $fixture) 'pinned source is held open during staging'
    try {
        [IO.File]::WriteAllText($fixture, '{"fixture":false}')
        throw 'G2 fixture writer unexpectedly opened a pinned file'
    } catch [IO.IOException] {}
} finally { $held.Dispose() }
[IO.File]::WriteAllText($fixture, '{"fixture":false}')
Assert-G2OwnerRefusal { Open-G2PinnedVmFixture $fixture $fixtureHash } 'ERR_BUNDLE_G2_VM_FIXTURE_PIN'
Assert-G2OwnerRefusal { Open-G2PinnedVmFixture $fixture '' } 'ERR_BUNDLE_G2_VM_FIXTURE_PIN'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try { $ownerSid = $identity.User.Value } finally { $identity.Dispose() }
$groups = & ([IO.Path]::Combine([Environment]::SystemDirectory, 'whoami.exe')) /groups /fo csv /nh
if ($LASTEXITCODE -ne 0) { throw 'G2 fixture could not query token integrity' }
$isMedium = Test-G2MediumFixtureToken $groups
& {
    # Use the production fixture ACL and the caller's own SID in scratch.
    $copyRoot = Join-Path $fixtureRoot 'protected-copy-fixture'
    $null = [IO.Directory]::CreateDirectory($copyRoot)
    Assert-G2OwnerRefusal { Save-G2PinnedVmFixture $fixture $fixtureHash $copyRoot $ownerSid } 'ERR_BUNDLE_G2_VM_FIXTURE_PIN'
    Assert-G2OwnerTest (@([IO.Directory]::GetFileSystemEntries($copyRoot)).Count -eq 0) 'unverified source leaves no copy'

    [IO.File]::WriteAllText($fixture, '{"fixture":true}')
    $expected = Join-Path $copyRoot 'vm-fixture.json'
    # Require both digest reads to use the streams held by the staging code.
    $hashReads = [Collections.Generic.List[bool]]::new()
    $badCopyDigest = $false
    function Get-FileHash([IO.FileStream]$InputStream) {
        $hashReads.Add($InputStream.CanWrite)
        if ($InputStream.CanWrite -and $badCopyDigest) { @{ Hash = '0' * 64 } }
        else { Microsoft.PowerShell.Utility\Get-FileHash -InputStream $InputStream }
    }
    $staged = Save-G2PinnedVmFixture $fixture $fixtureHash $copyRoot $ownerSid
    Assert-G2OwnerTest ($staged -ceq $expected -and $hashReads.Count -eq 2 -and -not $hashReads[0] -and
        $hashReads[1]) 'verified both held streams and returned the copy'
    [IO.File]::WriteAllText($fixture, '{"fixture":false}')
    Assert-G2OwnerTest ([IO.File]::ReadAllText($staged) -ceq '{"fixture":true}') 'later open reads original pinned bytes'
    $stagedInfo = [IO.FileInfo]::new($staged)
    $stagedAcl = [IO.FileSystemAclExtensions]::GetAccessControl($stagedInfo)
    Assert-G2OwnerTest ($stagedAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ceq $ownerSid) 'worker owns the copy'
    $deny = $stagedAcl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -ceq 'S-1-3-4' }
    Assert-G2OwnerTest ($deny.AccessControlType -eq 'Deny' -and $deny.FileSystemRights -eq 'ChangePermissions') 'owner-rights ACE removes DACL write access'
    if ($isMedium) {
        try {
            [IO.File]::Open($staged, 'Open', 'Write', 'None').Dispose()
            throw 'G2 Medium fixture unexpectedly opened for write'
        } catch { if ($_.Exception.GetBaseException() -isnot [UnauthorizedAccessException]) { throw } }
        try {
            [IO.FileSystemAclExtensions]::SetAccessControl($stagedInfo, (New-G2VmFixtureAcl $ownerSid))
            throw 'G2 Medium fixture unexpectedly opened for DACL changes'
        } catch { if ($_.Exception.GetBaseException() -isnot [UnauthorizedAccessException]) { throw } }
        'G2 Medium fixture write and DACL refusal checks passed'
    } else {
        'SKIP G2 fixture write and DACL refusal checks require Medium or Medium Plus integrity'
    }

    [IO.File]::WriteAllText($fixture, '{"fixture":true}')
    $badCopyDigest = $true
    $badCopyRoot = Join-Path $fixtureRoot 'bad-copy-fixture'
    $null = [IO.Directory]::CreateDirectory($badCopyRoot)
    Assert-G2OwnerRefusal { Save-G2PinnedVmFixture $fixture $fixtureHash $badCopyRoot $ownerSid } 'ERR_BUNDLE_G2_VM_FIXTURE_PIN'
}
'G2 VM fixture hash, write lock, and verified copy fixtures passed'

$security = New-G2BatchAcl $ownerSid
Assert-G2BatchLogAcl $security.GetSecurityDescriptorBinaryForm() $ownerSid
$security.SetSecurityDescriptorSddlForm("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;${ownerSid})")
Assert-G2OwnerRefusal { Assert-G2BatchLogAcl $security.GetSecurityDescriptorBinaryForm() $ownerSid } 'G2_OWNER_LOG_ACL'
$security.SetSecurityDescriptorSddlForm("O:${ownerSid}D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;${ownerSid})")
Assert-G2OwnerRefusal { Assert-G2BatchLogAcl $security.GetSecurityDescriptorBinaryForm() $ownerSid } 'G2_OWNER_LOG_ACL'

$directorySecurity = New-G2BatchAcl $ownerSid -Directory
$expectedDirectory = [Security.AccessControl.RawSecurityDescriptor]::new($directorySecurity.GetSecurityDescriptorBinaryForm(), 0)
Assert-G2BatchDirectoryAcl $expectedDirectory $ownerSid
$programFiles = 'C:\Program Files'
Assert-G2OutputParentAcl (Get-G2OrdinaryDirectoryAcl 'C:\') -DriveRoot
Assert-G2OutputParentAcl (Get-G2OrdinaryDirectoryAcl $programFiles)
foreach ($mask in '0x00000004', '0x00000040', '0x00000100', '0x00040000', '0x00080000') {
    $parent = [Security.AccessControl.RawSecurityDescriptor]::new("O:BAD:P(A;;FA;;;BA)(A;;$mask;;;BU)")
    Assert-G2OwnerRefusal { Assert-G2OutputParentAcl $parent } 'ERR_BUNDLE_G2_OUTPUT_DIRECTORY'
}
Assert-G2OwnerRefusal { Assert-G2BatchDirectoryAcl (Get-G2OrdinaryDirectoryAcl $fixtureRoot) $ownerSid } 'ERR_BUNDLE_G2_OUTPUT_DIRECTORY'
$unsafeDirectory = [Security.AccessControl.RawSecurityDescriptor]::new("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;${ownerSid})")
Assert-G2OwnerRefusal { Assert-G2BatchDirectoryAcl $unsafeDirectory $ownerSid } 'ERR_BUNDLE_G2_OUTPUT_DIRECTORY'

$runId = '0123456789ab'
& {
    $existing = Join-Path $fixtureRoot "Arxcovo-g2-$runId"
    $null = [IO.Directory]::CreateDirectory($existing)
    # Simulate trusted ancestors only. The normal directory and ACL reads
    # still apply to the existing scratch output directory.
    $readDirectoryAcl = ${function:Get-G2OrdinaryDirectoryAcl}
    function Get-G2OrdinaryDirectoryAcl([string]$Path) {
        if ($Path -ceq $existing) { & $readDirectoryAcl $Path }
        else { [Security.AccessControl.RawSecurityDescriptor]::new('O:BAD:P(A;;FA;;;BA)') }
    }
    foreach ($batch in 'install', 'rotate') {
        Assert-G2OwnerRefusal { Open-G2BatchLog $fixtureRoot $runId $batch $ownerSid } 'ERR_BUNDLE_G2_OUTPUT_DIRECTORY'
    }
    Assert-G2OwnerTest (@([IO.Directory]::GetFileSystemEntries($existing)).Count -eq 0) 'refused to create a log in an untrusted directory'
}
$binary = 'a' * 64
$manifest = 'b' * 64
$header = "G2_OWNER_BATCH_START 2 $runId install $sha256 $binary $manifest fixture=none"
$batchLogPath = Join-Path $fixtureRoot 'owner-install.log'
Assert-G2OwnerRefusal {
    Read-G2BatchLog $fixtureRoot $runId install $sha256 $binary $manifest $ownerSid
} 'G2_OWNER_LOG_MISSING'
$batchLog = [IO.File]::Open($batchLogPath, 'CreateNew', 'Write', 'None')
try {
    Write-G2BatchLine $header
    Write-G2BatchLine 'G2_OWNER_BATCH_FAILED ERR_BUNDLE_G2_VM_FIXTURE_PIN'
    Write-G2BatchLine 'G2_OWNER_BATCH_EXIT 1 ERR_BUNDLE_G2_VM_FIXTURE_PIN'
} finally { $batchLog.Dispose() }
$logText = [IO.File]::ReadAllText($batchLogPath)
$outcome = ConvertFrom-G2BatchLog $logText $runId install $sha256 $binary $manifest
Assert-G2OwnerTest ($outcome.exit_code -eq 1 -and $outcome.error -ceq 'ERR_BUNDLE_G2_VM_FIXTURE_PIN') 'early failure log'
Assert-G2OwnerRefusal {
    Read-G2BatchLog $fixtureRoot $runId install $sha256 $binary $manifest $ownerSid
} 'G2_OWNER_LOG_ACL'
'G2 protected directory and log custody fixtures passed'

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
