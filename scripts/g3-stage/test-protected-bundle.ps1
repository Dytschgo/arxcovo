#Requires -Version 7.4
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ScratchRoot)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/g3-common.ps1"
. "$PSScriptRoot/storage-native.ps1"
. "$PSScriptRoot/stage-protected-bundle.ps1"
. "$PSScriptRoot/../../tools/qemu/e1a-bundle-preflight.ps1"

$count = 0
function Check([bool]$Condition, [string]$Case) {
    if (-not $Condition) { throw "FAIL $Case" }
    $script:count++
    Write-Output "PASS $Case"
}

function Refuses([scriptblock]$Run, [string]$Code, [string]$Case) {
    try { $null = & $Run }
    catch { Check ($_.Exception.Message.Contains($Code, [StringComparison]::Ordinal)) $Case; return }
    throw "FAIL $Case (accepted)"
}

function Read-Plan([string]$Json, [string]$Build = 'stock') {
    $bytes = [Text.Encoding]::UTF8.GetBytes($Json)
    ConvertTo-BundlePlan $bytes (Get-G3Sha256 $bytes) $Build '0123456789abcdef'
}

$stock = '{"source":"D:\\reviewed\\QEMU stock","build":"stock","attempt":"0123456789abcdef","parent":null}'
$v2 = '{"source":"D:\\reviewed\\QEMU v2","build":"v2","attempt":null,"parent":"D:\\ArxcovoG3V2-0123456789abcdef"}'
Check ((Read-Plan $stock).Copy -ceq 'D:\ArxcovoG3Stock-0123456789abcdef') 'stock path derives from the reviewed attempt'
Check ((Read-Plan $v2 'v2').Copy -ceq 'D:\ArxcovoG3V2-0123456789abcdef\11.1.3-arx-egress-3-qualification') 'v2 path uses the attempt-scoped parent and fixed leaf'
Refuses { Read-Plan ($stock.Replace('0123456789abcdef','0123456789abcdee')) } 'ERR_BUNDLE_SCHEMA' 'stock attempt mismatch'
Refuses { Read-Plan $v2 'stock' } 'ERR_BUNDLE_SCHEMA' 'input cannot override the selected build'
Refuses { Read-Plan ($v2.Replace('"attempt":null','"attempt":"0123456789abcdef"')) 'v2' } 'ERR_BUNDLE_SCHEMA' 'v2 requires a null attempt'
Refuses { Read-Plan ($stock.Replace('"parent":null','"Parent":null')) } 'ERR_BUNDLE_SCHEMA' 'property names are case sensitive'
Refuses { Read-Plan ($stock.Replace('"parent":null','"parent":null,"parent":null')) } 'ERR_BUNDLE_SCHEMA' 'duplicate keys'
Refuses { Read-Plan ($stock.Replace('"parent":null','"parent":null,"destination":"extra"')) } 'ERR_BUNDLE_SCHEMA' 'extra key'
Refuses { Read-Plan ($stock.Replace(',"parent":null','')) } 'ERR_BUNDLE_SCHEMA' 'missing key'
Refuses { Read-Plan "[$stock]" } 'ERR_BUNDLE_SCHEMA' 'top-level array is not a bundle object'
Refuses { Read-Plan ($v2.Replace('ArxcovoG3V2-0123456789abcdef','Other-parent')) 'v2' } 'ERR_BUNDLE_PARENT_SCOPE' 'v2 cannot select another parent'
Refuses { Read-Plan ($v2.Replace('D:\\reviewed\\QEMU v2','D:\\ArxcovoG3V2-0123456789abcdef\\child')) 'v2' } 'ERR_BUNDLE_OVERLAP' 'v2 source cannot be inside the parent'
Refuses { Read-Plan ($stock.Replace('D:\\reviewed\\QEMU stock','D:\\ArxcovoG3Stock-0123456789abcdef\\child')) } 'ERR_BUNDLE_OVERLAP' 'stock source cannot be inside the destination'
foreach ($bad in @('C:\foo','D:\QEMU\..\foo','D:\foo.','D:\foo ', 'D:\COM1 .txt','D:\foo:alternate','D:\<source>','\\host\share')) {
    Refuses { Assert-BundlePath $bad } 'ERR_BUNDLE_PATH' "unsafe path $bad"
}
Refuses { Assert-BundlePath 'D:\source,with-comma' } 'ERR_BUNDLE_PATH' 'bundle input roots keep the strict allowlist'
$unsafeChildren = [ordered]@{
    control = "bad$([char]0x7f)name"
    stream = 'file.bin:stream'
    separator = 'dir\file.bin'
    slash = 'dir/file.bin'
    dot = 'file.bin.'
    space = 'file.bin '
    device = 'CONOUT$.txt'
    superscriptDevice = "LPT$([char]0xb9).txt"
    wildcard = 'file?.bin'
}
foreach ($case in $unsafeChildren.Keys) {
    Refuses { Assert-BundleChildName $unsafeChildren[$case] } 'ERR_BUNDLE_CHILD_NAME' "unsafe child name $case"
}
$sourceOffset = $stock.IndexOf('QEMU', [StringComparison]::Ordinal)
$badUtf8 = [byte[]]([Text.Encoding]::UTF8.GetBytes($stock.Substring(0, $sourceOffset)) +
    @(0xC0, 0xAF) + [Text.Encoding]::UTF8.GetBytes($stock.Substring($sourceOffset)))
Refuses { ConvertTo-BundlePlan $badUtf8 (Get-G3Sha256 $badUtf8) 'stock' '0123456789abcdef' } 'ERR_BUNDLE_SCHEMA' 'invalid UTF-8'
Refuses {
    ConvertTo-BundlePlan ([Text.Encoding]::UTF8.GetBytes($stock)) ('0' * 64) 'stock' '0123456789abcdef'
} 'ERR_BUNDLE_INPUT_HASH' 'mismatched input hash'

$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
Assert-BundleOwner $owner.Value $owner
Refuses { Assert-BundleOwner 'S-1-5-18' $owner } 'ERR_BUNDLE_OWNER' 'wrong enrolled SID'
$driveRoot = [Security.AccessControl.RawSecurityDescriptor]::new('O:BAD:(A;;FA;;;BA)(A;;0x4;;;AU)')
Assert-BundleDriveRootAcl $driveRoot
Refuses {
    Assert-BundleDriveRootAcl ([Security.AccessControl.RawSecurityDescriptor]::new('O:BAD:(A;;FA;;;BA)(A;;0x40;;;AU)'))
} 'ERR_BUNDLE_PARENT_ACL' 'bundle drive root cannot grant delete-child to other trustees'
Refuses {
    Assert-BundleDriveRootAcl ([Security.AccessControl.RawSecurityDescriptor]::new("O:$($owner.Value)D:P(A;;FA;;;BA)"))
} 'ERR_BUNDLE_PARENT_ACL' 'non-admin drive root owner refuses'
foreach ($dir in @($true, $false)) {
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new((New-BundleAcl $dir $owner).GetSecurityDescriptorBinaryForm(), 0)
    Check (@(Get-E1aAclViolation $descriptor $owner).Count -eq 0) "exact reviewed DACL and owner, directory=$dir"
}

# Extract the real inline bootstrap. The harmless fixture runs without UAC.
$ast = [Management.Automation.Language.Parser]::ParseFile(
    "$PSScriptRoot/launch-protected-bundle.ps1", [ref]$null, [ref]$null)
$assignment = $ast.Find({
    param($n)
    $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq '$bootstrap'
}, $true)
$bootstrap = [scriptblock]::Create($assignment.Right.Extent.Text.Trim().Substring(1, $assignment.Right.Extent.Text.Trim().Length - 2))
$reader = $bootstrap.Ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $n.Name -ceq 'Read-BundleScript' }, $true)
$pathCheck = $bootstrap.Ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $n.Name -ceq 'Assert-BundleBootstrapPath' }, $true)
. ([scriptblock]::Create($pathCheck.Extent.Text + [char]10 + $reader.Extent.Text))
foreach ($name in @('Assert-BundleLaunchAcl', 'Assert-BundleLaunchNode', 'Assert-BundlePowerShellInstall',
        'Assert-BundleStartupVariables', 'New-BundleChildArguments')) {
    $definition = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name }, $true)
    . ([scriptblock]::Create($definition.Extent.Text))
}
Assert-BundleLaunchAcl ([Security.AccessControl.RawSecurityDescriptor]::new('O:SYD:(A;;FA;;;BA)(A;;FRFX;;;BU)'))
Check $true 'admin-owned PowerShell install can allow user read and execute'
Assert-BundleLaunchAcl $driveRoot -VolumeRoot
Refuses { Assert-BundleLaunchAcl $driveRoot } 'ERR_BUNDLE_PWSH_ACL' 'same writable ACL is refused inside the install'
Refuses {
    Assert-BundleLaunchAcl ([Security.AccessControl.RawSecurityDescriptor]::new("O:$($owner.Value)D:(A;;FRFX;;;BU)"))
} 'ERR_BUNDLE_PWSH_ACL' 'user-owned PowerShell install is refused'
Refuses {
    Assert-BundleLaunchAcl ([Security.AccessControl.RawSecurityDescriptor]::new('O:SYD:(A;;FA;;;BA)(A;;0x40;;;AU)')) -VolumeRoot
} 'ERR_BUNDLE_PWSH_ACL' 'install ancestor cannot allow untrusted delete-child'
foreach ($variable in @('DOTNET_STARTUP_HOOKS', 'DOTNET_ADDITIONAL_DEPS', 'CORECLR_PROFILER_PATH', 'COMPlus_Example')) {
    Refuses { Assert-BundleStartupVariables @{ $variable = 'fixture' } } 'ERR_BUNDLE_STARTUP_ENV' "runtime loader override $variable refused"
}
Refuses { Assert-BundleStartupVariables @{ __COMPAT_LAYER = 'fixture' } -Persisted } 'ERR_BUNDLE_STARTUP_ENV' 'persisted compatibility override refused'

function Test-BundleBootstrap([string]$Root, [string]$Entry) {
    $moduleRoot = Join-Path $Root 'modules'
    $canary = Join-Path $moduleRoot 'G3BundleCanary'
    $null = [IO.Directory]::CreateDirectory($canary)
    [IO.File]::WriteAllText((Join-Path $canary 'G3BundleCanary.psm1'), 'function Get-G3BundleCanary { "loaded" }')
    [IO.File]::WriteAllText($Entry, @'
param($Pins)
$blocked = $false
try { $null = Get-G3BundleCanary }
catch [Management.Automation.CommandNotFoundException] { $blocked = $true }
@{
    blocked = $blocked; build = $Pins.build; cwd = [IO.Directory]::GetCurrentDirectory()
    modulePath = $env:PSModulePath; path = $env:Path; executionPolicy = $env:PSExecutionPolicyPreference
} | ConvertTo-Json -Compress
'@)
    $hash = (Get-FileHash -LiteralPath $Entry).Hash.ToLowerInvariant()
    $arguments = New-BundleChildArguments $bootstrap @{ entry = $Entry; entryHash = $hash; build = 'stock' }
    Check ($arguments[0] -ceq '-NoProfile' -and $arguments[1] -ceq '-NonInteractive') 'child is launched without profiles or prompts'
    $start = [Diagnostics.ProcessStartInfo]::new([IO.Path]::Combine($PSHOME, 'pwsh.exe'))
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.WorkingDirectory = $Root
    $start.Environment['PSModulePath'] = $moduleRoot
    $start.Environment['Path'] = $Root
    $start.Environment['PSExecutionPolicyPreference'] = 'Bypass'
    foreach ($argument in $arguments) { $start.ArgumentList.Add($argument) }
    $child = [Diagnostics.Process]::Start($start)
    try {
        $result = $child.StandardOutput.ReadToEnd()
        $child.WaitForExit()
        Check ($child.ExitCode -eq 0) 'bootstrap runs pinned entry in a non-elevated child'
    } finally { $child.Dispose() }
    $state = $result | ConvertFrom-Json -AsHashtable
    Check ($state.build -ceq 'stock' -and $state.blocked -and
        $state.modulePath -ceq [IO.Path]::Combine($PSHOME, 'Modules')) 'user module and module autoload are excluded'
    Check ($state.path -ceq "$PSHOME;$([Environment]::SystemDirectory)" -and $state.cwd -ceq $PSHOME) 'child resets working directory and executable search path'
    Check ($state.executionPolicy -ceq 'Restricted') 'inherited execution policy preference cannot opt into script files'
}

function Write-FixtureJson([string]$Path, $Value) {
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $Value -Depth 5 -Compress))
    [IO.File]::WriteAllBytes($Path, $bytes)
    Get-G3Sha256 $bytes
}

function Test-BundleEntryFlow([string]$Root, [string]$Source) {
    # The production caller derives this root from the attempt. Use scratch
    # for the input files here and keep the actual stock destination absent.
    $attempt = [Guid]::NewGuid().ToString('N').Substring(0, 16)
    $destination = "D:\ArxcovoG3Stock-$attempt"
    Assert-BundleAbsent $destination
    $layoutPath = Join-Path $Root 'layout.json'
    $layout = @{
        version = 1; attempt = $attempt; owner_sid = $owner.Value
        release_commit = 'a' * 40; aggregate_backing_cap_bytes = 289910292480L
        external_reserve_bytes = 2GB; drive_letters = @{ trial = 'V'; recipe = 'W'; production = 'X' }
        adapter_guid = '44000000-0000-4000-8000-000000000003'; dns_witness_ipv4 = '192.0.2.9'
        test_inputs_sha256 = 'b' * 64; scripts = @{}
    }
    foreach ($name in $G3ScriptNames) { $layout.scripts[$name] = 'c' * 64 }
    $inputPath = Join-Path $Root 'bundle-stock.json'
    $inputHash = Write-FixtureJson $inputPath @{ source = $Source; build = 'stock'; attempt = $attempt; parent = $null }
    $pins = @{ mode = 'Inspect'; build = 'stock'; attempt = $attempt; inputHash = $inputHash
        layoutHash = Write-FixtureJson $layoutPath $layout; manifestHash = '' }
    $inventory = Invoke-BundleStage $pins $Root | ConvertFrom-Json -AsHashtable
    Check ($inventory.sha256 -cmatch '\A[0-9a-f]{64}\z' -and
        'sub\QEMU,tcx.bin' -cin $inventory.manifest.path -and
        'sub\QEMU,cgthree.bin' -cin $inventory.manifest.path) 'Medium Inspect reads the pinned layout and both firmware files'
    $pins.mode = 'Verify'
    $pins.manifestHash = $inventory.sha256
    [IO.File]::WriteAllText((Join-Path $Source 'sub\QEMU,tcx.bin'), 'changed source')
    Refuses { Invoke-BundleStage $pins $Root } 'ERR_BUNDLE_SOURCE_HASH' 'Verify rejects changed source before opening the destination'
    [IO.File]::WriteAllText((Join-Path $Source 'sub\QEMU,tcx.bin'), 'second bytes')
    Refuses { Invoke-BundleStage $pins $Root } 'ERR_BUNDLE_CUSTODY' 'matching source pin reaches verification of the absent destination'
    $pins.mode = 'Stage'
    Refuses { Invoke-BundleStage $pins $Root } 'ERR_BUNDLE_TOKEN' 'Medium cannot enter the staging branch'
    $pins.mode = 'Inspect'
    $pins.inputHash = '0' * 64
    Refuses { Invoke-BundleStage $pins $Root } 'ERR_BUNDLE_INPUT_HASH' 'main flow refuses a changed input pin'
    $v2Parent = "D:\ArxcovoG3V2-$attempt"
    Assert-BundleAbsent $v2Parent
    $pins.build = 'v2'
    $pins.inputHash = Write-FixtureJson (Join-Path $Root 'bundle-v2.json') @{
        source = $Source; build = 'v2'; attempt = $null; parent = $v2Parent
    }
    $v2Inventory = Invoke-BundleStage $pins $Root | ConvertFrom-Json -AsHashtable
    Check ($v2Inventory.sha256 -ceq $inventory.sha256 -and [ArxG3StorageNative]::IsConfirmedAbsentLeaf($v2Parent)) 'Medium v2 Inspect works without a pre-created parent'
    $pins.mode = 'Verify'
    Refuses { Invoke-BundleStage $pins $Root } 'ERR_BUNDLE_CUSTODY' 'v2 Verify requires the protected parent'
    $pins.layoutHash = '0' * 64
    Refuses { Invoke-BundleStage $pins $Root } 'ERR_BUNDLE_LAYOUT' 'main flow refuses a changed layout pin'
    $layout.owner_sid = 'S-1-5-21-42-431-157-1111'
    $pins.layoutHash = Write-FixtureJson $layoutPath $layout
    Refuses { Invoke-BundleStage $pins $Root } 'ERR_BUNDLE_OWNER' 'main flow refuses an enrolled SID mismatch'
    Check (-not [IO.Directory]::Exists($destination) -and -not [IO.File]::Exists("$destination.receipt.json")) 'Medium main flow writes no destination or receipt'
}

$root = Join-Path ([IO.Path]::GetFullPath($ScratchRoot)) "bundle-fixture-$([guid]::NewGuid().ToString('N'))"
$volume = [ArxG3StorageNative]::ResolveFixedDriveGuid([IO.Path]::GetPathRoot($root))
$held = [Collections.Generic.List[IDisposable]]::new()
$junction = Join-Path $root 'reparse'
$rejectCopiedAcl = $false
New-G3Directory $root
try {
    $entry = Join-Path $root 'fixture.ps1'
    Test-BundleBootstrap $root $entry
    Refuses { Assert-BundlePowerShellInstall $root } 'ERR_BUNDLE_PWSH_PATH' 'launcher rejects a user-scope installation'
    $hash = (Get-FileHash -LiteralPath $entry).Hash.ToLowerInvariant()
    Refuses { Read-BundleScript $entry ('0' * 64) } 'ERR_BUNDLE_SCRIPT_HASH' 'changed script or helper digest'
    [IO.File]::WriteAllBytes($entry, [byte[]]::new(262145))
    Refuses { Read-BundleScript $entry $hash } 'ERR_BUNDLE_SCRIPT_SIZE' 'entry byte limit'
    [IO.File]::WriteAllBytes($entry, [byte[]]::new(16385))
    Refuses { Read-BundlePinnedFile $entry $volume 16384 $held } 'ERR_BUNDLE_INPUT_SIZE' 'input byte limit'

    $source = Join-Path $root 'source'
    New-G3Directory $source
    [IO.File]::WriteAllText((Join-Path $source 'one.bin'), 'first bytes')
    New-G3Directory (Join-Path $source 'sub')
    [IO.File]::WriteAllText((Join-Path $source 'sub\QEMU,tcx.bin'), 'second bytes')
    [IO.File]::WriteAllText((Join-Path $source 'sub\QEMU,cgthree.bin'), 'third bytes')
    if ($root.StartsWith('D:\', [StringComparison]::Ordinal) -and -not (Test-G3Elevated)) {
        Test-BundleEntryFlow $root $source
    } else { Write-Output 'SKIP G3 main entry flow requires fixed D: scratch and a Medium token' }

    $aclProbe = Join-Path $root 'acl-probe'
    New-BundleDirectory $aclProbe (New-G3Acl -Directory)
    $probeFile = Join-Path $aclProbe 'file.bin'
    $file = New-BundleFile $probeFile (New-G3Acl)
    try { $file.WriteByte(42) } finally { $file.Dispose() }
    foreach ($path in @($aclProbe, $probeFile)) {
        $node = Hold-BundleNode $path $volume ($path -ceq $aclProbe) $held
        $sd = Get-BundleDescriptor $node
        Check ($sd.Owner -eq $owner -and ($sd.ControlFlags -band 'DiscretionaryAclProtected')) 'real create-with-descriptor and held readback with a Medium-compatible ACL'
    }

    # Substitute only the privileged owner of the output and inject one
    # interruption. The copy, held handles and atomic receipt are real.
    function New-BundleDirectory([string]$Path, $Acl) {
        [ArxG3StorageNative]::CreateFreshDirectory($Path, (New-G3Acl -Directory).GetSecurityDescriptorBinaryForm())
    }
    function New-BundleFile([string]$Path, $Acl) {
        if ($Path.EndsWith('interrupted.bin')) { throw 'FIXTURE_INTERRUPTION' }
        [IO.File]::Open($Path, 'CreateNew', 'Write', 'None')
    }
    function Get-BundleDescriptor($Node) {
        if ($rejectCopiedAcl) {
            return [Security.AccessControl.RawSecurityDescriptor]::new(
                [ArxG3StorageNative]::QueryHeldSecurityDescriptor($Node.Handle), 0)
        }
        [Security.AccessControl.RawSecurityDescriptor]::new((New-BundleAcl $true $owner).GetSecurityDescriptorBinaryForm(), 0)
    }
    $null = New-Item -ItemType Junction -Path $junction -Target $source
    Refuses { Assert-BundleLaunchNode ([IO.DirectoryInfo]::new($junction)) } 'ERR_BUNDLE_PWSH_PATH' 'launch rejects a junction'
    Refuses { Get-BundleTree $junction $volume $held } 'ERR_BUNDLE_CUSTODY' 'reparse source'
    Refuses { Get-BundleTree "$junction\sub" $volume $held } 'ERR_BUNDLE_CUSTODY' 'reparse ancestor'

    $copy = Join-Path $root 'copy'
    $plan = @{ Source = $source; Copy = $copy; Receipt = "$copy.receipt.json" }
    $manifest = Get-BundleTree $source $volume $held
    Invoke-BundleCopy $plan $manifest $volume $held $owner ([ordered]@{ version = 1; manifest = $null })
    Check ([IO.File]::Exists($plan.Receipt) -and $manifest.Count -eq 5 -and
        [IO.File]::Exists("$copy\sub\QEMU,tcx.bin") -and [IO.File]::Exists("$copy\sub\QEMU,cgthree.bin")) 'complete copy includes both QEMU firmware names and publishes a receipt'
    $expected = Get-BundleReceiptBytes $manifest ([ordered]@{ version = 1; manifest = $null })
    Confirm-BundleCopy $plan $expected $volume $held $owner ([ordered]@{ version = 1; manifest = $null })
    Confirm-BundleReceipt $plan.Receipt $expected $volume $held $owner
    Refuses {
        Confirm-BundleReceipt $plan.Receipt ([byte[]](0,1)) $volume $held $owner
    } 'ERR_BUNDLE_RECEIPT' 'receipt must match the verified inventory'
    Refuses {
        Invoke-BundleCopy $plan $manifest $volume $held $owner ([ordered]@{version = 1; manifest = $null})
    } 'ERR_BUNDLE_COLLISION' 'existing destination refuses'
    $rejectCopiedAcl = $true
    Refuses {
        Confirm-BundleCopy $plan $expected $volume $held $owner ([ordered]@{version = 1; manifest = $null})
    } 'ERR_BUNDLE_POST_ACL' 'post-copy ACL drift refuses'
    $rejectCopiedAcl = $false
    Close-G3Handles $held
    $held.Clear()
    [IO.File]::WriteAllText((Join-Path $copy 'one.bin'), 'wrong bytes')
    Refuses {
        Confirm-BundleCopy $plan $expected $volume $held $owner ([ordered]@{version = 1; manifest = $null})
    } 'ERR_BUNDLE_POST_BYTES' 'post-copy digest drift refuses even with equal length'

    $v2Parent = Join-Path $root 'v2-parent'
    $v2Copy = Join-Path $v2Parent '11.1.3-arx-egress-3-qualification'
    $v2Plan = @{ Source = $source; Parent = $v2Parent; Copy = $v2Copy; Receipt = "$v2Copy.receipt.json" }
    Invoke-BundleCopy $v2Plan $manifest $volume $held $owner ([ordered]@{version = 1; manifest = $null}) -CreateV2Parent
    Check ([IO.Directory]::Exists($v2Parent) -and [IO.File]::Exists($v2Plan.Receipt)) 'staging creates a fresh v2 parent and seals the copy'
    Refuses {
        Invoke-BundleCopy $v2Plan $manifest $volume $held $owner ([ordered]@{version = 1; manifest = $null}) -CreateV2Parent
    } 'ERR_BUNDLE_COLLISION' 'staging refuses a pre-existing v2 parent'
    $rejectCopiedAcl = $true
    Refuses { Confirm-BundleV2Parent $v2Parent $volume $held $owner } 'ERR_BUNDLE_PARENT_ACL' 'readback rejects v2 parent ACL drift'
    $rejectCopiedAcl = $false

    $interrupted = Join-Path $root 'interrupted'
    [IO.File]::WriteAllText((Join-Path $source 'interrupted.bin'), 'fixture copy failure')
    $plan.Copy = $interrupted
    $plan.Receipt = "$interrupted.receipt.json"
    $manifest = Get-BundleTree $source $volume $held
    Refuses {
        Invoke-BundleCopy $plan $manifest $volume $held $owner ([ordered]@{version = 1; manifest = $null})
    } 'FIXTURE_INTERRUPTION' 'interrupted copy fails'
    Check ([IO.Directory]::Exists($interrupted) -and -not [IO.File]::Exists($plan.Receipt)) 'partial copy is left unenrolled'
    Refuses {
        Invoke-BundleCopy $plan $manifest $volume $held $owner ([ordered]@{version = 1; manifest = $null})
    } 'ERR_BUNDLE_COLLISION' 'interrupted destination cannot be reused'

    $wide = Join-Path $root 'wide'
    New-G3Directory $wide
    foreach ($i in 1..511) { [IO.File]::WriteAllText("$wide\$i.bin", '') }
    Check ((Get-BundleTree $wide $volume $held).Count -eq 512) 'exact node limit is accepted'
    [IO.File]::WriteAllText("$wide\512.bin", '')
    Refuses { Get-BundleTree $wide $volume $held } 'ERR_BUNDLE_NODE_LIMIT' '513 nodes refuse'
} finally {
    Close-G3Handles $held
    if ([IO.Directory]::Exists($junction)) { [IO.Directory]::Delete($junction) }
    $resolved = (Resolve-Path -LiteralPath $root).ProviderPath
    if ([IO.Path]::GetDirectoryName($resolved) -ine (Resolve-Path -LiteralPath $ScratchRoot).ProviderPath -or
        ([IO.File]::GetAttributes($resolved) -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe fixture cleanup target' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
Write-Output "$count protected bundle checks passed"
