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
$v2 = '{"source":"D:\\reviewed\\QEMU v2","build":"v2","attempt":null,"parent":"D:\\Dedicated parent"}'
Check ((Read-Plan $stock).Copy -ceq 'D:\ArxcovoG3Stock-0123456789abcdef') 'stock path derives from the reviewed attempt'
Check ((Read-Plan $v2 'v2').Copy -ceq 'D:\Dedicated parent\11.1.3-arx-egress-3-qualification') 'v2 path uses the fixed leaf'
Refuses { Read-Plan ($stock.Replace('0123456789abcdef','0123456789abcdee')) } 'ERR_BUNDLE_SCHEMA' 'stock attempt mismatch'
Refuses { Read-Plan $v2 'stock' } 'ERR_BUNDLE_SCHEMA' 'input cannot override the selected build'
Refuses { Read-Plan ($v2.Replace('"attempt":null','"attempt":"0123456789abcdef"')) 'v2' } 'ERR_BUNDLE_SCHEMA' 'v2 requires a null attempt'
Refuses { Read-Plan ($stock.Replace('"parent":null','"Parent":null')) } 'ERR_BUNDLE_SCHEMA' 'property names are case sensitive'
Refuses { Read-Plan ($stock.Replace('"parent":null','"parent":null,"parent":null')) } 'ERR_BUNDLE_SCHEMA' 'duplicate keys'
Refuses { Read-Plan ($stock.Replace('"parent":null','"parent":null,"destination":"extra"')) } 'ERR_BUNDLE_SCHEMA' 'extra key'
Refuses { Read-Plan ($stock.Replace(',"parent":null','')) } 'ERR_BUNDLE_SCHEMA' 'missing key'
Refuses { Read-Plan "[$stock]" } 'ERR_BUNDLE_SCHEMA' 'top-level array is not a bundle object'
Refuses { Read-Plan ($v2.Replace('D:\\Dedicated parent','D:\\reviewed')) 'v2' } 'ERR_BUNDLE_OVERLAP' 'v2 source cannot be inside the parent'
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
$adminParent = [Security.AccessControl.RawSecurityDescriptor]::new("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;;0x1200A9;;;$owner)")
Assert-BundleAdminParent $adminParent
$driveRoot = [Security.AccessControl.RawSecurityDescriptor]::new('O:BAD:(A;;FA;;;BA)(A;;0x4;;;AU)')
Assert-BundleAdminParent $driveRoot -StockRoot
Refuses {
    Assert-BundleAdminParent ([Security.AccessControl.RawSecurityDescriptor]::new('O:BAD:(A;;FA;;;BA)(A;;0x40;;;AU)')) -StockRoot
} 'ERR_BUNDLE_PARENT_ACL' 'stock root cannot grant delete-child to other trustees'
Refuses {
    Assert-BundleAdminParent ([Security.AccessControl.RawSecurityDescriptor]::new("O:BAD:P(A;;FA;;;BA)(A;;FW;;;$owner)"))
} 'ERR_BUNDLE_PARENT_ACL' 'owner writable parent refuses'
Refuses {
    Assert-BundleAdminParent ([Security.AccessControl.RawSecurityDescriptor]::new("O:$($owner.Value)D:P(A;;FA;;;BA)"))
} 'ERR_BUNDLE_PARENT_ACL' 'non-admin parent owner refuses'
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
    [IO.File]::WriteAllText($entry, 'param($Pins) $Pins.build')
    $hash = (Get-FileHash -LiteralPath $entry).Hash.ToLowerInvariant()
    Check ((& $bootstrap @{ entry = $entry; entryHash = $hash; build = 'stock' }) -ceq 'stock') 'bootstrap executes only matching entry bytes'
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
