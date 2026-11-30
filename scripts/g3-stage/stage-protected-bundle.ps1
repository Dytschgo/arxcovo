#Requires -Version 7.4
param($Pins)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-BundlePath([string]$Path, [string]$Drive = 'D:') {
    if (-not $Path.StartsWith($Drive + '\', [StringComparison]::Ordinal) -or
        $Path -cnotmatch '\A[A-Z]:\\[A-Za-z0-9 _.-]+(?:\\[A-Za-z0-9 _.-]+)*\z' -or
        $Path -cne [IO.Path]::GetFullPath($Path)) { throw 'ERR_BUNDLE_PATH' }
    foreach ($part in $Path.Substring(3).Split('\')) {
        if ($part.EndsWith('.') -or $part.EndsWith(' ') -or
            $part -match '\A(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]) *(?:\.|\z)') { throw 'ERR_BUNDLE_PATH' }
    }
}

function Assert-BundleChildName([string]$Name) {
    # Preserve ordinary payload names (including QEMU firmware names with
    # commas). The held open still proves the exact Windows path and identity.
    if (-not $Name -or $Name -match '[\p{Cc}:\\/<>\"|?*]' -or
        $Name.EndsWith('.') -or $Name.EndsWith(' ') -or
        $Name -match '\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[0-9\u00b9\u00b2\u00b3]|LPT[0-9\u00b9\u00b2\u00b3]) *(?:\.|\z)') {
        throw 'ERR_BUNDLE_CHILD_NAME'
    }
}

function Test-BundleWithin([string]$Path, [string]$Parent) {
    $Path.Equals($Parent, [StringComparison]::OrdinalIgnoreCase) -or
        $Path.StartsWith($Parent + '\', [StringComparison]::OrdinalIgnoreCase)
}

function ConvertTo-BundlePlan([byte[]]$Bytes, [string]$Hash, [string]$Build, [string]$Attempt) {
    if ((Get-G3Sha256 $Bytes) -cne $Hash) { throw 'ERR_BUNDLE_INPUT_HASH' }
    if ($Attempt -cnotmatch '\A[0-9a-f]{16}\z') { throw 'ERR_BUNDLE_SCHEMA' }
    # ConvertFrom-Json can unwrap a single-element array on the pipeline.
    if ([Text.Encoding]::UTF8.GetString($Bytes) -cnotmatch '\A[ \t\r\n]*\{') { throw 'ERR_BUNDLE_SCHEMA' }
    try {
        $inputData = ConvertFrom-G3Json $Bytes
        Assert-G3Keys $inputData @('source','build','attempt','parent')
    } catch { throw 'ERR_BUNDLE_SCHEMA' }
    if ($inputData.source -isnot [string] -or $inputData.build -isnot [string] -or
        $inputData.build -cne $Build -or $Build -cnotin @('stock', 'v2')) { throw 'ERR_BUNDLE_SCHEMA' }
    Assert-BundlePath $inputData.source
    if ($Build -ceq 'stock') {
        if ($inputData.attempt -isnot [string] -or $inputData.attempt -cne $Attempt -or
            $null -ne $inputData.parent) { throw 'ERR_BUNDLE_SCHEMA' }
        $parent = 'D:\'
        $copy = "D:\ArxcovoG3Stock-$Attempt"
        $scope = $copy
    } else {
        if ($null -ne $inputData.attempt -or $inputData.parent -isnot [string]) { throw 'ERR_BUNDLE_SCHEMA' }
        $parent = "D:\ArxcovoG3V2-$Attempt"
        if ($inputData.parent -cne $parent) { throw 'ERR_BUNDLE_PARENT_SCOPE' }
        $copy = Join-Path $parent '11.1.3-arx-egress-3-qualification'
        $scope = $parent
    }
    if ((Test-BundleWithin $inputData.source $scope) -or (Test-BundleWithin $scope $inputData.source)) {
        throw 'ERR_BUNDLE_OVERLAP'
    }
    @{ Source = $inputData.source; Parent = $parent; Copy = $copy; Receipt = "$copy.receipt.json" }
}

function Assert-BundleOwner([string]$Enrolled, [Security.Principal.SecurityIdentifier]$Actual) {
    if ($Enrolled -cne $Actual.Value) { throw 'ERR_BUNDLE_OWNER' }
}

function Hold-BundleNode([string]$Path, [string]$Volume, [bool]$Directory, $Handles) {
    # Open the leaf itself. Its ancestors are already held against replacement.
    try {
        $handle = if ($Directory) { [ArxG3StorageNative]::OpenHeldDirGuard($Path) }
            else { [ArxG3StorageNative]::OpenHeldReadLockHandle($Path) }
        $Handles.Add($handle)
        $facts = [ArxG3StorageNative]::QueryHeldFileFacts($handle)
        Assert-G3Facts $facts ($Volume + $Path.Substring(3)) -Directory:$Directory
    } catch { throw 'ERR_BUNDLE_CUSTODY' }
    @{ Handle = $handle; Facts = $facts }
}

function Hold-BundleDirectory([string]$Path, [string]$Volume, $Handles) {
    $cursor = [IO.Path]::GetPathRoot($Path)
    $node = Hold-BundleNode $cursor $Volume $true $Handles
    if ($Path -ceq $cursor) { return $node }
    foreach ($part in $Path.Substring(3).Split('\')) {
        $cursor = Join-Path $cursor $part
        $node = Hold-BundleNode $cursor $Volume $true $Handles
    }
    $node
}

function Read-BundlePinnedFile([string]$Path, [string]$Volume, [int]$Limit, $Handles, $VerifyOwner = $null) {
    Assert-BundlePath $Path $Path.Substring(0,2)
    $null = Hold-BundleDirectory ([IO.Path]::GetDirectoryName($Path)) $Volume $Handles
    $node = Hold-BundleNode $Path $Volume $false $Handles
    if ($null -ne $VerifyOwner -and @(Get-E1aAclViolation (Get-BundleDescriptor $node) $VerifyOwner).Count) {
        throw 'ERR_BUNDLE_POST_ACL'
    }
    if ($node.Facts.EndOfFile -lt 2 -or $node.Facts.EndOfFile -gt $Limit) { throw 'ERR_BUNDLE_INPUT_SIZE' }
    ,([ArxG3StorageNative]::ReadExactFromStart($node.Handle, [int]$node.Facts.EndOfFile))
}

function Get-BundleDescriptor($Node) {
    [Security.AccessControl.RawSecurityDescriptor]::new(
        [ArxG3StorageNative]::QueryHeldSecurityDescriptor($Node.Handle), 0)
}

function Assert-BundleDriveRootAcl([Security.AccessControl.RawSecurityDescriptor]$Descriptor) {
    $trusted = @('S-1-5-32-544','S-1-5-18')
    if ($Descriptor.Owner.Value -notin $trusted -or $null -eq $Descriptor.DiscretionaryAcl) {
        throw 'ERR_BUNDLE_PARENT_ACL'
    }
    # A drive root can let others create unrelated children. It still must
    # prevent deletion of the protected copy and changes to the root's ACL.
    $blocked = 0x500C0040
    foreach ($ace in $Descriptor.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or
            $ace.AceType -notin @('AccessAllowed','AccessDenied')) { throw 'ERR_BUNDLE_PARENT_ACL' }
        if ($ace.AceFlags -band 'InheritOnly') { continue }
        if ($ace.AceType -eq 'AccessAllowed' -and $ace.SecurityIdentifier.Value -notin $trusted -and
            ($ace.AccessMask -band $blocked)) { throw 'ERR_BUNDLE_PARENT_ACL' }
    }
}

function Confirm-BundleV2Parent([string]$Path, [string]$Volume, $Handles, $Owner) {
    $parent = Hold-BundleDirectory $Path $Volume $Handles
    if (@(Get-E1aAclViolation (Get-BundleDescriptor $parent) $Owner).Count) { throw 'ERR_BUNDLE_PARENT_ACL' }
}

function New-BundleAcl([bool]$Directory, [Security.Principal.SecurityIdentifier]$Owner) {
    $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() }
        else { [Security.AccessControl.FileSecurity]::new() }
    $acl.SetOwner($admins)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($admins, $system, $Owner)) {
        $rights = if ($sid -eq $Owner) { 'ReadAndExecute' } else { 'FullControl' }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, $rights, 'Allow'))
    }
    $acl
}

function Get-BundleTree([string]$Root, [string]$Volume, $Handles, $VerifyOwner = $null) {
    Assert-BundlePath $Root $Root.Substring(0,2)
    $null = Hold-BundleDirectory ([IO.Path]::GetDirectoryName($Root)) $Volume $Handles
    $queue = [Collections.Generic.List[IO.FileSystemInfo]]::new()
    $queue.Add([IO.DirectoryInfo]::new($Root))
    $entries = [Collections.Generic.SortedDictionary[string,object]]::new([StringComparer]::Ordinal)
    for ($i = 0; $i -lt $queue.Count; $i++) {
        $item = $queue[$i]
        $directory = $item -is [IO.DirectoryInfo]
        $held = Hold-BundleNode $item.FullName $Volume $directory $Handles
        if ($null -ne $VerifyOwner -and @(Get-E1aAclViolation (Get-BundleDescriptor $held) $VerifyOwner).Count) {
            throw 'ERR_BUNDLE_POST_ACL'
        }
        $relative = [IO.Path]::GetRelativePath($Root, $item.FullName)
        if ($directory) {
            $entries.Add($relative, [ordered]@{ path = $relative; kind = 'directory' })
            foreach ($child in $item.EnumerateFileSystemInfos()) {
                if ($queue.Count -ge 512) { throw 'ERR_BUNDLE_NODE_LIMIT' }
                Assert-BundleChildName $child.Name
                $queue.Add($child)
            }
        } else {
            $file = [IO.File]::Open($item.FullName, 'Open', 'Read', 'Read')
            try {
                $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($file)).ToLowerInvariant()
                $entries.Add($relative, [ordered]@{ path = $relative; kind = 'file'; size = $file.Length; sha256 = $hash })
            } finally { $file.Dispose() }
        }
    }
    ,$entries
}

function Assert-BundleAbsent([string]$Path) {
    if (-not [ArxG3StorageNative]::IsConfirmedAbsentLeaf($Path)) { throw 'ERR_BUNDLE_COLLISION' }
}

function New-BundleDirectory([string]$Path, $Acl) {
    [ArxG3StorageNative]::CreateFreshDirectory($Path, $Acl.GetSecurityDescriptorBinaryForm())
}

function New-BundleFile([string]$Path, $Acl) {
    [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($Path), [IO.FileMode]::CreateNew,
        [Security.AccessControl.FileSystemRights]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::None, $Acl)
}

function Copy-BundleFile([string]$Source, [string]$Destination, $Acl) {
    $inputFile = [IO.File]::Open($Source, 'Open', 'Read', 'Read')
    try {
        $outputFile = New-BundleFile $Destination $Acl
        try { $inputFile.CopyTo($outputFile); $outputFile.Flush($true) } finally { $outputFile.Dispose() }
    } finally { $inputFile.Dispose() }
}

function Copy-BundleTree($Plan, $Manifest, $DirectoryAcl, $FileAcl) {
    New-BundleDirectory $Plan.Copy $DirectoryAcl
    foreach ($entry in $Manifest.Values) {
        if ($entry.path -ceq '.') { continue }
        $dest = Join-Path $Plan.Copy $entry.path
        if ($entry.kind -ceq 'directory') { New-BundleDirectory $dest $DirectoryAcl }
        else { Copy-BundleFile (Join-Path $Plan.Source $entry.path) $dest $FileAcl }
    }
}

function Get-BundleReceiptBytes($Manifest, $ReceiptData) {
    $ReceiptData.manifest = @($Manifest.Values)
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $ReceiptData -Depth 6 -Compress) + [char]10)
    if ($bytes.Length -gt 1MB) { throw 'ERR_BUNDLE_RECEIPT_SIZE' }
    ,$bytes
}

function Confirm-BundleCopy($Plan, [byte[]]$Expected, [string]$Volume, $Handles, $Owner, $ReceiptData) {
    $actual = Get-BundleTree $Plan.Copy $Volume $Handles $Owner
    $actualBytes = Get-BundleReceiptBytes $actual $ReceiptData
    if ((Get-G3Sha256 $Expected) -cne (Get-G3Sha256 $actualBytes)) {
        throw 'ERR_BUNDLE_POST_BYTES'
    }
}

function Write-BundleReceipt([string]$Path, [byte[]]$Bytes, $Acl) {
    $pending = "$Path.$([guid]::NewGuid().ToString('N')).pending"
    $file = New-BundleFile $pending $Acl
    try { $file.Write($Bytes); $file.Flush($true) } finally { $file.Dispose() }
    [ArxG3StorageNative]::AtomicMove($pending, $Path, $false)
}

function Confirm-BundleReceipt([string]$Path, [byte[]]$Expected, [string]$Volume, $Handles, $Owner) {
    $actual = Read-BundlePinnedFile $Path $Volume 1MB $Handles $Owner
    if ((Get-G3Sha256 $Expected) -cne (Get-G3Sha256 $actual)) { throw 'ERR_BUNDLE_RECEIPT' }
}

function Invoke-BundleCopy($Plan, $Manifest, [string]$Volume, $Handles, $Owner, $ReceiptData, [switch]$CreateV2Parent) {
    $dirAcl = New-BundleAcl $true $Owner
    $fileAcl = New-BundleAcl $false $Owner
    $bytes = Get-BundleReceiptBytes $Manifest $ReceiptData
    if ($CreateV2Parent) {
        Assert-BundleAbsent $Plan.Parent
        New-BundleDirectory $Plan.Parent $dirAcl
        Confirm-BundleV2Parent $Plan.Parent $Volume $Handles $Owner
    }
    Assert-BundleAbsent $Plan.Copy
    Assert-BundleAbsent $Plan.Receipt
    Copy-BundleTree $Plan $Manifest $dirAcl $fileAcl
    Confirm-BundleCopy $Plan $bytes $Volume $Handles $Owner $ReceiptData
    Write-BundleReceipt $Plan.Receipt $bytes $fileAcl
}

function Invoke-BundleStage($Pins, [string]$InputRoot) {
    if ($Pins.mode -cnotin @('Inspect', 'Stage', 'Verify')) { throw 'ERR_BUNDLE_MODE' }
    $handles = [Collections.Generic.List[IDisposable]]::new()
    try {
        $volume = [ArxG3StorageNative]::ResolveFixedDriveGuid('D:\')
        $layoutBytes = Read-BundlePinnedFile "$InputRoot\layout.json" $volume 16384 $handles
        try { $layout = ConvertTo-G3Layout $layoutBytes $Pins.attempt $Pins.layoutHash }
        catch { throw 'ERR_BUNDLE_LAYOUT' }
        $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
        Assert-BundleOwner $layout.OwnerSid $owner
        if ($Pins.mode -ceq 'Stage') {
            if (-not (Test-G3Elevated)) { throw 'ERR_BUNDLE_TOKEN' }
            $linked = [ArxG3StorageNative]::OpenLinkedMediumOwnerToken($owner.Value)
            [ArxG3StorageNative]::CloseToken($linked)
        } else { [ArxG3StorageNative]::AssertCurrentMediumOwner($owner.Value) }

        $bytes = Read-BundlePinnedFile "$InputRoot\bundle-$($Pins.build).json" $volume 16384 $handles
        $plan = ConvertTo-BundlePlan $bytes $Pins.inputHash $Pins.build $Pins.attempt
        $drive = Hold-BundleDirectory 'D:\' $volume $handles
        Assert-BundleDriveRootAcl (Get-BundleDescriptor $drive)
        $v2 = $Pins.build -ceq 'v2'
        if ($v2 -and $Pins.mode -cne 'Verify') {
            Assert-BundleAbsent $plan.Parent
        }
        $manifest = Get-BundleTree $plan.Source $volume $handles
        $manifestJson = ConvertTo-Json -InputObject @($manifest.Values) -Depth 4 -Compress
        $manifestBytes = [Text.Encoding]::UTF8.GetBytes($manifestJson)
        if ($manifestBytes.Length -gt 1MB) { throw 'ERR_BUNDLE_RECEIPT_SIZE' }
        $manifestHash = Get-G3Sha256 $manifestBytes
        if ($Pins.mode -ceq 'Inspect') {
            ConvertTo-Json ([ordered]@{ sha256 = $manifestHash; manifest = @($manifest.Values) }) -Depth 6 -Compress
            return
        }
        if ($manifestHash -cne $Pins.manifestHash) { throw 'ERR_BUNDLE_SOURCE_HASH' }

        $receipt = [ordered]@{
            version = 1; build = $Pins.build; attempt = $Pins.attempt; input_sha256 = $Pins.inputHash
            layout_sha256 = $Pins.layoutHash; source_manifest_sha256 = $manifestHash
            destination = $plan.Copy; manifest = $null
        }
        if ($Pins.mode -ceq 'Verify') {
            if ($v2) { Confirm-BundleV2Parent $plan.Parent $volume $handles $owner }
            $expected = Get-BundleReceiptBytes $manifest $receipt
            Confirm-BundleCopy $plan $expected $volume $handles $owner $receipt
            Confirm-BundleReceipt $plan.Receipt $expected $volume $handles $owner
        } else { Invoke-BundleCopy $plan $manifest $volume $handles $owner $receipt -CreateV2Parent:$v2 }
    } finally { Close-G3Handles $handles }
}

if ($MyInvocation.InvocationName -eq '.') { return }
$scriptDir = [IO.Path]::GetDirectoryName($Pins.entry)
$common = Read-BundleScript (Join-Path $scriptDir 'g3-common.ps1') $Pins.commonHash
$native = Read-BundleScript (Join-Path $scriptDir 'storage-native.ps1') $Pins.nativeHash
$preflight = [IO.Path]::GetFullPath((Join-Path $scriptDir '..\..\tools\qemu\e1a-bundle-preflight.ps1'))
$preflightScript = Read-BundleScript $preflight $Pins.preflightHash
. $common
. $native
. $preflightScript

Invoke-BundleStage $Pins "D:\Temp\arx-g3-$($Pins.attempt)"
