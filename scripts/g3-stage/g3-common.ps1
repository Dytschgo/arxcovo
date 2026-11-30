#Requires -Version 7.4
# Pure layout and receipt contracts, plus held Windows custody helpers.
$G3ScriptNames = @('g3-stage.ps1','g3-common.ps1','storage-native.ps1','new-volumes.ps1','dns-window.ps1','run-test.ps1')
$G3Roles = @('trial','recipe','production')
$G3Children = @('backings','private','release','inputs','scratch','test','docker','mailbox','backup','restore','secrets')
$G3Cap = 289910292480L
$G3Floor = 50GB
$G3OwnerRamReserve = 16GB
$G3DefaultFreeRamFloor = 24GB
$G3OwnerWaiverReason = 'owner-approved-16-gib-reserve'
$G3WaiverMaxSeconds = 7 * 24 * 60 * 60
$G3WaiverMaxUtc = 253402300799L
$G3EvidenceNamePattern = '\Afull-test-[0-9]{8}-[0-9]{6}Z-[0-9a-f]{8}\z'

function Get-G3Sha256([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Assert-G3Keys($Map, [string[]]$Keys) {
    if ($Map -isnot [Collections.IDictionary] -or $Map.Count -ne $Keys.Count) { throw 'ERR_G3_SCHEMA' }
    foreach ($key in $Keys) { if ($key -cnotin $Map.Keys) { throw 'ERR_G3_SCHEMA' } }
}

function Assert-G3Pin($Pin) {
    if ($Pin -isnot [string] -or $Pin -cnotmatch '^[0-9a-f]{64}$') { throw 'ERR_G3_DIGEST' }
}

function Assert-G3UniqueJson([Text.Json.JsonElement]$Element) {
    if ($Element.ValueKind -eq 'Object') {
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($property in $Element.EnumerateObject()) {
            if (-not $seen.Add($property.Name)) { throw 'ERR_G3_SCHEMA' }
            Assert-G3UniqueJson $property.Value
        }
    } elseif ($Element.ValueKind -eq 'Array') {
        foreach ($value in $Element.EnumerateArray()) { Assert-G3UniqueJson $value }
    }
}

function ConvertFrom-G3Json([byte[]]$Bytes) {
    try {
        $text = [Text.UTF8Encoding]::new($false,$true).GetString($Bytes)
        $options = [Text.Json.JsonDocumentOptions]::new()
        $options.MaxDepth = 16
        $doc = [Text.Json.JsonDocument]::Parse($text,$options)
        try { Assert-G3UniqueJson $doc.RootElement } finally { $doc.Dispose() }
        $text | ConvertFrom-Json -AsHashtable -Depth 16
    } catch { throw 'ERR_G3_SCHEMA' }
}

function Assert-G3DnsTaskAbsent([scriptblock]$Query) {
    try { $null = & $Query }
    catch {
        if ($_.FullyQualifiedErrorId -ceq 'CmdletizationQuery_NotFound_TaskName,Get-ScheduledTask' -and
            $_.CategoryInfo.Category -eq 'ObjectNotFound') { return }
        throw 'ERR_G3_DNS_TASK_LOOKUP'
    }
    throw 'ERR_G3_DNS_TASK_COLLISION'
}

function Get-G3Root([string]$Attempt) {
    if ($Attempt -cnotmatch '^[0-9a-f]{16}$') { throw 'ERR_G3_ATTEMPT' }
    'D:\ArxcovoData\g3\' + $Attempt
}

function Assert-G3WaiverShape($Waiver) {
    Assert-G3Keys $Waiver @('reason','free_ram_floor_bytes','valid_from','valid_until')
    if ($Waiver.reason -isnot [string] -or $Waiver.reason -cne $G3OwnerWaiverReason -or
        $Waiver.free_ram_floor_bytes -isnot [long] -or $Waiver.free_ram_floor_bytes -ne $G3OwnerRamReserve -or
        $Waiver.valid_from -isnot [long] -or $Waiver.valid_until -isnot [long] -or
        $Waiver.valid_from -le 0 -or $Waiver.valid_until -le $Waiver.valid_from -or
        $Waiver.valid_until -gt $G3WaiverMaxUtc -or
        ($Waiver.valid_until - $Waiver.valid_from) -gt $G3WaiverMaxSeconds) {
        throw 'ERR_G3_OWNER_WAIVER'
    }
}

function Get-G3UtcSeconds { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }

function Assert-G3WaiverCurrent($Waiver) {
    if ($null -ne $Waiver) {
        $now = Get-G3UtcSeconds
        if ($now -lt $Waiver.valid_from -or $now -ge $Waiver.valid_until) {
            throw 'ERR_G3_OWNER_WAIVER_WINDOW'
        }
    }
}

function ConvertTo-G3Layout([byte[]]$Bytes, [string]$Attempt, [string]$Hash) {
    if ((Get-G3Sha256 $Bytes) -cne $Hash) { throw 'ERR_G3_LAYOUT_HASH' }
    $j = ConvertFrom-G3Json $Bytes
    $keys = @('version','attempt','owner_sid','release_commit','aggregate_backing_cap_bytes',
        'drive_letters','external_reserve_bytes','adapter_guid','dns_witness_ipv4','test_inputs_sha256','scripts')
    $hasOwnerWaiver = $j.Keys -ccontains 'owner_waiver'
    if ($hasOwnerWaiver) { $keys += 'owner_waiver' }
    Assert-G3Keys $j $keys
    if ($j.version -isnot [long] -or $j.version -ne 1 -or $j.attempt -cne $Attempt -or
        $j.owner_sid -isnot [string] -or $j.owner_sid -cnotmatch '^S-1-(5-21|12-1)(-[0-9]+){3,}$' -or
        $j.release_commit -isnot [string] -or $j.release_commit -cnotmatch '^[0-9a-f]{40}$' -or
        $j.aggregate_backing_cap_bytes -isnot [long] -or $j.aggregate_backing_cap_bytes -ne $G3Cap -or
        $j.external_reserve_bytes -isnot [long] -or $j.external_reserve_bytes -lt 1GB -or
        $j.external_reserve_bytes -gt ([long]::MaxValue - $G3Cap - $G3Floor)) { throw 'ERR_G3_LAYOUT_VALUE' }
    $ownerWaiver = $null
    $freeRamFloor = $G3DefaultFreeRamFloor
    if ($hasOwnerWaiver) {
        Assert-G3WaiverShape $j.owner_waiver
        $ownerWaiver = $j.owner_waiver
        $freeRamFloor = $G3OwnerRamReserve
    }
    $adapter = [guid]::Empty
    $ip = $null
    if ($j.adapter_guid -isnot [string] -or -not [guid]::TryParseExact($j.adapter_guid,'D',[ref]$adapter) -or
        $adapter -eq [guid]::Empty -or $j.dns_witness_ipv4 -isnot [string] -or
        -not [Net.IPAddress]::TryParse($j.dns_witness_ipv4,[ref]$ip) -or
        $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -cne $j.dns_witness_ipv4) {
        throw 'ERR_G3_NETWORK_PIN'
    }
    Assert-G3Pin $j.test_inputs_sha256
    Assert-G3Keys $j.scripts $G3ScriptNames
    foreach ($name in $G3ScriptNames) { Assert-G3Pin $j.scripts[$name] }
    Assert-G3Keys $j.drive_letters $G3Roles
    $letters = @($G3Roles | ForEach-Object { $j.drive_letters[$_] })
    if (@($letters | Where-Object { $_ -isnot [string] -or $_ -cnotmatch '^[E-Z]$' }).Count -ne 0 -or
        @($letters | Select-Object -Unique).Count -ne 3) { throw 'ERR_G3_LETTER_COLLISION' }

    $root = Get-G3Root $Attempt
    $sizes = @(1L,134L,134L)
    $floors = @(0L,133GB,142884216832L)
    $specs = for ($i = 0; $i -lt $G3Roles.Count; $i++) {
        $role = $G3Roles[$i]
        $file = "$root\backings\$role.vhdx"
        [ordered]@{
            Name = $role; Backing = $file; RelOnD = $file.Substring(3)
            SizeGiB = $sizes[$i]; SizeMiB = $sizes[$i] * 1024L; VirtualBytes = $sizes[$i] * 1GB
            DriveLetter = $letters[$i]; Label = "ArxcovoG3-$role"; RootLeaf = "arx-g3-$role"
            RootDir = "$($letters[$i]):\arx-g3-$role"; MinFreeBytes = $floors[$i]
        }
    }
    @{
        Attempt = $Attempt; Root = $root; Hash = $Hash; OwnerSid = $j.owner_sid
        ReleaseCommit = $j.release_commit; Scripts = $j.scripts; InputsHash = $j.test_inputs_sha256
        Adapter = $adapter; Witness = $j.dns_witness_ipv4; ExternalBytes = $j.external_reserve_bytes
        FreeRamFloorBytes = $freeRamFloor; OwnerWaiver = $ownerWaiver
        Volumes = @($specs)
    }
}

function Test-G3Elevated {
    [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Set-G3Scratch([string]$Root) {
    $env:TMP = $Root
    $env:TEMP = $Root
    $env:CARGO_TARGET_DIR = "$Root\target"
    $env:CARGO_HOME = "$Root\cargo-home"
    $env:ARX_SCRATCH_ROOT = $Root
    $env:ARX_OBSERVER_ROOT = "$Root\observer"
}

function Get-G3Reserves($Layout, [long]$ExternalBytes = $Layout.ExternalBytes, [switch]$MeasureOnly) {
    $os = Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10
    $cs = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 10
    $cpus = [Math]::Min([int]$cs.NumberOfLogicalProcessors,[Environment]::ProcessorCount)
    $sample = @{
        c_free_bytes = [IO.DriveInfo]::new('C:\').AvailableFreeSpace
        d_free_bytes = [IO.DriveInfo]::new('D:\').AvailableFreeSpace
        free_ram_bytes = [long]$os.FreePhysicalMemory * 1KB
        free_commit_bytes = [long]$os.FreeVirtualMemory * 1KB
        logical_cpus = $cpus
        owner_cpu_reserve = [int][Math]::Ceiling($cpus / 2.0)
        owner_ram_reserve_bytes = $G3OwnerRamReserve
    }
    if (-not $MeasureOnly) { Assert-G3Reserves $sample $Layout $ExternalBytes }
    $sample
}

function Assert-G3Reserves($Sample, $Layout, [long]$ExternalBytes = $Layout.ExternalBytes) {
    Assert-G3WaiverCurrent $Layout.OwnerWaiver
    if ($Sample.c_free_bytes -le 20000000000L -or $Sample.d_free_bytes -lt ($G3Floor + $ExternalBytes) -or
        $Sample.free_ram_bytes -lt $Layout.FreeRamFloorBytes -or $Sample.free_commit_bytes -lt 10GB -or
        $Sample.logical_cpus -lt 4 -or $Sample.owner_cpu_reserve -lt [Math]::Ceiling($Sample.logical_cpus / 2.0)) {
        throw 'ERR_G3_RESERVES'
    }
}

function Get-G3Allocation([long[]]$Bytes) {
    $sum = 0L
    foreach ($n in $Bytes) {
        if ($n -le 0 -or $n -gt ($G3Cap - $sum)) { throw 'ERR_G3_BACKING_CAP' }
        $sum += $n
    }
    $sum
}

function Assert-G3AssetPath([string]$Path, [string]$Parent) {
    if ($Path -cnotmatch '^[A-Z]:\\(?:[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\\)*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$' -or
        -not $Path.StartsWith("$Parent\",[StringComparison]::OrdinalIgnoreCase)) { throw 'ERR_G3_ASSET_SCOPE' }
    foreach ($part in $Path.Substring(3).Split('\')) {
        if ($part.EndsWith('.') -or $part -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)') { throw 'ERR_G3_ASSET_SCOPE' }
    }
}

function New-G3Acl([switch]$Directory, [switch]$OwnerOnly) {
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() } else { [Security.AccessControl.FileSecurity]::new() }
    $acl.SetOwner($owner)
    $acl.SetAccessRuleProtection($true,$false)
    $inheritance = if ($Directory) { 'ContainerInherit,ObjectInherit' } else { 'None' }
    $trustees = @($owner)
    if (-not $OwnerOnly) {
        $trustees += [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
        $trustees += [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    }
    foreach ($sid in $trustees) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inheritance,'None','Allow'))
    }
    $acl
}

function Assert-G3Acl([byte[]]$Bytes, [switch]$Parent, [switch]$InheritedAllowed, [switch]$AdminOwnerAllowed) {
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $trusted = @($owner,'S-1-5-18','S-1-5-32-544')
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new($Bytes,0)
    if ($sd.Owner.Value -notin $trusted -or (-not ($AdminOwnerAllowed -or $Parent) -and $sd.Owner.Value -cne $owner) -or
        $null -eq $sd.DiscretionaryAcl -or $sd.DiscretionaryAcl.Count -eq 0 -or
        (-not ($InheritedAllowed -or $Parent) -and -not ($sd.ControlFlags -band 'DiscretionaryAclProtected'))) {
        throw 'ERR_G3_ACL'
    }
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or
            $ace.AceType -notin @('AccessAllowed','AccessDenied')) { throw 'ERR_G3_ACL' }
        if ($ace.AceType -eq 'AccessAllowed' -and $ace.SecurityIdentifier.Value -notin $trusted) {
            if (-not $Parent -or (-not ($ace.AceFlags -band 'InheritOnly') -and ($ace.AccessMask -band 0x120C0040))) {
                throw 'ERR_G3_ACL'
            }
        }
    }
}

function Assert-G3Facts($Facts, [string]$GuidPath, [switch]$Directory) {
    if ($Facts.IsDirectory -ne [bool]$Directory -or ($Facts.FileAttributes -band 0x400) -or
        $Facts.FinalGuidPath -ine $GuidPath -or (-not $Directory -and $Facts.NumberOfLinks -ne 1)) {
        throw 'ERR_G3_CUSTODY'
    }
}

function Open-G3Chain([string]$Path, [Collections.Generic.List[IDisposable]]$Handles, [switch]$AllowPublicVolumeAncestors) {
    if ($Path -cnotmatch '^[A-Z]:\\(?:[A-Za-z0-9_.-]+\\)*[A-Za-z0-9_.-]*$' -or $Path -match '\\\.\.?(\\|$)') {
        throw 'ERR_G3_PATH'
    }
    $drive = $Path.Substring(0,3)
    if ([IO.DriveInfo]::new($drive).DriveType -ne 'Fixed') { throw 'ERR_G3_DRIVE' }
    $h = [ArxG3StorageNative]::OpenHeldDirGuard($drive)
    $Handles.Add($h)
    $f = [ArxG3StorageNative]::QueryHeldFileFacts($h)
    $guid = $f.FinalGuidPath.TrimEnd('\') + '\'
    $dosRoot = [ArxG3StorageNative]::ResolveFixedDriveGuid($drive)
    if ($guid -ine $dosRoot) { throw 'ERR_G3_DRIVE_ALIAS' }
    Assert-G3Facts $f $guid -Directory
    Assert-G3Acl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($h)) -Parent
    $current = $drive.TrimEnd('\')
    $relative = ''
    foreach ($piece in $Path.Substring(3).Split('\',[StringSplitOptions]::RemoveEmptyEntries)) {
        $current += "\$piece"
        $relative += "\$piece"
        $h = [ArxG3StorageNative]::OpenHeldDirGuard($current)
        $Handles.Add($h)
        $f = [ArxG3StorageNative]::QueryHeldFileFacts($h)
        Assert-G3Facts $f ($guid + $relative.Substring(1)) -Directory
        Assert-G3Acl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($h)) -Parent:(
            $AllowPublicVolumeAncestors -or $current -iin @('D:\ArxcovoData','D:\ArxcovoData\g3'))
    }
    @{ Guid = $guid; Facts = $f; Handle = $h }
}

function New-G3Directory([string]$Path) {
    # CreateDirectoryW with the final SD. An existing leaf always fails.
    [ArxG3StorageNative]::CreateFreshDirectory($Path,(New-G3Acl -Directory).GetSecurityDescriptorBinaryForm())
}

function New-G3File([string]$Path, [switch]$OwnerOnly) {
    [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($Path),[IO.FileMode]::CreateNew,
        [Security.AccessControl.FileSystemRights]::Read -bor [Security.AccessControl.FileSystemRights]::Write,
        [IO.FileShare]::None,4096,[IO.FileOptions]::None,(New-G3Acl -OwnerOnly:$OwnerOnly))
}

function Write-G3Bytes([string]$Path, [byte[]]$Bytes) {
    $pending = "$Path.$([Guid]::NewGuid().ToString('N')).pending"
    $f = New-G3File $pending
    try { $f.Write($Bytes); $f.Flush($true) } finally { $f.Dispose() }
    [ArxG3StorageNative]::AtomicMove($pending,$Path,$false)
}

function Write-G3Json([string]$Path,$Object) {
    Write-G3Bytes $Path ([Text.UTF8Encoding]::new($false).GetBytes(($Object | ConvertTo-Json -Depth 19 -Compress) + [char]10))
}

function Get-G3PrivateBytes([string]$Path, [int]$MaxBytes) {
    $chain = [Collections.Generic.List[IDisposable]]::new()
    try {
        $root = Open-G3Chain ([IO.Path]::GetDirectoryName($Path)) $chain
        $leaf = [ArxG3StorageNative]::OpenHeldReadLockHandle($Path)
        $chain.Add($leaf)
        $facts = [ArxG3StorageNative]::QueryHeldFileFacts($leaf)
        Assert-G3Facts $facts ($root.Guid + $Path.Substring(3))
        Assert-G3Acl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($leaf))
        if ($facts.EndOfFile -lt 2 -or $facts.EndOfFile -gt $MaxBytes) { throw 'ERR_G3_FILE_BOUND' }
        ,([ArxG3StorageNative]::ReadExactFromStart($leaf,[int]$facts.EndOfFile))
    } finally { Close-G3Handles $chain }
}

function Close-G3Handles([Collections.Generic.List[IDisposable]]$Handles) {
    for ($i = $Handles.Count-1; $i -ge 0; $i--) { $Handles[$i].Dispose() }
}

function Get-G3Identity($Facts) {
    @{ volume = $Facts.VolumeSerial; file = [int[]]$Facts.FileId16 }
}

function Get-G3IdentityKey($Identity) {
    if ($null -eq $Identity -or $Identity.file.Count -ne 16) { throw 'ERR_G3_IDENTITY' }
    '{0:x16}:{1}' -f [uint64]$Identity.volume,[Convert]::ToHexString([byte[]]$Identity.file)
}

function Get-G3TestMode($Layout, [string]$EnrollmentSha256) {
    if ($null -eq $Layout['OwnerWaiver']) { return '--full-test' }
    Assert-G3Pin $EnrollmentSha256
    "--full-test=$EnrollmentSha256"
}

function Get-G3ProcessStatus([object[]]$Rows,[string]$Qualifier,[string]$Enrollment,[string]$EvidenceRoot) {
    $evidencePrefix = $EvidenceRoot + '\'
    $commandPattern = '\A' + [regex]::Escape('"' + $Qualifier + '" --full-test') +
        '(?:=[0-9a-f]{64})?' + [regex]::Escape(' ' + $Enrollment + ' ' + $evidencePrefix) +
        '(?<leaf>[^ ]+)\z'
    $uncertain = $false
    $matched = 0
    foreach ($row in $Rows) {
        if ([string]::IsNullOrEmpty($row.ExecutablePath)) { $uncertain = $true; continue }
        if ($row.ExecutablePath -ine $Qualifier) {
            if ($row.CommandLine -and $row.CommandLine.Contains($evidencePrefix,[StringComparison]::OrdinalIgnoreCase)) { $uncertain = $true }
            continue
        }
        if ([string]::IsNullOrEmpty($row.CommandLine)) { $uncertain = $true; continue }
        $command = [regex]::Match($row.CommandLine, $commandPattern)
        if ($command.Success -and $command.Groups['leaf'].Value -cmatch $G3EvidenceNamePattern) { $matched++; continue }
        if ($row.CommandLine.Contains($evidencePrefix,[StringComparison]::OrdinalIgnoreCase)) { $uncertain = $true }
    }
    if ($uncertain -or $matched -gt 1) { return 'Inconclusive' }
    if ($matched -eq 1) { return 'Active' }
    'Absent'
}

function Read-G3TestStatus($Layout) {
    try {
        $rows = @(Get-CimInstance Win32_Process -Filter "Name='arx-vm-qualify.exe'" -Property ExecutablePath,CommandLine -OperationTimeoutSec 10)
        if ($rows.Count -gt 256) { return 'Inconclusive' }
        Get-G3ProcessStatus $rows ($Layout.Root + '\release\arx-vm-qualify.exe') ($Layout.Root + '\private\test-enrollment.json') ($Layout.Root + '\test')
    } catch { 'Inconclusive' }
}

function New-G3Receipt($Layout,$Reserve,[long[]]$Bytes,[string]$EnrollmentHash) {
    $safeReserves = [ordered]@{}
    foreach ($name in @('c_free_bytes','d_free_bytes','free_ram_bytes','free_commit_bytes','logical_cpus','owner_cpu_reserve','owner_ram_reserve_bytes')) {
        $safeReserves[$name] = [long]$Reserve[$name]
    }
    [ordered]@{
        version = 1; attempt = $Layout.Attempt; release_commit = $Layout.ReleaseCommit
        layout_sha256 = $Layout.Hash; test_enrollment_sha256 = $EnrollmentHash
        qualification_contract = 5; aggregate_backing_cap_bytes = $G3Cap
        backing_allocated_bytes = (Get-G3Allocation $Bytes)
        outer_free_floor_bytes = $G3Floor; external_reserve_bytes = $Layout.ExternalBytes
        free_ram_floor_bytes = $Layout.FreeRamFloorBytes; owner_waiver = $Layout.OwnerWaiver
        reserves = $safeReserves; status = 'STAGED'; real_hardware_verified = $false
    }
}
