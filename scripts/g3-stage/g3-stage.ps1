#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Prepare','Owner','Stage','Test','Status','Recover','Restore')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{16}$')][string]$Attempt,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$LayoutSha256,
    [string]$SourceLayout,
    [string]$SourceTestInputs
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Read-G3Bytes([string]$Path,[int]$Limit) {
    if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) { throw 'ERR_G3_REPARSE' }
    $f = [IO.FileStream]::new($Path,'Open','Read','Read')
    try {
        if ($f.Length -lt 2 -or $f.Length -gt $Limit) { throw 'ERR_G3_FILE_BOUND' }
        $b = [byte[]]::new($f.Length)
        $f.ReadExactly($b)
        ,$b
    } finally { $f.Dispose() }
}

function Read-PinnedG3Script([string]$Path,[string]$Hash) {
    $b = Read-G3Bytes $Path 262144
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant() -cne $Hash) {
        throw 'ERR_G3_SCRIPT_HASH'
    }
    ,$b
}

function Read-LocalG3Input([string]$Path) {
    if (-not [IO.Path]::IsPathFullyQualified($Path)) { throw 'ERR_G3_INPUT_PATH' }
    $p = [IO.Path]::GetFullPath($Path)
    if (-not $p.StartsWith("D:\Temp\arx-g3-$Attempt\",[StringComparison]::OrdinalIgnoreCase)) { throw 'ERR_G3_INPUT_PATH' }
    $item = Get-Item -LiteralPath $p -Force
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'ERR_G3_INPUT_PATH' }
        $item = if ($item -is [IO.FileInfo]) { $item.Directory } else { $item.Parent }
    }
    ,(Read-G3Bytes $p 16384)
}

function Get-G3BootstrapCommand([string]$Entry,[string]$EntryHash,[string]$Mode) {
    $launcher = @'
& {
    $ErrorActionPreference = 'Stop';
    $p = '@ENTRY@';
    if (([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'ERR_G3_SCRIPT_REPARSE' };
    $f = [IO.FileStream]::new($p,'Open','Read','Read');
    try {
        if ($f.Length -lt 2 -or $f.Length -gt 262144) { throw 'ERR_G3_SCRIPT_SIZE' };
        $b = [byte[]]::new($f.Length); $f.ReadExactly($b);
        if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant() -cne '@ENTRYHASH@') { throw 'ERR_G3_SCRIPT_HASH' };
        & ([scriptblock]::Create([Text.UTF8Encoding]::new($false,$true).GetString($b))) -Action @MODE@ -Attempt @ATTEMPT@ -LayoutSha256 @LAYOUT@
    } finally { $f.Dispose() }
}
'@
    $launcher.Replace('@ENTRY@',$Entry).Replace('@ENTRYHASH@',$EntryHash).Replace('@MODE@',$Mode).
        Replace('@ATTEMPT@',$Attempt).Replace('@LAYOUT@',$LayoutSha256) -replace '\r?\n\s*',' '
}
function Get-G3ScriptBlock([string]$Path,[string]$Hash) {
    [scriptblock]::Create([Text.UTF8Encoding]::new($false,$true).GetString((Read-PinnedG3Script $Path $Hash)))
}

$root = "D:\ArxcovoData\g3\$Attempt"
$private = "$root\private"
if ($Action -eq 'Prepare') {
    if (-not $PSScriptRoot) { throw 'ERR_G3_PREPARE_SOURCE' }
    $scriptSource = $PSScriptRoot
    $layoutBytes = Read-LocalG3Input $SourceLayout
} else {
    $scriptSource = $root
    $layoutBytes = Read-G3Bytes "$private\layout.json" 16384
}
if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($layoutBytes)).ToLowerInvariant() -cne $LayoutSha256) {
    throw 'ERR_G3_LAYOUT_HASH'
}
try {
    $rawLayout = [Text.UTF8Encoding]::new($false,$true).GetString($layoutBytes) | ConvertFrom-Json -AsHashtable -Depth 8
    $commonSha256 = $rawLayout.scripts['g3-common.ps1']
} catch { throw 'ERR_G3_SCHEMA' }
. (Get-G3ScriptBlock "$scriptSource\g3-common.ps1" $commonSha256)
$layout = ConvertTo-G3Layout $layoutBytes $Attempt $LayoutSha256
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne $layout.OwnerSid) { throw 'ERR_G3_OWNER_TOKEN' }
if ((Test-G3Elevated) -ne ($Action -in @('Owner','Restore'))) { throw 'ERR_G3_TOKEN_ELEVATION' }
if ($Action -in @('Prepare','Owner','Stage','Test')) { Assert-G3WaiverCurrent $layout.OwnerWaiver }
if ($Action -ne 'Prepare') { Set-G3Scratch "$root\scratch" }
. (Get-G3ScriptBlock "$scriptSource\storage-native.ps1" $layout.Scripts['storage-native.ps1'])
if ($Action -notin @('Owner','Restore')) { [ArxG3StorageNative]::AssertCurrentMediumOwner($layout.OwnerSid) }

function Read-G3PrivateJson([string]$Path) {
    ConvertFrom-G3Json (Get-G3PrivateBytes $Path 16384)
}

function New-G3Enrollment($Plan,$Measured,$Inputs) {
    Assert-G3Keys $Inputs @('release','network','windows_setup_vars','windows_recipe','ubuntu_guest','witness_session','stock_bundle')
    Assert-G3Keys $Inputs.release @('daemon','qualifier')
    Assert-G3Keys $Inputs.network @('iso','kernel','initrd','witnesses')
    Assert-G3Keys $Inputs.network.witnesses @('ipv4','ipv6','dns')
    if ($Inputs.network.witnesses.dns -cne $Plan.Witness -or
        $Inputs.release.daemon.path -cne "$root\release\arxd.exe" -or
        $Inputs.release.qualifier.path -cne "$root\release\arx-vm-qualify.exe" -or
        $Inputs.stock_bundle -cne "D:\ArxcovoG3Stock-$Attempt") { throw 'ERR_G3_ENROLLMENT_SCOPE' }
    Assert-G3Keys $Inputs.windows_recipe @('iso','driver_medium','driver_receipt','guest','driver_files','provisioner',
        'winpe_driver_letter','index','name','edition_id','build','language','architecture','esd')
    if ($Inputs.windows_recipe.driver_files.Count -ne 3) { throw 'ERR_G3_DRIVER_SCHEMA' }
    $pins = @($Inputs.network.iso,$Inputs.network.kernel,$Inputs.network.initrd,$Inputs.windows_setup_vars,
        $Inputs.windows_recipe.iso,$Inputs.windows_recipe.driver_medium,$Inputs.windows_recipe.driver_receipt)
    foreach ($row in $Inputs.windows_recipe.driver_files) {
        if ($row.Count -ne 3) { throw 'ERR_G3_DRIVER_SCHEMA' }
        $pins += $row
    }
    foreach ($pin in $pins) {
        Assert-G3Keys $pin @('path','size','sha256')
        Assert-G3AssetPath $pin.path "$root\inputs"
    }
    foreach ($pin in @($Inputs.ubuntu_guest,$Inputs.windows_recipe.guest)) {
        Assert-G3Keys $pin @('path','size','sha256')
        Assert-G3AssetPath $pin.path "$root\release"
    }
    $trial = $Measured.trial
    $enrollment = [ordered]@{
        owner_sid = $Plan.OwnerSid; execution_profile = 'current_user'
        aggregate_backing_cap_bytes = $G3Cap; outer_root = 'D:\'
        trial_root = $trial.root; trial_volume = $trial.volume_identity
        trial_volume_guid = $trial.volume_guid; trial_identity = $trial.root_identity
        backing_file = $trial.backing; backing_identity = $trial.backing_identity
        storage = [ordered]@{}
    }
    if ($null -ne $Plan['OwnerWaiver']) { $enrollment.owner_waiver = $Plan['OwnerWaiver'] }
    foreach ($key in $Inputs.Keys) { $enrollment[$key] = $Inputs[$key] }
    foreach ($role in @('recipe','production')) {
        $observed = $Measured[$role]
        $scoped = [ordered]@{}
        foreach ($key in @('root','root_identity','volume_identity','volume_guid','backing','backing_identity')) {
            $scoped[$key] = $observed[$key]
        }
        $enrollment.storage[$role] = $scoped
    }
    $enrollment
}

function Read-G3Volumes($Plan,[Collections.Generic.List[IDisposable]]$Handles) {
    $doc = Read-G3PrivateJson "$private\volumes.json"
    Assert-G3Keys $doc @('version','layout_sha256','volumes')
    Assert-G3Keys $doc.volumes $G3Roles
    if ($doc.version -ne 1 -or $doc.layout_sha256 -cne $Plan.Hash) { throw 'ERR_G3_VOLUME_RECEIPT' }
    $backings = @()
    $volumes = @()
    $ids = @()
    $bytes = @()
    $outer = Open-G3Chain "$root\backings" $Handles
    foreach ($spec in $Plan.Volumes) {
        $v = $doc.volumes[$spec.Name]
        Assert-G3Keys $v @('root','root_identity','drive','label','volume_identity','volume_guid','backing','backing_identity',
            'virtual_bytes','backing_bytes','backing_length','free_bytes','provider_subtype')
        if ($v.backing -cne $spec.Backing -or $v.root -cne $spec.RootDir -or $v.drive -cne "$($spec.DriveLetter):\" -or
            $v.virtual_bytes -ne $spec.VirtualBytes -or $v.provider_subtype -ne 2) { throw 'ERR_G3_VOLUME_RECEIPT' }
        $mounted = Open-G3Chain $v.drive $Handles
        $scoped = Open-G3Chain $v.root $Handles
        $backing = [ArxG3StorageNative]::OpenHeldBackingGuard($v.backing)
        $Handles.Add($backing)
        $facts = [ArxG3StorageNative]::QueryHeldFileFacts($backing)
        Assert-G3Facts $facts ($outer.Guid + $spec.RelOnD)
        Assert-G3Acl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($backing)) -InheritedAllowed -AdminOwnerAllowed
        if ($mounted.Guid -ine $v.volume_guid -or $scoped.Guid -ine $v.volume_guid -or $outer.Guid -ieq $mounted.Guid -or
            $facts.AllocationSize -ne $v.backing_bytes -or $facts.EndOfFile -ne $v.backing_length -or
            $facts.AllocationSize -lt $facts.EndOfFile -or $facts.EndOfFile -lt $spec.VirtualBytes -or
            (Get-G3IdentityKey (Get-G3Identity $mounted.Facts)) -cne (Get-G3IdentityKey $v.volume_identity) -or
            (Get-G3IdentityKey (Get-G3Identity $scoped.Facts)) -cne (Get-G3IdentityKey $v.root_identity) -or
            (Get-G3IdentityKey (Get-G3Identity $facts)) -cne (Get-G3IdentityKey $v.backing_identity) -or
            [IO.DriveInfo]::new($v.drive).AvailableFreeSpace -lt $spec.MinFreeBytes) { throw 'ERR_G3_VOLUME_DRIFT' }
        $backings += Get-G3IdentityKey $v.backing_identity
        $volumes += $mounted.Guid
        $ids += [uint64]$mounted.Facts.VolumeSerial
        $bytes += $facts.AllocationSize
    }
    foreach ($set in @(@{ Items = $backings },@{ Items = $volumes },@{ Items = $ids })) {
        if (@($set.Items | Select-Object -Unique).Count -ne 3) { throw 'ERR_G3_VOLUME_ALIAS' }
    }
    $null = Get-G3Allocation $bytes
    @{ Volumes = $doc.volumes; Allocation = $bytes }
}

function Hold-G3Qualifier($Pin,[Collections.Generic.List[IDisposable]]$Handles) {
    Assert-G3Keys $Pin @('path','size','sha256')
    Assert-G3Pin $Pin.sha256
    $chain = Open-G3Chain "$root\release" $Handles
    $file = [ArxG3StorageNative]::OpenHeldReadLockHandle($Pin.path)
    $Handles.Add($file)
    $facts = [ArxG3StorageNative]::QueryHeldFileFacts($file)
    Assert-G3Facts $facts ($chain.Guid + $Pin.path.Substring(3))
    Assert-G3Acl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($file))
    if ($Pin.size -isnot [long] -or $Pin.size -lt 1 -or $Pin.size -gt 128MB -or $facts.EndOfFile -ne $Pin.size -or
        (Get-G3Sha256 ([ArxG3StorageNative]::ReadExactFromStart($file,[int]$Pin.size))) -cne $Pin.sha256) {
        throw 'ERR_G3_QUALIFIER_PIN'
    }
}

function Read-G3StoppedStore($Volume) {
    $store = @{}
    foreach ($leaf in @('activity.lock','activity.sqlite3')) {
        $file = [ArxG3StorageNative]::OpenHeldReadLockHandle("$($Volume.root)\$leaf")
        try {
            $facts = [ArxG3StorageNative]::QueryHeldFileFacts($file)
            Assert-G3Facts $facts ($Volume.volume_guid + "arx-g3-production\$leaf")
            Assert-G3Acl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($file))
            if ($facts.VolumeSerial -ne [uint64]$Volume.root_identity.volume -or
                ($leaf -ceq 'activity.sqlite3' -and ($facts.EndOfFile -lt 512 -or $facts.EndOfFile -gt 128MB))) {
                throw 'ERR_G3_STORE_CUSTODY'
            }
            $store[$leaf] = Get-G3Identity $facts
        } finally { $file.Dispose() }
    }
    if ((Get-G3IdentityKey $store['activity.lock']) -ceq (Get-G3IdentityKey $store['activity.sqlite3'])) { throw 'ERR_G3_STORE_ALIAS' }
    foreach ($suffix in @('-wal','-shm','-journal')) {
        if (-not [ArxG3StorageNative]::IsConfirmedAbsentLeaf("$($Volume.root)\activity.sqlite3$suffix")) { throw 'ERR_G3_STORE_SIDECAR' }
    }
    $store
}

function Open-G3RunLock {
    $path = "$private\test.lock"
    $lock = [IO.FileStream]::new($path,'Open','ReadWrite','None')
    try {
        $facts = [ArxG3StorageNative]::QueryHeldFileFacts($lock.SafeFileHandle)
        Assert-G3Facts $facts ($stage.Guid + $path.Substring(3))
        Assert-G3Acl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($lock.SafeFileHandle))
        $lock
    } catch { $lock.Dispose(); throw }
}

function Invoke-G3Dns([switch]$Restore) {
    $pin = $layout.Scripts['dns-window.ps1']
    $script = Get-G3ScriptBlock "$root\dns-window.ps1" $pin
    $params = @{
        Attempt = $Attempt; Adapter = $layout.Adapter; OwnerSid = $layout.OwnerSid
        ExpectedScriptSha256 = $pin; WitnessIpv4 = $layout.Witness
    }
    if ($Restore) { & $script @params -Restore }
    else { & $script @params -Enter -TimeoutMinutes 180 }
}

function Confirm-G3Restore {
    param([switch]$WaitForLock)
    try { $lock = Open-G3RunLock }
    catch [IO.IOException] {
        if ($WaitForLock -and ($_.Exception.HResult -band 0xffff) -eq 32) { return $false }
        throw
    }
    try {
        if ((Read-G3TestStatus $layout) -cne 'Absent') { throw 'ERR_G3_TEST_EXIT_UNCONFIRMED' }
        $null = Invoke-G3Dns -Restore
        if ([ArxG3StorageNative]::IsConfirmedAbsentLeaf("$private\dns-restored.json")) {
            Write-G3Json "$private\dns-restored.json" @{ version = 1; outcome = 'RESTORED'; layout_sha256 = $layout.Hash }
        }
        $true
    } finally { $lock.Dispose() }
}

$held = [Collections.Generic.List[IDisposable]]::new()
try {
    if ($Action -eq 'Prepare') {
        $null = Open-G3Chain 'D:\ArxcovoData' $held
        if ([ArxG3StorageNative]::IsConfirmedAbsentLeaf('D:\ArxcovoData\g3')) { New-G3Directory 'D:\ArxcovoData\g3' }
        $null = Open-G3Chain 'D:\ArxcovoData\g3' $held
        $sourceBytes = @{}
        foreach ($name in $G3ScriptNames) {
            $sourceBytes[$name] = Read-PinnedG3Script "$scriptSource\$name" $layout.Scripts[$name]
        }
        $inputBytes = Read-LocalG3Input $SourceTestInputs
        if ((Get-G3Sha256 $inputBytes) -cne $layout.InputsHash) { throw 'ERR_G3_INPUT_HASH' }
        New-G3Directory $root
        $null = Open-G3Chain $root $held
        foreach ($name in $G3Children) { New-G3Directory "$root\$name" }
        Set-G3Scratch "$root\scratch"
        foreach ($name in $G3ScriptNames) { Write-G3Bytes "$root\$name" $sourceBytes[$name] }
        Write-G3Bytes "$private\test-inputs.json" $inputBytes
        Write-G3Bytes "$private\layout.json" $layoutBytes
        (New-G3File "$private\test.lock").Dispose()
        $commands = [ordered]@{}
        foreach ($mode in @('Stage','Test','Status','Recover','Restore')) {
            $commands[$mode] = Get-G3BootstrapCommand "$root\g3-stage.ps1" $layout.Scripts['g3-stage.ps1'] $mode
        }
        Write-G3Json "$private\commands.json" $commands
        Get-G3BootstrapCommand "$root\g3-stage.ps1" $layout.Scripts['g3-stage.ps1'] 'Owner'
        return
    }

    $stage = Open-G3Chain $root $held
    $null = Open-G3Chain $private $held
    $null = Open-G3Chain "$root\scratch" $held
    Set-G3Scratch "$root\scratch"
    if ((Get-G3Sha256 (Get-G3PrivateBytes "$private\layout.json" 16384)) -cne $LayoutSha256) { throw 'ERR_G3_LAYOUT_HASH' }
    foreach ($name in $G3ScriptNames) {
        if ((Get-G3Sha256 (Get-G3PrivateBytes "$root\$name" 262144)) -cne $layout.Scripts[$name]) { throw 'ERR_G3_SCRIPT_HASH' }
    }

    switch ($Action) {
        'Owner' {
            $held.Add((New-G3File "$private\owner.claim"))
            if (-not [ArxG3StorageNative]::IsConfirmedAbsentLeaf("D:\ArxcovoG3Dns-$Attempt")) { throw 'ERR_G3_DNS_ROOT_COLLISION' }
            Assert-G3DnsTaskAbsent -Query { Get-ScheduledTask -TaskName "ArxcovoG3Dns-$Attempt" -ErrorAction Stop }
            & (Get-G3ScriptBlock "$root\new-volumes.ps1" $layout.Scripts['new-volumes.ps1']) -Layout $layout
            $wait = [Diagnostics.Stopwatch]::StartNew()
            while ([ArxG3StorageNative]::IsConfirmedAbsentLeaf("$private\agent-ready.json")) {
                if ($wait.Elapsed.TotalMinutes -ge 30) { throw 'ERR_G3_AGENT_READY_TIMEOUT' }
                Start-Sleep -Seconds 2
            }
            $ready = Read-G3PrivateJson "$private\agent-ready.json"
            Assert-G3Keys $ready @('layout_sha256','test_enrollment_sha256')
            if ($ready.layout_sha256 -cne $layout.Hash -or
                (Get-G3Sha256 (Get-G3PrivateBytes "$private\test-enrollment.json" 16384)) -cne $ready.test_enrollment_sha256) {
                throw 'ERR_G3_READY_RECEIPT'
            }
            $null = Get-G3Reserves $layout
            if ((Read-G3TestStatus $layout) -cne 'Absent') { throw 'ERR_G3_TEST_EXIT_UNCONFIRMED' }
            $expiry = [DateTimeOffset]::ParseExact((Invoke-G3Dns),"yyyy-MM-dd'T'HH:mm:ss'Z'",
                [Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal)
            Write-G3Json "$private\dns-open.json" @{ layout_sha256 = $layout.Hash; expiry_utc = $expiry.ToString('O') }
            $watch = [Diagnostics.Stopwatch]::StartNew()
            while ($watch.Elapsed.TotalMinutes -lt 190) {
                if (-not [ArxG3StorageNative]::IsConfirmedAbsentLeaf("$private\test-ended.json") -and
                    (Read-G3TestStatus $layout) -ceq 'Absent' -and (Confirm-G3Restore -WaitForLock)) {
                    Write-Host 'G3_DNS_SETTLED'
                    return
                }
                Start-Sleep -Seconds 5
            }
            throw 'ERR_G3_CONFIRM_WATCHDOG_RESTORE'
        }
        'Stage' {
            $held.Add((New-G3File "$private\stage.claim"))
            $measured = Read-G3Volumes $layout $held
            $bytes = Get-G3PrivateBytes "$private\test-inputs.json" 16384
            if ((Get-G3Sha256 $bytes) -cne $layout.InputsHash) { throw 'ERR_G3_INPUT_HASH' }
            $inputs = ConvertFrom-G3Json $bytes
            $enrollment = New-G3Enrollment $layout $measured.Volumes $inputs
            Hold-G3Qualifier $inputs.release.qualifier $held
            $trial = $enrollment.trial_root
            $prod = $enrollment.storage.production.root
            $recipe = $enrollment.storage.recipe.root
            foreach ($dir in @($trial,$prod,$recipe)) {
                if ([IO.Directory]::EnumerateFileSystemEntries($dir).GetEnumerator().MoveNext()) { throw 'ERR_G3_VOLUME_NOT_EMPTY' }
            }
            New-G3Directory "$trial\paused-cwd"
            New-G3Directory "$recipe\docker-trial"
            foreach ($leaf in @('activity.lock','activity.sqlite3')) { (New-G3File "$prod\$leaf").Dispose() }
            $null = & $inputs.release.qualifier.path --init-g3-store $prod
            if ($LASTEXITCODE -ne 0) { throw 'ERR_G3_STORE_INIT' }
            $store = Read-G3StoppedStore $enrollment.storage.production
            Write-G3Json "$private\store.json" $store
            Write-G3Json "$private\test-enrollment.json" $enrollment
            $enrollmentHash = Get-G3Sha256 (Get-G3PrivateBytes "$private\test-enrollment.json" 16384)
            & (Get-G3ScriptBlock "$root\run-test.ps1" $layout.Scripts['run-test.ps1']) -Layout $layout -EnrollmentSha256 $enrollmentHash -BeforeDns
            $reserves = Get-G3Reserves $layout
            Write-G3Json "$private\redacted-receipt.json" (New-G3Receipt $layout $reserves $measured.Allocation $enrollmentHash)
            Write-G3Json "$private\agent-ready.json" @{ layout_sha256 = $layout.Hash; test_enrollment_sha256 = $enrollmentHash }
            Write-Host 'G3_AGENT_READY'
        }
        'Test' {
            $lock = Open-G3RunLock
            try {
                if (-not [ArxG3StorageNative]::IsConfirmedAbsentLeaf("$private\test-ended.json")) { throw 'ERR_G3_TEST_CONSUMED' }
                $window = Read-G3PrivateJson "$private\dns-open.json"
                Assert-G3Keys $window @('layout_sha256','expiry_utc')
                if ($window.layout_sha256 -cne $layout.Hash) { throw 'ERR_G3_DNS_RECEIPT' }
                (New-G3File "$private\test.claim").Dispose()
                try {
                    $ready = Read-G3PrivateJson "$private\agent-ready.json"
                    $measured = Read-G3Volumes $layout $held
                    $stored = Read-G3PrivateJson "$private\store.json"
                    Assert-G3Keys $stored @('activity.lock','activity.sqlite3')
                    $liveStore = Read-G3StoppedStore $measured.Volumes.production
                    foreach ($leaf in $stored.Keys) {
                        if ((Get-G3IdentityKey $stored[$leaf]) -cne (Get-G3IdentityKey $liveStore[$leaf])) {
                            throw 'ERR_G3_STORE_DRIFT'
                        }
                    }
                    $wrapper = Get-G3ScriptBlock "$root\run-test.ps1" $layout.Scripts['run-test.ps1']
                    & $wrapper -Layout $layout -EnrollmentSha256 $ready.test_enrollment_sha256 -Execute
                } finally {
                    Write-G3Json "$private\test-ended.json" @{ layout_sha256 = $layout.Hash; outcome = 'WRAPPER_RETURNED' }
                }
            } finally { $lock.Dispose() }
        }
        'Status' { Read-G3TestStatus $layout }
        'Recover' {
            $lock = Open-G3RunLock
            try {
                $status = Read-G3TestStatus $layout
                if ($status -ceq 'Absent' -and [ArxG3StorageNative]::IsConfirmedAbsentLeaf("$private\test-ended.json")) {
                    Write-G3Json "$private\test-ended.json" @{ layout_sha256 = $layout.Hash; outcome = 'RECOVERED_NO_PASS' }
                }
                $status
            } finally { $lock.Dispose() }
        }
        'Restore' {
            if ([ArxG3StorageNative]::IsConfirmedAbsentLeaf("$private\test-ended.json")) { throw 'ERR_G3_RECOVER_FIRST' }
            $null = Confirm-G3Restore
            Write-Host 'G3_DNS_SETTLED'
        }
    }
} catch {
    $code = [regex]::Match($_.Exception.Message,'\bERR_[A-Z0-9_]+\b')
    if ($code.Success) { throw $code.Value }
    throw ('ERR_G3_' + $Action.ToUpperInvariant() + '_FAILED')
} finally { Close-G3Handles $held }
