#Requires -Version 7.4
# Fresh-only port of the M4 owner's held backing, extent and Medium-token checks.
[CmdletBinding()]
param([Parameter(Mandatory)]$Layout)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$GiB = 1GB
$MiB = 1MB
$DiskCapBytes = 270L * $GiB
$PreAllocHeadroomFloorBytes = 128L * $MiB
$DiskPartSpacingSeconds = 15
$TmpDir = $Layout.Root + '\scratch'
$TmpRelOnD = $TmpDir.Substring(3)
$script:LastDiskPartUtc = $null
$MutationRightsMask = 0x500D0156
$RootRenameRightsMask = 0x120C0040
$ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$adminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$trustedSids = @($ownerSid, $adminsSid, $systemSid)
$ownerOnly = @($ownerSid)
$heldHandles = [Collections.Generic.List[IDisposable]]::new()

if (-not (Test-G3Elevated) -or $Layout.OwnerSid -cne $ownerSid.Value) { throw 'ERR_G3_OWNER_TOKEN' }
$null = Get-G3Reserves -ExternalBytes ($Layout.ExternalBytes + $DiskCapBytes)

function Assert-PrivateSdNoUntrustedMutation(
    [byte[]]$SdBytes,
    [string]$Label,
    [Security.Principal.SecurityIdentifier[]]$AllowedOwners,
    [Security.Principal.SecurityIdentifier[]]$AllowedTrustees
) {
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($SdBytes, 0)
    if ($raw.Owner -notin $AllowedOwners) {
        throw "Unexpected owner on protected path: $Label"
    }
    if (-not ($raw.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)) {
        throw "DACL inheritance must be disabled on protected path: $Label"
    }
    if ($null -eq $raw.DiscretionaryAcl -or $raw.DiscretionaryAcl.Count -eq 0) {
        throw "DACL missing or empty on protected path: $Label"
    }
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.KnownAce]) {
            throw "Unexpected ACE kind on protected path: $Label"
        }
        if ($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed) {
            if ($ace.SecurityIdentifier -notin $AllowedTrustees) {
                if (($ace.AccessMask -band $MutationRightsMask) -ne 0) {
                    throw "Untrusted trustee holds mutation rights on protected path: $Label"
                }
                throw "Disallowed trustee granted allow access on protected path: $Label"
            }
        } elseif ($ace.AceType -ne [Security.AccessControl.AceType]::AccessDenied) {
            throw "Unexpected ACE type on protected path: $Label"
        }
    }
}

function Assert-RootSdNoUntrustedRename([byte[]]$SdBytes, [string]$Label) {
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($SdBytes, 0)
    if ($raw.Owner -notin $trustedSids) {
        throw "Untrusted owner on volume root: $Label"
    }
    if ($null -eq $raw.DiscretionaryAcl) {
        throw "Volume root has a NULL DACL: $Label"
    }
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.KnownAce]) {
            throw "Unexpected ACE kind on volume root: $Label"
        }
        if ($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed) {
            $inheritOnly = ($ace.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly) -ne 0
            if (-not $inheritOnly -and $ace.SecurityIdentifier -notin $trustedSids -and
                ($ace.AccessMask -band $RootRenameRightsMask) -ne 0) {
                throw "Untrusted trustee can rename/delete children of volume root: $Label"
            }
        } elseif ($ace.AceType -ne [Security.AccessControl.AceType]::AccessDenied) {
            throw "Unexpected ACE type on volume root: $Label"
        }
    }
}

try {

    # Scratch env points at the verified owner-private tmp. PowerShell 7 Add-Type compiles in memory and
    # writes no temporary files; no script scratch file is created before the held-handle checks below.
    $env:TMP = $TmpDir
    $env:TEMP = $TmpDir
    $env:CARGO_TARGET_DIR = Join-Path $TmpDir 'cargo-target'
    $env:ARX_SCRATCH_ROOT = $TmpDir
    $env:ARX_OBSERVER_ROOT = Join-Path $TmpDir 'observer'


    function Register-HeldHandle([IDisposable]$Handle) {
        $heldHandles.Add($Handle)
        return $Handle
    }

    function Get-CanonicalVolumeGuid([string]$DriveLetter) {
        $driveRoot = "${DriveLetter}:\"
        $guids = @(& ([IO.Path]::Combine([Environment]::SystemDirectory,'mountvol.exe')) $driveRoot /L | ForEach-Object { $_.Trim() } |
            Where-Object { $_ -match '^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$' })
        if ($LASTEXITCODE -ne 0 -or $guids.Count -ne 1) {
            throw "Could not resolve a unique canonical volume GUID for $driveRoot"
        }
        return $guids[0]
    }

    function Compare-FileIdentity([ArxG3FileFacts]$A, [ArxG3FileFacts]$B) {
        if ($A.VolumeSerial -ne $B.VolumeSerial) { return $false }
        if ($A.FileId16.Length -ne 16 -or $B.FileId16.Length -ne 16) { return $false }
        for ($i = 0; $i -lt 16; $i++) {
            if ($A.FileId16[$i] -ne $B.FileId16[$i]) { return $false }
        }
        return $true
    }

    $script:OuterDGuid = Get-CanonicalVolumeGuid -DriveLetter 'D'

    # D:\ volume root, verified through a FILE_LIST_DIRECTORY custody handle on its canonical GUID root
    $dRootHandle = Register-HeldHandle ([ArxG3StorageNative]::OpenHeldDirGuard($script:OuterDGuid))
    $dRootFacts = [ArxG3StorageNative]::QueryHeldFileFacts($dRootHandle)
    if (-not $dRootFacts.IsDirectory -or -not $dRootFacts.FinalGuidPath.Equals($script:OuterDGuid, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'D:\ volume root handle verification failed.'
    }
    Assert-RootSdNoUntrustedRename -SdBytes ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($dRootHandle)) -Label 'D:\ (held)'

    foreach ($path in @('D:\ArxcovoData','D:\ArxcovoData\g3',$Layout.Root,$TmpDir,($Layout.Root + '\backings'))) {
        $handle = Register-HeldHandle ([ArxG3StorageNative]::OpenHeldDirGuard($path))
        $facts = [ArxG3StorageNative]::QueryHeldFileFacts($handle)
        if (-not $facts.IsDirectory -or ($facts.FileAttributes -band 0x400) -or
            $facts.FinalGuidPath -ine ($script:OuterDGuid + $path.Substring(3))) { throw 'ERR_G3_STAGE_PATH' }
        $sd = [ArxG3StorageNative]::QueryHeldSecurityDescriptor($handle)
        if ($path -in @('D:\ArxcovoData','D:\ArxcovoData\g3')) {
            Assert-RootSdNoUntrustedRename -SdBytes $sd -Label 'G3 parent'
        } else {
            Assert-PrivateSdNoUntrustedMutation -SdBytes $sd -Label 'G3 private root' -AllowedOwners $ownerOnly -AllowedTrustees $trustedSids
        }
    }
    # Fail closed BEFORE any mutation if the linked medium-integrity owner token is unavailable/invalid
    $probeToken = [ArxG3StorageNative]::OpenLinkedMediumOwnerToken($currentUserSid.Value)
    [ArxG3StorageNative]::CloseToken($probeToken)
    function Add-CheckedInt64([int64]$A, [int64]$B) {
        if ($A -lt 0 -or $B -lt 0 -or $A -gt ([int64]::MaxValue - $B)) {
            throw "Checked 64-bit integer addition overflow ($A + $B)."
        }
        return ($A + $B)
    }

    # Share-enforcing backing guard (FILE_READ_DATA, share R|W, no delete) with a recorded baseline.
    function Open-HeldBackingGuard([string]$Path, [string]$ExpectedRelOnD) {
        $handle = [ArxG3StorageNative]::OpenHeldBackingGuard($Path)
        try {
            $facts = [ArxG3StorageNative]::QueryHeldFileFacts($handle)
            if ($facts.IsDirectory -or ($facts.FileAttributes -band [ArxG3StorageNative]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0) {
                throw "Expected ordinary non-reparse file on D:: $Path"
            }
            Assert-G3Acl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($handle)) -InheritedAllowed -AdminOwnerAllowed
            if ($facts.NumberOfLinks -ne 1u) {
                throw "File must have exactly 1 hard link: $Path"
            }
            $expectedGuidPath = $script:OuterDGuid + $ExpectedRelOnD
            if (-not $facts.FinalGuidPath.Equals($expectedGuidPath, [StringComparison]::OrdinalIgnoreCase)) {
                throw "File final GUID path mismatch: $Path"
            }
            if ($facts.AllocationSize -lt $facts.EndOfFile) {
                throw "Backing allocation is smaller than file length (sparse/compressed backing refused): $Path"
            }
            return [ordered]@{ Handle = $handle; Facts = $facts; Path = $Path; RelOnD = $ExpectedRelOnD }
        } catch {
            $handle.Dispose()
            throw
        }
    }

    # Allocation through the held guard. A fixed VHDX backing never changes length or allocation, so any
    # change since the guard's baseline (e.g. an outside writer extending the file) fails closed.
    function Get-HeldBackingAllocation([System.Collections.Specialized.OrderedDictionary]$HeldObj, [int64]$MinVirtualBytes = 0L) {
        $facts = [ArxG3StorageNative]::QueryHeldFileFacts($HeldObj.Handle)
        if (-not (Compare-FileIdentity -A $facts -B $HeldObj.Facts)) {
            throw 'Held backing file identity drifted.'
        }
        if ($facts.NumberOfLinks -ne 1u -or ($facts.FileAttributes -band [ArxG3StorageNative]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0 -or
            -not $facts.FinalGuidPath.Equals($HeldObj.Facts.FinalGuidPath, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Held backing custody (links/reparse/GUID path) drifted.'
        }
        if ($facts.EndOfFile -ne $HeldObj.Facts.EndOfFile -or $facts.AllocationSize -ne $HeldObj.Facts.AllocationSize) {
            throw 'Held fixed backing length/allocation changed while under custody (code=ERR_BACKING_SIZE_DRIFT).'
        }
        if ($facts.AllocationSize -lt $facts.EndOfFile) {
            throw 'Backing allocation is smaller than file length.'
        }
        if ($MinVirtualBytes -gt 0 -and $facts.EndOfFile -lt $MinVirtualBytes) {
            throw 'Backing file length is smaller than expected virtual size.'
        }
        return [int64]$facts.AllocationSize
    }

    # GET_INFO-only virtual-disk open on the held object's GUID path, then prove the path still resolves to
    # the held object (rename/delete are refused by the guard).
    function Get-HeldBackingVhdxFacts([System.Collections.Specialized.OrderedDictionary]$HeldObj) {
        $vh = [IntPtr]::Zero
        try {
            $vh = [ArxG3StorageNative]::OpenVhdxHandle($HeldObj.Facts.FinalGuidPath, [ArxG3StorageNative]::VIRTUAL_DISK_ACCESS_GET_INFO)
            $vf = [ArxG3StorageNative]::QueryVhdxHandle($vh)
        } finally {
            [ArxG3StorageNative]::CloseVhdxHandle($vh)
        }
        $probe = [ArxG3StorageNative]::GetFileFacts($HeldObj.Path)
        if (-not (Compare-FileIdentity -A $probe -B $HeldObj.Facts)) {
            throw 'Backing path no longer resolves to the held object.'
        }
        return $vf
    }

    function Assert-FixedVhdxAbi([ArxG3VhdxFacts]$Vf, [int64]$ExpectedVirtual, [string]$Name) {
        if ($Vf.ProviderSubtype -ne [ArxG3StorageNative]::PROVIDER_SUBTYPE_FIXED -or
            [int64]$Vf.VirtualSize -ne $ExpectedVirtual -or
            $Vf.PhysicalSize -lt $Vf.VirtualSize -or
            ($Vf.SectorSize -ne 512u -and $Vf.SectorSize -ne 4096u)) {
            throw ("[{0}] VHDX failed fixed-size ABI verification (code=ERR_VHDX_ABI)." -f $Name)
        }
    }

    function Test-DriveLetterInUseStrict([string]$DriveLetter) {
        if (Test-Path -LiteralPath "${DriveLetter}:\") { return $true }
        $vols = @(Get-Volume -ErrorAction Stop | Where-Object { [string]$_.DriveLetter -ieq $DriveLetter })
        if ($vols.Count -gt 0) { return $true }
        $parts = @(Get-Partition -ErrorAction Stop | Where-Object { [string]$_.DriveLetter -ieq $DriveLetter })
        if ($parts.Count -gt 0) { return $true }
        $drives = @(Get-PSDrive -ErrorAction Stop | Where-Object { $_.Name -ieq $DriveLetter })
        if ($drives.Count -gt 0) { return $true }
        return $false
    }

    # DiskPart script: written in the held private tmp, writer CLOSED, FILE_SHARE_READ-only guard reopened and
    # verified (exact file ID + bytes), guard held through diskpart.exe exit and re-verified afterwards.
    function Invoke-DiskPartExclusive([string]$Tag, [string[]]$Lines) {
        if ($null -ne $script:LastDiskPartUtc) {
            $elapsed = ([DateTime]::UtcNow - $script:LastDiskPartUtc).TotalSeconds
            if ($elapsed -lt $DiskPartSpacingSeconds) {
                Start-Sleep -Seconds ([int][Math]::Ceiling($DiskPartSpacingSeconds - $elapsed))
            }
        }
        $leaf = "dp-{0}-{1}.txt" -f $Tag, [Guid]::NewGuid().ToString('N')
        $scriptPath = Join-Path $TmpDir $leaf
        $expectedGuidPath = $script:OuterDGuid + $TmpRelOnD + '\' + $leaf
        $bytes = [Text.Encoding]::ASCII.GetBytes(($Lines -join "`r`n") + "`r`n")
        $readGuard = $null
        try {
            $readGuard = [ArxG3StorageNative]::WriteCloseReopenReadGuard($scriptPath, $bytes, $ownerSid.Value, $expectedGuidPath)
            $guardFacts = [ArxG3StorageNative]::QueryHeldFileFacts($readGuard)
            Assert-PrivateSdNoUntrustedMutation -SdBytes ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($readGuard)) -Label 'DiskPart script (held)' -AllowedOwners $ownerOnly -AllowedTrustees $trustedSids
            $null = & ([IO.Path]::Combine([Environment]::SystemDirectory,'diskpart.exe')) /s $scriptPath 2>&1
            $exitCode = $LASTEXITCODE
            $script:LastDiskPartUtc = [DateTime]::UtcNow
            [ArxG3StorageNative]::VerifyReadGuardContent($readGuard, $guardFacts.VolumeSerial, $guardFacts.FileId16, $bytes, $expectedGuidPath)
            if ($exitCode -ne 0) {
                throw "DiskPart ($Tag) exited with code $exitCode."
            }
        } finally {
            if ($null -ne $readGuard) { $readGuard.Dispose() }
            if (Test-Path -LiteralPath $scriptPath) {
                try {
                    Remove-Item -LiteralPath $scriptPath -Force -ErrorAction Stop
                } catch {
                    Write-Warning 'DiskPart scratch script cleanup failed (code=WARN_DP_SCRATCH_CLEANUP).'
                }
            }
        }
    }

    function Assert-NoElevatedMandatoryLabel([byte[]]$SdBytes, [string]$Role) {
        $rids = @([ArxG3StorageNative]::GetMandatoryLabelRids($SdBytes))
        if ($rids.Count -gt 1) {
            throw ("{0} carries more than one mandatory label (code=ERR_LABEL_MULTIPLE)." -f $Role)
        }
        foreach ($rid in $rids) {
            if ([uint32]$rid -gt [ArxG3StorageNative]::SECURITY_MANDATORY_MEDIUM_RID) {
                throw ("{0} carries a mandatory label above medium integrity (code=ERR_LABEL_ABOVE_MEDIUM)." -f $Role)
            }
        }
    }

    function Assert-OwnerPrivateRootDaclAndAccess(
        [byte[]]$RootSdBytes,
        [Microsoft.Win32.SafeHandles.SafeFileHandle]$VolumeGuard,
        [Microsoft.Win32.SafeHandles.SafeFileHandle]$VolumeRootHandle,
        [string]$VolumeGuidRoot,
        [Security.Principal.SecurityIdentifier]$ExpectedOwner
    ) {
        $raw = [Security.AccessControl.RawSecurityDescriptor]::new($RootSdBytes, 0)
        if ($raw.Owner -ne $ExpectedOwner) {
            throw 'Root directory owner mismatch.'
        }
        if (-not ($raw.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)) {
            throw 'Root directory DACL must be protected.'
        }
        if ($null -eq $raw.DiscretionaryAcl -or $raw.DiscretionaryAcl.Count -ne 3) {
            throw 'Root directory DACL must contain exactly 3 explicit ACEs.'
        }
        $expectedFlags = [Security.AccessControl.AceFlags]::ObjectInherit -bor
                         [Security.AccessControl.AceFlags]::ContainerInherit
        $expectedMask = 0x001F01FF
        $seen = @{}
        foreach ($ace in $raw.DiscretionaryAcl) {
            if ($ace -isnot [Security.AccessControl.KnownAce] -or
                $ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or
                $ace.AceFlags -ne $expectedFlags -or
                $ace.AccessMask -ne $expectedMask) {
                throw 'Root directory ACE shape/flags/mask verification failed.'
            }
            $role = if ($ace.SecurityIdentifier -eq $ExpectedOwner) { 'owner' }
                elseif ($ace.SecurityIdentifier -eq $adminsSid) { 'admins' }
                elseif ($ace.SecurityIdentifier -eq $systemSid) { 'system' }
                else { throw 'Root directory contains unexpected trustee SID.' }
            if ($seen.ContainsKey($role)) { throw "Duplicate ACE for $role." }
            $seen[$role] = $true
        }
        if ($seen.Count -ne 3) { throw 'Root directory missing required trustee ACE.' }
        Assert-NoElevatedMandatoryLabel -SdBytes $RootSdBytes -Role 'Root directory'

        # Kernel AccessCheck (DACL + mandatory label) under the linked medium-integrity owner token on BOTH
        # the volume root (traverse/list) and the private root directory (full access). No fallback token.
        # The volume-root descriptor comes from the SAME verified root handle the child was created under.
        [ArxG3StorageNative]::AssertVerifiedVolumeRoot($VolumeGuard, $VolumeRootHandle, $VolumeGuidRoot)
        $volSdBytes = [ArxG3StorageNative]::QueryHeldSecurityDescriptor($VolumeRootHandle)
        Assert-NoElevatedMandatoryLabel -SdBytes $volSdBytes -Role 'Volume root'
        $volGranted = [uint32]0
        if (-not [ArxG3StorageNative]::CheckLinkedMediumOwnerAccess($volSdBytes, $ExpectedOwner.Value, [ArxG3StorageNative]::FILE_ROOT_TRAVERSE_READ, [ref]$volGranted)) {
            throw 'Kernel AccessCheck denied the linked medium owner traverse/read access on the volume root.'
        }

        $rootGranted = [uint32]0
        if (-not [ArxG3StorageNative]::CheckLinkedMediumOwnerAccess($RootSdBytes, $ExpectedOwner.Value, [ArxG3StorageNative]::FILE_ALL_ACCESS, [ref]$rootGranted)) {
            throw 'Kernel AccessCheck denied the linked medium owner full access on the private root directory.'
        }
    }
    $script:HeldBackings = @{}

    function Measure-HeldAggregate {
        $sum = 0L
        foreach ($sp in $Layout.Volumes) {
            if ($script:HeldBackings.ContainsKey($sp.Name)) {
                $alloc = Get-HeldBackingAllocation -HeldObj $script:HeldBackings[$sp.Name] -MinVirtualBytes $sp.VirtualBytes
                $sum = Add-CheckedInt64 -A $sum -B $alloc
            } elseif (Test-Path -LiteralPath $sp.Backing) {
                throw ("[{0}] Backing appeared outside custody (code=ERR_UNTRACKED_BACKING)." -f $sp.Name)
            }
        }
        return [int64]$sum
    }

    function Assert-PreAllocCapBudget([string]$PhaseLabel) {
        $heldSum = Measure-HeldAggregate
        $pending = 0L
        foreach ($sp in $Layout.Volumes) {
            if (-not $script:HeldBackings.ContainsKey($sp.Name)) {
                $pending = Add-CheckedInt64 -A $pending -B ([int64]$sp.VirtualBytes)
            }
        }
        $minSum = Add-CheckedInt64 -A $heldSum -B $pending
        $requiredHeadroom = if ($pending -gt 0) { $PreAllocHeadroomFloorBytes } else { 0L }
        if ((Add-CheckedInt64 -A $minSum -B $requiredHeadroom) -gt $DiskCapBytes) {
            throw ("[{0}] Insufficient 270 GiB cap headroom before allocation (min_sum={1:N3} GiB)." -f $PhaseLabel, ($minSum / [double]$GiB))
        }
        Write-Host ("[{0}] Pre-allocation cap gate PASS (min_sum={1:N3} GiB <= 270.000 GiB)." -f $PhaseLabel, ($minSum / [double]$GiB))
    }

    # Over-cap rollback of ONLY the exact newly created, unattached backing. Never suppresses errors.
    function Invoke-ExactNewBackingRollback([System.Collections.Specialized.OrderedDictionary]$Spec, [string]$PhaseLabel, [int64]$OverSum) {
        $held = $script:HeldBackings[$Spec.Name]
        $expectedVolume = $held.Facts.VolumeSerial
        $expectedId = $held.Facts.FileId16
        try {
            $vf = Get-HeldBackingVhdxFacts -HeldObj $held
        } catch {
            throw ("[{0}] ROLLBACK REFUSED: could not prove new {1} backing is unattached (code=ERR_ROLLBACK_UNVERIFIED): {2}; manual recovery required, aggregate={3:N3} GiB exceeds cap." -f $PhaseLabel, $Spec.Name, $_.Exception.Message, ($OverSum / [double]$GiB))
        }
        if ($vf.Attached) {
            throw ("[{0}] ROLLBACK REFUSED: new {1} backing is attached (code=ERR_ROLLBACK_ATTACHED); manual recovery required, aggregate={2:N3} GiB exceeds cap." -f $PhaseLabel, $Spec.Name, ($OverSum / [double]$GiB))
        }
        # The exclusive delete-open must be the only handle: release our own guard first. The delete handle
        # re-verifies the exact volume serial + 128-bit file ID before setting the delete disposition.
        $null = $heldHandles.Remove($held.Handle)
        $held.Handle.Dispose()
        $script:HeldBackings.Remove($Spec.Name)
        try {
            [ArxG3StorageNative]::DeleteExactFile($Spec.Backing, $expectedVolume, $expectedId, 10, 1000)
        } catch {
            throw ("[{0}] ROLLBACK FAILED for new {1} backing (code=ERR_ROLLBACK_DELETE): {2}; manual recovery required, aggregate={3:N3} GiB exceeds cap." -f $PhaseLabel, $Spec.Name, $_.Exception.Message, ($OverSum / [double]$GiB))
        }
        if (Test-Path -LiteralPath $Spec.Backing) {
            throw ("[{0}] ROLLBACK FAILED: {1} backing still present after exact delete (code=ERR_ROLLBACK_PRESENT)." -f $PhaseLabel, $Spec.Name)
        }
        $postSum = Measure-HeldAggregate
        if ($postSum -gt $DiskCapBytes) {
            throw ("[{0}] Exact new {1} backing deleted (absence verified) but aggregate={2:N3} GiB still exceeds cap (code=ERR_ROLLBACK_STILL_OVER_CAP)." -f $PhaseLabel, $Spec.Name, ($postSum / [double]$GiB))
        }
        throw ("[{0}] Hard 270 GiB aggregate cap exceeded after creation (actual_sum={1:N3} GiB); exact new {2} backing deleted, absence verified, post-rollback aggregate={3:N3} GiB <= 270.000 GiB (code=ERR_CAP_EXCEEDED_ROLLED_BACK)." -f $PhaseLabel, ($OverSum / [double]$GiB), $Spec.Name, ($postSum / [double]$GiB))
    }

    function Assert-LiveThreeBackingCapHard([string]$PhaseLabel, [System.Collections.Specialized.OrderedDictionary]$NewlyCreatedSpec = $null) {
        $sum = Measure-HeldAggregate
        if ($sum -gt $DiskCapBytes) {
            if ($null -ne $NewlyCreatedSpec) {
                Invoke-ExactNewBackingRollback -Spec $NewlyCreatedSpec -PhaseLabel $PhaseLabel -OverSum $sum
            }
            throw ("[{0}] Hard 270 GiB aggregate cap exceeded (actual_sum={1:N3} GiB > 270.000 GiB; no rollback target) (code=ERR_CAP_EXCEEDED)." -f $PhaseLabel, ($sum / [double]$GiB))
        }
        Write-Host ("[{0}] Hard post-allocation cap gate PASS (actual_sum={1:N3} GiB <= 270.000 GiB)." -f $PhaseLabel, ($sum / [double]$GiB))
    }

    function New-VerifiedExtent([int]$DiskNum, [int64]$Offset, [int64]$Length) {
        $e = [ArxG3VolumeExtent]::new()
        $e.DiskNumber = [uint32]$DiskNum
        $e.StartingOffset = $Offset
        $e.ExtentLength = $Length
        return $e
    }

    function Assert-ExtentMatches([ArxG3VolumeExtent]$Actual, [int]$DiskNum, [int64]$Offset, [int64]$Length, [int64]$ExpectedVirtual, [string]$What) {
        if ([int]$Actual.DiskNumber -ne $DiskNum -or $Actual.StartingOffset -ne $Offset -or $Actual.ExtentLength -ne $Length -or
            (Add-CheckedInt64 -A $Actual.StartingOffset -B $Actual.ExtentLength) -gt $ExpectedVirtual) {
            throw ("{0}: volume extent does not match the verified partition (code=ERR_EXTENT_MISMATCH)." -f $What)
        }
    }

    foreach ($spec in $Layout.Volumes) {
        if (-not [ArxG3StorageNative]::IsConfirmedAbsentLeaf($spec.Backing)) { throw 'ERR_G3_BACKING_COLLISION' }
        if (Test-DriveLetterInUseStrict $spec.DriveLetter) { throw 'ERR_G3_LETTER_COLLISION' }
    }

    function New-G3FixedVhdxVolume([System.Collections.Specialized.OrderedDictionary]$Spec) {
        $backing = [string]$Spec.Backing
        $relOnD = [string]$Spec.RelOnD
        $letter = [string]$Spec.DriveLetter
        $label = [string]$Spec.Label
        $expectedVirtual = [int64]$Spec.VirtualBytes
        $rootLeaf = [string]$Spec.RootLeaf
        $rootDirDisplay = [string]$Spec.RootDir

        if (-not [ArxG3StorageNative]::IsConfirmedAbsentLeaf($backing)) {
            throw ("Refused [{0}]: backing appeared outside custody after preflight (code=ERR_UNTRACKED_BACKING)." -f $Spec.Name)
        }
        if (Test-DriveLetterInUseStrict -DriveLetter $letter) {
            throw ("Refused [{0}]: target drive letter {1}: became occupied before creation." -f $Spec.Name, $letter)
        }
        Write-Host ("[{0}] Creating fixed {1} GiB VHDX via DiskPart (create-only; no auto-attach)..." -f $Spec.Name, $Spec.SizeGiB)
        Invoke-DiskPartExclusive -Tag ("create-" + $Spec.Name) -Lines @(
            "create vdisk file=$backing maximum=$($Spec.SizeMiB) type=fixed"
        )
        # ONE share-enforcing guard on the new backing, used for the cap gate, the rollback identity, the
        # virtual-disk binding, and every later measurement through receipt publication.
        $heldNew = Open-HeldBackingGuard -Path $backing -ExpectedRelOnD $relOnD
        $null = Register-HeldHandle $heldNew.Handle
        $script:HeldBackings[$Spec.Name] = $heldNew
        Assert-LiveThreeBackingCapHard -PhaseLabel ("post-create-" + $Spec.Name) -NewlyCreatedSpec $Spec
        $heldBacking = $script:HeldBackings[$Spec.Name]
        $vhdHandle = [IntPtr]::Zero
        $attachedByUs = $false
        $succeeded = $false
        $volGuard = $null
        $volRoot = $null
        $heldDir = $null
        try {
            $vhdHandle = [ArxG3StorageNative]::OpenVhdxHandle(
                $heldBacking.Facts.FinalGuidPath,
                ([ArxG3StorageNative]::VIRTUAL_DISK_ACCESS_GET_INFO -bor [ArxG3StorageNative]::VIRTUAL_DISK_ACCESS_ATTACH_RW -bor [ArxG3StorageNative]::VIRTUAL_DISK_ACCESS_DETACH)
            )
            # The GUID path the virtual disk was opened by must still resolve to the held object.
            $pathProbe = [ArxG3StorageNative]::GetFileFacts($backing)
            if (-not (Compare-FileIdentity -A $pathProbe -B $heldBacking.Facts)) {
                throw ("Refused [{0}]: backing path no longer resolves to the held object." -f $Spec.Name)
            }
            $vhdFacts = [ArxG3StorageNative]::QueryVhdxHandle($vhdHandle)
            Assert-FixedVhdxAbi -Vf $vhdFacts -ExpectedVirtual $expectedVirtual -Name $Spec.Name

            if ($vhdFacts.Attached) {
                throw ("Refused [{0}]: newly created VHDX was unexpectedly already attached." -f $Spec.Name)
            }
            [ArxG3StorageNative]::AttachVhdxNoDriveLetter($vhdHandle, $true, $false)
            $attachedByUs = $true
            $vhdFacts = [ArxG3StorageNative]::QueryVhdxHandle($vhdHandle)
            if (-not $vhdFacts.Attached) {
                throw ("Refused [{0}]: newly created VHDX failed to expose PhysicalDrive after attach." -f $Spec.Name)
            }
            $diskNum = $vhdFacts.PhysicalDriveNumber
            $diskObj = Get-Disk -Number $diskNum -ErrorAction Stop
            $diskUniqueId = [string]$diskObj.UniqueId
            if ([string]::IsNullOrWhiteSpace($diskUniqueId) -or
                $diskObj.PartitionStyle -cne 'RAW' -or
                [int64]$diskObj.Size -ne $expectedVirtual -or
                $diskObj.BusType -cne 'File Backed Virtual') {
                throw ("Refused [{0}]: verified disk failed fresh RAW virtual-disk predicates." -f $Spec.Name)
            }

            # Verify stable disk identity immediately before Initialize-Disk
            $rc1 = [ArxG3StorageNative]::QueryVhdxHandle($vhdHandle)
            $d1 = Get-Disk -UniqueId $diskUniqueId -ErrorAction Stop
            if (-not $rc1.Attached -or $rc1.PhysicalDriveNumber -ne $diskNum -or $d1.Number -ne $diskNum) {
                throw ("Refused [{0}]: disk identity drifted before Initialize-Disk." -f $Spec.Name)
            }
            $null = Initialize-Disk -InputObject $d1 -PartitionStyle MBR -ErrorAction Stop

            # Verify stable disk identity immediately before New-Partition (no auto-letter)
            $rc2 = [ArxG3StorageNative]::QueryVhdxHandle($vhdHandle)
            $d2 = Get-Disk -UniqueId $diskUniqueId -ErrorAction Stop
            if (-not $rc2.Attached -or $rc2.PhysicalDriveNumber -ne $diskNum -or $d2.Number -ne $diskNum) {
                throw ("Refused [{0}]: disk identity drifted before New-Partition." -f $Spec.Name)
            }
            $partObj = New-Partition -InputObject $d2 -UseMaximumSize -ErrorAction Stop
            $partNum = [int]$partObj.PartitionNumber
            $partOffset = [int64]$partObj.Offset
            $partSize = [int64]$partObj.Size
            $partGuidMatches = @($partObj.AccessPaths | Where-Object { $_ -match '^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$' })
            if ($partGuidMatches.Count -ne 1) {
                throw ("Refused [{0}]: newly created partition did not expose a unique canonical volume GUID." -f $Spec.Name)
            }
            $volumeGuid = [string]$partGuidMatches[0]

            # VHD -> Disk UniqueId -> Partition Offset/Size -> Volume Disk Extent BEFORE Format-Volume.
            # Format-Volume must lock/dismount the volume, so no volume handle can be held across it; the
            # pre-format guard is closed right before Format and a new guard is verified right after.
            $rc3 = [ArxG3StorageNative]::QueryVhdxHandle($vhdHandle)
            $d3 = Get-Disk -UniqueId $diskUniqueId -ErrorAction Stop
            $p3 = Get-Partition -DiskNumber $diskNum -PartitionNumber $partNum -ErrorAction Stop
            if (-not $rc3.Attached -or $rc3.PhysicalDriveNumber -ne $diskNum -or $d3.Number -ne $diskNum -or
                [int64]$p3.Offset -ne $partOffset -or [int64]$p3.Size -ne $partSize) {
                throw ("Refused [{0}]: pre-format disk/partition identity verification failed." -f $Spec.Name)
            }
            # Obtain AND validate the exact Format-Volume input while the pre-format guard is held; closing the
            # guard is the final step before Format-Volume, and a new guard is re-checked immediately after.
            $preGuard = [ArxG3StorageNative]::OpenVolumeGuard($volumeGuid, $false)
            try {
                Assert-ExtentMatches -Actual ([ArxG3StorageNative]::QueryVolumeGuardExtent($preGuard)) -DiskNum $diskNum -Offset $partOffset -Length $partSize -ExpectedVirtual $expectedVirtual -What ("Refused [{0}] pre-format" -f $Spec.Name)
                $volToFormat = Get-Volume -UniqueId $volumeGuid -ErrorAction Stop
                $fmtFs = [string]$volToFormat.FileSystem
                if (([string]$volToFormat.UniqueId -ine $volumeGuid) -or
                    ((-not [string]::IsNullOrEmpty($fmtFs)) -and ($fmtFs -cne 'RAW'))) {
                    throw ("Refused [{0}]: Format-Volume input is not the verified RAW volume (code=ERR_FORMAT_INPUT)." -f $Spec.Name)
                }
                $fmtParts = @(Get-Partition -Volume $volToFormat -ErrorAction Stop)
                if ($fmtParts.Count -ne 1 -or [int]$fmtParts[0].DiskNumber -ne $diskNum -or [int]$fmtParts[0].PartitionNumber -ne $partNum -or
                    [int64]$fmtParts[0].Offset -ne $partOffset -or [int64]$fmtParts[0].Size -ne $partSize) {
                    throw ("Refused [{0}]: Format-Volume input does not resolve to the verified partition (code=ERR_FORMAT_INPUT)." -f $Spec.Name)
                }
                $fmtDisk = Get-Disk -Number $diskNum -ErrorAction Stop
                $rcF = [ArxG3StorageNative]::QueryVhdxHandle($vhdHandle)
                if ([string]$fmtDisk.UniqueId -cne $diskUniqueId -or -not $rcF.Attached -or $rcF.PhysicalDriveNumber -ne $diskNum) {
                    throw ("Refused [{0}]: Format-Volume input disk identity drifted (code=ERR_FORMAT_INPUT)." -f $Spec.Name)
                }
                Assert-ExtentMatches -Actual ([ArxG3StorageNative]::QueryVolumeGuardExtent($preGuard)) -DiskNum $diskNum -Offset $partOffset -Length $partSize -ExpectedVirtual $expectedVirtual -What ("Refused [{0}] pre-format (after input validation)" -f $Spec.Name)
            } finally {
                $preGuard.Dispose()
            }
            $null = Format-Volume -InputObject $volToFormat -FileSystem NTFS -NewFileSystemLabel $label -Confirm:$false -ErrorAction Stop

            # Post-format: open the volume guard that is HELD across letter assignment, root ACL creation,
            # and receipt publication. Extent re-check is the first action on the new guard.
            $volGuard = [ArxG3StorageNative]::OpenVolumeGuard($volumeGuid, $true)
            $null = Register-HeldHandle $volGuard
            Assert-ExtentMatches -Actual ([ArxG3StorageNative]::QueryVolumeGuardExtent($volGuard)) -DiskNum $diskNum -Offset $partOffset -Length $partSize -ExpectedVirtual $expectedVirtual -What ("Refused [{0}] immediately post-format" -f $Spec.Name)
            $rc4 = [ArxG3StorageNative]::QueryVhdxHandle($vhdHandle)
            $d4 = Get-Disk -UniqueId $diskUniqueId -ErrorAction Stop
            $p4 = Get-Partition -DiskNumber $diskNum -PartitionNumber $partNum -ErrorAction Stop
            if (-not $rc4.Attached -or $rc4.PhysicalDriveNumber -ne $diskNum -or $d4.Number -ne $diskNum -or
                [int64]$p4.Offset -ne $partOffset -or [int64]$p4.Size -ne $partSize) {
                throw ("Refused [{0}]: post-format disk/partition identity verification failed." -f $Spec.Name)
            }
            Assert-ExtentMatches -Actual ([ArxG3StorageNative]::QueryVolumeGuardExtent($volGuard)) -DiskNum $diskNum -Offset $partOffset -Length $partSize -ExpectedVirtual $expectedVirtual -What ("Refused [{0}] post-format" -f $Spec.Name)
            if ([ArxG3StorageNative]::QueryGuardedVolumeFileSystem($volGuard, $volumeGuid) -cne 'NTFS') {
                throw ("Refused [{0}]: guarded volume is not NTFS after format." -f $Spec.Name)
            }
            if (Test-DriveLetterInUseStrict -DriveLetter $letter) { throw 'ERR_G3_LETTER_COLLISION' }
            Set-Partition -InputObject $p4 -NewDriveLetter $letter -ErrorAction Stop

            # --- Post-mount verification through the HELD volume guard, then bound root ACL + AccessCheck
            $expectedExtent = New-VerifiedExtent -DiskNum $diskNum -Offset $partOffset -Length $partSize
            $finalVhd = [ArxG3StorageNative]::QueryVhdxHandle($vhdHandle)
            if (-not $finalVhd.Attached -or $finalVhd.PhysicalDriveNumber -ne $diskNum -or $finalVhd.ProviderSubtype -ne [ArxG3StorageNative]::PROVIDER_SUBTYPE_FIXED) {
                throw ("Refused [{0}]: post-mount VHDX check failed." -f $Spec.Name)
            }
            $mountedGuid = Get-CanonicalVolumeGuid -DriveLetter $letter
            if ($mountedGuid -ine $volumeGuid) {
                throw ("Refused [{0}]: drive letter {1}: does not map to verified volume GUID." -f $Spec.Name, $letter)
            }
            [ArxG3StorageNative]::AssertVolumeGuardExtent($volGuard, $expectedExtent)
            $driveInfo = [IO.DriveInfo]::new("${letter}:\")
            if ($driveInfo.AvailableFreeSpace -lt [int64]$Spec.MinFreeBytes) {
                throw ("Refused [{0}]: volume free space ({1:N2} GiB) below required floor." -f $Spec.Name, ($driveInfo.AvailableFreeSpace / [double]$GiB))
            }

            # Verified volume-root handle (FILE_LIST_DIRECTORY custody, same NT device as the held guard). The
            # private root is created RELATIVE to this handle (NtCreateFile RootDirectory), then SetSecurityInfo is
            # applied through the returned share-enforcing, non-reparse child handle, all while the guard is held.
            $volRoot = [ArxG3StorageNative]::OpenVerifiedVolumeRoot($volGuard, $volumeGuid)
            $null = Register-HeldHandle $volRoot
            $heldDir = [ArxG3StorageNative]::CreateOrOpenOwnerPrivateChildDir($volGuard, $expectedExtent, $volRoot, $volumeGuid, $rootLeaf, $ownerSid.Value)
            Assert-OwnerPrivateRootDaclAndAccess -RootSdBytes $heldDir.SecurityDescriptorBytes -VolumeGuard $volGuard -VolumeRootHandle $volRoot -VolumeGuidRoot $volumeGuid -ExpectedOwner $ownerSid
            $postAclVhd = [ArxG3StorageNative]::QueryVhdxHandle($vhdHandle)
            if (-not $postAclVhd.Attached -or $postAclVhd.PhysicalDriveNumber -ne $diskNum -or
                (Get-CanonicalVolumeGuid -DriveLetter $letter) -ine $volumeGuid) {
                throw ("Refused [{0}]: volume binding drifted during held-handle ACL enforcement." -f $Spec.Name)
            }
            [ArxG3StorageNative]::AssertVolumeGuardExtent($volGuard, $expectedExtent)
            # Root directory guard stays held (no rename/delete) through receipt publication.
            $null = Register-HeldHandle $heldDir.Handle

            $succeeded = $true
            $liveAlloc = Get-HeldBackingAllocation -HeldObj $heldBacking -MinVirtualBytes $expectedVirtual
            Write-Host ("[{0}] Verified {1}:\ -> {2} (backing={3:N2} GiB, free={4:N2} GiB, held-handle DACL + label + medium-token AccessCheck PASS)." -f $Spec.Name, $letter, $rootDirDisplay, ($liveAlloc / [double]$GiB), ($driveInfo.AvailableFreeSpace / [double]$GiB))

            return [ordered]@{
                HeldBacking = $heldBacking
                VolumeGuard = $volGuard
                Extent      = $expectedExtent
                VolumeGuid  = $volumeGuid
                Letter      = $letter
                DiskNumber  = $diskNum
                ReceiptVol  = [ordered]@{
                    drive            = "${letter}:\"
                    label            = $label
                    root             = $rootDirDisplay
                    backing          = $backing
                    volume_guid      = $mountedGuid
                    virtual_bytes    = $expectedVirtual
                    backing_bytes    = $liveAlloc
                    backing_length   = $heldBacking.Facts.EndOfFile
                    free_bytes       = [int64]$driveInfo.AvailableFreeSpace
                    provider_subtype = [int]$finalVhd.ProviderSubtype
                    backing_identity = @{ volume = $heldBacking.Facts.VolumeSerial; file = [int[]]$heldBacking.Facts.FileId16 }
                    root_identity = @{ volume = $heldDir.Facts.VolumeSerial; file = [int[]]$heldDir.Facts.FileId16 }
                    volume_identity = @{ volume = ([ArxG3StorageNative]::QueryHeldFileFacts($volRoot)).VolumeSerial; file = [int[]]([ArxG3StorageNative]::QueryHeldFileFacts($volRoot)).FileId16 }
                }
            }
        } finally {
            if (-not $succeeded) {
                if ($null -ne $heldDir -and $null -ne $heldDir.Handle) {
                    $null = $heldHandles.Remove($heldDir.Handle)
                    $heldDir.Handle.Dispose()
                }
                if ($null -ne $volRoot) {
                    $null = $heldHandles.Remove($volRoot)
                    $volRoot.Dispose()
                }
                if ($null -ne $volGuard) {
                    $null = $heldHandles.Remove($volGuard)
                    $volGuard.Dispose()
                }
                if ($attachedByUs -and $vhdHandle -ne [IntPtr]::Zero) {
                    [ArxG3StorageNative]::DetachVhdxBestEffort($vhdHandle)
                }
            }
            [ArxG3StorageNative]::CloseVhdxHandle($vhdHandle)
        }
    }

    $volumes = [ordered]@{}
    foreach ($spec in $Layout.Volumes) {
        Assert-PreAllocCapBudget -PhaseLabel $spec.Name
        $out = New-G3FixedVhdxVolume -Spec $spec
        $volumes[$spec.Name] = $out
        $null = Get-G3Reserves -ExternalBytes $Layout.ExternalBytes
    }

    $measured = [ordered]@{}
    foreach ($spec in $Layout.Volumes) {
        $out = $volumes[$spec.Name]
        $vf = Get-HeldBackingVhdxFacts $out.HeldBacking
        Assert-FixedVhdxAbi $vf $spec.VirtualBytes $spec.Name
        if (-not $vf.Attached -or $vf.PhysicalDriveNumber -ne $out.DiskNumber -or
            (Get-CanonicalVolumeGuid $out.Letter) -ine $out.VolumeGuid) { throw 'ERR_G3_MOUNT_DRIFT' }
        [ArxG3StorageNative]::AssertVolumeGuardExtent($out.VolumeGuard,$out.Extent)
        $measured[$spec.Name] = $out.ReceiptVol
    }
    $null = Measure-HeldAggregate
    Assert-LiveThreeBackingCapHard -PhaseLabel 'publish'
    Write-G3Json ($Layout.Root + '\private\volumes.json') @{
        version = 1; layout_sha256 = $Layout.Hash; volumes = $measured
    }
    Write-Host 'G3_VOLUMES_READY'
} finally {
    for ($i = $heldHandles.Count - 1; $i -ge 0; $i--) { $heldHandles[$i].Dispose() }
}
