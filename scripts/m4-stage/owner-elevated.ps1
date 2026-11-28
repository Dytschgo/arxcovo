#Requires -Version 7.0
<#
.SYNOPSIS
    Single reviewed owner-elevated setup script for Arxcovo M4 native qualification prerequisites.
.DESCRIPTION
    Idempotent, fail-closed elevated provisioning script:
      - Lives, stages scratch, and publishes its receipt ONLY inside the owner-private chain
        D:\ArxcovoData -> qualify -> stage (protected DACL, owner = enrolled owner, only owner /
        Administrators / SYSTEM allowed) under a D:\ volume root that grants no untrusted
        delete-child / WRITE_DAC / WRITE_OWNER right.
      - Requires -ExpectedScriptSha256 (the reviewed hash) and binds it to the executing text: the
        script bytes are read through a held FileShare.Read data handle, hashed, and compared both to
        the expected hash and to the parsed script text PowerShell is executing.
      - Holds share-enforcing guards (FILE_LIST_DIRECTORY for directories, FILE_READ_DATA for files,
        no FILE_SHARE_DELETE) on every ancestor, the script, and all three VHDX backings for the
        whole run, and re-verifies owner/DACL/GUID path through those held handles.
      - Writes DiskPart scripts in the private tmp, closes the writer, reopens a FILE_SHARE_READ-only
        guard, verifies exact file ID and bytes, and holds the guard through diskpart.exe exit.
      - Inspects detached existing images only through a read-only, no-letter, non-permanent attach.
      - Enforces the hard 200 GiB cap on the held backings; on overrun deletes only the exact
        newly created unattached backing (by file ID, exclusive open), verifies absence, and
        re-measures. Fixed backing length/allocation must stay unchanged through publication.
      - Validates the exact Format-Volume input while the pre-format volume guard is held, closes that
        guard as the final step before format, and re-checks extents on a new guard immediately after.
      - Holds the verified volume handle across letter assignment and owner-private root ACL
        creation. The root is created RELATIVE to a verified volume-root handle (NtCreateFile with
        RootDirectory) on the guard's NT device, and SetSecurityInfo uses the returned child handle.
      - Final cap/fence validation (trial sampled first and last) precedes the atomic receipt commit;
        the v2 receipt pins each backing's exact fence and the initializer accepts it only if live
        backings still match. E1a failures surface only fixed codes and bundle roles.
      - Verifies the root descriptor INCLUDING its mandatory label with kernel AccessCheck under the
        linked medium-integrity (S-1-16-8192) owner token; fails closed if that token is unavailable.
      - Never touches D:\Code\Arxcovo, D:\Code\LabManager, Hyper-V settings/cmdlets,
        agent-windows-test, existing VMs, or T: (trial.vhdx is read-only cap-checked only).
      - Optional opt-in switches (default OFF):
          -CreateWitnessUser    : Create/verify standard non-admin local witness user interactively.
          -IncludeStaticE1aCopy : Manifest-verified staged copy + atomic publish of E1a QEMU bundle.
      - Publishes a non-PII JSON receipt atomically at
        D:\ArxcovoData\qualify\stage\owner-elevated-receipt.json.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$ExpectedScriptSha256,
    [switch]$CreateWitnessUser,
    [ValidatePattern('^[A-Za-z][A-Za-z0-9._-]{1,19}$')]
    [string]$WitnessUserName = 'arx-m4-witness',
    [SecureString]$WitnessPassword,
    [switch]$IncludeStaticE1aCopy
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# --- Pinned constants (no caller-supplied arbitrary paths) --------------------
$GiB = [int64]1024 * 1024 * 1024
$MiB = [int64]1024 * 1024
$DiskCapBytes = 200L * $GiB
$MinCFreeBytes = 20L * $GiB
$MinDFreeBytes = 250L * $GiB
$MaxEnrollmentBytes = 16384L
$MaxScriptBytes = 1048576L
$DiskPartSpacingSeconds = 15
# Minimum pre-allocation safety margin above virtual sizes; actual on-disk allocation is enforced
# hard after each creation with exact-object rollback if aggregate allocation exceeds 200 GiB.
$PreAllocHeadroomFloorBytes = 128L * $MiB

$DataRoot = 'D:\ArxcovoData'
$QualifyRoot = 'D:\ArxcovoData\qualify'
$StageRoot = 'D:\ArxcovoData\qualify\stage'
$TmpDir = 'D:\ArxcovoData\qualify\stage\tmp'
$ScriptPinnedPath = 'D:\ArxcovoData\qualify\stage\owner-elevated.ps1'
$RunLockPath = 'D:\ArxcovoData\qualify\stage\.owner-elevated.lock'
$ReceiptPath = 'D:\ArxcovoData\qualify\stage\owner-elevated-receipt.json'
$QemuRoot = 'D:\ArxcovoData\qemu'
$EnrollmentDraftPath = 'D:\ArxcovoData\qualify\m4-full-enrollment.draft.json'
$TrialBacking = 'D:\ArxcovoData\qualify\trial.vhdx'
$TrialRelOnD = 'ArxcovoData\qualify\trial.vhdx'
# trial.vhdx is a fixed (ProviderSubtype 2) 1 GiB image; its length/allocation cannot grow while held.
$TrialVirtualBytes = 1L * $GiB
$StageRelOnD = 'ArxcovoData\qualify\stage'
$TmpRelOnD = 'ArxcovoData\qualify\stage\tmp'
$ReceiptRelOnD = 'ArxcovoData\qualify\stage\owner-elevated-receipt.json'
# Commit record: published ONLY after every final post-publish check passes; binds the exact receipt bytes/identity.
$CommitPath = 'D:\ArxcovoData\qualify\stage\owner-elevated-receipt.commit.json'
$CommitRelOnD = 'ArxcovoData\qualify\stage\owner-elevated-receipt.commit.json'

# Reviewed E1a QEMU bundle pins (crates/arxd/src/vm/public_egress.rs REVIEWED_EGRESS_BUILDS)
$E1aSourceRoot = 'D:\ArxcovoData\qemu\11.1.3-arx-egress-2'
$E1aDestRoot = 'D:\ArxcovoData\qemu\11.1.3-arx-egress-2-owner'
$E1aReceiptSize = 5192L
$E1aReceiptSha256 = '68cbd5c35db0f270b82808ed7167920823e7d678667cefe9357191f0eded5402'
$E1aManifestSize = 11917L
$E1aManifestSha256 = '932738b2b45bc2da88c3785210465f9d23c228c686101b06d52e988cd9597773'
$E1aExpectedPayloadCount = 136

$RecipeSpec = [ordered]@{
    Name         = 'recipe'
    Backing      = 'D:\ArxcovoData\qualify\recipe.vhdx'
    RelOnD       = 'ArxcovoData\qualify\recipe.vhdx'
    SizeGiB      = 86L
    SizeMiB      = 88064L
    VirtualBytes = 86L * $GiB
    DriveLetter  = 'R'
    Label        = 'ArxcovoRecipe'
    RootLeaf     = 'arx-recipe'
    RootDir      = 'R:\arx-recipe'
    MinFreeBytes = 83L * $GiB
}
$ProductionSpec = [ordered]@{
    Name         = 'production'
    Backing      = 'D:\ArxcovoData\qualify\production.vhdx'
    RelOnD       = 'ArxcovoData\qualify\production.vhdx'
    SizeGiB      = 112L
    SizeMiB      = 114688L
    VirtualBytes = 112L * $GiB
    DriveLetter  = 'P'
    Label        = 'ArxcovoProd'
    RootLeaf     = 'arx-prod'
    RootDir      = 'P:\arx-prod'
    MinFreeBytes = 80L * $GiB
}

$script:LastDiskPartUtc = $null
# Any bit granting write/create/delete/delete-child/write-DAC/write-owner/generic-write/generic-all
$MutationRightsMask = 0x500D0156
# Rights on a volume root that would let an untrusted trustee rename/delete an existing child or take
# over the root: FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED | GENERIC_ALL
$RootRenameRightsMask = 0x120C0040

# --- Phase 1: Pre-scratch & pre-Add-Type security gates -----------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Elevation required: run from elevated PowerShell 7 under the enrolled owner login.'
}
if ([string]::IsNullOrWhiteSpace($ExpectedScriptSha256)) {
    throw 'Pass -ExpectedScriptSha256 <reviewed SHA-256> (code=ERR_SCRIPT_HASH_REQUIRED).'
}
if ([string]::IsNullOrWhiteSpace($PSCommandPath) -or
    -not ([IO.Path]::GetFullPath($PSCommandPath)).Equals($ScriptPinnedPath, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing launch from unpinned script path (expected $ScriptPinnedPath)."
}

$currentUserSid = $identity.User
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$adminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$usersGroupSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
$trustedSids = @($currentUserSid, $adminsSid, $systemSid)
$ownerOnly = @($currentUserSid)

# Disk free floors BEFORE any write or Add-Type compilation
$cFreeBytes = [int64]([IO.DriveInfo]::new('C:\').AvailableFreeSpace)
$dFreeBytes = [int64]([IO.DriveInfo]::new('D:\').AvailableFreeSpace)
if ($cFreeBytes -le $MinCFreeBytes) {
    throw ("C: free space ({0:N2} GiB) must exceed 20 GiB before proceeding." -f ($cFreeBytes / [double]$GiB))
}
if ($dFreeBytes -le $MinDFreeBytes) {
    throw ("D: free space ({0:N2} GiB) must exceed 250 GiB before proceeding." -f ($dFreeBytes / [double]$GiB))
}

function Get-OrdinaryItem([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing reparse point: $Path"
    }
    return $item
}

function Assert-TrustedOwner([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier])
    if ($owner -notin $trustedSids) {
        throw "Untrusted owner on path: $Path"
    }
}

# Protected DACL, allowed owner, and no allow ACE for any trustee outside AllowedTrustees.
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

function Assert-PrivateDaclNoUntrustedMutation(
    [string]$Path,
    [Security.Principal.SecurityIdentifier[]]$AllowedOwners,
    [Security.Principal.SecurityIdentifier[]]$AllowedTrustees
) {
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    Assert-PrivateSdNoUntrustedMutation -SdBytes $acl.GetSecurityDescriptorBinaryForm() -Label $Path -AllowedOwners $AllowedOwners -AllowedTrustees $AllowedTrustees
}

# Volume root: trusted owner, non-null DACL, and no effective (non-inherit-only) allow ACE that gives an
# untrusted trustee delete-child / WRITE_DAC / WRITE_OWNER / GENERIC_ALL / MAXIMUM_ALLOWED on the root.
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

function Assert-OrdinaryDirectoryChain(
    [string]$DriveRoot,
    [string[]]$Segments,
    [string[]]$RequirePrivateFullPaths
) {
    $cursor = $DriveRoot
    $rootItem = Get-OrdinaryItem $cursor
    if ($rootItem -isnot [IO.DirectoryInfo]) {
        throw "Expected ordinary directory: $cursor"
    }
    foreach ($seg in $Segments) {
        $cursor = Join-Path $cursor $seg
        $item = Get-OrdinaryItem $cursor
        if ($item -isnot [IO.DirectoryInfo]) {
            throw "Expected ordinary directory: $cursor"
        }
        Assert-TrustedOwner -Path $cursor
        if ($cursor -in $RequirePrivateFullPaths) {
            Assert-PrivateDaclNoUntrustedMutation -Path $cursor -AllowedOwners $trustedSids -AllowedTrustees $trustedSids
        }
    }
}

function New-OwnerPrivateDirAcl(
    [Security.Principal.SecurityIdentifier]$OwnerSid,
    [Security.Principal.SecurityIdentifier]$AdminsSid,
    [Security.Principal.SecurityIdentifier]$SystemSid
) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($OwnerSid)
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
               [Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [Security.AccessControl.PropagationFlags]::None
    foreach ($sid in @($OwnerSid, $AdminsSid, $SystemSid)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid,
            [Security.AccessControl.FileSystemRights]::FullControl,
            $inherit,
            $prop,
            [Security.AccessControl.AccessControlType]::Allow
        ))
    }
    return $acl
}

function New-OwnerPrivateFileAcl(
    [Security.Principal.SecurityIdentifier]$OwnerSid,
    [Security.Principal.SecurityIdentifier]$AdminsSid,
    [Security.Principal.SecurityIdentifier]$SystemSid
) {
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($OwnerSid)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($OwnerSid, $AdminsSid, $SystemSid)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid,
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.AccessControlType]::Allow
        ))
    }
    return $acl
}

# Name-based custody of the complete launch chain BEFORE any scratch write or Add-Type:
#   D:\ (no untrusted rename/delete-child), then D:\ArxcovoData -> qualify -> stage -> script/tmp
#   (protected DACL, owner = current enrolled owner, allow ACEs only for owner/Administrators/SYSTEM).
$driveRootItem = Get-OrdinaryItem 'D:\'
if ($driveRootItem -isnot [IO.DirectoryInfo]) {
    throw 'Expected ordinary directory: D:\'
}
Assert-RootSdNoUntrustedRename -SdBytes ((Get-Acl -LiteralPath 'D:\' -ErrorAction Stop).GetSecurityDescriptorBinaryForm()) -Label 'D:\'
foreach ($chainDir in @($DataRoot, $QualifyRoot, $StageRoot)) {
    if ((Get-OrdinaryItem $chainDir) -isnot [IO.DirectoryInfo]) {
        throw "Expected ordinary directory: $chainDir"
    }
    Assert-PrivateDaclNoUntrustedMutation -Path $chainDir -AllowedOwners $ownerOnly -AllowedTrustees $trustedSids
}
if ((Get-OrdinaryItem $ScriptPinnedPath) -isnot [IO.FileInfo]) {
    throw "Pinned script path must be an ordinary file: $ScriptPinnedPath"
}
Assert-PrivateDaclNoUntrustedMutation -Path $ScriptPinnedPath -AllowedOwners $ownerOnly -AllowedTrustees $trustedSids

# Private stage\tmp: create with an explicit owner-private protected DACL, or verify it.
$privateTmpAcl = New-OwnerPrivateDirAcl -OwnerSid $currentUserSid -AdminsSid $adminsSid -SystemSid $systemSid
if (-not (Test-Path -LiteralPath $TmpDir)) {
    $null = [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($TmpDir), $privateTmpAcl)
}
if ((Get-OrdinaryItem $TmpDir) -isnot [IO.DirectoryInfo]) {
    throw "Scratch tmp path must be an ordinary directory: $TmpDir"
}
Assert-PrivateDaclNoUntrustedMutation -Path $TmpDir -AllowedOwners $ownerOnly -AllowedTrustees $trustedSids

$heldHandles = [Collections.Generic.List[IDisposable]]::new()
$runMutex = $null
$runMutexOwned = $false
$runLockStream = $null

try {
    # Share-enforcing script guard (FILE_READ_DATA via FileAccess.Read, FileShare.Read only: no writer,
    # renamer, or deleter can open the script while held). Hash the bytes read THROUGH this handle and
    # bind them to the reviewed hash and to the text PowerShell parsed and is executing.
    $scriptGuard = [IO.FileStream]::new($ScriptPinnedPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read, 4096, [IO.FileOptions]::None)
    $heldHandles.Add($scriptGuard)
    $scriptLen = [int64]$scriptGuard.Length
    if ($scriptLen -le 0 -or $scriptLen -gt $MaxScriptBytes) {
        throw 'Pinned script size outside allowed bounds (code=ERR_SCRIPT_SIZE).'
    }
    $scriptBytes = [byte[]]::new($scriptLen)
    $scriptRead = 0
    while ($scriptRead -lt $scriptBytes.Length) {
        $n = $scriptGuard.Read($scriptBytes, $scriptRead, $scriptBytes.Length - $scriptRead)
        if ($n -le 0) { throw 'Short read on pinned script (code=ERR_SCRIPT_SHORT_READ).' }
        $scriptRead += $n
    }
    if ($scriptGuard.ReadByte() -ne -1) {
        throw 'Pinned script grew during read (code=ERR_SCRIPT_GREW).'
    }
    $scriptSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($scriptBytes)).ToLowerInvariant()
    if ($scriptSha -cne $ExpectedScriptSha256.ToLowerInvariant()) {
        throw 'Pinned script SHA-256 does not match -ExpectedScriptSha256 (code=ERR_SCRIPT_HASH_MISMATCH); refusing.'
    }
    $scriptText = [Text.UTF8Encoding]::new($false, $true).GetString($scriptBytes)
    $executingText = $MyInvocation.MyCommand.ScriptBlock.Ast.Extent.Text
    if (-not [string]::Equals($scriptText, $executingText, [StringComparison]::Ordinal)) {
        throw 'Executing script text differs from the held, hash-verified script bytes (code=ERR_SCRIPT_CONTENT_BINDING).'
    }
    Write-Host ("Script guard PASS (held FileShare.Read handle; sha256={0})." -f $scriptSha)

    # Scratch env points at the verified owner-private tmp. PowerShell 7 Add-Type compiles in memory and
    # writes no temporary files; no script scratch file is created before the held-handle checks below.
    $env:TMP = $TmpDir
    $env:TEMP = $TmpDir
    $env:CARGO_TARGET_DIR = Join-Path $TmpDir 'cargo-target'
    $env:ARX_SCRATCH_ROOT = $TmpDir
    $env:ARX_OBSERVER_ROOT = Join-Path $TmpDir 'observer'

    # --- Phase 2: Native Win32 ABI helpers (SDK-exact layouts, share-enforcing guards, AccessCheck)
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public sealed class ArxFileFacts
{
    public long AllocationSize;
    public long EndOfFile;
    public uint NumberOfLinks;
    public uint FileAttributes;
    public bool IsDirectory;
    public ulong VolumeSerial;
    public byte[] FileId16;
    public string FinalGuidPath;
}

public sealed class ArxVhdxFacts
{
    public uint ProviderSubtype;
    public ulong VirtualSize;
    public ulong PhysicalSize;
    public uint BlockSize;
    public uint SectorSize;
    public bool Attached;
    public string PhysicalDrivePath;
    public int PhysicalDriveNumber;
}

public sealed class ArxVolumeExtent
{
    public uint DiskNumber;
    public long StartingOffset;
    public long ExtentLength;
}

public sealed class ArxDraftReadResult
{
    public byte[] ContentBytes;
    public byte[] SecurityDescriptorBytes;
    public ArxFileFacts Facts;
}

public sealed class ArxHeldDirResult
{
    public SafeFileHandle Handle;
    public ArxFileFacts Facts;
    public byte[] SecurityDescriptorBytes;
    public bool Created;
}

public static class ArxElevatedNative
{
    public const uint VIRTUAL_STORAGE_TYPE_DEVICE_VHDX = 3u;
    public static readonly Guid VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT =
        new Guid("EC984AEC-A0F9-47E9-901F-71415A66345B");

    public const uint VIRTUAL_DISK_ACCESS_ATTACH_RO = 0x00010000u;
    public const uint VIRTUAL_DISK_ACCESS_ATTACH_RW = 0x00020000u;
    public const uint VIRTUAL_DISK_ACCESS_DETACH    = 0x00040000u;
    public const uint VIRTUAL_DISK_ACCESS_GET_INFO  = 0x00080000u;
    public const uint OPEN_VIRTUAL_DISK_FLAG_NO_PARENTS = 0x00000001u;
    public const int  OPEN_VIRTUAL_DISK_VERSION_1 = 1;

    public const int  GET_VIRTUAL_DISK_INFO_SIZE = 1;
    public const int  GET_VIRTUAL_DISK_INFO_PROVIDER_SUBTYPE = 7;
    public const uint PROVIDER_SUBTYPE_FIXED = 2u;

    public const int  ATTACH_VIRTUAL_DISK_VERSION_1 = 1;
    public const uint ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY = 0x00000001u;
    public const uint ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER = 0x00000002u;
    public const uint ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME = 0x00000004u;

    public const uint ERROR_SUCCESS = 0u;
    public const uint ERROR_FILE_NOT_FOUND = 2u;
    public const uint ERROR_PATH_NOT_FOUND = 3u;
    public const uint ERROR_NOT_READY = 21u;
    public const uint ERROR_SHARING_VIOLATION = 32u;
    public const uint ERROR_DEV_NOT_EXIST = 55u;
    public const uint ERROR_ALREADY_EXISTS = 183u;
    public const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFFu;

    public const uint FILE_ATTRIBUTE_NORMAL = 0x00000080u;
    public const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400u;
    public const uint FILE_SHARE_READ  = 0x00000001u;
    public const uint FILE_SHARE_WRITE = 0x00000002u;
    public const uint FILE_SHARE_DELETE = 0x00000004u;
    public const uint FILE_READ_DATA       = 0x00000001u;
    public const uint FILE_LIST_DIRECTORY  = 0x00000001u;
    public const uint FILE_WRITE_DATA      = 0x00000002u;
    public const uint FILE_TRAVERSE        = 0x00000020u;
    public const uint FILE_READ_ATTRIBUTES = 0x00000080u;
    public const uint DELETE               = 0x00010000u;
    public const uint READ_CONTROL         = 0x00020000u;
    public const uint WRITE_DAC            = 0x00040000u;
    public const uint WRITE_OWNER          = 0x00080000u;
    public const uint SYNCHRONIZE          = 0x00100000u;
    public const uint FILE_ALL_ACCESS      = 0x001F01FFu;
    public const uint FILE_ROOT_TRAVERSE_READ = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    // Share-enforcing guards: data/list access makes the omitted FILE_SHARE_DELETE (and, for read locks,
    // the omitted FILE_SHARE_WRITE) binding in the NTFS share-access check.
    public const uint DIR_GUARD_ACCESS = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
    public const uint FILE_GUARD_ACCESS = FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

    public const uint CREATE_NEW = 1u;
    public const uint OPEN_EXISTING = 3u;
    public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000u;
    public const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000u;

    public const uint SE_FILE_OBJECT = 1u;
    public const uint OWNER_SECURITY_INFORMATION = 0x00000001u;
    public const uint GROUP_SECURITY_INFORMATION = 0x00000002u;
    public const uint DACL_SECURITY_INFORMATION  = 0x00000004u;
    public const uint LABEL_SECURITY_INFORMATION = 0x00000010u;
    public const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000u;

    public const uint IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = 0x00560000u;
    public const uint VOLUME_NAME_GUID = 0x00000001u;
    public const uint MOVEFILE_REPLACE_EXISTING = 0x00000001u;
    public const uint MOVEFILE_WRITE_THROUGH = 0x00000008u;

    public const uint TOKEN_QUERY = 0x0008u;
    public const int  TokenUser = 1;
    public const int  TokenElevationType = 18;
    public const int  TokenLinkedToken = 19;
    public const int  TokenIntegrityLevel = 25;
    public const int  TokenElevationTypeFull = 2;
    public const uint SECURITY_MANDATORY_MEDIUM_RID = 0x00002000u;

    [StructLayout(LayoutKind.Sequential)]
    public struct VIRTUAL_STORAGE_TYPE
    {
        public uint DeviceId;
        public Guid VendorId;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct OPEN_VIRTUAL_DISK_PARAMETERS_V1
    {
        public int Version;
        public uint RWDepth;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ATTACH_VIRTUAL_DISK_PARAMETERS_V1
    {
        public int Version;
        public uint Reserved;
    }

    // Matches Windows SDK GET_VIRTUAL_DISK_INFO (virtdisk.h), 32 bytes.
    [StructLayout(LayoutKind.Explicit, Size = 32)]
    public struct GET_VIRTUAL_DISK_INFO
    {
        [FieldOffset(0)]  public int Version;
        [FieldOffset(8)]  public uint ProviderSubtype;
        [FieldOffset(8)]  public ulong VirtualSize;
        [FieldOffset(16)] public ulong PhysicalSize;
        [FieldOffset(24)] public uint BlockSize;
        [FieldOffset(28)] public uint SectorSize;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct DISK_EXTENT
    {
        public uint DiskNumber;
        public uint Padding;
        public long StartingOffset;
        public long ExtentLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct VOLUME_DISK_EXTENTS_SINGLE
    {
        public uint NumberOfDiskExtents;
        public uint Padding;
        public DISK_EXTENT Extent0;
        public DISK_EXTENT Extent1;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct SECURITY_ATTRIBUTES
    {
        public uint nLength;
        public IntPtr lpSecurityDescriptor;
        public bool bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct GENERIC_MAPPING
    {
        public uint GenericRead;
        public uint GenericWrite;
        public uint GenericExecute;
        public uint GenericAll;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern SafeFileHandle CreateFileWithSecurity(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        ref SECURITY_ATTRIBUTES lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern bool CreateDirectoryW(string lpPathName, ref SECURITY_ATTRIBUTES lpSecurityAttributes);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(
        SafeFileHandle hFile,
        int FileInformationClass,
        [Out] byte[] lpFileInformation,
        uint dwBufferSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileInformationByHandle(
        SafeFileHandle hFile,
        int FileInformationClass,
        byte[] lpFileInformation,
        uint dwBufferSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern uint GetFileAttributesW(string lpFileName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern bool GetVolumeInformationByHandleW(
        SafeFileHandle hFile,
        IntPtr lpVolumeNameBuffer,
        uint nVolumeNameSize,
        out uint lpVolumeSerialNumber,
        out uint lpMaximumComponentLength,
        out uint lpFileSystemFlags,
        [Out] char[] lpFileSystemNameBuffer,
        uint nFileSystemNameSize);

    [DllImport("ntdll.dll")]
    static extern int NtQueryObject(SafeFileHandle Handle, int ObjectInformationClass, IntPtr ObjectInformation, int ObjectInformationLength, out int ReturnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(SafeFileHandle hFile, [Out] byte[] lpBuffer, int nNumberOfBytesToRead, out int lpNumberOfBytesRead, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteFile(SafeFileHandle hFile, byte[] lpBuffer, int nNumberOfBytesToWrite, out int lpNumberOfBytesWritten, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool FlushFileBuffers(SafeFileHandle hFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFilePointerEx(SafeFileHandle hFile, long liDistanceToMove, out long lpNewFilePointer, uint dwMoveMethod);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        IntPtr lpInBuffer,
        uint nInBufferSize,
        ref VOLUME_DISK_EXTENTS_SINGLE lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint GetSecurityInfo(
        SafeFileHandle handle,
        uint objectType,
        uint securityInfo,
        out IntPtr ppsidOwner,
        out IntPtr ppsidGroup,
        out IntPtr ppDacl,
        out IntPtr ppSacl,
        out IntPtr ppSecurityDescriptor);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint SetSecurityInfo(
        SafeFileHandle handle,
        uint objectType,
        uint securityInfo,
        IntPtr psidOwner,
        IntPtr psidGroup,
        IntPtr pDacl,
        IntPtr pSacl);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint GetSecurityDescriptorLength(IntPtr pSecurityDescriptor);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string StringSecurityDescriptor,
        uint StringSDRevision,
        out IntPtr SecurityDescriptor,
        out uint SecurityDescriptorSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetSecurityDescriptorOwner(IntPtr pSecurityDescriptor, out IntPtr pOwner, out bool lpbOwnerDefaulted);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetSecurityDescriptorDacl(IntPtr pSecurityDescriptor, out bool lpbDaclPresent, out IntPtr pDacl, out bool lpbDaclDefaulted);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetTokenInformation(
        IntPtr TokenHandle,
        int TokenInformationClass,
        IntPtr TokenInformation,
        uint TokenInformationLength,
        out uint ReturnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool CheckTokenMembership(IntPtr TokenHandle, byte[] SidToCheck, out bool IsMember);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AccessCheck(
        byte[] pSecurityDescriptor,
        IntPtr ClientToken,
        uint DesiredAccess,
        ref GENERIC_MAPPING GenericMapping,
        [Out] byte[] PrivilegeSet,
        ref uint PrivilegeSetLength,
        out uint GrantedAccess,
        out bool AccessStatus);

    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
    static extern uint OpenVirtualDisk(
        ref VIRTUAL_STORAGE_TYPE VirtualStorageType,
        string Path,
        uint VirtualDiskAccessMask,
        uint Flags,
        ref OPEN_VIRTUAL_DISK_PARAMETERS_V1 Parameters,
        out IntPtr Handle);

    [DllImport("virtdisk.dll")]
    static extern uint GetVirtualDiskInformation(
        IntPtr VirtualDiskHandle,
        ref uint VirtualDiskInfoSize,
        ref GET_VIRTUAL_DISK_INFO VirtualDiskInfo,
        IntPtr SizeUsed);

    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
    static extern uint GetVirtualDiskPhysicalPath(
        IntPtr VirtualDiskHandle,
        ref uint DiskPathSizeInBytes,
        [Out] char[] DiskPath);

    [DllImport("virtdisk.dll")]
    static extern uint AttachVirtualDisk(
        IntPtr VirtualDiskHandle,
        IntPtr SecurityDescriptor,
        uint Flags,
        uint ProviderSpecificFlags,
        ref ATTACH_VIRTUAL_DISK_PARAMETERS_V1 Parameters,
        IntPtr Overlapped);

    [DllImport("virtdisk.dll")]
    static extern uint DetachVirtualDisk(
        IntPtr VirtualDiskHandle,
        uint Flags,
        uint ProviderSpecificFlags);

    // Held handle that never grants FILE_SHARE_DELETE (refuses rename/delete by others while held,
    // provided desiredAccess includes a data/list right so NTFS applies the share-access check).
    public static SafeFileHandle OpenHeldNoDeleteHandle(string path, uint desiredAccess, uint shareMode)
    {
        if ((shareMode & FILE_SHARE_DELETE) != 0)
        {
            throw new ArgumentException("Held handles must not grant FILE_SHARE_DELETE.");
        }
        var handle = CreateFileW(path, desiredAccess, shareMode, IntPtr.Zero, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateFileW (held guard) failed");
        }
        return handle;
    }

    // Directory guard: FILE_LIST_DIRECTORY + no FILE_SHARE_DELETE => rename/delete of the directory is refused.
    public static SafeFileHandle OpenHeldDirGuard(string path)
    {
        return OpenHeldNoDeleteHandle(path, DIR_GUARD_ACCESS, FILE_SHARE_READ | FILE_SHARE_WRITE);
    }

    // Backing guard: FILE_READ_DATA + FILE_SHARE_READ|FILE_SHARE_WRITE (coexists with the VHDMP writer)
    // + no FILE_SHARE_DELETE => rename/delete/replacement of the backing is refused while held.
    public static SafeFileHandle OpenHeldBackingGuard(string path)
    {
        return OpenHeldNoDeleteHandle(path, FILE_GUARD_ACCESS, FILE_SHARE_READ | FILE_SHARE_WRITE);
    }

    // Read lock: FILE_READ_DATA + FILE_SHARE_READ only => no writer, renamer, or deleter while held.
    public static SafeFileHandle OpenHeldReadLockHandle(string path)
    {
        return OpenHeldNoDeleteHandle(path, FILE_GUARD_ACCESS, FILE_SHARE_READ);
    }

    // Transient attribute-only identity probe (NOT a guard).
    public static SafeFileHandle OpenAttributesProbe(string path)
    {
        return OpenHeldNoDeleteHandle(path, FILE_READ_ATTRIBUTES | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE);
    }

    public static ArxFileFacts QueryHeldFileFacts(SafeFileHandle handle)
    {
        var basic = new byte[40]; // FILE_BASIC_INFO (class 0)
        if (!GetFileInformationByHandleEx(handle, 0, basic, (uint)basic.Length))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "FileBasicInfo failed");
        }
        uint attrs = BitConverter.ToUInt32(basic, 32);
        var std = new byte[24]; // FILE_STANDARD_INFO (class 1)
        if (!GetFileInformationByHandleEx(handle, 1, std, (uint)std.Length))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "FileStandardInfo failed");
        }
        var id = new byte[24]; // FILE_ID_INFO (class 18)
        if (!GetFileInformationByHandleEx(handle, 18, id, (uint)id.Length))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "FileIdInfo failed");
        }
        var buf = new char[1024];
        uint len = GetFinalPathNameByHandleW(handle, buf, (uint)buf.Length, VOLUME_NAME_GUID);
        if (len == 0 || len >= buf.Length)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFinalPathNameByHandleW failed");
        }
        var fid = new byte[16];
        Array.Copy(id, 8, fid, 0, 16);
        return new ArxFileFacts
        {
            AllocationSize = BitConverter.ToInt64(std, 0),
            EndOfFile = BitConverter.ToInt64(std, 8),
            NumberOfLinks = BitConverter.ToUInt32(std, 16),
            FileAttributes = attrs,
            IsDirectory = std[21] != 0,
            VolumeSerial = BitConverter.ToUInt64(id, 0),
            FileId16 = fid,
            FinalGuidPath = new string(buf, 0, (int)len)
        };
    }

    static bool SameObject(ArxFileFacts a, ulong volumeSerial, byte[] fileId16)
    {
        if (a.VolumeSerial != volumeSerial || a.FileId16 == null || fileId16 == null ||
            a.FileId16.Length != 16 || fileId16.Length != 16)
        {
            return false;
        }
        for (int i = 0; i < 16; i++)
        {
            if (a.FileId16[i] != fileId16[i]) return false;
        }
        return true;
    }

    // Owner + group + DACL + mandatory integrity label, read through the held handle.
    public static byte[] QueryHeldSecurityDescriptor(SafeFileHandle handle)
    {
        IntPtr o, g, d, s, sd;
        uint rc = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
            out o, out g, out d, out s, out sd);
        if (rc != ERROR_SUCCESS || sd == IntPtr.Zero)
        {
            throw new Win32Exception((int)rc, "GetSecurityInfo failed");
        }
        try
        {
            uint len = GetSecurityDescriptorLength(sd);
            if (len == 0)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetSecurityDescriptorLength failed");
            }
            var bytes = new byte[len];
            Marshal.Copy(sd, bytes, 0, (int)len);
            return bytes;
        }
        finally
        {
            LocalFree(sd);
        }
    }

    // RID of every SYSTEM_MANDATORY_LABEL_ACE (type 0x11) in the SACL of a self-relative descriptor.
    public static uint[] GetMandatoryLabelRids(byte[] sd)
    {
        const ushort SE_SACL_PRESENT = 0x0010;
        const ushort SE_SELF_RELATIVE = 0x8000;
        if (sd == null || sd.Length < 20 || sd[0] != 1)
        {
            throw new InvalidDataException("Malformed security descriptor.");
        }
        ushort control = BitConverter.ToUInt16(sd, 2);
        if ((control & SE_SELF_RELATIVE) == 0)
        {
            throw new InvalidDataException("Expected a self-relative security descriptor.");
        }
        var rids = new List<uint>();
        int saclOff = BitConverter.ToInt32(sd, 12);
        if ((control & SE_SACL_PRESENT) == 0 || saclOff == 0)
        {
            return rids.ToArray();
        }
        if (saclOff < 20 || saclOff > sd.Length - 8)
        {
            throw new InvalidDataException("SACL offset out of range.");
        }
        int aclSize = BitConverter.ToUInt16(sd, saclOff + 2);
        int aceCount = BitConverter.ToUInt16(sd, saclOff + 4);
        int end = saclOff + aclSize;
        if (aclSize < 8 || end > sd.Length)
        {
            throw new InvalidDataException("SACL size out of range.");
        }
        int p = saclOff + 8;
        for (int i = 0; i < aceCount; i++)
        {
            if (p + 4 > end)
            {
                throw new InvalidDataException("ACE header out of range.");
            }
            byte aceType = sd[p];
            int aceSize = BitConverter.ToUInt16(sd, p + 2);
            if (aceSize < 4 || p + aceSize > end)
            {
                throw new InvalidDataException("ACE size out of range.");
            }
            if (aceType == 0x11)
            {
                int sidOff = p + 8; // ACE_HEADER(4) + ACCESS_MASK(4)
                if (aceSize < 8 + 12 || sd[sidOff] != 1 || sd[sidOff + 1] != 1)
                {
                    throw new InvalidDataException("Malformed mandatory label SID.");
                }
                for (int k = 0; k < 5; k++)
                {
                    if (sd[sidOff + 2 + k] != 0) throw new InvalidDataException("Mandatory label authority mismatch.");
                }
                if (sd[sidOff + 7] != 16)
                {
                    throw new InvalidDataException("Mandatory label authority mismatch.");
                }
                rids.Add(BitConverter.ToUInt32(sd, sidOff + 8));
            }
            p += aceSize;
        }
        return rids.ToArray();
    }

    public static ArxFileFacts GetFileFacts(string path)
    {
        using (var h = OpenAttributesProbe(path))
        {
            return QueryHeldFileFacts(h);
        }
    }

    // Single-handle binding for draft ACL + link count + reparse + GUID path + bounded read
    public static ArxDraftReadResult ReadDraftSingleHandle(string path, int maxBytes)
    {
        using (var h = OpenHeldReadLockHandle(path))
        {
            var facts = QueryHeldFileFacts(h);
            if (facts.IsDirectory || (facts.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            {
                throw new InvalidOperationException("Draft path must be an ordinary non-reparse file.");
            }
            if (facts.NumberOfLinks != 1u)
            {
                throw new InvalidOperationException("Draft file must have exactly 1 hard link.");
            }
            if (facts.EndOfFile < 2 || facts.EndOfFile > maxBytes)
            {
                throw new InvalidOperationException("Draft file size outside allowed bounds.");
            }
            var sdBytes = QueryHeldSecurityDescriptor(h);
            byte[] content = ReadExactFromStart(h, (int)facts.EndOfFile);
            return new ArxDraftReadResult
            {
                ContentBytes = content,
                SecurityDescriptorBytes = sdBytes,
                Facts = facts
            };
        }
    }

    // Reads exactly `length` bytes from offset 0 through the handle and proves EOF follows.
    // The handle stays open (no FileStream ownership transfer).
    public static byte[] ReadExactFromStart(SafeFileHandle h, int length)
    {
        long pos;
        if (!SetFilePointerEx(h, 0L, out pos, 0u) || pos != 0L)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "SetFilePointerEx failed");
        }
        var result = new byte[length];
        var chunk = new byte[Math.Max(1, Math.Min(65536, length))];
        int offset = 0;
        while (offset < length)
        {
            int want = Math.Min(chunk.Length, length - offset);
            int got;
            if (!ReadFile(h, chunk, want, out got, IntPtr.Zero))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ReadFile failed");
            }
            if (got <= 0)
            {
                throw new EndOfStreamException("Short read through held handle.");
            }
            Array.Copy(chunk, 0, result, offset, got);
            offset += got;
        }
        var probe = new byte[1];
        int extra;
        if (!ReadFile(h, probe, 1, out extra, IntPtr.Zero))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "ReadFile (EOF probe) failed");
        }
        if (extra != 0)
        {
            throw new InvalidOperationException("File is longer than expected.");
        }
        return result;
    }

    static IntPtr OwnerPrivateFileSd(string ownerSidStr, out uint sdLen)
    {
        new SecurityIdentifier(ownerSidStr); // validates SID syntax
        string sddl = string.Format("O:{0}D:P(A;;FA;;;{0})(A;;FA;;;BA)(A;;FA;;;SY)", ownerSidStr);
        IntPtr sd;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1u, out sd, out sdLen))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "ConvertStringSecurityDescriptorToSecurityDescriptorW failed");
        }
        return sd;
    }

    // Write -> flush -> CLOSE the writer -> reopen FILE_SHARE_READ-only guard -> verify exact file ID,
    // GUID path, link count, length, and bytes. Returns the held read-only guard (caller disposes).
    public static SafeFileHandle WriteCloseReopenReadGuard(string path, byte[] content, string ownerSidStr, string expectedFinalGuidPath)
    {
        if (content == null || content.Length == 0 || content.Length > 65536)
        {
            throw new ArgumentException("Guarded file content size outside allowed bounds.");
        }
        ulong writtenVolume;
        byte[] writtenId;
        uint sdLen;
        IntPtr sd = OwnerPrivateFileSd(ownerSidStr, out sdLen);
        try
        {
            var sa = new SECURITY_ATTRIBUTES
            {
                nLength = (uint)Marshal.SizeOf<SECURITY_ATTRIBUTES>(),
                lpSecurityDescriptor = sd,
                bInheritHandle = false
            };
            using (var w = CreateFileWithSecurity(path, FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, 0u, ref sa,
                CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL, IntPtr.Zero))
            {
                if (w.IsInvalid)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateFileW (create-new private writer) failed");
                }
                int done = 0;
                while (done < content.Length)
                {
                    var part = new byte[content.Length - done];
                    Array.Copy(content, done, part, 0, part.Length);
                    int wrote;
                    if (!WriteFile(w, part, part.Length, out wrote, IntPtr.Zero) || wrote <= 0)
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "WriteFile failed");
                    }
                    done += wrote;
                }
                if (!FlushFileBuffers(w))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "FlushFileBuffers failed");
                }
                var wf = QueryHeldFileFacts(w);
                if (wf.IsDirectory || (wf.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
                    wf.NumberOfLinks != 1u || wf.EndOfFile != content.Length)
                {
                    throw new InvalidOperationException("Private writer custody verification failed.");
                }
                writtenVolume = wf.VolumeSerial;
                writtenId = wf.FileId16;
            } // writer handle closed here
        }
        finally
        {
            LocalFree(sd);
        }

        var guard = OpenHeldReadLockHandle(path);
        try
        {
            VerifyReadGuardContent(guard, writtenVolume, writtenId, content, expectedFinalGuidPath);
            return guard;
        }
        catch
        {
            guard.Dispose();
            throw;
        }
    }

    public static void VerifyReadGuardContent(SafeFileHandle guard, ulong volumeSerial, byte[] fileId16, byte[] content, string expectedFinalGuidPath)
    {
        var gf = QueryHeldFileFacts(guard);
        if (!SameObject(gf, volumeSerial, fileId16))
        {
            throw new InvalidOperationException("Read guard resolved a different file object than the one written.");
        }
        if (gf.IsDirectory || (gf.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            gf.NumberOfLinks != 1u || gf.EndOfFile != content.Length)
        {
            throw new InvalidOperationException("Read guard custody verification failed.");
        }
        if (!gf.FinalGuidPath.Equals(expectedFinalGuidPath, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Read guard final GUID path mismatch.");
        }
        var back = ReadExactFromStart(guard, content.Length);
        for (int i = 0; i < content.Length; i++)
        {
            if (back[i] != content[i])
            {
                throw new InvalidOperationException("Read guard byte content differs from the bytes written.");
            }
        }
    }

    // Deletes ONLY the exact object (volume serial + 128-bit file ID) via an exclusive (share 0) DELETE
    // open, then proves absence. Retries a bounded number of times on sharing violations only.
    public static void DeleteExactFile(string path, ulong volumeSerial, byte[] fileId16, int maxAttempts, int delayMs)
    {
        if (maxAttempts < 1 || maxAttempts > 30 || delayMs < 0 || delayMs > 10000)
        {
            throw new ArgumentException("Delete retry bounds out of range.");
        }
        for (int attempt = 1; ; attempt++)
        {
            var h = CreateFileW(path, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, 0u, IntPtr.Zero, OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (h.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                h.Dispose();
                if (err == (int)ERROR_SHARING_VIOLATION && attempt < maxAttempts)
                {
                    Thread.Sleep(delayMs);
                    continue;
                }
                throw new Win32Exception(err, "Exclusive delete-open failed");
            }
            using (h)
            {
                var f = QueryHeldFileFacts(h);
                if (!SameObject(f, volumeSerial, fileId16))
                {
                    throw new InvalidOperationException("Refusing delete: path resolves to a different file object.");
                }
                if (f.IsDirectory || (f.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || f.NumberOfLinks != 1u)
                {
                    throw new InvalidOperationException("Refusing delete: object failed custody verification.");
                }
                var disposition = new byte[] { 1 }; // FILE_DISPOSITION_INFO.DeleteFile = TRUE
                if (!SetFileInformationByHandle(h, 4, disposition, 1u))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "SetFileInformationByHandle(FileDispositionInfo) failed");
                }
            }
            break;
        }
        uint attrs = GetFileAttributesW(path);
        int lastErr = Marshal.GetLastWin32Error();
        if (attrs != INVALID_FILE_ATTRIBUTES)
        {
            throw new InvalidOperationException("File still present after exact delete.");
        }
        if (lastErr != (int)ERROR_FILE_NOT_FOUND && lastErr != (int)ERROR_PATH_NOT_FOUND)
        {
            throw new Win32Exception(lastErr, "Absence verification failed");
        }
    }

    static IntPtr QueryTokenBuffer(IntPtr token, int infoClass)
    {
        uint need;
        GetTokenInformation(token, infoClass, IntPtr.Zero, 0u, out need);
        if (need == 0 || need > 65536)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation size query failed");
        }
        IntPtr buf = Marshal.AllocHGlobal((int)need);
        if (!GetTokenInformation(token, infoClass, buf, need, out need))
        {
            int err = Marshal.GetLastWin32Error();
            Marshal.FreeHGlobal(buf);
            throw new Win32Exception(err, "GetTokenInformation failed");
        }
        return buf;
    }

    public static string GetTokenUserSid(IntPtr token)
    {
        IntPtr buf = QueryTokenBuffer(token, TokenUser);
        try
        {
            return new SecurityIdentifier(Marshal.ReadIntPtr(buf)).Value;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    public static uint GetTokenIntegrityRid(IntPtr token)
    {
        IntPtr buf = QueryTokenBuffer(token, TokenIntegrityLevel);
        try
        {
            var sid = new SecurityIdentifier(Marshal.ReadIntPtr(buf));
            var bin = new byte[sid.BinaryLength];
            sid.GetBinaryForm(bin, 0);
            if (bin.Length != 12 || bin[1] != 1 || bin[7] != 16)
            {
                throw new InvalidOperationException("Token integrity SID is not a mandatory label SID.");
            }
            return BitConverter.ToUInt32(bin, 8);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    public static bool TokenHasEnabledAdministrators(IntPtr token)
    {
        var admins = new SecurityIdentifier("S-1-5-32-544");
        var bin = new byte[admins.BinaryLength];
        admins.GetBinaryForm(bin, 0);
        bool member;
        if (!CheckTokenMembership(token, bin, out member))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CheckTokenMembership failed");
        }
        return member;
    }

    // Fail closed unless the token is the expected owner, at exactly medium integrity (S-1-16-8192),
    // with Administrators not enabled.
    public static void ValidateMediumOwnerToken(IntPtr token, string expectedOwnerSid)
    {
        if (!string.Equals(GetTokenUserSid(token), expectedOwnerSid, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Linked token user is not the enrolled owner.");
        }
        uint rid = GetTokenIntegrityRid(token);
        if (rid != SECURITY_MANDATORY_MEDIUM_RID)
        {
            throw new InvalidOperationException("Linked token is not exactly medium integrity (S-1-16-8192); found RID 0x" + rid.ToString("X"));
        }
        if (TokenHasEnabledAdministrators(token))
        {
            throw new InvalidOperationException("Linked token has Administrators enabled.");
        }
    }

    // Returns the linked non-elevated (medium) owner token of this full-elevation process. No fallback:
    // throws if the process is not a full-elevation split token or the linked token fails validation.
    public static IntPtr OpenLinkedMediumOwnerToken(string expectedOwnerSid)
    {
        IntPtr procToken = IntPtr.Zero;
        IntPtr linked = IntPtr.Zero;
        bool ok = false;
        try
        {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, out procToken))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken failed");
            }
            IntPtr eb = QueryTokenBuffer(procToken, TokenElevationType);
            int elevType;
            try { elevType = Marshal.ReadInt32(eb); } finally { Marshal.FreeHGlobal(eb); }
            if (elevType != TokenElevationTypeFull)
            {
                throw new InvalidOperationException("Process token is not a full-elevation split token; no linked medium owner token (fail closed).");
            }
            IntPtr lb = QueryTokenBuffer(procToken, TokenLinkedToken);
            try { linked = Marshal.ReadIntPtr(lb); } finally { Marshal.FreeHGlobal(lb); }
            if (linked == IntPtr.Zero)
            {
                throw new InvalidOperationException("TokenLinkedToken returned no token (fail closed).");
            }
            ValidateMediumOwnerToken(linked, expectedOwnerSid);
            ok = true;
            return linked;
        }
        finally
        {
            if (procToken != IntPtr.Zero) CloseHandle(procToken);
            if (!ok && linked != IntPtr.Zero) CloseHandle(linked);
        }
    }

    public static void CloseToken(IntPtr token)
    {
        if (token != IntPtr.Zero) CloseHandle(token);
    }

    // Kernel AccessCheck (applies the descriptor's mandatory label and DACL) for an impersonation token
    // of at least SecurityIdentification level.
    public static bool AccessCheckWithToken(byte[] securityDescriptorBytes, IntPtr impersonationToken, uint desiredAccess, out uint grantedAccess)
    {
        var mapping = new GENERIC_MAPPING
        {
            GenericRead = 0x00120089u,
            GenericWrite = 0x00120116u,
            GenericExecute = 0x001200A0u,
            GenericAll = 0x001F01FFu
        };
        var privSet = new byte[256];
        uint privLen = (uint)privSet.Length;
        bool status;
        if (!AccessCheck(securityDescriptorBytes, impersonationToken, desiredAccess, ref mapping, privSet, ref privLen, out grantedAccess, out status))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "AccessCheck failed");
        }
        return status && ((grantedAccess & desiredAccess) == desiredAccess);
    }

    public static bool CheckLinkedMediumOwnerAccess(byte[] securityDescriptorBytes, string expectedOwnerSid, uint desiredAccess, out uint grantedAccess)
    {
        IntPtr token = OpenLinkedMediumOwnerToken(expectedOwnerSid);
        try
        {
            return AccessCheckWithToken(securityDescriptorBytes, token, desiredAccess, out grantedAccess);
        }
        finally
        {
            CloseHandle(token);
        }
    }

    // Volume guard: handle on the volume device named by its canonical GUID (no trailing slash). With dataLock the
    // handle also holds FILE_READ_DATA (a volume open that participates in share checks and blocks exclusive
    // lock/dismount by others while held; elevated only). Without it, a metadata handle for extent queries.
    public static SafeFileHandle OpenVolumeGuard(string volumeGuidWithTrailingSlash, bool dataLock)
    {
        if (string.IsNullOrEmpty(volumeGuidWithTrailingSlash) || volumeGuidWithTrailingSlash.Length != 49 ||
            !volumeGuidWithTrailingSlash.EndsWith(@"}\", StringComparison.Ordinal) ||
            !volumeGuidWithTrailingSlash.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Expected canonical volume GUID path with trailing backslash.");
        }
        string deviceName = volumeGuidWithTrailingSlash.TrimEnd('\\');
        uint access = FILE_READ_ATTRIBUTES | SYNCHRONIZE | (dataLock ? FILE_READ_DATA : 0u);
        var h = CreateFileW(deviceName, access, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0u, IntPtr.Zero);
        if (h.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to open volume guard.");
        }
        return h;
    }

    public static ArxVolumeExtent QueryVolumeGuardExtent(SafeFileHandle h)
    {
        var extents = new VOLUME_DISK_EXTENTS_SINGLE();
        uint returned = 0u;
        if (!DeviceIoControl(
            h,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            IntPtr.Zero,
            0u,
            ref extents,
            (uint)Marshal.SizeOf<VOLUME_DISK_EXTENTS_SINGLE>(),
            out returned,
            IntPtr.Zero))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS failed");
        }
        if (extents.NumberOfDiskExtents != 1u)
        {
            throw new InvalidOperationException("Volume must occupy exactly one disk extent.");
        }
        return new ArxVolumeExtent
        {
            DiskNumber = extents.Extent0.DiskNumber,
            StartingOffset = extents.Extent0.StartingOffset,
            ExtentLength = extents.Extent0.ExtentLength
        };
    }

    public static void AssertVolumeGuardExtent(SafeFileHandle volumeGuard, ArxVolumeExtent expected)
    {
        var x = QueryVolumeGuardExtent(volumeGuard);
        if (x.DiskNumber != expected.DiskNumber || x.StartingOffset != expected.StartingOffset || x.ExtentLength != expected.ExtentLength)
        {
            throw new InvalidOperationException("Held volume guard extent no longer matches the verified partition.");
        }
    }

    // NT object name of the device behind a volume guard, e.g. \Device\HarddiskVolume12.
    public static string QueryDeviceObjectName(SafeFileHandle h)
    {
        const int len = 4096;
        IntPtr buf = Marshal.AllocHGlobal(len);
        try
        {
            int ret;
            int status = NtQueryObject(h, 1 /* ObjectNameInformation */, buf, len, out ret);
            if (status != 0)
            {
                throw new InvalidOperationException("NtQueryObject(ObjectNameInformation) failed: 0x" + status.ToString("X8"));
            }
            int byteLen = (ushort)Marshal.ReadInt16(buf);
            IntPtr str = Marshal.ReadIntPtr(buf, IntPtr.Size); // UNICODE_STRING.Buffer
            if (str == IntPtr.Zero || byteLen <= 0 || byteLen > len)
            {
                throw new InvalidOperationException("Volume guard has no device object name.");
            }
            string name = Marshal.PtrToStringUni(str, byteLen / 2);
            if (!System.Text.RegularExpressions.Regex.IsMatch(name, @"^\\Device\\[A-Za-z0-9_]+$"))
            {
                throw new InvalidOperationException("Unexpected volume device object name format.");
            }
            return name;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    // Final NT path (\Device\HarddiskVolumeN\...) of a file/directory handle.
    public static string QueryFinalNtPath(SafeFileHandle h)
    {
        var buf = new char[1024];
        uint len = GetFinalPathNameByHandleW(h, buf, (uint)buf.Length, 0x2u /* VOLUME_NAME_NT */);
        if (len == 0 || len >= buf.Length)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFinalPathNameByHandleW(VOLUME_NAME_NT) failed");
        }
        return new string(buf, 0, (int)len);
    }

    // Expected NT path of a \\?\Volume{GUID}\rel path on the guarded device.
    static string ExpectedNtPathOnGuard(string guardDevice, string guidPath)
    {
        if (guidPath == null || guidPath.Length < 49 || !guidPath.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase) ||
            guidPath[47] != '}' || guidPath[48] != '\\')
        {
            throw new ArgumentException("Expected a canonical \\\\?\\Volume{GUID}\\ path.");
        }
        return guardDevice + guidPath.Substring(48);
    }

    // Verified volume root: share-enforcing (FILE_LIST_DIRECTORY, no FILE_SHARE_DELETE) handle on the canonical
    // \\?\Volume{GUID}\ root that is proven to be on the SAME NT device object as the held volume guard, at the
    // expected GUID path, on NTFS. Child creation and the volume-root descriptor check both use this handle.
    public static SafeFileHandle OpenVerifiedVolumeRoot(SafeFileHandle volumeGuard, string volumeGuidRoot)
    {
        string device = QueryDeviceObjectName(volumeGuard);
        string expectedNt = ExpectedNtPathOnGuard(device, volumeGuidRoot);
        if (!volumeGuidRoot.EndsWith(@"}\", StringComparison.Ordinal) || volumeGuidRoot.Length != 49)
        {
            throw new ArgumentException("Expected the canonical volume root \\\\?\\Volume{GUID}\\.");
        }
        var root = OpenHeldNoDeleteHandle(volumeGuidRoot, DIR_GUARD_ACCESS, FILE_SHARE_READ | FILE_SHARE_WRITE);
        try
        {
            AssertVerifiedVolumeRoot(volumeGuard, root, volumeGuidRoot);
            return root;
        }
        catch
        {
            root.Dispose();
            throw;
        }
    }

    public static void AssertVerifiedVolumeRoot(SafeFileHandle volumeGuard, SafeFileHandle root, string volumeGuidRoot)
    {
        string device = QueryDeviceObjectName(volumeGuard);
        var facts = QueryHeldFileFacts(root);
        if (!facts.IsDirectory || (facts.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            !facts.FinalGuidPath.Equals(volumeGuidRoot, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Volume root handle GUID path mismatch.");
        }
        if (!QueryFinalNtPath(root).Equals(ExpectedNtPathOnGuard(device, volumeGuidRoot), StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Volume root is not on the guarded device.");
        }
        uint serial;
        if (!string.Equals(QueryVolumeFsInfo(root, out serial), "NTFS", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Guarded volume root is not NTFS.");
        }
    }

    // File system of the guarded volume, read through a verified volume-root handle.
    public static string QueryGuardedVolumeFileSystem(SafeFileHandle volumeGuard, string volumeGuidRoot)
    {
        string device = QueryDeviceObjectName(volumeGuard);
        using (var root = OpenHeldNoDeleteHandle(volumeGuidRoot, DIR_GUARD_ACCESS, FILE_SHARE_READ | FILE_SHARE_WRITE))
        {
            var facts = QueryHeldFileFacts(root);
            if (!facts.IsDirectory || !facts.FinalGuidPath.Equals(volumeGuidRoot, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Volume root handle GUID path mismatch.");
            }
            if (!QueryFinalNtPath(root).Equals(ExpectedNtPathOnGuard(device, volumeGuidRoot), StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Volume root is not on the guarded device.");
            }
            uint serial;
            return QueryVolumeFsInfo(root, out serial);
        }
    }

    // File-system name + 32-bit volume serial for the volume that a file/directory handle is on.
    public static string QueryVolumeFsInfo(SafeFileHandle h, out uint volumeSerial32)
    {
        uint maxComp, fsFlags;
        var fsName = new char[64];
        if (!GetVolumeInformationByHandleW(h, IntPtr.Zero, 0u, out volumeSerial32, out maxComp, out fsFlags, fsName, (uint)fsName.Length))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "GetVolumeInformationByHandleW failed");
        }
        int nul = Array.IndexOf(fsName, '\0');
        return new string(fsName, 0, nul >= 0 ? nul : fsName.Length);
    }

    public static ArxVolumeExtent GetSingleVolumeDiskExtent(string volumeGuidWithTrailingSlash)
    {
        using (var h = OpenVolumeGuard(volumeGuidWithTrailingSlash, false))
        {
            return QueryVolumeGuardExtent(h);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct OBJECT_ATTRIBUTES
    {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct IO_STATUS_BLOCK
    {
        public IntPtr Status;
        public IntPtr Information;
    }

    [DllImport("ntdll.dll")]
    static extern int NtCreateFile(
        out IntPtr FileHandle,
        uint DesiredAccess,
        ref OBJECT_ATTRIBUTES ObjectAttributes,
        out IO_STATUS_BLOCK IoStatusBlock,
        IntPtr AllocationSize,
        uint FileAttributes,
        uint ShareAccess,
        uint CreateDisposition,
        uint CreateOptions,
        IntPtr EaBuffer,
        uint EaLength);

    const uint OBJ_CASE_INSENSITIVE = 0x00000040u;
    const uint FILE_OPEN_IF = 3u;
    const uint FILE_DIRECTORY_FILE = 0x00000001u;
    const uint FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020u;
    const uint FILE_OPEN_REPARSE_POINT_OPT = 0x00200000u;
    const long FILE_CREATED = 2L;

    // NtCreateFile(FILE_OPEN_IF, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT) of ONE path component relative to an
    // already verified parent directory handle (RootDirectory), so the name can never resolve on another device.
    static SafeFileHandle CreateOrOpenChildDirectoryRelative(SafeFileHandle parent, string childName, IntPtr securityDescriptor, uint desiredAccess, out bool created)
    {
        IntPtr nameBuf = Marshal.StringToHGlobalUni(childName);
        IntPtr usBuf = Marshal.AllocHGlobal(Marshal.SizeOf<UNICODE_STRING>());
        bool addRef = false;
        try
        {
            parent.DangerousAddRef(ref addRef);
            var us = new UNICODE_STRING
            {
                Length = (ushort)(childName.Length * 2),
                MaximumLength = (ushort)(childName.Length * 2),
                Buffer = nameBuf
            };
            Marshal.StructureToPtr(us, usBuf, false);
            var oa = new OBJECT_ATTRIBUTES
            {
                Length = Marshal.SizeOf<OBJECT_ATTRIBUTES>(),
                RootDirectory = parent.DangerousGetHandle(),
                ObjectName = usBuf,
                Attributes = OBJ_CASE_INSENSITIVE,
                SecurityDescriptor = securityDescriptor,
                SecurityQualityOfService = IntPtr.Zero
            };
            IntPtr raw;
            IO_STATUS_BLOCK iosb;
            int status = NtCreateFile(out raw, desiredAccess, ref oa, out iosb, IntPtr.Zero, 0u,
                FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN_IF,
                FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT_OPT, IntPtr.Zero, 0u);
            if (status != 0 || raw == IntPtr.Zero)
            {
                throw new InvalidOperationException("NtCreateFile (relative child directory) failed: 0x" + status.ToString("X8"));
            }
            created = ((long)iosb.Information == FILE_CREATED);
            return new SafeFileHandle(raw, true);
        }
        finally
        {
            if (addRef) parent.DangerousRelease();
            Marshal.FreeHGlobal(usBuf);
            Marshal.FreeHGlobal(nameBuf);
        }
    }

    // Create/open the private root directory RELATIVE TO the verified volume-root handle while the volume guard is
    // held: guard extent re-verified before creation and before/after SetSecurityInfo; root re-verified on the
    // guard's NT device; the child handle must be on the same device, at the expected GUID path, on NTFS.
    public static ArxHeldDirResult CreateOrOpenOwnerPrivateChildDir(
        SafeFileHandle volumeGuard,
        ArxVolumeExtent expectedExtent,
        SafeFileHandle verifiedVolumeRoot,
        string volumeGuidRoot,
        string childName,
        string ownerSidStr)
    {
        if (string.IsNullOrEmpty(childName) || childName.Length > 64 || childName == "." || childName == ".." ||
            !System.Text.RegularExpressions.Regex.IsMatch(childName, @"^[A-Za-z0-9][A-Za-z0-9._-]*$"))
        {
            throw new ArgumentException("Invalid root directory leaf name.");
        }
        AssertVolumeGuardExtent(volumeGuard, expectedExtent);
        AssertVerifiedVolumeRoot(volumeGuard, verifiedVolumeRoot, volumeGuidRoot);
        string guardDevice = QueryDeviceObjectName(volumeGuard);
        new SecurityIdentifier(ownerSidStr);
        string targetPath = volumeGuidRoot + childName;
        string expectedNtPath = ExpectedNtPathOnGuard(guardDevice, targetPath);
        string sddl = string.Format("O:{0}D:P(A;OICI;FA;;;{0})(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", ownerSidStr);
        IntPtr sd = IntPtr.Zero;
        uint sdLen = 0;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1u, out sd, out sdLen))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "ConvertStringSecurityDescriptorToSecurityDescriptorW failed");
        }
        try
        {
            bool created;
            var handle = CreateOrOpenChildDirectoryRelative(verifiedVolumeRoot, childName, sd,
                DIR_GUARD_ACCESS | WRITE_DAC | WRITE_OWNER, out created);
            try
            {
                var facts = QueryHeldFileFacts(handle);
                if (!facts.IsDirectory || (facts.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                {
                    throw new InvalidOperationException("Target root is not an ordinary non-reparse directory.");
                }
                if (!facts.FinalGuidPath.Equals(targetPath, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException("Target root final GUID path mismatch.");
                }
                if (!QueryFinalNtPath(handle).Equals(expectedNtPath, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException("Target root is not on the guarded volume device.");
                }
                uint dirSerial;
                if (!string.Equals(QueryVolumeFsInfo(handle, out dirSerial), "NTFS", StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("Target root volume is not NTFS.");
                }
                AssertVolumeGuardExtent(volumeGuard, expectedExtent);

                IntPtr ownerPtr;
                bool ownerDef;
                if (!GetSecurityDescriptorOwner(sd, out ownerPtr, out ownerDef) || ownerPtr == IntPtr.Zero)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetSecurityDescriptorOwner failed");
                }
                bool daclPresent, daclDef;
                IntPtr daclPtr;
                if (!GetSecurityDescriptorDacl(sd, out daclPresent, out daclPtr, out daclDef) || !daclPresent || daclPtr == IntPtr.Zero)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetSecurityDescriptorDacl failed");
                }

                uint secFlags = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
                uint setRc = SetSecurityInfo(handle, SE_FILE_OBJECT, secFlags, ownerPtr, IntPtr.Zero, daclPtr, IntPtr.Zero);
                if (setRc != ERROR_SUCCESS)
                {
                    throw new Win32Exception((int)setRc, "SetSecurityInfo on held directory handle failed");
                }

                var liveSd = QueryHeldSecurityDescriptor(handle);
                var postFacts = QueryHeldFileFacts(handle);
                if (!postFacts.FinalGuidPath.Equals(targetPath, StringComparison.OrdinalIgnoreCase) ||
                    !SameObject(postFacts, facts.VolumeSerial, facts.FileId16) ||
                    !QueryFinalNtPath(handle).Equals(expectedNtPath, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException("Target root identity changed after SetSecurityInfo.");
                }
                AssertVolumeGuardExtent(volumeGuard, expectedExtent);
                AssertVerifiedVolumeRoot(volumeGuard, verifiedVolumeRoot, volumeGuidRoot);
                return new ArxHeldDirResult
                {
                    Handle = handle,
                    Facts = postFacts,
                    SecurityDescriptorBytes = liveSd,
                    Created = created
                };
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }
        finally
        {
            if (sd != IntPtr.Zero) LocalFree(sd);
        }
    }

    public static IntPtr OpenVhdxHandle(string guidPath, uint accessMask)
    {
        var storageType = new VIRTUAL_STORAGE_TYPE
        {
            DeviceId = VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
            VendorId = VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT
        };
        var openParams = new OPEN_VIRTUAL_DISK_PARAMETERS_V1
        {
            Version = OPEN_VIRTUAL_DISK_VERSION_1,
            RWDepth = 1
        };
        IntPtr handle = IntPtr.Zero;
        uint status = OpenVirtualDisk(
            ref storageType,
            guidPath,
            accessMask,
            OPEN_VIRTUAL_DISK_FLAG_NO_PARENTS,
            ref openParams,
            out handle);
        if (status != ERROR_SUCCESS || handle == IntPtr.Zero)
        {
            throw new Win32Exception((int)status, "OpenVirtualDisk failed");
        }
        return handle;
    }

    public static void CloseVhdxHandle(IntPtr handle)
    {
        if (handle != IntPtr.Zero)
        {
            CloseHandle(handle);
        }
    }

    public static ArxVhdxFacts QueryVhdxHandle(IntPtr handle)
    {
        var subtypeInfo = new GET_VIRTUAL_DISK_INFO { Version = GET_VIRTUAL_DISK_INFO_PROVIDER_SUBTYPE };
        uint sz = (uint)Marshal.SizeOf<GET_VIRTUAL_DISK_INFO>();
        uint st = GetVirtualDiskInformation(handle, ref sz, ref subtypeInfo, IntPtr.Zero);
        if (st != ERROR_SUCCESS || subtypeInfo.Version != GET_VIRTUAL_DISK_INFO_PROVIDER_SUBTYPE)
        {
            throw new Win32Exception((int)st, "GetVirtualDiskInformation(ProviderSubtype) failed");
        }

        var sizeInfo = new GET_VIRTUAL_DISK_INFO { Version = GET_VIRTUAL_DISK_INFO_SIZE };
        sz = (uint)Marshal.SizeOf<GET_VIRTUAL_DISK_INFO>();
        st = GetVirtualDiskInformation(handle, ref sz, ref sizeInfo, IntPtr.Zero);
        if (st != ERROR_SUCCESS || sizeInfo.Version != GET_VIRTUAL_DISK_INFO_SIZE)
        {
            throw new Win32Exception((int)st, "GetVirtualDiskInformation(Size) failed");
        }

        var physBuf = new char[128];
        uint physBytes = (uint)(physBuf.Length * 2);
        uint physStatus = GetVirtualDiskPhysicalPath(handle, ref physBytes, physBuf);
        bool attached = false;
        string physPath = "";
        int diskNum = -1;
        if (physStatus == ERROR_SUCCESS)
        {
            int nul = Array.IndexOf(physBuf, '\0');
            int count = nul >= 0 ? nul : (int)(physBytes / 2);
            physPath = new string(physBuf, 0, count);
            const string prefix = @"\\.\PhysicalDrive";
            if (!physPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Unexpected virtual disk physical path format.");
            }
            if (!int.TryParse(physPath.Substring(prefix.Length), out diskNum) || diskNum < 0)
            {
                throw new InvalidOperationException("Could not parse virtual disk physical drive number.");
            }
            attached = true;
        }
        else if (physStatus != ERROR_DEV_NOT_EXIST && physStatus != ERROR_NOT_READY && physStatus != ERROR_FILE_NOT_FOUND)
        {
            throw new Win32Exception((int)physStatus, "GetVirtualDiskPhysicalPath failed");
        }

        return new ArxVhdxFacts
        {
            ProviderSubtype = subtypeInfo.ProviderSubtype,
            VirtualSize = sizeInfo.VirtualSize,
            PhysicalSize = sizeInfo.PhysicalSize,
            BlockSize = sizeInfo.BlockSize,
            SectorSize = sizeInfo.SectorSize,
            Attached = attached,
            PhysicalDrivePath = physPath,
            PhysicalDriveNumber = diskNum
        };
    }

    public static void AttachVhdxNoDriveLetter(IntPtr handle, bool permanentLifetime, bool readOnly)
    {
        var attachParams = new ATTACH_VIRTUAL_DISK_PARAMETERS_V1
        {
            Version = ATTACH_VIRTUAL_DISK_VERSION_1,
            Reserved = 0u
        };
        uint flags = ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER |
                     (permanentLifetime ? ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME : 0u) |
                     (readOnly ? ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY : 0u);
        uint st = AttachVirtualDisk(handle, IntPtr.Zero, flags, 0u, ref attachParams, IntPtr.Zero);
        if (st != ERROR_SUCCESS)
        {
            throw new Win32Exception((int)st, "AttachVirtualDisk failed");
        }
    }

    public static void DetachVhdxBestEffort(IntPtr handle)
    {
        if (handle != IntPtr.Zero)
        {
            DetachVirtualDisk(handle, 0u, 0u);
        }
    }

    public static void AtomicMove(string sourcePath, string destinationPath, bool replaceExisting)
    {
        uint flags = MOVEFILE_WRITE_THROUGH | (replaceExisting ? MOVEFILE_REPLACE_EXISTING : 0u);
        if (!MoveFileExW(sourcePath, destinationPath, flags))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "MoveFileExW failed");
        }
    }
}
'@

    # --- Phase 2B: Share-enforcing guards on the whole chain, re-verified THROUGH the held handles
    function Register-HeldHandle([IDisposable]$Handle) {
        $heldHandles.Add($Handle)
        return $Handle
    }

    function Get-CanonicalVolumeGuid([string]$DriveLetter) {
        $driveRoot = "${DriveLetter}:\"
        $guids = @(& mountvol.exe $driveRoot /L | ForEach-Object { $_.Trim() } |
            Where-Object { $_ -match '^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$' })
        if ($LASTEXITCODE -ne 0 -or $guids.Count -ne 1) {
            throw "Could not resolve a unique canonical volume GUID for $driveRoot"
        }
        return $guids[0]
    }

    function Compare-FileIdentity([ArxFileFacts]$A, [ArxFileFacts]$B) {
        if ($A.VolumeSerial -ne $B.VolumeSerial) { return $false }
        if ($A.FileId16.Length -ne 16 -or $B.FileId16.Length -ne 16) { return $false }
        for ($i = 0; $i -lt 16; $i++) {
            if ($A.FileId16[$i] -ne $B.FileId16[$i]) { return $false }
        }
        return $true
    }

    $script:OuterDGuid = Get-CanonicalVolumeGuid -DriveLetter 'D'

    # D:\ volume root, verified through a FILE_LIST_DIRECTORY custody handle on its canonical GUID root
    $dRootHandle = Register-HeldHandle ([ArxElevatedNative]::OpenHeldDirGuard($script:OuterDGuid))
    $dRootFacts = [ArxElevatedNative]::QueryHeldFileFacts($dRootHandle)
    if (-not $dRootFacts.IsDirectory -or -not $dRootFacts.FinalGuidPath.Equals($script:OuterDGuid, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'D:\ volume root handle verification failed.'
    }
    Assert-RootSdNoUntrustedRename -SdBytes ([ArxElevatedNative]::QueryHeldSecurityDescriptor($dRootHandle)) -Label 'D:\ (held)'

    $chainGuards = @(
        @{ Path = $DataRoot; Rel = 'ArxcovoData' },
        @{ Path = $QualifyRoot; Rel = 'ArxcovoData\qualify' },
        @{ Path = $StageRoot; Rel = $StageRelOnD },
        @{ Path = $TmpDir; Rel = $TmpRelOnD }
    )
    foreach ($entry in $chainGuards) {
        $h = Register-HeldHandle ([ArxElevatedNative]::OpenHeldDirGuard($entry.Path))
        $f = [ArxElevatedNative]::QueryHeldFileFacts($h)
        if (-not $f.IsDirectory -or ($f.FileAttributes -band [ArxElevatedNative]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0) {
            throw "Held directory type/reparse verification failed: $($entry.Path)"
        }
        if (-not $f.FinalGuidPath.Equals(($script:OuterDGuid + $entry.Rel), [StringComparison]::OrdinalIgnoreCase)) {
            throw "Held directory final GUID mismatch: $($entry.Path)"
        }
        Assert-PrivateSdNoUntrustedMutation -SdBytes ([ArxElevatedNative]::QueryHeldSecurityDescriptor($h)) -Label ($entry.Path + ' (held)') -AllowedOwners $ownerOnly -AllowedTrustees $trustedSids
    }

    $scriptFacts = [ArxElevatedNative]::QueryHeldFileFacts($scriptGuard.SafeFileHandle)
    if ($scriptFacts.IsDirectory -or ($scriptFacts.FileAttributes -band [ArxElevatedNative]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0 -or
        $scriptFacts.NumberOfLinks -ne 1u -or $scriptFacts.EndOfFile -ne $scriptLen -or
        -not $scriptFacts.FinalGuidPath.Equals(($script:OuterDGuid + $StageRelOnD + '\owner-elevated.ps1'), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Held script guard custody verification failed (code=ERR_SCRIPT_GUARD_CUSTODY).'
    }
    Assert-PrivateSdNoUntrustedMutation -SdBytes ([ArxElevatedNative]::QueryHeldSecurityDescriptor($scriptGuard.SafeFileHandle)) -Label 'owner-elevated.ps1 (held)' -AllowedOwners $ownerOnly -AllowedTrustees $trustedSids
    Write-Host 'Launch chain custody PASS (D:\ root + ArxcovoData\qualify\stage chain held with share-enforcing guards).'

    # Fail closed BEFORE any mutation if the linked medium-integrity owner token is unavailable/invalid
    $probeToken = [ArxElevatedNative]::OpenLinkedMediumOwnerToken($currentUserSid.Value)
    [ArxElevatedNative]::CloseToken($probeToken)

    # Acquire exclusive run-level lock (named mutex + exclusive lock file) to serialize cap measurement & allocation
    $createdNew = $false
    $runMutex = [Threading.Mutex]::new($true, 'Global\Arxcovo-M4-Owner-Elevated-CapLock', [ref]$createdNew)
    if (-not $createdNew) {
        if (-not $runMutex.WaitOne(0)) {
            throw 'Another instance of owner-elevated.ps1 is already running; refusing concurrent allocation.'
        }
    }
    $runMutexOwned = $true
    $lockAcl = New-OwnerPrivateFileAcl -OwnerSid $currentUserSid -AdminsSid $adminsSid -SystemSid $systemSid
    if (Test-Path -LiteralPath $RunLockPath) {
        $lf = [ArxElevatedNative]::GetFileFacts($RunLockPath)
        if ($lf.IsDirectory -or ($lf.FileAttributes -band [ArxElevatedNative]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0 -or $lf.NumberOfLinks -ne 1u) {
            throw "Run lock path failed custody check: $RunLockPath"
        }
        Assert-PrivateDaclNoUntrustedMutation -Path $RunLockPath -AllowedOwners $trustedSids -AllowedTrustees $trustedSids
        $runLockStream = [IO.File]::Open($RunLockPath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    } else {
        $runLockStream = [IO.FileSystemAclExtensions]::Create(
            [IO.FileInfo]::new($RunLockPath),
            [IO.FileMode]::CreateNew,
            [Security.AccessControl.FileSystemRights]::Read -bor [Security.AccessControl.FileSystemRights]::Write,
            [IO.FileShare]::None,
            4096,
            [IO.FileOptions]::None,
            $lockAcl
        )
    }

    # Under the run lock, clear any commit record from an earlier run FIRST (exact object, absence verified). Until
    # this run publishes a new commit record after every final check, no receipt at the published path is consumable.
    if (Test-Path -LiteralPath $CommitPath) {
        $staleCommit = [ArxElevatedNative]::GetFileFacts($CommitPath)
        if ($staleCommit.IsDirectory -or ($staleCommit.FileAttributes -band [ArxElevatedNative]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0 -or
            $staleCommit.NumberOfLinks -ne 1u -or
            -not $staleCommit.FinalGuidPath.Equals(($script:OuterDGuid + $CommitRelOnD), [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Stale receipt commit record failed custody verification (code=ERR_COMMIT_STALE_CUSTODY).'
        }
        [ArxElevatedNative]::DeleteExactFile($CommitPath, $staleCommit.VolumeSerial, $staleCommit.FileId16, 10, 500)
        if (Test-Path -LiteralPath $CommitPath) {
            throw 'Stale receipt commit record still present after exact delete (code=ERR_COMMIT_STALE_PRESENT).'
        }
        Write-Host 'Cleared stale receipt commit record (no receipt is consumable until this run commits).'
    }

    # Single-handle draft verification: ACL, owner, reparse, link count, GUID path, bounded read on ONE handle
    $draftResult = [ArxElevatedNative]::ReadDraftSingleHandle($EnrollmentDraftPath, [int]$MaxEnrollmentBytes)
    $expectedDraftGuid = $script:OuterDGuid + 'ArxcovoData\qualify\m4-full-enrollment.draft.json'
    if (-not $draftResult.Facts.FinalGuidPath.Equals($expectedDraftGuid, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Enrollment draft final GUID path mismatch.'
    }
    $draftRawSd = [Security.AccessControl.RawSecurityDescriptor]::new($draftResult.SecurityDescriptorBytes, 0)
    if ($draftRawSd.Owner -ne $currentUserSid -or
        -not ($draftRawSd.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -or
        $null -eq $draftRawSd.DiscretionaryAcl -or $draftRawSd.DiscretionaryAcl.Count -eq 0) {
        throw 'Enrollment draft failed held-handle owner/protected-DACL verification.'
    }
    foreach ($ace in $draftRawSd.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.KnownAce]) {
            throw 'Enrollment draft contains non-KnownAce entry.'
        }
        if ($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed -and $ace.SecurityIdentifier -notin $trustedSids) {
            throw 'Enrollment draft grants allow access to a disallowed trustee.'
        }
    }
    $enrollment = [Text.Encoding]::UTF8.GetString($draftResult.ContentBytes) | ConvertFrom-Json -Depth 16
    if ([string]::IsNullOrWhiteSpace([string]$enrollment.owner_sid)) {
        throw 'Enrollment draft is missing owner_sid.'
    }
    $ownerSid = [Security.Principal.SecurityIdentifier]::new([string]$enrollment.owner_sid)
    if ($ownerSid -ne $currentUserSid) {
        throw 'Current elevated login does not match the enrolled owner SID.'
    }

    # --- Helper functions -----------------------------------------------------
    function Add-CheckedInt64([int64]$A, [int64]$B) {
        if ($A -lt 0 -or $B -lt 0 -or $A -gt ([int64]::MaxValue - $B)) {
            throw "Checked 64-bit integer addition overflow ($A + $B)."
        }
        return ($A + $B)
    }

    # Share-enforcing backing guard (FILE_READ_DATA, share R|W, no delete) with a recorded baseline.
    function Open-HeldBackingGuard([string]$Path, [string]$ExpectedRelOnD) {
        $handle = [ArxElevatedNative]::OpenHeldBackingGuard($Path)
        try {
            $facts = [ArxElevatedNative]::QueryHeldFileFacts($handle)
            if ($facts.IsDirectory -or ($facts.FileAttributes -band [ArxElevatedNative]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0) {
                throw "Expected ordinary non-reparse file on D:: $Path"
            }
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
        $facts = [ArxElevatedNative]::QueryHeldFileFacts($HeldObj.Handle)
        if (-not (Compare-FileIdentity -A $facts -B $HeldObj.Facts)) {
            throw 'Held backing file identity drifted.'
        }
        if ($facts.NumberOfLinks -ne 1u -or ($facts.FileAttributes -band [ArxElevatedNative]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0 -or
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
            $vh = [ArxElevatedNative]::OpenVhdxHandle($HeldObj.Facts.FinalGuidPath, [ArxElevatedNative]::VIRTUAL_DISK_ACCESS_GET_INFO)
            $vf = [ArxElevatedNative]::QueryVhdxHandle($vh)
        } finally {
            [ArxElevatedNative]::CloseVhdxHandle($vh)
        }
        $probe = [ArxElevatedNative]::GetFileFacts($HeldObj.Path)
        if (-not (Compare-FileIdentity -A $probe -B $HeldObj.Facts)) {
            throw 'Backing path no longer resolves to the held object.'
        }
        return $vf
    }

    function Assert-FixedVhdxAbi([ArxVhdxFacts]$Vf, [int64]$ExpectedVirtual, [string]$Name) {
        if ($Vf.ProviderSubtype -ne [ArxElevatedNative]::PROVIDER_SUBTYPE_FIXED -or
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
            $readGuard = [ArxElevatedNative]::WriteCloseReopenReadGuard($scriptPath, $bytes, $ownerSid.Value, $expectedGuidPath)
            $guardFacts = [ArxElevatedNative]::QueryHeldFileFacts($readGuard)
            Assert-PrivateSdNoUntrustedMutation -SdBytes ([ArxElevatedNative]::QueryHeldSecurityDescriptor($readGuard)) -Label 'DiskPart script (held)' -AllowedOwners $ownerOnly -AllowedTrustees $trustedSids
            $null = & diskpart.exe /s $scriptPath 2>&1
            $exitCode = $LASTEXITCODE
            $script:LastDiskPartUtc = [DateTime]::UtcNow
            [ArxElevatedNative]::VerifyReadGuardContent($readGuard, $guardFacts.VolumeSerial, $guardFacts.FileId16, $bytes, $expectedGuidPath)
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
        $rids = @([ArxElevatedNative]::GetMandatoryLabelRids($SdBytes))
        if ($rids.Count -gt 1) {
            throw ("{0} carries more than one mandatory label (code=ERR_LABEL_MULTIPLE)." -f $Role)
        }
        foreach ($rid in $rids) {
            if ([uint32]$rid -gt [ArxElevatedNative]::SECURITY_MANDATORY_MEDIUM_RID) {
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
        [ArxElevatedNative]::AssertVerifiedVolumeRoot($VolumeGuard, $VolumeRootHandle, $VolumeGuidRoot)
        $volSdBytes = [ArxElevatedNative]::QueryHeldSecurityDescriptor($VolumeRootHandle)
        Assert-NoElevatedMandatoryLabel -SdBytes $volSdBytes -Role 'Volume root'
        $volGranted = [uint32]0
        if (-not [ArxElevatedNative]::CheckLinkedMediumOwnerAccess($volSdBytes, $ExpectedOwner.Value, [ArxElevatedNative]::FILE_ROOT_TRAVERSE_READ, [ref]$volGranted)) {
            throw 'Kernel AccessCheck denied the linked medium owner traverse/read access on the volume root.'
        }

        $rootGranted = [uint32]0
        if (-not [ArxElevatedNative]::CheckLinkedMediumOwnerAccess($RootSdBytes, $ExpectedOwner.Value, [ArxElevatedNative]::FILE_ALL_ACCESS, [ref]$rootGranted)) {
            throw 'Kernel AccessCheck denied the linked medium owner full access on the private root directory.'
        }
    }

    function Inspect-AttachedExistingDisk(
        [System.Collections.Specialized.OrderedDictionary]$Spec,
        [int]$DiskNum,
        [bool]$AllowUnlettered
    ) {
        $expectedVirtual = [int64]$Spec.VirtualBytes
        $letter = [string]$Spec.DriveLetter
        $label = [string]$Spec.Label
        $diskObj = Get-Disk -Number $DiskNum -ErrorAction Stop
        if ($diskObj.BusType -cne 'File Backed Virtual' -or [int64]$diskObj.Size -ne $expectedVirtual) {
            throw ("Recovery required [{0}]: existing VHDX disk geometry/bus mismatch (code=ERR_EXISTING_DISK_MISMATCH)." -f $Spec.Name)
        }
        if ($diskObj.PartitionStyle -ceq 'RAW') {
            throw ("Recovery required [{0}]: existing VHDX is uninitialized/RAW from an interrupted run (code=ERR_EXISTING_RAW_UNFORMATTED). Never formatting an existing image automatically; inspect and remove the empty partial VHDX before retrying." -f $Spec.Name)
        }
        $parts = @(Get-Partition -DiskNumber $DiskNum -ErrorAction Stop | Where-Object { $_.Type -ne 'Reserved' })
        if ($parts.Count -ne 1) {
            throw ("Recovery required [{0}]: existing VHDX has {1} non-reserved partitions, expected 1 (code=ERR_EXISTING_PARTITION_COUNT)." -f $Spec.Name, $parts.Count)
        }
        $partObj = $parts[0]
        $partOffset = [int64]$partObj.Offset
        $partSize = [int64]$partObj.Size
        $volObj = Get-Volume -Partition $partObj -ErrorAction Stop
        if ($volObj.FileSystem -cne 'NTFS' -or $volObj.FileSystemLabel -cne $label) {
            throw ("Recovery required [{0}]: existing volume failed NTFS/label verification (code=ERR_EXISTING_VOLUME_MISMATCH). Refusing to reformat." -f $Spec.Name)
        }
        $volumeGuid = [string]$volObj.UniqueId
        if ($volumeGuid -notmatch '^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$') {
            throw ("Recovery required [{0}]: canonical volume GUID unavailable (code=ERR_EXISTING_VOLUME_GUID)." -f $Spec.Name)
        }
        $extent = [ArxElevatedNative]::GetSingleVolumeDiskExtent($volumeGuid)
        if ([int]$extent.DiskNumber -ne $DiskNum -or
            $extent.StartingOffset -ne $partOffset -or
            $extent.ExtentLength -ne $partSize -or
            (Add-CheckedInt64 -A $extent.StartingOffset -B $extent.ExtentLength) -gt $expectedVirtual) {
            throw ("Recovery required [{0}]: volume extent does not match partition offset/size on verified disk (code=ERR_EXISTING_EXTENT_MISMATCH)." -f $Spec.Name)
        }
        $curLetter = [string]$partObj.DriveLetter
        $hasLetter = (-not [string]::IsNullOrWhiteSpace($curLetter)) -and ($curLetter -ne "`0")
        if (-not $hasLetter) {
            if (-not $AllowUnlettered) {
                throw ("Recovery required [{0}]: existing volume has no drive letter (code=ERR_EXISTING_NO_LETTER)." -f $Spec.Name)
            }
            if (Test-DriveLetterInUseStrict -DriveLetter $letter) {
                throw ("Preflight refused [{0}]: target drive letter {1}: is occupied by another volume (code=ERR_LETTER_COLLISION)." -f $Spec.Name, $letter)
            }
        } elseif ($curLetter -cne $letter) {
            throw ("Recovery required [{0}]: existing VHDX is mounted on an unexpected drive letter instead of {1}: (code=ERR_EXISTING_WRONG_LETTER)." -f $Spec.Name, $letter)
        } else {
            # Occupied letter must be bound (mount manager) to exactly this verified canonical volume GUID
            $boundGuid = Get-CanonicalVolumeGuid -DriveLetter $letter
            if ($boundGuid -ine $volumeGuid) {
                throw ("Recovery required [{0}]: drive letter {1}: is not bound to the verified volume GUID (code=ERR_EXISTING_LETTER_BINDING)." -f $Spec.Name, $letter)
            }
        }
        return [ordered]@{
            DiskUniqueId    = [string]$diskObj.UniqueId
            DiskNumber      = $DiskNum
            PartitionNumber = [int]$partObj.PartitionNumber
            PartitionOffset = $partOffset
            PartitionSize   = $partSize
            VolumeGuid      = $volumeGuid
            HasLetter       = $hasLetter
            CurrentLetter   = $curLetter
        }
    }

    # Every existing/created recipe & production backing is held here (share-enforcing guard) to the end.
    $script:HeldBackings = @{}

    function Measure-HeldAggregate {
        $sum = Get-HeldBackingAllocation -HeldObj $heldTrial -MinVirtualBytes $TrialVirtualBytes
        foreach ($sp in @($RecipeSpec, $ProductionSpec)) {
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
        foreach ($sp in @($RecipeSpec, $ProductionSpec)) {
            if (-not $script:HeldBackings.ContainsKey($sp.Name)) {
                $pending = Add-CheckedInt64 -A $pending -B ([int64]$sp.VirtualBytes)
            }
        }
        $minSum = Add-CheckedInt64 -A $heldSum -B $pending
        $requiredHeadroom = if ($pending -gt 0) { $PreAllocHeadroomFloorBytes } else { 0L }
        if ((Add-CheckedInt64 -A $minSum -B $requiredHeadroom) -gt $DiskCapBytes) {
            throw ("[{0}] Insufficient 200 GiB cap headroom before allocation (min_sum={1:N3} GiB)." -f $PhaseLabel, ($minSum / [double]$GiB))
        }
        Write-Host ("[{0}] Pre-allocation cap gate PASS (min_sum={1:N3} GiB <= 200.000 GiB)." -f $PhaseLabel, ($minSum / [double]$GiB))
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
            [ArxElevatedNative]::DeleteExactFile($Spec.Backing, $expectedVolume, $expectedId, 10, 1000)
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
        throw ("[{0}] Hard 200 GiB aggregate cap exceeded after creation (actual_sum={1:N3} GiB); exact new {2} backing deleted, absence verified, post-rollback aggregate={3:N3} GiB <= 200.000 GiB (code=ERR_CAP_EXCEEDED_ROLLED_BACK)." -f $PhaseLabel, ($OverSum / [double]$GiB), $Spec.Name, ($postSum / [double]$GiB))
    }

    function Assert-LiveThreeBackingCapHard([string]$PhaseLabel, [System.Collections.Specialized.OrderedDictionary]$NewlyCreatedSpec = $null) {
        $sum = Measure-HeldAggregate
        if ($sum -gt $DiskCapBytes) {
            if ($null -ne $NewlyCreatedSpec) {
                Invoke-ExactNewBackingRollback -Spec $NewlyCreatedSpec -PhaseLabel $PhaseLabel -OverSum $sum
            }
            throw ("[{0}] Hard 200 GiB aggregate cap exceeded (actual_sum={1:N3} GiB > 200.000 GiB; no rollback target) (code=ERR_CAP_EXCEEDED)." -f $PhaseLabel, ($sum / [double]$GiB))
        }
        Write-Host ("[{0}] Hard post-allocation cap gate PASS (actual_sum={1:N3} GiB <= 200.000 GiB)." -f $PhaseLabel, ($sum / [double]$GiB))
    }

    function New-VerifiedExtent([int]$DiskNum, [int64]$Offset, [int64]$Length) {
        $e = [ArxVolumeExtent]::new()
        $e.DiskNumber = [uint32]$DiskNum
        $e.StartingOffset = $Offset
        $e.ExtentLength = $Length
        return $e
    }

    function Assert-ExtentMatches([ArxVolumeExtent]$Actual, [int]$DiskNum, [int64]$Offset, [int64]$Length, [int64]$ExpectedVirtual, [string]$What) {
        if ([int]$Actual.DiskNumber -ne $DiskNum -or $Actual.StartingOffset -ne $Offset -or $Actual.ExtentLength -ne $Length -or
            (Add-CheckedInt64 -A $Actual.StartingOffset -B $Actual.ExtentLength) -gt $ExpectedVirtual) {
            throw ("{0}: volume extent does not match the verified partition (code=ERR_EXTENT_MISMATCH)." -f $What)
        }
    }

    # --- Phase 3: Full non-mutating preflight of BOTH R: and P: BEFORE either mutation
    Write-Host '=== Arxcovo M4 Owner-Elevated Prerequisites ==='
    Write-Host ("Disk floors PASS (C:={0:N2} GiB > 20 GiB, D:={1:N2} GiB > 250 GiB)" -f ($cFreeBytes / [double]$GiB), ($dFreeBytes / [double]$GiB))

    if (-not (Test-Path -LiteralPath $TrialBacking)) {
        throw "Required trial VHDX not found for cap check: $TrialBacking"
    }
    # Read-only share-enforcing guard on the live trial backing (FILE_READ_DATA, share R|W: coexists with the
    # attached VHDMP writer; refuses rename/delete). trial.vhdx is never attached/detached/written here.
    $heldTrial = Open-HeldBackingGuard -Path $TrialBacking -ExpectedRelOnD $TrialRelOnD
    $null = Register-HeldHandle $heldTrial.Handle
    Assert-FixedVhdxAbi -Vf (Get-HeldBackingVhdxFacts -HeldObj $heldTrial) -ExpectedVirtual $TrialVirtualBytes -Name 'trial'

    foreach ($spec in @($RecipeSpec, $ProductionSpec)) {
        if (-not (Test-Path -LiteralPath $spec.Backing)) {
            if (Test-DriveLetterInUseStrict -DriveLetter $spec.DriveLetter) {
                throw ("Preflight refused [{0}]: target drive letter {1}: is already in use (code=ERR_LETTER_COLLISION)." -f $spec.Name, $spec.DriveLetter)
            }
            Write-Host ("[{0}] Preflight PASS (fresh target; {1}: free)." -f $spec.Name, $spec.DriveLetter)
            continue
        }
        $heldExisting = Open-HeldBackingGuard -Path $spec.Backing -ExpectedRelOnD $spec.RelOnD
        $null = Register-HeldHandle $heldExisting.Handle
        $script:HeldBackings[$spec.Name] = $heldExisting
        $vf = Get-HeldBackingVhdxFacts -HeldObj $heldExisting
        Assert-FixedVhdxAbi -Vf $vf -ExpectedVirtual ([int64]$spec.VirtualBytes) -Name $spec.Name
        if ($vf.Attached) {
            $null = Inspect-AttachedExistingDisk -Spec $spec -DiskNum $vf.PhysicalDriveNumber -AllowUnlettered $true
            Write-Host ("[{0}] Preflight PASS (existing attached NTFS volume verified)." -f $spec.Name)
            continue
        }
        if (Test-DriveLetterInUseStrict -DriveLetter $spec.DriveLetter) {
            throw ("Preflight refused [{0}]: target drive letter {1}: is occupied while existing VHDX is detached (code=ERR_LETTER_COLLISION)." -f $spec.Name, $spec.DriveLetter)
        }
        # Read-only, no-letter, non-permanent scoped attach for inspection; always detached in finally.
        $vh = [IntPtr]::Zero
        try {
            $vh = [ArxElevatedNative]::OpenVhdxHandle(
                $heldExisting.Facts.FinalGuidPath,
                ([ArxElevatedNative]::VIRTUAL_DISK_ACCESS_GET_INFO -bor [ArxElevatedNative]::VIRTUAL_DISK_ACCESS_ATTACH_RO -bor [ArxElevatedNative]::VIRTUAL_DISK_ACCESS_DETACH)
            )
            [ArxElevatedNative]::AttachVhdxNoDriveLetter($vh, $false, $true)
            try {
                $vfScoped = [ArxElevatedNative]::QueryVhdxHandle($vh)
                if (-not $vfScoped.Attached) {
                    throw ("Preflight refused [{0}]: scoped read-only attach did not expose a PhysicalDrive." -f $spec.Name)
                }
                $null = Inspect-AttachedExistingDisk -Spec $spec -DiskNum $vfScoped.PhysicalDriveNumber -AllowUnlettered $true
                Write-Host ("[{0}] Preflight PASS (existing detached NTFS volume verified via read-only scoped attach)." -f $spec.Name)
            } finally {
                [ArxElevatedNative]::DetachVhdxBestEffort($vh)
            }
        } finally {
            [ArxElevatedNative]::CloseVhdxHandle($vh)
        }
    }

    function Ensure-FixedVhdxVolume([System.Collections.Specialized.OrderedDictionary]$Spec) {
        $backing = [string]$Spec.Backing
        $relOnD = [string]$Spec.RelOnD
        $letter = [string]$Spec.DriveLetter
        $label = [string]$Spec.Label
        $expectedVirtual = [int64]$Spec.VirtualBytes
        $rootLeaf = [string]$Spec.RootLeaf
        $rootDirDisplay = [string]$Spec.RootDir

        $isFresh = -not $script:HeldBackings.ContainsKey($Spec.Name)
        if ($isFresh) {
            if (Test-Path -LiteralPath $backing) {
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
        }

        $heldBacking = $script:HeldBackings[$Spec.Name]
        $vhdHandle = [IntPtr]::Zero
        $attachedByUs = $false
        $succeeded = $false
        $volGuard = $null
        $volRoot = $null
        $heldDir = $null
        try {
            $vhdHandle = [ArxElevatedNative]::OpenVhdxHandle(
                $heldBacking.Facts.FinalGuidPath,
                ([ArxElevatedNative]::VIRTUAL_DISK_ACCESS_GET_INFO -bor [ArxElevatedNative]::VIRTUAL_DISK_ACCESS_ATTACH_RW -bor [ArxElevatedNative]::VIRTUAL_DISK_ACCESS_DETACH)
            )
            # The GUID path the virtual disk was opened by must still resolve to the held object.
            $pathProbe = [ArxElevatedNative]::GetFileFacts($backing)
            if (-not (Compare-FileIdentity -A $pathProbe -B $heldBacking.Facts)) {
                throw ("Refused [{0}]: backing path no longer resolves to the held object." -f $Spec.Name)
            }
            $vhdFacts = [ArxElevatedNative]::QueryVhdxHandle($vhdHandle)
            Assert-FixedVhdxAbi -Vf $vhdFacts -ExpectedVirtual $expectedVirtual -Name $Spec.Name

            if ($isFresh) {
                if ($vhdFacts.Attached) {
                    throw ("Refused [{0}]: newly created VHDX was unexpectedly already attached." -f $Spec.Name)
                }
                [ArxElevatedNative]::AttachVhdxNoDriveLetter($vhdHandle, $true, $false)
                $attachedByUs = $true
                $vhdFacts = [ArxElevatedNative]::QueryVhdxHandle($vhdHandle)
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
                $rc1 = [ArxElevatedNative]::QueryVhdxHandle($vhdHandle)
                $d1 = Get-Disk -UniqueId $diskUniqueId -ErrorAction Stop
                if (-not $rc1.Attached -or $rc1.PhysicalDriveNumber -ne $diskNum -or $d1.Number -ne $diskNum) {
                    throw ("Refused [{0}]: disk identity drifted before Initialize-Disk." -f $Spec.Name)
                }
                $null = Initialize-Disk -InputObject $d1 -PartitionStyle MBR -ErrorAction Stop

                # Verify stable disk identity immediately before New-Partition (no auto-letter)
                $rc2 = [ArxElevatedNative]::QueryVhdxHandle($vhdHandle)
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
                $rc3 = [ArxElevatedNative]::QueryVhdxHandle($vhdHandle)
                $d3 = Get-Disk -UniqueId $diskUniqueId -ErrorAction Stop
                $p3 = Get-Partition -DiskNumber $diskNum -PartitionNumber $partNum -ErrorAction Stop
                if (-not $rc3.Attached -or $rc3.PhysicalDriveNumber -ne $diskNum -or $d3.Number -ne $diskNum -or
                    [int64]$p3.Offset -ne $partOffset -or [int64]$p3.Size -ne $partSize) {
                    throw ("Refused [{0}]: pre-format disk/partition identity verification failed." -f $Spec.Name)
                }
                # Obtain AND validate the exact Format-Volume input while the pre-format guard is held; closing the
                # guard is the final step before Format-Volume, and a new guard is re-checked immediately after.
                $preGuard = [ArxElevatedNative]::OpenVolumeGuard($volumeGuid, $false)
                try {
                    Assert-ExtentMatches -Actual ([ArxElevatedNative]::QueryVolumeGuardExtent($preGuard)) -DiskNum $diskNum -Offset $partOffset -Length $partSize -ExpectedVirtual $expectedVirtual -What ("Refused [{0}] pre-format" -f $Spec.Name)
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
                    $rcF = [ArxElevatedNative]::QueryVhdxHandle($vhdHandle)
                    if ([string]$fmtDisk.UniqueId -cne $diskUniqueId -or -not $rcF.Attached -or $rcF.PhysicalDriveNumber -ne $diskNum) {
                        throw ("Refused [{0}]: Format-Volume input disk identity drifted (code=ERR_FORMAT_INPUT)." -f $Spec.Name)
                    }
                    Assert-ExtentMatches -Actual ([ArxElevatedNative]::QueryVolumeGuardExtent($preGuard)) -DiskNum $diskNum -Offset $partOffset -Length $partSize -ExpectedVirtual $expectedVirtual -What ("Refused [{0}] pre-format (after input validation)" -f $Spec.Name)
                } finally {
                    $preGuard.Dispose()
                }
                $null = Format-Volume -InputObject $volToFormat -FileSystem NTFS -NewFileSystemLabel $label -Confirm:$false -ErrorAction Stop

                # Post-format: open the volume guard that is HELD across letter assignment, root ACL creation,
                # and receipt publication. Extent re-check is the first action on the new guard.
                $volGuard = [ArxElevatedNative]::OpenVolumeGuard($volumeGuid, $true)
                $null = Register-HeldHandle $volGuard
                Assert-ExtentMatches -Actual ([ArxElevatedNative]::QueryVolumeGuardExtent($volGuard)) -DiskNum $diskNum -Offset $partOffset -Length $partSize -ExpectedVirtual $expectedVirtual -What ("Refused [{0}] immediately post-format" -f $Spec.Name)
                $rc4 = [ArxElevatedNative]::QueryVhdxHandle($vhdHandle)
                $d4 = Get-Disk -UniqueId $diskUniqueId -ErrorAction Stop
                $p4 = Get-Partition -DiskNumber $diskNum -PartitionNumber $partNum -ErrorAction Stop
                if (-not $rc4.Attached -or $rc4.PhysicalDriveNumber -ne $diskNum -or $d4.Number -ne $diskNum -or
                    [int64]$p4.Offset -ne $partOffset -or [int64]$p4.Size -ne $partSize) {
                    throw ("Refused [{0}]: post-format disk/partition identity verification failed." -f $Spec.Name)
                }
                Assert-ExtentMatches -Actual ([ArxElevatedNative]::QueryVolumeGuardExtent($volGuard)) -DiskNum $diskNum -Offset $partOffset -Length $partSize -ExpectedVirtual $expectedVirtual -What ("Refused [{0}] post-format" -f $Spec.Name)
                if ([ArxElevatedNative]::QueryGuardedVolumeFileSystem($volGuard, $volumeGuid) -cne 'NTFS') {
                    throw ("Refused [{0}]: guarded volume is not NTFS after format." -f $Spec.Name)
                }
                if (Test-DriveLetterInUseStrict -DriveLetter $letter) {
                    throw ("Refused [{0}]: target drive letter {1}: became occupied before assignment." -f $Spec.Name, $letter)
                }
                Set-Partition -InputObject $p4 -NewDriveLetter $letter -ErrorAction Stop
                Write-Host ("[{0}] Verified disk/extent, formatted NTFS, and mounted at {1}: (volume guard held)." -f $Spec.Name, $letter)
            } else {
                # Existing image path: NEVER format!
                if (-not $vhdFacts.Attached) {
                    if (Test-DriveLetterInUseStrict -DriveLetter $letter) {
                        throw ("Refused [{0}]: target drive letter {1}: is occupied while existing VHDX is detached." -f $Spec.Name, $letter)
                    }
                    [ArxElevatedNative]::AttachVhdxNoDriveLetter($vhdHandle, $true, $false)
                    $attachedByUs = $true
                    $vhdFacts = [ArxElevatedNative]::QueryVhdxHandle($vhdHandle)
                    if (-not $vhdFacts.Attached) {
                        throw ("Refused [{0}]: existing VHDX failed to expose PhysicalDrive after attach." -f $Spec.Name)
                    }
                }
                $info = Inspect-AttachedExistingDisk -Spec $Spec -DiskNum $vhdFacts.PhysicalDriveNumber -AllowUnlettered $true
                $diskNum = $info.DiskNumber
                $diskUniqueId = $info.DiskUniqueId
                $partNum = $info.PartitionNumber
                $partOffset = $info.PartitionOffset
                $partSize = $info.PartitionSize
                $volumeGuid = $info.VolumeGuid

                $volGuard = [ArxElevatedNative]::OpenVolumeGuard($volumeGuid, $true)
                $null = Register-HeldHandle $volGuard
                Assert-ExtentMatches -Actual ([ArxElevatedNative]::QueryVolumeGuardExtent($volGuard)) -DiskNum $diskNum -Offset $partOffset -Length $partSize -ExpectedVirtual $expectedVirtual -What ("Refused [{0}] existing" -f $Spec.Name)
                if ([ArxElevatedNative]::QueryGuardedVolumeFileSystem($volGuard, $volumeGuid) -cne 'NTFS') {
                    throw ("Refused [{0}]: guarded existing volume is not NTFS." -f $Spec.Name)
                }

                if (-not $info.HasLetter) {
                    # Re-verify stable identity right before assigning drive letter (volume guard held)
                    $rcA = [ArxElevatedNative]::QueryVhdxHandle($vhdHandle)
                    $dA = Get-Disk -UniqueId $diskUniqueId -ErrorAction Stop
                    $pA = Get-Partition -DiskNumber $diskNum -PartitionNumber $partNum -ErrorAction Stop
                    if (-not $rcA.Attached -or $rcA.PhysicalDriveNumber -ne $diskNum -or $dA.Number -ne $diskNum -or
                        [int64]$pA.Offset -ne $partOffset -or [int64]$pA.Size -ne $partSize) {
                        throw ("Refused [{0}]: existing VHDX identity drifted before drive-letter assignment." -f $Spec.Name)
                    }
                    Assert-ExtentMatches -Actual ([ArxElevatedNative]::QueryVolumeGuardExtent($volGuard)) -DiskNum $diskNum -Offset $partOffset -Length $partSize -ExpectedVirtual $expectedVirtual -What ("Refused [{0}] pre-letter" -f $Spec.Name)
                    if (Test-DriveLetterInUseStrict -DriveLetter $letter) {
                        throw ("Refused [{0}]: target drive letter {1}: became occupied before assignment." -f $Spec.Name, $letter)
                    }
                    Set-Partition -InputObject $pA -NewDriveLetter $letter -ErrorAction Stop
                    Write-Host ("[{0}] Resumed verified existing NTFS VHDX and mounted at {1}: (volume guard held)." -f $Spec.Name, $letter)
                } else {
                    Write-Host ("[{0}] Verified existing mounted NTFS VHDX at {1}: (untouched)." -f $Spec.Name, $letter)
                }
            }

            # --- Post-mount verification through the HELD volume guard, then bound root ACL + AccessCheck
            $expectedExtent = New-VerifiedExtent -DiskNum $diskNum -Offset $partOffset -Length $partSize
            $finalVhd = [ArxElevatedNative]::QueryVhdxHandle($vhdHandle)
            if (-not $finalVhd.Attached -or $finalVhd.PhysicalDriveNumber -ne $diskNum -or $finalVhd.ProviderSubtype -ne [ArxElevatedNative]::PROVIDER_SUBTYPE_FIXED) {
                throw ("Refused [{0}]: post-mount VHDX check failed." -f $Spec.Name)
            }
            $mountedGuid = Get-CanonicalVolumeGuid -DriveLetter $letter
            if ($mountedGuid -ine $volumeGuid) {
                throw ("Refused [{0}]: drive letter {1}: does not map to verified volume GUID." -f $Spec.Name, $letter)
            }
            [ArxElevatedNative]::AssertVolumeGuardExtent($volGuard, $expectedExtent)
            $driveInfo = [IO.DriveInfo]::new("${letter}:\")
            if ($driveInfo.AvailableFreeSpace -lt [int64]$Spec.MinFreeBytes) {
                throw ("Refused [{0}]: volume free space ({1:N2} GiB) below required floor." -f $Spec.Name, ($driveInfo.AvailableFreeSpace / [double]$GiB))
            }

            # Verified volume-root handle (FILE_LIST_DIRECTORY custody, same NT device as the held guard). The
            # private root is created RELATIVE to this handle (NtCreateFile RootDirectory), then SetSecurityInfo is
            # applied through the returned share-enforcing, non-reparse child handle, all while the guard is held.
            $volRoot = [ArxElevatedNative]::OpenVerifiedVolumeRoot($volGuard, $volumeGuid)
            $null = Register-HeldHandle $volRoot
            $heldDir = [ArxElevatedNative]::CreateOrOpenOwnerPrivateChildDir($volGuard, $expectedExtent, $volRoot, $volumeGuid, $rootLeaf, $ownerSid.Value)
            Assert-OwnerPrivateRootDaclAndAccess -RootSdBytes $heldDir.SecurityDescriptorBytes -VolumeGuard $volGuard -VolumeRootHandle $volRoot -VolumeGuidRoot $volumeGuid -ExpectedOwner $ownerSid
            $postAclVhd = [ArxElevatedNative]::QueryVhdxHandle($vhdHandle)
            if (-not $postAclVhd.Attached -or $postAclVhd.PhysicalDriveNumber -ne $diskNum -or
                (Get-CanonicalVolumeGuid -DriveLetter $letter) -ine $volumeGuid) {
                throw ("Refused [{0}]: volume binding drifted during held-handle ACL enforcement." -f $Spec.Name)
            }
            [ArxElevatedNative]::AssertVolumeGuardExtent($volGuard, $expectedExtent)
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
                    free_bytes       = [int64]$driveInfo.AvailableFreeSpace
                    provider_subtype = [int]$finalVhd.ProviderSubtype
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
                    [ArxElevatedNative]::DetachVhdxBestEffort($vhdHandle)
                }
            }
            [ArxElevatedNative]::CloseVhdxHandle($vhdHandle)
        }
    }

    # --- Phase 4: Serialized provisioning with pre- & post-creation cap gates -
    Assert-PreAllocCapBudget -PhaseLabel 'pre-recipe'
    $recipeOut = Ensure-FixedVhdxVolume -Spec $RecipeSpec

    Assert-PreAllocCapBudget -PhaseLabel 'pre-production'
    $prodOut = Ensure-FixedVhdxVolume -Spec $ProductionSpec

    # --- Phase 5: Optional standard non-admin local witness user --------------
    $witnessUserCreated = $false
    $witnessUserPresent = $false
    $matchedWitness = @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Name -ieq $WitnessUserName })
    if ($matchedWitness.Count -gt 1) {
        throw 'Ambiguous local witness user match.'
    }
    $existingWitness = if ($matchedWitness.Count -eq 1) { $matchedWitness[0] } else { $null }
    if ($null -ne $existingWitness) {
        $witnessUserPresent = $true
    }
    if ($CreateWitnessUser) {
        $adminsGroup = Get-LocalGroup -SID $adminsSid.Value -ErrorAction Stop
        $usersGroup = Get-LocalGroup -SID $usersGroupSid.Value -ErrorAction Stop
        $adminMembers = @(Get-LocalGroupMember -Group $adminsGroup -ErrorAction Stop)
        $userMembers = @(Get-LocalGroupMember -Group $usersGroup -ErrorAction Stop)

        if ($null -ne $existingWitness) {
            if ($existingWitness.SID -eq $ownerSid) {
                throw 'Witness user SID must be distinct from the enrolled owner SID.'
            }
            $inAdmins = @($adminMembers | Where-Object { $_.SID -eq $existingWitness.SID })
            if ($inAdmins.Count -gt 0) {
                throw 'Existing local witness account is in Administrators; witness must be a standard non-admin user.'
            }
            if (-not $existingWitness.Enabled) {
                throw 'Existing local witness account is disabled; refusing to alter automatically.'
            }
            $inUsers = @($userMembers | Where-Object { $_.SID -eq $existingWitness.SID })
            if ($inUsers.Count -eq 0) {
                # Pass the LocalUser object (a LocalPrincipal carrying the exact SID); a bare
                # [SecurityIdentifier] does not convert to LocalPrincipal under PowerShell 7.
                Add-LocalGroupMember -Group $usersGroup -Member $existingWitness -ErrorAction Stop
            }
            $postAdmins = @(Get-LocalGroupMember -Group $adminsGroup -ErrorAction Stop | Where-Object { $_.SID -eq $existingWitness.SID })
            $postUsers = @(Get-LocalGroupMember -Group $usersGroup -ErrorAction Stop | Where-Object { $_.SID -eq $existingWitness.SID })
            if ($postAdmins.Count -gt 0 -or $postUsers.Count -ne 1) {
                throw 'Existing witness user group membership verification failed.'
            }
            Write-Host '[witness] Verified existing standard non-admin local witness user.'
        } else {
            $pw = $WitnessPassword
            if ($null -eq $pw) {
                $pw = Read-Host -Prompt 'Enter password for new standard local witness user' -AsSecureString
            }
            if ($null -eq $pw -or $pw.Length -eq 0) {
                throw 'Witness user password cannot be empty.'
            }
            # New-LocalUser -Description is capped at 48 characters (ValidateLength / NetUserAdd).
            $created = New-LocalUser -Name $WitnessUserName -Password $pw -FullName 'Arxcovo M4 Console Witness' -Description 'Arxcovo M4 console witness (standard user)' -ErrorAction Stop
            if ($created.SID -eq $ownerSid) {
                throw 'Created witness SID unexpectedly matched owner SID.'
            }
            Add-LocalGroupMember -Group $usersGroup -Member $created -ErrorAction Stop
            $postAdmins = @(Get-LocalGroupMember -Group $adminsGroup -ErrorAction Stop | Where-Object { $_.SID -eq $created.SID })
            $postUsers = @(Get-LocalGroupMember -Group $usersGroup -ErrorAction Stop | Where-Object { $_.SID -eq $created.SID })
            if ($postAdmins.Count -gt 0 -or $postUsers.Count -ne 1) {
                throw 'Post-create witness user group membership verification failed.'
            }
            $witnessUserCreated = $true
            $witnessUserPresent = $true
            Write-Host '[witness] Created and verified standard non-admin local witness user.'
        }
    } else {
        Write-Host ("[witness] Skipped user creation (default minimal mode; witness_present={0})." -f $witnessUserPresent)
    }

    # --- Phase 6: Optional manifest-verified E1a QEMU bundle copy & atomic publish
    function Test-VerifiedE1aTree([string]$TreeRoot) {
        $rootItem = Get-OrdinaryItem $TreeRoot
        if ($rootItem -isnot [IO.DirectoryInfo]) {
            throw "E1a bundle root must be an ordinary directory: $TreeRoot"
        }
        $receiptFile = Join-Path $TreeRoot 'RECEIPT.txt'
        $manifestFile = Join-Path $TreeRoot 'MANIFEST.sha256'
        $rFacts = [ArxElevatedNative]::GetFileFacts($receiptFile)
        $mFacts = [ArxElevatedNative]::GetFileFacts($manifestFile)
        if ($rFacts.IsDirectory -or ($rFacts.FileAttributes -band [ArxElevatedNative]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0 -or
            $rFacts.NumberOfLinks -ne 1u -or $rFacts.EndOfFile -ne $E1aReceiptSize) {
            throw "E1a RECEIPT.txt custody/size check failed under $TreeRoot"
        }
        if ($mFacts.IsDirectory -or ($mFacts.FileAttributes -band [ArxElevatedNative]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0 -or
            $mFacts.NumberOfLinks -ne 1u -or $mFacts.EndOfFile -ne $E1aManifestSize) {
            throw "E1a MANIFEST.sha256 custody/size check failed under $TreeRoot"
        }
        $rSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $receiptFile -ErrorAction Stop).Hash.ToLowerInvariant()
        $mSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $manifestFile -ErrorAction Stop).Hash.ToLowerInvariant()
        if ($rSha -cne $E1aReceiptSha256 -or $mSha -cne $E1aManifestSha256) {
            throw "E1a RECEIPT.txt or MANIFEST.sha256 digest mismatch under $TreeRoot"
        }

        # Parse MANIFEST.sha256 strictly (permits commas e.g. share/QEMU,cgthree.bin while rejecting traversal/roots)
        $expectedFiles = @{}
        foreach ($line in Get-Content -LiteralPath $manifestFile -Encoding utf8 -ErrorAction Stop) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            $m = [regex]::Match($line, '^([0-9a-f]{64})  ([A-Za-z0-9._,-]+(?:/[A-Za-z0-9._,-]+)*)$')
            if (-not $m.Success) {
                throw 'Malformed line in E1a MANIFEST.sha256'
            }
            $rel = $m.Groups[2].Value.Replace('/', '\')
            foreach ($seg in $rel.Split('\')) {
                if ($seg -eq '.' -or $seg -eq '..' -or $seg.EndsWith('.') -or $seg.EndsWith(' ')) {
                    throw 'Unsafe relative path in E1a MANIFEST.sha256'
                }
            }
            if ($expectedFiles.ContainsKey($rel)) {
                throw 'Duplicate path in E1a MANIFEST.sha256 (code=ERR_E1A_MANIFEST_DUPLICATE, role=manifest)'
            }
            $expectedFiles[$rel] = $m.Groups[1].Value
        }
        if ($expectedFiles.Count -ne $E1aExpectedPayloadCount) {
            throw "E1a manifest count mismatch ($($expectedFiles.Count) != $E1aExpectedPayloadCount)."
        }

        $queue = [Collections.Generic.Queue[IO.FileSystemInfo]]::new()
        $queue.Enqueue($rootItem)
        $seenFiles = @{}
        $nodeCount = 0
        while ($queue.Count -gt 0) {
            $cur = $queue.Dequeue()
            if ($cur.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Reparse point inside E1a tree (code=ERR_E1A_REPARSE, role=bundle-entry).'
            }
            $nodeCount++
            if ($nodeCount -gt 512) { throw 'E1a tree exceeds 512-node bound.' }
            if ($cur -is [IO.DirectoryInfo]) {
                foreach ($child in Get-ChildItem -LiteralPath $cur.FullName -Force -ErrorAction Stop) {
                    $queue.Enqueue($child)
                }
            } else {
                $rel = $cur.FullName.Substring($TreeRoot.Length + 1)
                $f = [ArxElevatedNative]::GetFileFacts($cur.FullName)
                if ($f.NumberOfLinks -ne 1u) {
                    throw 'Hard-linked file refused in E1a tree (code=ERR_E1A_HARDLINK, role=bundle-entry).'
                }
                if ($rel -ceq 'RECEIPT.txt' -or $rel -ceq 'MANIFEST.sha256') { continue }
                if (-not $expectedFiles.ContainsKey($rel)) {
                    throw 'Unexpected extra file in E1a tree (code=ERR_E1A_UNEXPECTED_FILE, role=bundle-payload).'
                }
                $actualSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $cur.FullName -ErrorAction Stop).Hash.ToLowerInvariant()
                if ($actualSha -cne $expectedFiles[$rel]) {
                    throw 'Payload SHA-256 mismatch in E1a tree (code=ERR_E1A_PAYLOAD_DIGEST, role=bundle-payload).'
                }
                $seenFiles[$rel] = $true
            }
        }
        if ($seenFiles.Count -ne $E1aExpectedPayloadCount) {
            throw "E1a tree missing payload files ($($seenFiles.Count) / $E1aExpectedPayloadCount)."
        }
        return $expectedFiles
    }

    function Set-AndVerifyE1aTreeAcl([string]$TreeRoot) {
        $pending = [Collections.Generic.Queue[IO.FileSystemInfo]]::new()
        $nodes = [Collections.Generic.List[IO.FileSystemInfo]]::new()
        $pending.Enqueue((Get-OrdinaryItem $TreeRoot))
        while ($pending.Count -gt 0) {
            $node = $pending.Dequeue()
            if ($node.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Reparse point in E1a bundle.'
            }
            $nodes.Add($node)
            if ($node -is [IO.DirectoryInfo]) {
                foreach ($entry in Get-ChildItem -LiteralPath $node.FullName -Force -ErrorAction Stop) {
                    if ($pending.Count + $nodes.Count -ge 512) { throw 'E1a bundle exceeds 512-node setup bound.' }
                    $pending.Enqueue($entry)
                }
            }
        }
        for ($idx = $nodes.Count - 1; $idx -ge 0; $idx--) {
            $node = $nodes[$idx]
            $checked = Get-OrdinaryItem $node.FullName
            if (($checked -is [IO.DirectoryInfo]) -ne ($node -is [IO.DirectoryInfo])) {
                throw 'E1a bundle node type changed during ACL hardening.'
            }
            $acl = if ($checked -is [IO.DirectoryInfo]) {
                [Security.AccessControl.DirectorySecurity]::new()
            } else {
                [Security.AccessControl.FileSecurity]::new()
            }
            $acl.SetOwner($adminsSid)
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($sid in @($systemSid, $adminsSid, $ownerSid)) {
                $rights = if ($sid -eq $ownerSid) { 'ReadAndExecute' } else { 'FullControl' }
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                    $sid, [Security.AccessControl.FileSystemRights]$rights, 'Allow'
                ))
            }
            Set-Acl -LiteralPath $checked.FullName -AclObject $acl -ErrorAction Stop
        }
        foreach ($node in $nodes) {
            $checked = Get-OrdinaryItem $node.FullName
            $acl = Get-Acl -LiteralPath $checked.FullName -ErrorAction Stop
            $raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
            if ($raw.Owner -ne $adminsSid -or
                -not ($raw.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -or
                $null -eq $raw.DiscretionaryAcl -or $raw.DiscretionaryAcl.Count -ne 3) {
                throw 'E1a ACL postcheck failed.'
            }
            $seen = @{}
            foreach ($ace in $raw.DiscretionaryAcl) {
                if ($ace -isnot [Security.AccessControl.KnownAce] -or
                    $ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or
                    $ace.AceFlags -ne [Security.AccessControl.AceFlags]::None) {
                    throw 'E1a ACE shape postcheck failed.'
                }
                if ($ace.SecurityIdentifier -eq $adminsSid -and $ace.AccessMask -eq 0x001F01FF) { $seen['admins'] = $true }
                elseif ($ace.SecurityIdentifier -eq $systemSid -and $ace.AccessMask -eq 0x001F01FF) { $seen['system'] = $true }
                elseif ($ace.SecurityIdentifier -eq $ownerSid -and $ace.AccessMask -eq 0x001200A9) { $seen['owner'] = $true }
                else { throw 'E1a ACE trustee/mask postcheck failed.' }
            }
            if ($seen.Count -ne 3) { throw 'E1a ACL postcheck missing required trustee.' }
        }
        return $nodes.Count
    }

    $staticE1aCreated = $false
    if ($IncludeStaticE1aCopy) {
      # E1a boundary: every failure below is re-thrown as a fixed code + bundle role (no paths, no raw errors).
      $e1aRole = 'qemu-parent'
      try {
        Assert-OrdinaryDirectoryChain -DriveRoot 'D:\' -Segments @('ArxcovoData', 'qemu') -RequirePrivateFullPaths @($DataRoot, $QemuRoot)
        $qemuHeld = Register-HeldHandle ([ArxElevatedNative]::OpenHeldDirGuard($QemuRoot))
        $qemuFacts = [ArxElevatedNative]::QueryHeldFileFacts($qemuHeld)
        if (-not $qemuFacts.IsDirectory -or -not $qemuFacts.FinalGuidPath.Equals(($script:OuterDGuid + 'ArxcovoData\qemu'), [StringComparison]::OrdinalIgnoreCase)) {
            throw 'QEMU parent root custody verification failed.'
        }
        Assert-PrivateSdNoUntrustedMutation -SdBytes ([ArxElevatedNative]::QueryHeldSecurityDescriptor($qemuHeld)) -Label 'D:\ArxcovoData\qemu (held)' -AllowedOwners $trustedSids -AllowedTrustees $trustedSids
        if (Test-Path -LiteralPath $E1aDestRoot) {
            $e1aRole = 'existing-owner-bundle'
            $null = Test-VerifiedE1aTree -TreeRoot $E1aDestRoot
            $hardenedCount = Set-AndVerifyE1aTreeAcl -TreeRoot $E1aDestRoot
            Write-Host ("[e1a] Verified existing E1a owner bundle against manifest and enforced ACL ({0} objects)." -f $hardenedCount)
        } else {
            $e1aRole = 'source-bundle'
            $manifestMap = Test-VerifiedE1aTree -TreeRoot $E1aSourceRoot
            $e1aRole = 'staging-copy'
            $stagingDir = Join-Path $QemuRoot ('.11.1.3-arx-egress-2-owner.staging-' + [Guid]::NewGuid().ToString('N'))
            $stageAcl = New-OwnerPrivateDirAcl -OwnerSid $ownerSid -AdminsSid $adminsSid -SystemSid $systemSid
            $stageFileAcl = New-OwnerPrivateFileAcl -OwnerSid $ownerSid -AdminsSid $adminsSid -SystemSid $systemSid
            $published = $false
            try {
                $null = [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($stagingDir), $stageAcl)
                $allRel = @('RECEIPT.txt', 'MANIFEST.sha256') + @($manifestMap.Keys | Sort-Object)
                foreach ($rel in $allRel) {
                    $srcPath = Join-Path $E1aSourceRoot $rel
                    $dstPath = Join-Path $stagingDir $rel
                    $dstParent = Split-Path -Path $dstPath -Parent
                    if (-not (Test-Path -LiteralPath $dstParent)) {
                        $null = [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($dstParent), $stageAcl)
                    }
                    $inStream = [IO.File]::Open($srcPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                    try {
                        $outStream = [IO.FileSystemAclExtensions]::Create(
                            [IO.FileInfo]::new($dstPath),
                            [IO.FileMode]::CreateNew,
                            [Security.AccessControl.FileSystemRights]::Write,
                            [IO.FileShare]::None,
                            65536,
                            [IO.FileOptions]::None,
                            $stageFileAcl
                        )
                        try {
                            $inStream.CopyTo($outStream)
                            $outStream.Flush($true)
                        } finally {
                            $outStream.Dispose()
                        }
                    } finally {
                        $inStream.Dispose()
                    }
                }
                $e1aRole = 'staging-bundle'
                $null = Test-VerifiedE1aTree -TreeRoot $stagingDir
                $hardenedCount = Set-AndVerifyE1aTreeAcl -TreeRoot $stagingDir
                $e1aRole = 'publish'
                [ArxElevatedNative]::AtomicMove($stagingDir, $E1aDestRoot, $false)
                $published = $true
                $staticE1aCreated = $true
                Write-Host ("[e1a] Verified, hardened, and atomically published E1a owner bundle ({0} objects)." -f $hardenedCount)
            } finally {
                if (-not $published -and (Test-Path -LiteralPath $stagingDir)) {
                    Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
      } catch {
        throw ("E1a step failed (code=ERR_E1A_STEP, role={0})" -f $e1aRole)
      }
    } else {
        Write-Host '[e1a] Skipped Static/Docker E1a QEMU copy (deferred to post-M4).'
    }

    # --- Phase 7: Read-only, non-disruptive, minimal DNS/UDP-53 preflight -----
    $hostDns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop |
        ForEach-Object { $_.ServerAddresses } | Where-Object { $_ } | Sort-Object -Unique)
    $localV4 = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
        ForEach-Object { $_.IPAddress } | Sort-Object -Unique)
    $soleDnsIsLocal = ($hostDns.Count -eq 1) -and ($hostDns[0] -in $localV4)
    $udp53Count = @(Get-NetUDPEndpoint -ErrorAction Stop | Where-Object { $_.LocalPort -eq 53 }).Count
    Write-Host ("[dns] Read-only check (no network changes made): unique_ipv4_dns_count={0}, sole_dns_is_local_host_ip={1}, udp53_listener_count={2}" -f $hostDns.Count, $soleDnsIsLocal, $udp53Count)

    # --- Phase 8: Final custody validation BEFORE the atomic commit, consumption-synchronized receipt
    # All three backings stay under their share-enforcing guards (no rename/delete/replacement) and the run lock.
    # A complete allocation fence on the live trial backing is not provider-compatible: VHDMP holds write access
    # (a deny-write share mode fails with ERROR_SHARING_VIOLATION), byte-range locks do not stop SetEndOfFile or
    # FileAllocationInformation, and trial.vhdx's ACL must not be changed. The commit protocol therefore is:
    #   1. bracketed validation (trial sampled FIRST and LAST, recipe/production between) with every backing at its
    #      baseline length/allocation, ProviderSubtype 2, pinned virtual size, and bound volumes;
    #   2. the receipt (schema v2) pins each backing's exact fence (volume serial, file ID, length, allocation);
    #   3. the bracketed validation is repeated as the last step before MoveFileExW (final validation precedes
    #      publication);
    #   4. the consumer (initializer) accepts the receipt ONLY if every live backing still equals its pinned fence,
    #      so any allocation change after validation invalidates the receipt at consumption;
    #   5. a post-commit check failure invalidates the receipt (exact delete, else atomic rename aside); even if both
    #      fail, the changed live state no longer matches the pinned fence and the consumer rejects it.
    function Get-BackingFence([System.Collections.Specialized.OrderedDictionary]$HeldObj, [string]$Path) {
        return [ordered]@{
            path            = $Path
            volume_serial   = $HeldObj.Facts.VolumeSerial.ToString('x16')
            file_id         = [Convert]::ToHexString($HeldObj.Facts.FileId16).ToLowerInvariant()
            end_of_file     = [int64]$HeldObj.Facts.EndOfFile
            allocation_size = [int64]$HeldObj.Facts.AllocationSize
        }
    }

    function Get-FinalCustodyMeasurement {
        $parts = [ordered]@{}
        $entries = @(
            @{ Name = 'trial'; Held = $heldTrial; Virtual = $TrialVirtualBytes; Out = $null },
            @{ Name = 'recipe'; Held = $recipeOut.HeldBacking; Virtual = [int64]$RecipeSpec.VirtualBytes; Out = $recipeOut },
            @{ Name = 'production'; Held = $prodOut.HeldBacking; Virtual = [int64]$ProductionSpec.VirtualBytes; Out = $prodOut }
        )
        $sum = 0L
        foreach ($e in $entries) {
            $alloc = Get-HeldBackingAllocation -HeldObj $e.Held -MinVirtualBytes $e.Virtual
            $vf = Get-HeldBackingVhdxFacts -HeldObj $e.Held
            Assert-FixedVhdxAbi -Vf $vf -ExpectedVirtual $e.Virtual -Name $e.Name
            if ($null -ne $e.Out) {
                if (-not $vf.Attached -or $vf.PhysicalDriveNumber -ne $e.Out.DiskNumber) {
                    throw ("[{0}] Final custody: VHDX no longer attached on the verified disk (code=ERR_FINAL_ATTACH)." -f $e.Name)
                }
                [ArxElevatedNative]::AssertVolumeGuardExtent($e.Out.VolumeGuard, $e.Out.Extent)
                if ((Get-CanonicalVolumeGuid -DriveLetter $e.Out.Letter) -ine $e.Out.VolumeGuid) {
                    throw ("[{0}] Final custody: drive letter binding drifted (code=ERR_FINAL_LETTER)." -f $e.Name)
                }
            }
            $parts[$e.Name] = [int64]$alloc
            $sum = Add-CheckedInt64 -A $sum -B $alloc
        }
        # Bracket: trial is sampled again LAST, so trial is checked both before and after recipe/production.
        $trialAgain = Get-HeldBackingAllocation -HeldObj $heldTrial -MinVirtualBytes $TrialVirtualBytes
        if ($trialAgain -ne $parts['trial']) {
            throw 'Trial backing allocation changed during final validation (code=ERR_FINAL_TRIAL_DRIFT).'
        }
        if ($sum -gt $DiskCapBytes) {
            throw ("Final live aggregate VHDX sum ({0:N3} GiB) exceeds 200.000 GiB cap (code=ERR_FINAL_CAP)." -f ($sum / [double]$GiB))
        }
        $parts['sum'] = [int64]$sum
        return $parts
    }

    function Assert-SameMeasurement($A, $B) {
        foreach ($k in @('trial', 'recipe', 'production', 'sum')) {
            if ([int64]$A[$k] -ne [int64]$B[$k]) {
                throw 'Backing measurement changed during receipt publication (code=ERR_PUBLISH_DRIFT).'
            }
        }
    }

    $m1 = Get-FinalCustodyMeasurement
    $trialFinalBytes = $m1['trial']
    $recipeFinalBytes = $m1['recipe']
    $prodFinalBytes = $m1['production']
    $actualSum = $m1['sum']
    $recipeOut.ReceiptVol.backing_bytes = $recipeFinalBytes
    $prodOut.ReceiptVol.backing_bytes = $prodFinalBytes
    Write-Host ("Final live 3-backing cap check PASS ({0:N3} GiB <= 200.000 GiB; all fixed, sizes unchanged under custody)." -f ($actualSum / [double]$GiB))

    $receipt = [ordered]@{
        schema        = 'arx-m4-owner-elevated-receipt-v2'
        completed_utc = (Get-Date).ToUniversalTime().ToString('o')
        cap_check     = [ordered]@{
            cap_bytes                = $DiskCapBytes
            trial_backing_bytes      = $trialFinalBytes
            recipe_backing_bytes     = $recipeFinalBytes
            production_backing_bytes = $prodFinalBytes
            aggregate_backing_bytes  = $actualSum
            within_200gib_cap        = ($actualSum -le $DiskCapBytes)
        }
        backing_fence = [ordered]@{
            trial      = Get-BackingFence -HeldObj $heldTrial -Path $TrialBacking
            recipe     = Get-BackingFence -HeldObj $recipeOut.HeldBacking -Path ([string]$RecipeSpec.Backing)
            production = Get-BackingFence -HeldObj $prodOut.HeldBacking -Path ([string]$ProductionSpec.Backing)
        }
        volumes       = [ordered]@{
            recipe     = $recipeOut.ReceiptVol
            production = $prodOut.ReceiptVol
        }
        optional_actions = [ordered]@{
            witness_user_created    = $witnessUserCreated
            witness_user_present    = $witnessUserPresent
            static_e1a_copy_created = $staticE1aCreated
        }
        dns_witness_preflight = [ordered]@{
            unique_ipv4_dns_count     = $hostDns.Count
            sole_dns_is_local_host_ip = $soleDnsIsLocal
            udp53_listener_count      = $udp53Count
        }
    }

    $receiptJsonBytes = [Text.UTF8Encoding]::new($false).GetBytes(($receipt | ConvertTo-Json -Depth 8) + "`n")
    $receiptFileAcl = New-OwnerPrivateFileAcl -OwnerSid $ownerSid -AdminsSid $adminsSid -SystemSid $systemSid
    $stageReceipt = Join-Path $TmpDir ('.owner-elevated-receipt.' + [Guid]::NewGuid().ToString('N') + '.tmp')
    $receiptPublished = $false
    $stagedFacts = $null
    try {
        $rStream = [IO.FileSystemAclExtensions]::Create(
            [IO.FileInfo]::new($stageReceipt),
            [IO.FileMode]::CreateNew,
            [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::ReadAttributes,
            [IO.FileShare]::None,
            4096,
            [IO.FileOptions]::None,
            $receiptFileAcl
        )
        try {
            $rStream.Write($receiptJsonBytes, 0, $receiptJsonBytes.Length)
            $rStream.Flush($true)
            $stagedFacts = [ArxElevatedNative]::QueryHeldFileFacts($rStream.SafeFileHandle)
        } finally {
            $rStream.Dispose()
        }
        if ($stagedFacts.IsDirectory -or $stagedFacts.NumberOfLinks -ne 1u -or $stagedFacts.EndOfFile -ne $receiptJsonBytes.Length) {
            throw 'Staged receipt custody verification failed (code=ERR_RECEIPT_STAGE).'
        }
        if (Test-Path -LiteralPath $ReceiptPath) {
            $existingRec = Get-OrdinaryItem $ReceiptPath
            if ($existingRec -isnot [IO.FileInfo]) {
                throw 'Receipt target is not an ordinary file (code=ERR_RECEIPT_TARGET).'
            }
        }
        # FINAL validation: the bracketed measurement is the last step before the atomic MoveFileExW commit.
        Assert-SameMeasurement -A $m1 -B (Get-FinalCustodyMeasurement)
        [ArxElevatedNative]::AtomicMove($stageReceipt, $ReceiptPath, $true)
        $receiptPublished = $true
    } finally {
        if (-not $receiptPublished -and (Test-Path -LiteralPath $stageReceipt)) {
            try {
                Remove-Item -LiteralPath $stageReceipt -Force -ErrorAction Stop
            } catch {
                Write-Warning 'Staged receipt cleanup failed (code=WARN_RECEIPT_STAGE_CLEANUP).'
            }
        }
    }

    # Post-commit check. On failure the receipt is invalid: delete exactly the published receipt object, else
    # atomically rename it aside (the initializer only accepts the exact receipt name). Even if both fail, the
    # consumer rejects it because the live backings no longer equal the pinned fence.
    try {
        $pubFacts = [ArxElevatedNative]::GetFileFacts($ReceiptPath)
        if (-not (Compare-FileIdentity -A $pubFacts -B $stagedFacts) -or
            -not $pubFacts.FinalGuidPath.Equals(($script:OuterDGuid + $ReceiptRelOnD), [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Published receipt is not the staged object (code=ERR_RECEIPT_IDENTITY).'
        }
        Assert-SameMeasurement -A $m1 -B (Get-FinalCustodyMeasurement)
    } catch {
        $postCommitError = $_
        $invalidated = $false
        try {
            [ArxElevatedNative]::DeleteExactFile($ReceiptPath, $stagedFacts.VolumeSerial, $stagedFacts.FileId16, 10, 500)
            $invalidated = $true
        } catch {
            try {
                $asidePath = Join-Path $StageRoot ('owner-elevated-receipt.invalid-' + [Guid]::NewGuid().ToString('N') + '.json')
                $probeFacts = [ArxElevatedNative]::GetFileFacts($ReceiptPath)
                if (Compare-FileIdentity -A $probeFacts -B $stagedFacts) {
                    [ArxElevatedNative]::AtomicMove($ReceiptPath, $asidePath, $false)
                    $invalidated = -not (Test-Path -LiteralPath $ReceiptPath)
                }
            } catch {
                $invalidated = $false
            }
        }
        if ($invalidated) {
            Write-Warning 'Receipt invalidated after post-commit custody failure (code=WARN_RECEIPT_INVALIDATED).'
        } else {
            Write-Warning 'Receipt could not be removed; it is INVALID and UNCOMMITTED (no commit record exists), so the initializer rejects it. Delete it before re-running (code=ERR_RECEIPT_INVALID_RESIDUE).'
        }
        throw $postCommitError
    }

    # Commit record: published LAST, only after every check above passed. While a FILE_SHARE_READ read lock holds the
    # published receipt (no writer/renamer/deleter), its exact bytes are re-read and hashed, the commit record binding
    # receipt SHA-256 + volume serial + file ID + length is staged privately and fully verified (facts, GUID path,
    # owner-private DACL, exact byte readback) on the held staged handle, the final measurement is repeated, and the
    # verified no-replace atomic MoveFileExW into $CommitPath is the last success transition (no post-publish check
    # that could fail after the commit record is already visible).
    $receiptSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($receiptJsonBytes)).ToLowerInvariant()
    $stageCommit = Join-Path $TmpDir ('.owner-elevated-receipt.commit.' + [Guid]::NewGuid().ToString('N') + '.tmp')
    $expectedStageCommitGuid = $script:OuterDGuid + $TmpRelOnD + '\' + [IO.Path]::GetFileName($stageCommit)
    $commitPublished = $false
    $receiptLock = [ArxElevatedNative]::OpenHeldReadLockHandle($ReceiptPath)
    try {
        $lockedFacts = [ArxElevatedNative]::QueryHeldFileFacts($receiptLock)
        if (-not (Compare-FileIdentity -A $lockedFacts -B $stagedFacts) -or $lockedFacts.NumberOfLinks -ne 1u -or
            $lockedFacts.EndOfFile -ne $receiptJsonBytes.Length -or
            -not $lockedFacts.FinalGuidPath.Equals(($script:OuterDGuid + $ReceiptRelOnD), [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Published receipt identity changed before commit (code=ERR_COMMIT_RECEIPT_IDENTITY).'
        }
        $lockedBytes = [ArxElevatedNative]::ReadExactFromStart($receiptLock, [int]$lockedFacts.EndOfFile)
        if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($lockedBytes)).ToLowerInvariant() -cne $receiptSha) {
            throw 'Published receipt bytes differ from the validated receipt (code=ERR_COMMIT_RECEIPT_BYTES).'
        }
        $commitRecord = [ordered]@{
            schema                = 'arx-m4-owner-elevated-commit-v1'
            receipt_sha256        = $receiptSha
            receipt_volume_serial = $lockedFacts.VolumeSerial.ToString('x16')
            receipt_file_id       = [Convert]::ToHexString($lockedFacts.FileId16).ToLowerInvariant()
            receipt_length        = [int64]$lockedFacts.EndOfFile
        }
        $commitBytes = [Text.UTF8Encoding]::new($false).GetBytes(($commitRecord | ConvertTo-Json -Depth 4) + "`n")
        $cStream = [IO.FileSystemAclExtensions]::Create(
            [IO.FileInfo]::new($stageCommit),
            [IO.FileMode]::CreateNew,
            [Security.AccessControl.FileSystemRights]::Read -bor [Security.AccessControl.FileSystemRights]::Write,
            [IO.FileShare]::None,
            4096,
            [IO.FileOptions]::None,
            $receiptFileAcl
        )
        try {
            $cStream.Write($commitBytes, 0, $commitBytes.Length)
            $cStream.Flush($true)
            $stagedCommitFacts = [ArxElevatedNative]::QueryHeldFileFacts($cStream.SafeFileHandle)
            if ($stagedCommitFacts.IsDirectory -or
                ($stagedCommitFacts.FileAttributes -band [ArxElevatedNative]::FILE_ATTRIBUTE_REPARSE_POINT) -ne 0 -or
                $stagedCommitFacts.NumberOfLinks -ne 1u -or
                $stagedCommitFacts.EndOfFile -ne $commitBytes.Length -or
                -not $stagedCommitFacts.FinalGuidPath.Equals($expectedStageCommitGuid, [StringComparison]::OrdinalIgnoreCase)) {
                throw 'Staged commit record custody verification failed (code=ERR_COMMIT_STAGE).'
            }
            Assert-PrivateSdNoUntrustedMutation -SdBytes ([ArxElevatedNative]::QueryHeldSecurityDescriptor($cStream.SafeFileHandle)) -Label 'staged commit record' -AllowedOwners $ownerOnly -AllowedTrustees $trustedSids
            $stagedCommitRead = [ArxElevatedNative]::ReadExactFromStart($cStream.SafeFileHandle, $commitBytes.Length)
            if (-not [Linq.Enumerable]::SequenceEqual($stagedCommitRead, $commitBytes)) {
                throw 'Staged commit record bytes differ from expected commit record (code=ERR_COMMIT_STAGE_BYTES).'
            }
            # Final measurement immediately before closing the staged handle and publishing without replace
            Assert-SameMeasurement -A $m1 -B (Get-FinalCustodyMeasurement)
        } finally {
            $cStream.Dispose()
        }
        # Exact final success transition: no-replace MoveFileExW into the held, verified private stage directory.
        [ArxElevatedNative]::AtomicMove($stageCommit, $CommitPath, $false)
        $commitPublished = $true
    } finally {
        $receiptLock.Dispose()
        if (-not $commitPublished -and (Test-Path -LiteralPath $stageCommit)) {
            try {
                Remove-Item -LiteralPath $stageCommit -Force -ErrorAction Stop
            } catch {
                Write-Warning 'Staged commit record cleanup failed (code=WARN_COMMIT_STAGE_CLEANUP).'
            }
        }
    }
    Write-Host "Receipt published and committed: $ReceiptPath"
    Write-Host 'Next (non-elevated PowerShell 7): pwsh -NoProfile -File D:\ArxcovoData\qualify\stage\init-non-elevated-prereqs.ps1 -ExpectedScriptSha256 <reviewed initializer SHA-256 from the summary>'
} finally {
    if ($null -ne $runLockStream) { $runLockStream.Dispose() }
    if ($null -ne $runMutex) {
        if ($runMutexOwned) { $runMutex.ReleaseMutex() }
        $runMutex.Dispose()
    }
    for ($i = $heldHandles.Count - 1; $i -ge 0; $i--) {
        $heldHandles[$i].Dispose()
    }
}
