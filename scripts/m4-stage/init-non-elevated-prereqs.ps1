#Requires -Version 7.0
<#
.SYNOPSIS
    Non-elevated post-mount initializer for Arxcovo M4 prerequisites.
.DESCRIPTION
    Run from non-elevated (Medium) PowerShell 7 under the enrolled owner login
    immediately after D:\ArxcovoData\qualify\stage\owner-elevated.ps1 succeeds:
      1. Refuses elevation, requires exactly medium integrity, pins its own launch path to the owner-private
         chain D:\ArxcovoData\qualify\stage, verifies that chain (and the D:\ root) BEFORE any write or Add-Type,
         and binds -ExpectedScriptSha256 to the bytes it executes through a held FileShare.Read handle.
      2. Accepts the owner-private receipt D:\ArxcovoData\qualify\stage\owner-elevated-receipt.json (schema v2)
         only if its pinned drives/roots/backings are the expected ones, both live volume GUID bindings match,
         and every backing still equals the receipt's validated fence (volume serial, file ID, length,
         allocation). Only then does it run a real create/write/read/delete probe under this medium owner
         token through the verified \\?\Volume{GUID}\ roots (DeleteOnClose, residue check in finally).
      3. Idempotently initializes stopped production store P:\arx-prod\activity.sqlite3
         (exact Arxcovo VmStore schema v17 with vm_state_host, journal_mode=DELETE,
         zero -wal/-journal/-shm sidecars) and P:\arx-prod\activity.lock with owner-private ACLs.
      4. Captures exact OS 6-field ScopedVolume identities (GetFileInformationByHandleEx FileIdInfo
         + canonical mountvol volume GUID) and writes D:\ArxcovoData\qualify\m4-full-enrollment.json
         with an owner-private protected ACL.
    No private owner SIDs, usernames, domains, or witness IP values are printed to stdout.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$ExpectedScriptSha256,
    [string]$DraftEnrollmentPath = 'D:\ArxcovoData\qualify\m4-full-enrollment.draft.json',
    [string]$OutputEnrollmentPath = 'D:\ArxcovoData\qualify\m4-full-enrollment.json',
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$GiB = [int64]1024 * 1024 * 1024
$MiB = [int64]1024 * 1024
$DiskCapBytes = 200L * $GiB
$WindowsRecipePeakBytes = 83L * $GiB

# --- 1. Refuse elevated token (non-elevated owner Medium token only) ----------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Use non-elevated PowerShell 7 under the enrolled owner login (refusing elevated token).'
}
$ownerSid = $identity.User
$adminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')


function Get-OrdinaryItem([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing reparse point: $Path"
    }
    return $item
}

function Get-ArxFileIdentity([string]$Path) {
    $null = Get-OrdinaryItem $Path
    $raw = [ArxInitPin]::GetInfo($Path, 18, 24) # FileIdInfo
    return [ordered]@{
        volume = [BitConverter]::ToUInt64($raw, 0)
        file   = [int[]]($raw[8..23])
    }
}

function Get-EffectiveBytes([string]$Path) {
    $item = Get-OrdinaryItem $Path
    $std = [ArxInitPin]::GetInfo($Path, 1, 24) # FileStandardInfo
    $alloc = [BitConverter]::ToInt64($std, 0)
    return [Math]::Max([int64]$item.Length, [int64]$alloc)
}

function Get-CanonicalVolumeGuid([string]$DriveRoot) {
    $guids = @(& mountvol.exe $DriveRoot /L | ForEach-Object { $_.Trim() } |
        Where-Object { $_ -match '^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$' })
    if ($LASTEXITCODE -ne 0 -or $guids.Count -ne 1) {
        throw "Could not resolve a unique canonical volume GUID for $DriveRoot"
    }
    return $guids[0]
}

function Assert-OwnerPrivateAcl([string]$Path) {
    $null = Get-OrdinaryItem $Path
    $acl = Get-Acl -LiteralPath $Path
    $ownerAccount = $acl.GetOwner([Security.Principal.SecurityIdentifier])
    if ($ownerAccount -ne $ownerSid) {
        throw "Object is not owned by the current enrolled owner: $Path"
    }
    if (-not $acl.AreAccessRulesProtected) {
        throw "Object DACL must be protected (inheritance disabled): $Path"
    }
    $allowedSids = @($ownerSid, $adminsSid, $systemSid)
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow) {
            if ($rule.IdentityReference -notin $allowedSids) {
                throw "Object DACL grants allow access to an unexpected trustee: $Path"
            }
        }
    }
}

function New-OwnerPrivateFileAcl {
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($ownerSid)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($ownerSid, $adminsSid, $systemSid)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [Security.AccessControl.FileSystemRights]::FullControl, 'Allow'
        ))
    }
    return $acl
}

function New-EnrollmentOnlyFileAcl {
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($ownerSid)
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $ownerSid, [Security.AccessControl.FileSystemRights]::FullControl, 'Allow'
    ))
    return $acl
}

# Post-create re-ACL helpers: DACL only, never SetOwner. The file is already owned by this
# token's user, and Set-Acl at medium integrity can fail (PrivilegeNotHeldException for
# SeSecurityPrivilege / unauthorized) on an existing protected file. Persisting through
# FileSystemAclExtensions.SetAccessControl writes only the modified (DACL) section, which the
# owner may always do. The create-time helpers above stay as they are.
function New-OwnerPrivateFileDacl {
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($ownerSid, $adminsSid, $systemSid)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [Security.AccessControl.FileSystemRights]::FullControl, 'Allow'
        ))
    }
    return $acl
}

function New-EnrollmentOnlyFileDacl {
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $ownerSid, [Security.AccessControl.FileSystemRights]::FullControl, 'Allow'
    ))
    return $acl
}

function Set-ProtectedFileDacl([string]$Path, [Security.AccessControl.FileSecurity]$Dacl) {
    $item = Get-OrdinaryItem $Path
    if ($item -isnot [IO.FileInfo]) {
        throw "DACL target must be an ordinary file: $Path"
    }
    [IO.FileSystemAclExtensions]::SetAccessControl([IO.FileInfo]::new($Path), $Dacl)
}

# Retry repair for activity.sqlite3: a previous run may have committed the database and then
# failed its ACL write, leaving an unprotected (inherited) DACL. Repair only that exact state:
# an ordinary file owned by the current user whose DACL is unprotected and holds nothing but
# Allow ACEs for the owner, Administrators and SYSTEM. Anything else is refused. A protected
# DACL is left for Assert-OwnerPrivateAcl to judge. Returns $true when it repaired.
#
# The DACL is inspected raw: FileSecurity.GetAccessRules projects only CommonAce entries and
# silently omits object, callback and compound ACEs (for example AccessDeniedObject).
function Assert-RepairableInheritedDacl([Security.AccessControl.FileSystemSecurity]$Acl, [string]$Path) {
    if ($Acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $ownerSid) {
        throw "Refusing DACL repair: object is not owned by the current enrolled owner: $Path"
    }
    $rawDacl = [Security.AccessControl.RawSecurityDescriptor]::new($Acl.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl
    if ($null -eq $rawDacl -or $rawDacl.Count -lt 1) {
        throw "Refusing DACL repair: null or empty DACL on $Path"
    }
    $allowedSidValues = @($ownerSid.Value, $adminsSid.Value, $systemSid.Value)
    foreach ($ace in $rawDacl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or
            $ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or
            $ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed -or
            $ace.IsCallback) {
            throw "Refusing DACL repair: unexpected deny or unsupported ACE ($($ace.AceType)) on $Path"
        }
        if ($ace.SecurityIdentifier.Value -cnotin $allowedSidValues) {
            throw "Refusing DACL repair: unexpected trustee on $Path"
        }
    }
}

function Repair-InheritedOwnerPrivateDacl([string]$Path) {
    $item = Get-OrdinaryItem $Path
    if ($item -isnot [IO.FileInfo]) {
        throw "DACL repair target must be an ordinary file: $Path"
    }
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.AreAccessRulesProtected) {
        return $false
    }
    Assert-RepairableInheritedDacl -Acl $acl -Path $Path
    Set-ProtectedFileDacl -Path $Path -Dacl (New-OwnerPrivateFileDacl)
    return $true
}


# --- 2. Launch custody BEFORE any write or Add-Type ---------------------------
$ScriptPinnedPath = 'D:\ArxcovoData\qualify\stage\init-non-elevated-prereqs.ps1'
$StageRoot = 'D:\ArxcovoData\qualify\stage'
$TmpDir = 'D:\ArxcovoData\qualify\stage\tmp'
$ReceiptPath = 'D:\ArxcovoData\qualify\stage\owner-elevated-receipt.json'
$MaxScriptBytes = 1048576L
# FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED | GENERIC_ALL
$RootRenameRightsMask = 0x120C0040
$trustedSids = @($ownerSid, $adminsSid, $systemSid)

$tokenIl = @(whoami.exe /groups /fo csv | ConvertFrom-Csv | Where-Object { $_.SID -like 'S-1-16-*' })
if ($tokenIl.Count -ne 1 -or $tokenIl[0].SID -cne 'S-1-16-8192') {
    throw 'Initializer must run at exactly medium integrity (S-1-16-8192).'
}
if ([string]::IsNullOrWhiteSpace($ExpectedScriptSha256)) {
    throw 'Pass -ExpectedScriptSha256 <reviewed initializer SHA-256> (code=ERR_SCRIPT_HASH_REQUIRED).'
}
if ([string]::IsNullOrWhiteSpace($PSCommandPath) -or
    -not ([IO.Path]::GetFullPath($PSCommandPath)).Equals($ScriptPinnedPath, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing launch from unpinned initializer path (expected $ScriptPinnedPath)."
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

if ((Get-OrdinaryItem 'D:\') -isnot [IO.DirectoryInfo]) {
    throw 'Expected ordinary directory: D:\'
}
Assert-RootSdNoUntrustedRename -SdBytes ((Get-Acl -LiteralPath 'D:\' -ErrorAction Stop).GetSecurityDescriptorBinaryForm()) -Label 'D:\'
foreach ($chainDir in @('D:\ArxcovoData', 'D:\ArxcovoData\qualify', $StageRoot, $TmpDir)) {
    if ((Get-OrdinaryItem $chainDir) -isnot [IO.DirectoryInfo]) {
        throw "Expected existing ordinary owner-private directory (never created by the initializer): $chainDir"
    }
    Assert-OwnerPrivateAcl -Path $chainDir
}
if ((Get-OrdinaryItem $ScriptPinnedPath) -isnot [IO.FileInfo]) {
    throw "Pinned initializer path must be an ordinary file: $ScriptPinnedPath"
}
Assert-OwnerPrivateAcl -Path $ScriptPinnedPath

# Share-enforcing self guard (FileAccess.Read + FileShare.Read: no writer/renamer/deleter while held). It is held
# for the life of the process. The hash is computed over the bytes read THROUGH this handle and those bytes must
# be exactly the text PowerShell parsed and is executing.
$script:InitScriptGuard = [IO.FileStream]::new($ScriptPinnedPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read, 4096, [IO.FileOptions]::None)
$initLen = [int64]$script:InitScriptGuard.Length
if ($initLen -le 0 -or $initLen -gt $MaxScriptBytes) {
    throw 'Pinned initializer size outside allowed bounds (code=ERR_SCRIPT_SIZE).'
}
$initBytes = [byte[]]::new($initLen)
$initRead = 0
while ($initRead -lt $initBytes.Length) {
    $n = $script:InitScriptGuard.Read($initBytes, $initRead, $initBytes.Length - $initRead)
    if ($n -le 0) { throw 'Short read on pinned initializer (code=ERR_SCRIPT_SHORT_READ).' }
    $initRead += $n
}
if ($script:InitScriptGuard.ReadByte() -ne -1) {
    throw 'Pinned initializer grew during read (code=ERR_SCRIPT_GREW).'
}
$initSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($initBytes)).ToLowerInvariant()
if ($initSha -cne $ExpectedScriptSha256.ToLowerInvariant()) {
    throw 'Pinned initializer SHA-256 does not match -ExpectedScriptSha256 (code=ERR_SCRIPT_HASH_MISMATCH); refusing.'
}
if (-not [string]::Equals([Text.UTF8Encoding]::new($false, $true).GetString($initBytes), $MyInvocation.MyCommand.ScriptBlock.Ast.Extent.Text, [StringComparison]::Ordinal)) {
    throw 'Executing initializer text differs from the held, hash-verified bytes (code=ERR_SCRIPT_CONTENT_BINDING).'
}
Write-Host ("Initializer guard PASS (held FileShare.Read handle; sha256={0})." -f $initSha)

# --- 3. D: scratch: the verified owner-private stage\tmp only (never created here) -----
$env:TMP = $TmpDir
$env:TEMP = $TmpDir
$env:ARX_SCRATCH_ROOT = $TmpDir

# --- 2b. Win32 FileIdentity helper (matches block1-enroll.ps1 & Rust FileIdInfo); compiled in memory -
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class ArxInitPin
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(
        SafeFileHandle hFile,
        int FileInformationClass,
        [Out] byte[] lpFileInformation,
        uint dwBufferSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern uint GetFileAttributesW(string lpFileName);

    public const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFFu;
    public const int ERROR_FILE_NOT_FOUND = 2;

    // Read-only confirmed absence check for a leaf under an existing verified root:
    // returns true ONLY when GetFileAttributesW returns INVALID_FILE_ATTRIBUTES (0xFFFFFFFF)
    // AND GetLastError() == ERROR_FILE_NOT_FOUND (2). Any existing file, directory, reparse point,
    // or lookup/access/path/I/O error returns false (fail closed).
    public static bool IsConfirmedAbsentLeaf(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return false;
        }
        uint attrs = GetFileAttributesW(path);
        if (attrs != INVALID_FILE_ATTRIBUTES)
        {
            return false;
        }
        return Marshal.GetLastWin32Error() == ERROR_FILE_NOT_FOUND;
    }

    public static byte[] GetInfo(string path, int infoClass, int size)
    {
        using (var h = CreateFileW(path, 0x80, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero))
        {
            if (h.IsInvalid)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            var data = new byte[size];
            if (!GetFileInformationByHandleEx(h, infoClass, data, (uint)size))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            return data;
        }
    }

    // Share-enforcing read guard: FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, share READ|WRITE (coexists with
    // the VHDMP writer), NO share-delete (no rename/delete/replacement while held), no reparse traversal.
    public static SafeFileHandle OpenReadGuard(string path)
    {
        var h = CreateFileW(path, 0x00100081u, 3u, IntPtr.Zero, 3u, 0x00200000u, IntPtr.Zero);
        if (h.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Read guard open failed");
        }
        return h;
    }

    // Information class query on an already-open (held) handle.
    public static byte[] QueryInfo(SafeFileHandle h, int infoClass, int size)
    {
        var data = new byte[size];
        if (!GetFileInformationByHandleEx(h, infoClass, data, (uint)size))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFileInformationByHandleEx failed");
        }
        return data;
    }
}
'@

# Handles held for the whole initializer run (released at process exit).
$script:InitHeld = [Collections.Generic.List[IDisposable]]::new()

# Exact bytes + identity of an owner-private file read through ONE held FileShare.Read handle.
function Read-HeldOwnerPrivateFile([string]$Path, [int]$MaxBytes) {
    if ((Get-OrdinaryItem $Path) -isnot [IO.FileInfo]) {
        throw "Expected an ordinary file: $Path"
    }
    Assert-OwnerPrivateAcl -Path $Path
    $fs = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read, 4096, [IO.FileOptions]::None)
    $script:InitHeld.Add($fs)
    $basic = [ArxInitPin]::QueryInfo($fs.SafeFileHandle, 0, 40)
    $std = [ArxInitPin]::QueryInfo($fs.SafeFileHandle, 1, 24)
    $idRaw = [ArxInitPin]::QueryInfo($fs.SafeFileHandle, 18, 24)
    $len = [BitConverter]::ToInt64($std, 8)
    if (([BitConverter]::ToUInt32($basic, 32) -band 0x400) -ne 0 -or [BitConverter]::ToUInt32($std, 16) -ne 1 -or $len -le 0 -or $len -gt $MaxBytes) {
        throw "Held file failed reparse/link/size custody: $Path"
    }
    $bytes = [byte[]]::new($len)
    $off = 0
    while ($off -lt $len) {
        $n = $fs.Read($bytes, $off, $len - $off)
        if ($n -le 0) { throw "Short read through held handle: $Path" }
        $off += $n
    }
    if ($fs.ReadByte() -ne -1) {
        throw "Held file grew during read: $Path"
    }
    return [ordered]@{
        Bytes        = $bytes
        Length       = [int64]$len
        VolumeSerial = [BitConverter]::ToUInt64($idRaw, 0).ToString('x16')
        FileId       = [Convert]::ToHexString($idRaw, 8, 16).ToLowerInvariant()
        Sha256       = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    }
}

# A receipt is consumable ONLY with a matching commit record (published by owner-elevated.ps1 after every final
# check). The receipt's bytes are those read through the held handle, never re-read by name.
function Read-CommittedReceipt([string]$ReceiptFile, [string]$CommitFile) {
    if (-not (Test-Path -LiteralPath $CommitFile)) {
        throw 'Receipt is not committed: no commit record exists (code=ERR_RECEIPT_UNCOMMITTED).'
    }
    $c = Read-HeldOwnerPrivateFile -Path $CommitFile -MaxBytes 4096
    $commit = [Text.UTF8Encoding]::new($false, $true).GetString($c.Bytes) | ConvertFrom-Json -Depth 4
    if ([string]$commit.schema -cne 'arx-m4-owner-elevated-commit-v1' -or
        [string]$commit.receipt_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
        [string]$commit.receipt_volume_serial -cnotmatch '^[0-9a-f]{16}$' -or
        [string]$commit.receipt_file_id -cnotmatch '^[0-9a-f]{32}$') {
        throw 'Receipt commit record is malformed (code=ERR_RECEIPT_COMMIT_MALFORMED).'
    }
    $r = Read-HeldOwnerPrivateFile -Path $ReceiptFile -MaxBytes 1048576
    if ($r.Sha256 -cne [string]$commit.receipt_sha256 -or $r.Length -ne [int64]$commit.receipt_length -or
        $r.FileId -cne [string]$commit.receipt_file_id -or $r.VolumeSerial -cne [string]$commit.receipt_volume_serial) {
        throw 'Receipt does not match its commit record (code=ERR_RECEIPT_COMMIT_MISMATCH).'
    }
    return ([Text.UTF8Encoding]::new($false, $true).GetString($r.Bytes) | ConvertFrom-Json -Depth 16)
}

# --- 4. Load receipt & enrollment draft ---------------------------------------
$receiptFull = [IO.Path]::GetFullPath($ReceiptPath)
$draftFull = [IO.Path]::GetFullPath($DraftEnrollmentPath)
$outFull = [IO.Path]::GetFullPath($OutputEnrollmentPath)
if ($outFull -notmatch '^D:\\ArxcovoData\\qualify\\') {
    throw "OutputEnrollmentPath must reside under D:\ArxcovoData\qualify\: $outFull"
}
if ($receiptFull -notmatch '^D:\\ArxcovoData\\qualify\\stage\\[^\\]+\.json$') {
    throw "ReceiptPath must be a .json file directly under D:\ArxcovoData\qualify\stage\: $receiptFull"
}
foreach ($privateDir in @('D:\ArxcovoData', 'D:\ArxcovoData\qualify', 'D:\ArxcovoData\qualify\stage')) {
    Assert-OwnerPrivateAcl -Path $privateDir
}
if ((Test-Path -LiteralPath $outFull) -and -not $Force) {
    throw "Output enrollment already exists ($outFull). Pass -Force to update it in-place."
}

# Producer-consumer lock: the elevated script's run-lock file, held exclusively (FileShare.None) for the whole
# initializer run. It cannot be acquired while owner-elevated.ps1 runs, and the producer cannot start meanwhile.
$RunLockPath = 'D:\ArxcovoData\qualify\stage\.owner-elevated.lock'
$CommitPath = 'D:\ArxcovoData\qualify\stage\owner-elevated-receipt.commit.json'
if (-not (Test-Path -LiteralPath $RunLockPath) -or (Get-OrdinaryItem $RunLockPath) -isnot [IO.FileInfo]) {
    throw 'Producer run-lock file is missing; owner-elevated.ps1 has not completed (code=ERR_RUN_LOCK_MISSING).'
}
Assert-OwnerPrivateAcl -Path $RunLockPath
try {
    $script:InitRunLock = [IO.FileStream]::new($RunLockPath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
} catch {
    throw 'Producer run lock is held; owner-elevated.ps1 may still be running (code=ERR_RUN_LOCK_BUSY).'
}
$receipt = Read-CommittedReceipt -ReceiptFile $receiptFull -CommitFile $CommitPath
if ($receipt.schema -cne 'arx-m4-owner-elevated-receipt-v2') {
    throw "Unexpected receipt schema: $($receipt.schema)"
}
if (-not $receipt.cap_check.within_200gib_cap) {
    throw 'Receipt reports aggregate VHDX cap failure; refusing to proceed.'
}

Assert-OwnerPrivateAcl -Path $draftFull
$enroll = Get-Content -LiteralPath $draftFull -Raw -Encoding utf8 | ConvertFrom-Json -Depth 16
if ([string]$enroll.owner_sid -cne $ownerSid.Value) {
    throw 'Draft enrollment owner_sid does not match current non-elevated owner login.'
}
if ([string]$enroll.windows_recipe.build -cne '10.0.26300.9457') {
    throw "Draft enrollment windows_recipe.build must be '10.0.26300.9457' (got '$($enroll.windows_recipe.build)')."
}

# --- 5. Receipt pins, live volume bindings, backing fence, roots -- THEN the access probe ----
$recipeDrive = [string]$receipt.volumes.recipe.drive
$recipeRoot = [string]$receipt.volumes.recipe.root
$recipeBacking = [string]$receipt.volumes.recipe.backing
$prodDrive = [string]$receipt.volumes.production.drive
$prodRoot = [string]$receipt.volumes.production.root
$prodBacking = [string]$receipt.volumes.production.backing
$trialBacking = [string]$enroll.backing_file

# Pinned drive/root/backing relationships (a receipt can never redirect the initializer elsewhere)
if ($recipeDrive -cne 'R:\' -or $recipeRoot -cne 'R:\arx-recipe' -or $recipeBacking -cne 'D:\ArxcovoData\qualify\recipe.vhdx' -or
    $prodDrive -cne 'P:\' -or $prodRoot -cne 'P:\arx-prod' -or $prodBacking -cne 'D:\ArxcovoData\qualify\production.vhdx') {
    throw 'Receipt drive/root/backing values differ from the pinned R:\arx-recipe and P:\arx-prod layout (code=ERR_RECEIPT_PINS).'
}
if (-not ([IO.Path]::GetFullPath($trialBacking)).Equals('D:\ArxcovoData\qualify\trial.vhdx', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Draft enrollment backing_file is not the pinned trial backing (code=ERR_TRIAL_PIN).'
}

# BOTH live canonical volume GUID bindings are verified BEFORE anything is written
$liveRecipeGuid = Get-CanonicalVolumeGuid -DriveRoot $recipeDrive
$liveProdGuid = Get-CanonicalVolumeGuid -DriveRoot $prodDrive
if ($liveRecipeGuid -ine [string]$receipt.volumes.recipe.volume_guid) {
    throw "Live recipe volume GUID mismatch against owner-elevated receipt."
}
if ($liveProdGuid -ine [string]$receipt.volumes.production.volume_guid) {
    throw "Live production volume GUID mismatch against owner-elevated receipt."
}
if ($liveRecipeGuid -ieq $liveProdGuid -or $liveRecipeGuid -ieq [string]$enroll.trial_volume_guid -or $liveProdGuid -ieq [string]$enroll.trial_volume_guid) {
    throw 'Trial, recipe, and production volumes must have distinct volume GUIDs.'
}

# Consumption is synchronized with the elevated script's final validation: every live backing must still equal
# the exact fence the receipt pinned at commit, otherwise the receipt is invalid.
function Assert-BackingFence([string]$Name, [string]$Path, $Fence) {
    if ($null -eq $Fence -or ([string]$Fence.path) -cne $Path) {
        throw ("[{0}] Receipt fence missing or for a different path (code=ERR_RECEIPT_FENCE_MISSING)." -f $Name)
    }
    $null = Get-OrdinaryItem $Path
    # ONE verified, share-enforcing handle per backing (held for the run): every field below is sampled through it.
    $guard = [ArxInitPin]::OpenReadGuard($Path)
    $script:InitHeld.Add($guard)
    $basicRaw = [ArxInitPin]::QueryInfo($guard, 0, 40)   # FileBasicInfo
    $idRaw = [ArxInitPin]::QueryInfo($guard, 18, 24)     # FileIdInfo
    $stdRaw = [ArxInitPin]::QueryInfo($guard, 1, 24)     # FileStandardInfo
    if (([BitConverter]::ToUInt32($basicRaw, 32) -band 0x400) -ne 0) {
        throw ("[{0}] Backing is a reparse point (code=ERR_RECEIPT_FENCE_MISMATCH)." -f $Name)
    }
    $liveSerial = [BitConverter]::ToUInt64($idRaw, 0).ToString('x16')
    $liveId = [Convert]::ToHexString($idRaw, 8, 16).ToLowerInvariant()
    $liveAlloc = [BitConverter]::ToInt64($stdRaw, 0)
    $liveEof = [BitConverter]::ToInt64($stdRaw, 8)
    $liveLinks = [BitConverter]::ToUInt32($stdRaw, 16)
    if ($liveLinks -ne 1 -or $liveSerial -cne [string]$Fence.volume_serial -or $liveId -cne [string]$Fence.file_id -or
        $liveEof -ne [int64]$Fence.end_of_file -or $liveAlloc -ne [int64]$Fence.allocation_size) {
        throw ("[{0}] Backing no longer matches the receipt's validated fence; the receipt is invalid (code=ERR_RECEIPT_FENCE_MISMATCH)." -f $Name)
    }
    return [int64][Math]::Max($liveEof, $liveAlloc)
}
$trialBytes = Assert-BackingFence -Name 'trial' -Path 'D:\ArxcovoData\qualify\trial.vhdx' -Fence $receipt.backing_fence.trial
$recipeBytes = Assert-BackingFence -Name 'recipe' -Path $recipeBacking -Fence $receipt.backing_fence.recipe
$prodBytes = Assert-BackingFence -Name 'production' -Path $prodBacking -Fence $receipt.backing_fence.production
$sumBytes = $trialBytes + $recipeBytes + $prodBytes
if ($sumBytes -gt $DiskCapBytes) {
    throw ("Aggregate VHDX backing sum ({0:N3} GiB) exceeds 200.000 GiB shared cap." -f ($sumBytes / [double]$GiB))
}

# Roots: ordinary, owner-private, and the drive-letter path and the verified GUID path are the SAME object
$recipeGuidRoot = $liveRecipeGuid + 'arx-recipe'
$prodGuidRoot = $liveProdGuid + 'arx-prod'
foreach ($dir in @($recipeDrive, $recipeRoot, $prodDrive, $prodRoot)) {
    if ((Get-OrdinaryItem $dir) -isnot [IO.DirectoryInfo]) {
        throw "Expected mounted ordinary directory: $dir"
    }
}
Assert-OwnerPrivateAcl -Path $recipeRoot
Assert-OwnerPrivateAcl -Path $prodRoot
foreach ($pair in @(@($recipeRoot, $recipeGuidRoot), @($prodRoot, $prodGuidRoot))) {
    $byLetter = [ArxInitPin]::GetInfo($pair[0], 18, 24)
    $byGuid = [ArxInitPin]::GetInfo($pair[1], 18, 24)
    if (-not [Linq.Enumerable]::SequenceEqual($byLetter, $byGuid)) {
        throw ("Root {0} is not the object at its verified volume GUID path (code=ERR_ROOT_BINDING)." -f $pair[0])
    }
}

# Real filesystem access under THIS non-elevated, medium-integrity owner token, through the VERIFIED GUID roots.
# Deletion is strictly handle-based: the probe is created CreateNew + FileShare.None + DeleteOnClose
# (FILE_FLAG_DELETE_ON_CLOSE), so closing that one exclusive handle deletes exactly the created object, even after a
# write/read failure. There is NO pathname-based delete; the post-close residue check is read-only and fails closed.
foreach ($probeRoot in @($recipeGuidRoot, $prodGuidRoot)) {
    $probePath = $probeRoot + '\.arx-access-probe-' + [Guid]::NewGuid().ToString('N')
    $probeBytes = [Text.Encoding]::ASCII.GetBytes('arx-medium-owner-access-probe')
    $probeFailed = $false
    $probeCreated = $false
    $ps = $null
    try {
        $ps = [IO.FileStream]::new($probePath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
        $probeCreated = $true
        $ps.Write($probeBytes, 0, $probeBytes.Length)
        $ps.Flush($true)
        $null = $ps.Seek(0, [IO.SeekOrigin]::Begin)
        $back = [byte[]]::new($probeBytes.Length)
        if ($ps.Read($back, 0, $back.Length) -ne $back.Length -or -not [Linq.Enumerable]::SequenceEqual($back, $probeBytes)) {
            $probeFailed = $true
        }
    } catch {
        $probeFailed = $true
    } finally {
        # Closing the exclusive DeleteOnClose handle is the ONLY deletion mechanism.
        if ($null -ne $ps) { $ps.Dispose() }
    }
    # Read-only residue check: never deletes by name; only a confirmed missing leaf
    # (INVALID_FILE_ATTRIBUTES + ERROR_FILE_NOT_FOUND) passes. Any existing file, directory,
    # reparse point, or lookup error fails closed.
    if ($probeCreated -and -not [ArxInitPin]::IsConfirmedAbsentLeaf($probePath)) {
        throw ("Access probe entry could not be confirmed absent under the verified {0} root (code=ERR_MEDIUM_ACCESS_PROBE_RESIDUE)." -f $(if ($probeRoot -eq $recipeGuidRoot) { 'recipe' } else { 'production' }))
    }
    if ($probeFailed) {
        throw ("Medium owner token failed the real create/write/read/delete probe under the verified {0} root (code=ERR_MEDIUM_ACCESS_PROBE)." -f $(if ($probeRoot -eq $recipeGuidRoot) { 'recipe' } else { 'production' }))
    }
}
Write-Host '[PASS] Real medium-integrity owner create/write/read/delete access verified on the verified R:/P: roots.'

$rFree = [IO.DriveInfo]::new($recipeDrive).AvailableFreeSpace
if ($rFree -lt $WindowsRecipePeakBytes) {
    throw ("Recipe volume free space ({0:N2} GiB) is below 83 GiB Windows recipe PEAK." -f ($rFree / [double]$GiB))
}
Write-Host ("[PASS] Volumes, fence & 200 GiB cap verified ({0:N3} GiB <= 200 GiB; R: free {1:N2} GiB)." -f ($sumBytes / [double]$GiB), ($rFree / [double]$GiB))

# --- 6. Initialize stopped production store (activity.sqlite3 + activity.lock) -
$dbPath = Join-Path $prodRoot 'activity.sqlite3'
$lockPath = Join-Path $prodRoot 'activity.lock'
foreach ($sidecar in @('activity.sqlite3-wal', 'activity.sqlite3-journal', 'activity.sqlite3-shm')) {
    $scPath = Join-Path $prodRoot $sidecar
    if (Test-Path -LiteralPath $scPath) {
        throw "Disallowed SQLite sidecar already exists in production root: $scPath"
    }
}

$vmStoreSchemaSql = @'
PRAGMA journal_mode=DELETE;
PRAGMA synchronous=FULL;
PRAGMA temp_store=MEMORY;
PRAGMA foreign_keys=OFF;
PRAGMA max_page_count=1024;
BEGIN IMMEDIATE;

CREATE TABLE activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    actor TEXT NOT NULL CHECK(actor IN ('agent','daemon')),
    vm_owner TEXT CHECK(length(CAST(vm_owner AS BLOB)) BETWEEN 1 AND 64
        AND vm_owner NOT GLOB '*[^a-zA-Z0-9_-]*'),
    vm BLOB CHECK(length(vm)=16),
    action INTEGER NOT NULL CHECK(action BETWEEN 1 AND 24),
    started_ms INTEGER NOT NULL CHECK(started_ms BETWEEN 0 AND 253402300799999),
    status INTEGER NOT NULL DEFAULT 0 CHECK(status BETWEEN 0 AND 4),
    reason INTEGER CHECK(reason BETWEEN 1 AND 53),
    finished_ms INTEGER CHECK(finished_ms BETWEEN 0 AND 253402300799999),
    terminal_order INTEGER UNIQUE CHECK(terminal_order>0),
    cleanup_confirmed INTEGER CHECK(cleanup_confirmed IN (0,1)),
    publication_failure INTEGER CHECK(publication_failure BETWEEN 1 AND 17)
        CHECK(publication_failure IS NULL OR (action IN (15,16,17) AND status IN (1,2,3))),
    CHECK(vm IS NOT NULL OR action=11 OR status=4),
    CHECK(action NOT IN (13,14) OR status=4),
    CHECK((status=0)=(finished_ms IS NULL)),
    CHECK((status=0)=(terminal_order IS NULL)),
    CHECK((status=4)=(reason IS NOT NULL)),
    CHECK((actor='daemon')=(action IN (7,9,10,17,19)) AND (actor='agent' OR principal='arxd')),
    CHECK((vm_owner IS NOT NULL)=(action IN (7,10,17,19)))
) STRICT;
CREATE INDEX activity_principal ON activity(principal,id);
CREATE UNIQUE INDEX pending_vm ON activity(vm) WHERE status=0 AND (action<=6 OR action IN (12,18));

CREATE TABLE vm_retry_clock (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    high_water_ms INTEGER NOT NULL CHECK(high_water_ms BETWEEN 0 AND 253402300799999)
) STRICT;
INSERT INTO vm_retry_clock VALUES(1,0);

CREATE TABLE vm_operations (
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    request_key BLOB NOT NULL CHECK(length(request_key)=16),
    operation_id BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)) CHECK(length(operation_id)=16),
    vm BLOB CHECK(length(vm)=16),
    action INTEGER NOT NULL CHECK(action BETWEEN 1 AND 6 OR action IN (8,11,12,15,16,18)),
    activity_id INTEGER NOT NULL UNIQUE CHECK(activity_id>0),
    valid_through_ms INTEGER NOT NULL CHECK(valid_through_ms>=0),
    status INTEGER NOT NULL DEFAULT 0 CHECK(status BETWEEN 0 AND 3),
    lease_end_ms INTEGER CHECK(lease_end_ms BETWEEN 0 AND 253402300799999),
    binding_kind TEXT NOT NULL DEFAULT 'legacy_vm'
        CHECK(binding_kind IN ('legacy_vm','vm','template','recipe','snapshot')),
    subject_id BLOB CHECK(length(subject_id)=16),
    recipe_id TEXT CHECK(length(recipe_id) BETWEEN 1 AND 64
        AND length(recipe_id)=length(CAST(recipe_id AS BLOB))
        AND recipe_id NOT GLOB '*[^a-z0-9-]*'),
    recipe_digest BLOB CHECK(length(recipe_digest)=32),
    request_digest BLOB CHECK(length(request_digest)=32),
    script_result TEXT CHECK(script_result IN
        ('legacy','exited','unavailable','timed_out','launch_failed','terminated','interrupted')),
    script_exit_code INTEGER CHECK(script_exit_code BETWEEN 0 AND 4294967295),
    cleanup_confirmed INTEGER CHECK(cleanup_confirmed IN (0,1))
        CHECK(cleanup_confirmed IS NULL OR status BETWEEN 1 AND 3),
    failure_reason INTEGER CHECK(failure_reason BETWEEN 1 AND 17)
        CHECK(failure_reason IS NULL OR status IN (2,3)),
    snapshot_result BLOB CHECK(length(snapshot_result)=16)
        CHECK(snapshot_result IS NULL OR binding_kind='snapshot'),
    CHECK(action<>8 OR lease_end_ms IS NOT NULL),
    CHECK(lease_end_ms IS NULL OR action IN (1,8)),
    CHECK((action=11)=(vm IS NULL)),
    CHECK((action=11)=(binding_kind='recipe')),
    CHECK((binding_kind IN ('vm','template','snapshot'))=(subject_id IS NOT NULL)),
    CHECK((binding_kind='recipe')=(recipe_id IS NOT NULL)
        AND (binding_kind='recipe')=(recipe_digest IS NOT NULL)),
    CHECK(binding_kind NOT IN ('vm','template') OR (action IN (1,12))=(binding_kind='template')),
    CHECK(binding_kind NOT IN ('vm','snapshot') OR subject_id=vm),
    CHECK(binding_kind<>'snapshot' OR action IN (5,6,18)),
    CHECK(action<>18 OR binding_kind='snapshot'),
    CHECK((binding_kind IN ('template','snapshot'))=(request_digest IS NOT NULL)),
    CHECK(action=2 OR script_result IS NULL),
    CHECK(action<>2 OR status=0 OR script_result IS NOT NULL),
    CHECK(script_result IS NULL OR status<>0 OR script_result='legacy'),
    CHECK((script_result IS 'exited')=(script_exit_code IS NOT NULL)),
    PRIMARY KEY(principal,request_key)
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_templates (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    guest INTEGER NOT NULL CHECK(guest IN (1,2)),
    recipe_digest BLOB NOT NULL UNIQUE CHECK(length(recipe_digest)=32),
    disk_digest BLOB NOT NULL CHECK(length(disk_digest)=32),
    vars_digest BLOB NOT NULL CHECK(length(vars_digest)=32),
    bytes INTEGER NOT NULL CHECK(bytes>0)
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_instances (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    template BLOB NOT NULL REFERENCES vm_templates(id),
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    expires_ms INTEGER NOT NULL CHECK(expires_ms BETWEEN 0 AND 253402300799999),
    state INTEGER NOT NULL DEFAULT 0 CHECK(state BETWEEN 0 AND 4),
    cleanup_id INTEGER UNIQUE REFERENCES activity(id),
    cleanup_route TEXT
        CHECK(cleanup_route IN ('staging','lease','legacy_unknown'))
        CHECK(cleanup_route IS NULL OR state=4),
    dashboard_cpus INTEGER CHECK(dashboard_cpus BETWEEN 1 AND 1024),
    dashboard_memory INTEGER CHECK(dashboard_memory BETWEEN 1 AND 9007199254740991),
    CHECK(cleanup_id IS NULL OR state IN (3,4)),
    CHECK(state<>3 OR cleanup_id IS NOT NULL)
) STRICT, WITHOUT ROWID;
CREATE INDEX vm_expiry ON vm_instances(expires_ms,id);
CREATE INDEX vm_owner ON vm_instances(principal,id);
CREATE TRIGGER vm_cleanup_route AFTER UPDATE OF state ON vm_instances
    WHEN NEW.state=4 AND OLD.state<>4 AND NEW.cleanup_route IS NULL
    BEGIN
        UPDATE vm_instances SET cleanup_route=CASE WHEN OLD.state=0 THEN 'staging' ELSE 'lease' END
            WHERE id=NEW.id;
    END;

CREATE TABLE vm_tombstones (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    activity_id INTEGER NOT NULL UNIQUE REFERENCES activity(id),
    expired_at_ms INTEGER NOT NULL CHECK(expired_at_ms BETWEEN 0 AND 253402300799999)
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_snapshots (
    vm BLOB NOT NULL REFERENCES vm_instances(id) ON DELETE CASCADE,
    id BLOB NOT NULL CHECK(length(id)=16),
    ready INTEGER NOT NULL DEFAULT 0 CHECK(ready IN (0,1)),
    dashboard_created_ms INTEGER CHECK(dashboard_created_ms BETWEEN 0 AND 253402300799999),
    PRIMARY KEY(vm,id)
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_disk_claims (
    activity_id INTEGER PRIMARY KEY,
    vm BLOB NOT NULL REFERENCES vm_instances(id) ON DELETE CASCADE,
    snapshot BLOB,
    persistent INTEGER NOT NULL CHECK(persistent>=0),
    staging INTEGER NOT NULL CHECK(staging>=0),
    CHECK(persistent>0 OR staging>0),
    FOREIGN KEY(vm,snapshot) REFERENCES vm_snapshots(vm,id) ON DELETE CASCADE
) STRICT;

CREATE TABLE vm_build_intents (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    operation_id BLOB UNIQUE REFERENCES vm_operations(operation_id) ON DELETE SET NULL,
    recipe_id TEXT NOT NULL CHECK(length(recipe_id) BETWEEN 1 AND 64
        AND length(recipe_id)=length(CAST(recipe_id AS BLOB))
        AND recipe_id NOT GLOB '*[^a-z0-9-]*'),
    recipe_digest BLOB NOT NULL CHECK(length(recipe_digest)=32),
    staging_bytes INTEGER NOT NULL CHECK(staging_bytes>=0),
    template_id BLOB UNIQUE REFERENCES vm_templates(id),
    health_verified INTEGER NOT NULL DEFAULT 0 CHECK(health_verified IN (0,1)),
    state TEXT NOT NULL CHECK(state IN ('pending','sealed','pending_disposal','quarantined')),
    CHECK((state='sealed')=(template_id IS NOT NULL)),
    CHECK((state='sealed')=(staging_bytes=0)),
    CHECK(state<>'sealed' OR health_verified=1),
    CHECK(state<>'pending' OR operation_id IS NOT NULL)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX vm_pending_build ON vm_build_intents(recipe_digest) WHERE state='pending';

CREATE TABLE vm_state_host (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    id BLOB NOT NULL UNIQUE CHECK(length(id)=16)
) STRICT;
INSERT INTO vm_state_host VALUES(1,randomblob(16));

CREATE TABLE vm_static_instances (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    name TEXT NOT NULL UNIQUE CHECK(length(name) BETWEEN 1 AND 63
        AND length(name)=length(CAST(name AS BLOB))
        AND name NOT GLOB '*[^a-z0-9-]*' AND name NOT GLOB '-*' AND name NOT GLOB '*-'),
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    host BLOB NOT NULL REFERENCES vm_state_host(id) CHECK(length(host)=16),
    template BLOB NOT NULL CHECK(length(template)=16),
    source_generation BLOB NOT NULL CHECK(length(source_generation)=16),
    recipe_digest BLOB NOT NULL CHECK(length(recipe_digest)=32),
    disk_digest BLOB NOT NULL CHECK(length(disk_digest)=32),
    vars_digest BLOB NOT NULL CHECK(length(vars_digest)=32),
    state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 4),
    persistent INTEGER NOT NULL CHECK(persistent>0),
    staging INTEGER NOT NULL CHECK(staging>=0),
    publication_failure INTEGER CHECK(publication_failure BETWEEN 1 AND 17),
    origin_generation BLOB CHECK(length(origin_generation)=16),
    CHECK(state NOT IN (1,2) OR staging=0)
) STRICT, WITHOUT ROWID;
CREATE INDEX vm_static_owner ON vm_static_instances(principal,id);

CREATE TABLE vm_generations (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    build_id BLOB REFERENCES vm_build_intents(id),
    vm_id BLOB REFERENCES vm_instances(id),
    static_id BLOB REFERENCES vm_static_instances(id),
    generation INTEGER NOT NULL CHECK(generation>0),
    active INTEGER NOT NULL DEFAULT 0 CHECK(active IN (0,1)),
    CHECK((build_id IS NOT NULL)+(vm_id IS NOT NULL)+(static_id IS NOT NULL)=1),
    UNIQUE(build_id,generation),
    UNIQUE(vm_id,generation),
    UNIQUE(static_id,generation)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX vm_active_build_generation ON vm_generations(build_id) WHERE active=1;
CREATE UNIQUE INDEX vm_active_instance_generation ON vm_generations(vm_id) WHERE active=1;
CREATE UNIQUE INDEX vm_active_static_generation ON vm_generations(static_id) WHERE active=1;

CREATE TRIGGER vm_static_origin_on_activate AFTER UPDATE OF active ON vm_generations
    WHEN NEW.static_id IS NOT NULL AND NEW.active=1
    BEGIN UPDATE vm_static_instances SET origin_generation=NEW.id
        WHERE id=NEW.static_id AND origin_generation IS NULL; END;
CREATE TRIGGER vm_static_origin_immutable BEFORE UPDATE OF origin_generation ON vm_static_instances
    WHEN OLD.origin_generation IS NOT NULL AND NEW.origin_generation IS NOT OLD.origin_generation
    BEGIN SELECT RAISE(ABORT,'immutable static origin identity'); END;

CREATE TABLE vm_artifacts (
    generation_id BLOB NOT NULL REFERENCES vm_generations(id),
    role TEXT NOT NULL CHECK(role IN ('disk','vars','seed','verification_overlay','static_disk','static_vars')),
    object_key BLOB NOT NULL UNIQUE CHECK(length(object_key)=16),
    state TEXT NOT NULL CHECK(state IN
        ('planned','created','identified','sealed','active','pending_disposal','quarantined')),
    volume_id BLOB CHECK(length(volume_id)=8),
    directory_id BLOB CHECK(length(directory_id) IN (8,16)),
    file_id BLOB CHECK(length(file_id) IN (8,16)),
    content_digest BLOB CHECK(length(content_digest)=32),
    bytes INTEGER CHECK(bytes>0),
    CHECK((volume_id IS NULL)=(directory_id IS NULL)
        AND (volume_id IS NULL)=(file_id IS NULL)),
    CHECK(state NOT IN ('identified','sealed','active') OR file_id IS NOT NULL),
    CHECK(state<>'sealed' OR (content_digest IS NOT NULL AND bytes IS NOT NULL)),
    PRIMARY KEY(generation_id,role)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX vm_artifact_slot ON vm_artifacts(generation_id,role,object_key);

CREATE TRIGGER vm_test_disjoint BEFORE INSERT ON vm_instances
    WHEN EXISTS(SELECT 1 FROM vm_static_instances WHERE id=NEW.id)
    BEGIN SELECT RAISE(ABORT,'occupied VM identity'); END;
CREATE TRIGGER vm_static_disjoint BEFORE INSERT ON vm_static_instances
    WHEN EXISTS(SELECT 1 FROM vm_instances WHERE id=NEW.id)
      OR EXISTS(SELECT 1 FROM vm_tombstones WHERE id=NEW.id)
    BEGIN SELECT RAISE(ABORT,'occupied VM identity'); END;

CREATE TABLE vm_publication (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    vm BLOB NOT NULL REFERENCES vm_static_instances(id) CHECK(length(vm)=16),
    generation BLOB NOT NULL REFERENCES vm_generations(id) CHECK(length(generation)=16),
    boot BLOB NOT NULL CHECK(length(boot)=16),
    revision BLOB NOT NULL CHECK(length(revision)=32),
    tunnel TEXT NOT NULL CHECK(length(tunnel)=36),
    zone TEXT NOT NULL CHECK(length(zone)=32),
    credential_ref TEXT NOT NULL CHECK(length(credential_ref) BETWEEN 1 AND 240),
    nonce TEXT NOT NULL CHECK(length(nonce)=32),
    phase TEXT NOT NULL CHECK(phase IN ('publishing','published','revoking','cleanup_pending')),
    cleanup_reason INTEGER CHECK(cleanup_reason BETWEEN 1 AND 17)
) STRICT;

CREATE TABLE vm_publication_hosts (
    publication INTEGER NOT NULL DEFAULT 1 REFERENCES vm_publication(singleton) ON DELETE CASCADE
        CHECK(publication=1),
    position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 7),
    hostname TEXT NOT NULL UNIQUE CHECK(length(hostname) BETWEEN 3 AND 253),
    project_id TEXT CHECK(project_id IS NULL OR (length(project_id) BETWEEN 1 AND 24
        AND project_id NOT GLOB '*[^a-z0-9-]*')),
    service TEXT CHECK(service IS NULL OR (length(service) BETWEEN 1 AND 16
        AND service NOT GLOB '*[^a-z0-9-]*')),
    project_slot INTEGER CHECK(project_slot IS NULL OR project_slot BETWEEN 0 AND 7),
    service_index INTEGER CHECK(service_index IS NULL OR service_index BETWEEN 0 AND 3),
    route_slot INTEGER UNIQUE CHECK(route_slot IS NULL OR route_slot BETWEEN 0 AND 7),
    marker TEXT NOT NULL UNIQUE CHECK(length(marker)=32),
    post_possible INTEGER NOT NULL DEFAULT 0 CHECK(post_possible IN (0,1)),
    record TEXT CHECK(record IS NULL OR (length(record)=32 AND post_possible=1)),
    ambiguous INTEGER NOT NULL DEFAULT 0 CHECK(ambiguous IN (0,1)),
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK(state IN ('pending','verified','cleaned','cleanup_pending')),
    failure_reason INTEGER CHECK(failure_reason BETWEEN 1 AND 17),
    CHECK((project_id IS NULL)=(service IS NULL)
        AND (project_id IS NULL)=(project_slot IS NULL)
        AND (project_id IS NULL)=(service_index IS NULL)
        AND (project_id IS NULL)=(route_slot IS NULL)),
    CHECK(state<>'verified' OR (record IS NOT NULL AND ambiguous=0)),
    CHECK(ambiguous=0 OR post_possible=1),
    PRIMARY KEY(publication,position)
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_restore_points (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    vm BLOB REFERENCES vm_instances(id),
    static_vm BLOB REFERENCES vm_static_instances(id),
    host BLOB NOT NULL REFERENCES vm_state_host(id),
    name TEXT CHECK(length(name) BETWEEN 1 AND 48 AND name NOT GLOB '*[^a-z0-9-]*'
        AND name NOT GLOB '-*' AND name NOT GLOB '*-' AND name NOT GLOB '*--*'),
    captured_ms INTEGER NOT NULL CHECK(captured_ms BETWEEN 0 AND 253402300799999),
    state TEXT NOT NULL CHECK(state IN ('copying','ready','dirty_release','deleting','quarantined')),
    provenance BLOB NOT NULL CHECK(length(provenance)=16),
    generation BLOB NOT NULL UNIQUE REFERENCES vm_generations(id),
    lineage BLOB NOT NULL CHECK(length(lineage)=32),
    charge INTEGER NOT NULL CHECK(charge>0),
    CHECK((vm IS NOT NULL)+(static_vm IS NOT NULL)=1),
    CHECK(state<>'dirty_release' OR static_vm IS NOT NULL),
    CHECK(state<>'deleting' OR vm IS NOT NULL),
    UNIQUE(vm,name),
    UNIQUE(static_vm,name)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER vm_protected_restore_point BEFORE DELETE ON vm_restore_points
    WHEN OLD.static_vm IS NOT NULL AND OLD.state IN ('ready','dirty_release')
    BEGIN SELECT RAISE(ABORT,'protected static restore point'); END;

CREATE TABLE vm_snapshot_release (
    generation BLOB PRIMARY KEY REFERENCES vm_generations(id) ON DELETE CASCADE,
    epoch BLOB NOT NULL CHECK(length(epoch)=16),
    disposition TEXT CHECK(disposition IN ('clean','dirty'))
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_snapshot_work (
    activity INTEGER PRIMARY KEY CHECK(activity>0),
    vm BLOB REFERENCES vm_instances(id),
    static_vm BLOB REFERENCES vm_static_instances(id),
    action INTEGER NOT NULL CHECK(action IN (5,6,18)),
    target BLOB NOT NULL CHECK(length(target)=16),
    name TEXT CHECK(length(name) BETWEEN 1 AND 48 AND name NOT GLOB '*[^a-z0-9-]*'),
    displaced BLOB CHECK(length(displaced)=16),
    expected BLOB NOT NULL REFERENCES vm_generations(id),
    source BLOB NOT NULL REFERENCES vm_generations(id),
    candidate BLOB UNIQUE REFERENCES vm_generations(id),
    epoch BLOB NOT NULL CHECK(length(epoch)=16),
    lineage BLOB NOT NULL CHECK(length(lineage)=32),
    phase TEXT NOT NULL CHECK(phase IN ('copy','delete','abandoned','retire')),
    persistent INTEGER NOT NULL CHECK(persistent>=0),
    staging INTEGER NOT NULL CHECK(staging>=0),
    quarantine_audited INTEGER NOT NULL DEFAULT 0 CHECK(quarantine_audited IN (0,1)),
    CHECK((vm IS NOT NULL)+(static_vm IS NOT NULL)=1),
    CHECK((action=18)=(phase='delete')),
    CHECK((candidate IS NULL)=(phase IN ('delete','retire'))),
    CHECK(phase<>'retire' OR (vm IS NOT NULL AND action=6)),
    CHECK(phase<>'delete' OR (vm IS NOT NULL AND persistent=0 AND staging=0)),
    CHECK((displaced IS NOT NULL)=(static_vm IS NOT NULL AND action=6)),
    UNIQUE(vm),
    UNIQUE(static_vm)
) STRICT;

CREATE TABLE vm_snapshot_expiry (
    vm BLOB NOT NULL REFERENCES vm_instances(id),
    generation BLOB NOT NULL UNIQUE REFERENCES vm_generations(id),
    expiry INTEGER NOT NULL,
    PRIMARY KEY(vm,generation)
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_snapshot_reconciliation (
    activity_id INTEGER PRIMARY KEY REFERENCES activity(id) ON DELETE CASCADE,
    vm BLOB NOT NULL CHECK(length(vm)=16),
    generation BLOB NOT NULL CHECK(length(generation)=16),
    source_activity INTEGER CHECK(source_activity>0),
    expiry_activity INTEGER CHECK(expiry_activity>0),
    cause TEXT NOT NULL CHECK(cause IN
        ('retired','abandoned','orphan_copy','expiry_point','quarantined'))
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_compose_projects (
    vm BLOB NOT NULL REFERENCES vm_static_instances(id),
    project TEXT NOT NULL,
    desired TEXT NOT NULL DEFAULT 'none' CHECK(desired IN ('none','started','stopped','down')),
    recovery_id BLOB CHECK(length(recovery_id)=16),
    rendered_revision INTEGER CHECK(rendered_revision>0),
    rendered_release BLOB CHECK(length(rendered_release)=16),
    last_revision INTEGER NOT NULL DEFAULT 0 CHECK(last_revision>=0),
    committed INTEGER,
    committed_release BLOB,
    settled_generation BLOB,
    settled_boot INTEGER,
    observed TEXT,
    last_receipt TEXT,
    PRIMARY KEY(vm,project),
    FOREIGN KEY(vm,project,committed_release) REFERENCES vm_compose_releases(vm,project,id),
    FOREIGN KEY(vm,project,rendered_release) REFERENCES vm_compose_releases(vm,project,id),
    CHECK((rendered_revision IS NULL)=(rendered_release IS NULL)),
    CHECK((committed IS NULL)=(committed_release IS NULL))
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_compose_releases (
    vm BLOB NOT NULL,
    project TEXT NOT NULL,
    id BLOB NOT NULL CHECK(length(id)=16),
    digest TEXT NOT NULL CHECK(length(digest)=64),
    manifest BLOB NOT NULL CHECK(length(manifest) BETWEEN 1 AND 131072),
    PRIMARY KEY(vm,project,id),
    FOREIGN KEY(vm,project) REFERENCES vm_compose_projects(vm,project)
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_compose_volumes (
    vm BLOB NOT NULL,
    project TEXT NOT NULL,
    slot TEXT NOT NULL,
    uid INTEGER NOT NULL CHECK(uid>0),
    gid INTEGER NOT NULL CHECK(gid>0),
    charge INTEGER NOT NULL DEFAULT 1 CHECK(charge=1),
    PRIMARY KEY(vm,project,slot),
    FOREIGN KEY(vm,project) REFERENCES vm_compose_projects(vm,project)
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_compose_secrets (
    vm BLOB NOT NULL,
    project TEXT NOT NULL,
    slot TEXT NOT NULL,
    epoch INTEGER NOT NULL CHECK(epoch>0),
    reference BLOB NOT NULL UNIQUE CHECK(length(reference)=16),
    PRIMARY KEY(vm,project,slot,epoch),
    FOREIGN KEY(vm,project) REFERENCES vm_compose_projects(vm,project)
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_compose_release_epochs (
    vm BLOB NOT NULL, project TEXT NOT NULL, release BLOB NOT NULL, slot TEXT NOT NULL, epoch INTEGER NOT NULL,
    PRIMARY KEY(vm,project,release,slot,epoch),
    FOREIGN KEY(vm,project,release) REFERENCES vm_compose_releases(vm,project,id),
    FOREIGN KEY(vm,project,slot,epoch) REFERENCES vm_compose_secrets(vm,project,slot,epoch)
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_compose_boots (
    vm BLOB NOT NULL REFERENCES vm_static_instances(id), generation BLOB NOT NULL, boot INTEGER NOT NULL,
    retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0,1)),
    PRIMARY KEY(vm,generation,boot)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX vm_compose_current_boot ON vm_compose_boots(vm) WHERE retired=0;

CREATE TABLE vm_compose_compacted_keys (
    principal TEXT NOT NULL, request BLOB NOT NULL CHECK(length(request)=16),
    valid_through_ms INTEGER NOT NULL, PRIMARY KEY(principal,request)
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_compose_operations (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    principal TEXT NOT NULL,
    request BLOB NOT NULL CHECK(length(request)=16),
    vm BLOB NOT NULL,
    project TEXT NOT NULL,
    generation BLOB NOT NULL CHECK(length(generation)=16),
    boot INTEGER NOT NULL CHECK(boot>0),
    kind TEXT NOT NULL CHECK(kind IN ('deploy','start','stop','down')),
    release BLOB NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0),
    valid_through_ms INTEGER NOT NULL CHECK(valid_through_ms>=0),
    emergency INTEGER NOT NULL DEFAULT 0 CHECK(emergency IN (0,1)),
    activity_id INTEGER UNIQUE REFERENCES activity(id) ON DELETE SET NULL,
    sent INTEGER NOT NULL DEFAULT 0 CHECK(sent IN (0,1)),
    receipt TEXT,
    closed TEXT CHECK(closed IN ('refused','secret_failed','retired_boot','not_applied','compose_recovery_required')),
    secret_refs TEXT NOT NULL,
    secret_sent INTEGER NOT NULL DEFAULT 0 CHECK(secret_sent BETWEEN 0 AND 15),
    UNIQUE(principal,request),
    FOREIGN KEY(vm,project,release) REFERENCES vm_compose_releases(vm,project,id)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX vm_compose_emergency ON vm_compose_operations(vm,project) WHERE emergency=1;
CREATE UNIQUE INDEX vm_compose_inflight ON vm_compose_operations(vm,project) WHERE receipt IS NULL AND closed IS NULL;

CREATE TABLE vm_compose_backup_targets (
    vm BLOB NOT NULL,
    project TEXT NOT NULL,
    volume TEXT NOT NULL CHECK(length(volume) BETWEEN 1 AND 16),
    database TEXT NOT NULL CHECK(length(database) BETWEEN 1 AND 64),
    max_bytes INTEGER NOT NULL DEFAULT 536870912 CHECK(max_bytes BETWEEN 1 AND 536870912),
    PRIMARY KEY(vm,project),
    FOREIGN KEY(vm,project,volume) REFERENCES vm_compose_volumes(vm,project,slot)
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_compose_backups (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    operation_id BLOB NOT NULL UNIQUE CHECK(length(operation_id)=16),
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    vm BLOB NOT NULL REFERENCES vm_static_instances(id) CHECK(length(vm)=16),
    project TEXT NOT NULL,
    generation BLOB NOT NULL REFERENCES vm_generations(id) CHECK(length(generation)=16),
    boot INTEGER NOT NULL CHECK(boot>0),
    revision INTEGER NOT NULL CHECK(revision>0),
    volume TEXT NOT NULL CHECK(length(volume) BETWEEN 1 AND 16),
    database TEXT NOT NULL CHECK(length(database) BETWEEN 1 AND 64),
    state TEXT NOT NULL CHECK(state IN ('staging','settled','partial_uncertain','cleaned')),
    host_staging_charge INTEGER NOT NULL CHECK(host_staging_charge>=0),
    guest_staging_charge INTEGER NOT NULL CHECK(guest_staging_charge>=0),
    retained_charge INTEGER NOT NULL DEFAULT 0 CHECK(retained_charge>=0),
    size_bytes INTEGER CHECK(size_bytes IS NULL OR size_bytes BETWEEN 1 AND 536870912),
    sha256 BLOB CHECK(sha256 IS NULL OR length(sha256)=32),
    volume_id BLOB CHECK(volume_id IS NULL OR length(volume_id)=8),
    directory_id BLOB CHECK(directory_id IS NULL OR length(directory_id)=16),
    file_id BLOB CHECK(file_id IS NULL OR length(file_id)=16),
    created_ms INTEGER NOT NULL CHECK(created_ms BETWEEN 0 AND 253402300799999),
    settled_ms INTEGER CHECK(settled_ms IS NULL OR settled_ms BETWEEN 0 AND 253402300799999),
    namespace_tracked INTEGER NOT NULL DEFAULT 0 CHECK(namespace_tracked IN (0,1)),
    FOREIGN KEY(vm,project) REFERENCES vm_compose_projects(vm,project),
    CHECK((state='settled')=(settled_ms IS NOT NULL AND sha256 IS NOT NULL AND size_bytes IS NOT NULL AND retained_charge>0 AND host_staging_charge=0 AND guest_staging_charge=0)),
    CHECK(state<>'cleaned' OR (host_staging_charge=0 AND guest_staging_charge=0 AND retained_charge=0)),
    CHECK(state<>'partial_uncertain' OR (host_staging_charge>0 AND retained_charge=0))
) STRICT, WITHOUT ROWID;
CREATE INDEX vm_compose_backups_project ON vm_compose_backups(vm,project,state);

CREATE TRIGGER vm_compose_backups_no_delete BEFORE DELETE ON vm_compose_backups
WHEN OLD.state='settled' BEGIN
    SELECT RAISE(ABORT,'settled compose backup cannot be deleted');
END;
CREATE TRIGGER vm_compose_backups_no_unsettle BEFORE UPDATE ON vm_compose_backups
WHEN OLD.state='settled' BEGIN
    SELECT RAISE(ABORT,'settled compose backup is immutable');
END;

CREATE TABLE vm_compose_backup_ops (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    backup_id BLOB NOT NULL UNIQUE REFERENCES vm_compose_backups(id) CHECK(length(backup_id)=16),
    principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
        AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    request BLOB NOT NULL CHECK(length(request)=16),
    vm BLOB NOT NULL REFERENCES vm_static_instances(id) CHECK(length(vm)=16),
    project TEXT NOT NULL,
    generation BLOB NOT NULL REFERENCES vm_generations(id) CHECK(length(generation)=16),
    boot INTEGER NOT NULL CHECK(boot>0),
    revision INTEGER NOT NULL CHECK(revision>0),
    volume TEXT NOT NULL CHECK(length(volume) BETWEEN 1 AND 16),
    database TEXT NOT NULL CHECK(length(database) BETWEEN 1 AND 64),
    max_bytes INTEGER NOT NULL CHECK(max_bytes BETWEEN 1 AND 536870912),
    valid_through_ms INTEGER NOT NULL CHECK(valid_through_ms>=0),
    activity_id INTEGER UNIQUE REFERENCES activity(id) ON DELETE SET NULL,
    sent INTEGER NOT NULL DEFAULT 0 CHECK(sent IN (0,1)),
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','succeeded','failed','interrupted')),
    failure TEXT,
    UNIQUE(principal,request),
    FOREIGN KEY(vm,project) REFERENCES vm_compose_projects(vm,project),
    CHECK((status IN ('failed','interrupted'))=(failure IS NOT NULL))
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX vm_compose_backup_inflight ON vm_compose_backup_ops(vm,project) WHERE status='pending';

CREATE TRIGGER vm_compose_retire AFTER UPDATE OF state ON vm_static_instances
WHEN OLD.state IN (2,3) AND NEW.state=1 BEGIN
    UPDATE vm_compose_boots SET retired=1 WHERE vm=NEW.id AND retired=0;
    UPDATE vm_compose_projects SET recovery_id=(
        SELECT id FROM vm_compose_operations o WHERE o.vm=vm_compose_projects.vm AND o.project=vm_compose_projects.project
            AND o.kind='deploy' AND o.sent=1 AND o.receipt IS NULL AND o.closed IS NULL)
        WHERE vm=NEW.id AND recovery_id IS NULL;
    UPDATE vm_compose_operations SET closed='retired_boot'
        WHERE vm=NEW.id AND receipt IS NULL AND closed IS NULL;
    UPDATE vm_compose_backup_ops SET status='interrupted', failure='retired_boot'
        WHERE vm=NEW.id AND status='pending';
    UPDATE vm_compose_backups SET state='partial_uncertain', guest_staging_charge=0
        WHERE vm=NEW.id AND state='staging';
END;

CREATE TABLE vm_compose_backup_retirements (
    backup_id BLOB PRIMARY KEY REFERENCES vm_compose_backups(id) CHECK(length(backup_id)=16),
    owner TEXT NOT NULL CHECK(length(owner) BETWEEN 1 AND 184),
    started_ms INTEGER NOT NULL CHECK(started_ms BETWEEN 0 AND 253402300799999),
    finished_ms INTEGER CHECK(finished_ms BETWEEN started_ms AND 253402300799999),
    sha256 BLOB CHECK(sha256 IS NULL OR length(sha256)=32)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER vm_compose_backup_retirements_no_delete
BEFORE DELETE ON vm_compose_backup_retirements BEGIN
    SELECT RAISE(ABORT,'backup retirement audit cannot be deleted');
END;
CREATE TRIGGER vm_compose_backup_retirements_complete_only
BEFORE UPDATE ON vm_compose_backup_retirements WHEN
    OLD.finished_ms IS NOT NULL OR NEW.finished_ms IS NULL OR
    NEW.backup_id IS NOT OLD.backup_id OR NEW.owner IS NOT OLD.owner OR
    NEW.started_ms IS NOT OLD.started_ms OR NEW.sha256 IS NOT OLD.sha256
BEGIN
    SELECT RAISE(ABORT,'backup retirement audit is immutable');
END;

CREATE TABLE vm_native_generations (
    generation BLOB PRIMARY KEY REFERENCES vm_generations(id),
    host BLOB NOT NULL REFERENCES vm_state_host(id),
    origin TEXT NOT NULL CHECK(origin IN ('build','clone','restore')),
    protocol INTEGER NOT NULL CHECK(protocol=1),
    volume BLOB NOT NULL CHECK(length(volume)=8),
    production BLOB NOT NULL CHECK(length(production)=16),
    state TEXT NOT NULL CHECK(state IN ('intended','absent','directory','bound','quarantined')),
    directory BLOB CHECK(length(directory)=16 AND directory<>production),
    lease BLOB CHECK(length(lease)=16 AND lease<>production),
    disposal TEXT CHECK(disposal IN ('lease','directory','absent')),
    CHECK(state NOT IN ('intended','absent') OR directory IS NULL),
    CHECK((lease IS NOT NULL)=(state='bound')),
    CHECK(state NOT IN ('directory','bound') OR directory IS NOT NULL),
    CHECK(lease IS NULL OR lease<>directory),
    CHECK(disposal IS NULL OR state='bound')
) STRICT, WITHOUT ROWID;

CREATE TABLE vm_native_slots (
    generation BLOB NOT NULL REFERENCES vm_native_generations(generation),
    role TEXT NOT NULL CHECK(role IN ('disk','vars','seed','verification_overlay')),
    object_key BLOB NOT NULL UNIQUE CHECK(length(object_key)=16),
    state TEXT NOT NULL CHECK(state IN ('intended','absent','quarantined','identified','verified')),
    file BLOB CHECK(length(file)=16),
    bytes INTEGER CHECK(bytes BETWEEN 1 AND 44023414784),
    content_digest BLOB CHECK(length(content_digest)=32),
    disposal TEXT CHECK(disposal IN ('intended','absent')),
    CHECK((file IS NOT NULL)=(state IN ('identified','verified'))),
    CHECK((bytes IS NOT NULL)=(state='verified')),
    CHECK((content_digest IS NOT NULL)=(state='verified')),
    CHECK(disposal IS NULL OR file IS NOT NULL),
    PRIMARY KEY(generation,role),
    UNIQUE(generation,file),
    FOREIGN KEY(generation,role,object_key) REFERENCES vm_artifacts(generation_id,role,object_key)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER vm_native_origin BEFORE INSERT ON vm_native_generations
    WHEN NOT EXISTS(SELECT 1 FROM vm_generations g WHERE g.id=NEW.generation
        AND g.active=0 AND g.static_id IS NULL
        AND (NEW.origin='build')=(g.build_id IS NOT NULL))
    BEGIN SELECT RAISE(ABORT,'invalid native generation origin'); END;
CREATE TRIGGER vm_native_generation_scope BEFORE UPDATE ON vm_native_generations
    WHEN NEW.generation IS NOT OLD.generation OR NEW.host IS NOT OLD.host
      OR NEW.origin IS NOT OLD.origin OR NEW.protocol IS NOT OLD.protocol
      OR NEW.volume IS NOT OLD.volume OR NEW.production IS NOT OLD.production
      OR (OLD.directory IS NOT NULL AND NEW.directory IS NOT OLD.directory)
      OR (OLD.lease IS NOT NULL AND NEW.lease IS NOT OLD.lease)
    BEGIN SELECT RAISE(ABORT,'immutable native generation scope'); END;
CREATE TRIGGER vm_native_slot_scope BEFORE INSERT ON vm_native_slots
    WHEN NOT EXISTS(SELECT 1 FROM vm_native_generations
        WHERE generation=NEW.generation AND state='bound' AND disposal IS NULL)
    BEGIN SELECT RAISE(ABORT,'unbound native generation'); END;
CREATE TRIGGER vm_native_slot_identity BEFORE UPDATE ON vm_native_slots
    WHEN NEW.generation IS NOT OLD.generation OR NEW.role IS NOT OLD.role
      OR NEW.object_key IS NOT OLD.object_key
      OR (OLD.file IS NOT NULL AND NEW.file IS NOT OLD.file)
      OR (OLD.content_digest IS NOT NULL AND NEW.content_digest IS NOT OLD.content_digest)
    BEGIN SELECT RAISE(ABORT,'immutable native slot identity'); END;
CREATE TRIGGER vm_native_disposal_order BEFORE UPDATE OF disposal ON vm_native_generations
    WHEN NEW.disposal IS NOT NULL AND EXISTS(SELECT 1 FROM vm_native_slots
        WHERE generation=NEW.generation AND state<>'absent' AND disposal IS NOT 'absent')
    BEGIN SELECT RAISE(ABORT,'native slots remain'); END;
CREATE TRIGGER vm_native_artifact_identity BEFORE UPDATE ON vm_artifacts
    WHEN EXISTS(SELECT 1 FROM vm_native_slots WHERE object_key=OLD.object_key)
      AND (NEW.volume_id IS NOT NULL OR NEW.directory_id IS NOT NULL OR NEW.file_id IS NOT NULL)
      AND NOT EXISTS(SELECT 1 FROM vm_native_slots s
          JOIN vm_native_generations n ON n.generation=s.generation
          WHERE s.object_key=OLD.object_key AND s.object_key=NEW.object_key
            AND s.generation=NEW.generation_id AND s.role=NEW.role AND s.file IS NOT NULL
            AND NEW.file_id=s.file AND NEW.directory_id=n.directory AND NEW.volume_id=n.volume)
    BEGIN SELECT RAISE(ABORT,'native slot identity is fenced'); END;

CREATE TABLE vm_native_writer (
    generation BLOB PRIMARY KEY REFERENCES vm_native_generations(generation) ON DELETE CASCADE,
    epoch BLOB NOT NULL CHECK(length(epoch)=16),
    boot BLOB CHECK(length(boot)=32),
    database_file BLOB CHECK(length(database_file)=16),
    lock_file BLOB CHECK(length(lock_file)=16 AND lock_file<>database_file),
    protocol INTEGER NOT NULL CHECK(protocol=1),
    CHECK((boot IS NULL)=(database_file IS NULL) AND (boot IS NULL)=(lock_file IS NULL))
) STRICT, WITHOUT ROWID;
CREATE TRIGGER vm_native_writer_reservation AFTER INSERT ON vm_native_generations
    BEGIN INSERT INTO vm_native_writer(generation,epoch,protocol)
          VALUES(NEW.generation,NEW.generation,1); END;

PRAGMA user_version=17;
COMMIT;
PRAGMA foreign_keys=ON;
'@

$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if ($null -eq $pythonCmd) { $pythonCmd = Get-Command python3 -ErrorAction SilentlyContinue }
if ($null -eq $pythonCmd) {
    throw 'Python 3 (with built-in sqlite3) is required to initialize and verify activity.sqlite3.'
}

$pyVerifyScript = @'
import sqlite3, sys
db_path = sys.argv[1]
mode = sys.argv[2]
sql_path = sys.argv[3] if len(sys.argv) > 3 else None

if mode == 'init':
    with open(sql_path, 'r', encoding='utf-8') as f:
        sql = f.read()
    con = sqlite3.connect(db_path, isolation_level=None)
    try:
        con.executescript(sql)
    finally:
        con.close()

# Read-only immutable verification matching arx-vm-qualify read_store_host
uri = 'file:/' + db_path.replace('\\', '/').replace(' ', '%20') + '?immutable=1&mode=ro'
con = sqlite3.connect(uri, uri=True)
try:
    fk = con.execute('PRAGMA foreign_key_check').fetchall()
    if fk:
        raise SystemExit(f'foreign_key_check failed: {fk}')
    ic = con.execute('PRAGMA integrity_check').fetchone()
    if not ic or ic[0] != 'ok':
        raise SystemExit(f'integrity_check failed: {ic}')
    uv = con.execute('PRAGMA user_version').fetchone()[0]
    if uv != 17:
        raise SystemExit(f'unexpected user_version: {uv} (expected 17)')
    jm = con.execute('PRAGMA journal_mode').fetchone()[0].lower()
    if jm != 'delete':
        raise SystemExit(f'unexpected journal_mode: {jm} (expected delete)')
    rows = con.execute('SELECT length(id) FROM vm_state_host WHERE singleton=1').fetchall()
    if len(rows) != 1 or rows[0][0] != 16:
        raise SystemExit(f'vm_state_host invalid: {rows}')
finally:
    con.close()
print('SQLITE_OK')
'@

$pyPath = Join-Path $tmpDir ("arx-init-db-{0}.py" -f [Guid]::NewGuid().ToString('N'))
$sqlPath = Join-Path $tmpDir ("arx-schema-v17-{0}.sql" -f [Guid]::NewGuid().ToString('N'))
try {
    [IO.File]::WriteAllText($pyPath, $pyVerifyScript, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($sqlPath, $vmStoreSchemaSql, [Text.UTF8Encoding]::new($false))

    if (-not (Test-Path -LiteralPath $dbPath)) {
        $res = & $pythonCmd.Source $pyPath $dbPath 'init' $sqlPath 2>&1
        if ($LASTEXITCODE -ne 0 -or ($res -join "`n") -notmatch 'SQLITE_OK') {
            throw "Failed to initialize activity.sqlite3: $($res -join ' | ')"
        }
        Set-ProtectedFileDacl -Path $dbPath -Dacl (New-OwnerPrivateFileDacl)
        Write-Host "[PASS] Initialized P:\arx-prod\activity.sqlite3 (schema v17, vm_state_host present, journal_mode=DELETE)."
    } else {
        $null = Get-OrdinaryItem $dbPath
        $res = & $pythonCmd.Source $pyPath $dbPath 'verify' 2>&1
        if ($LASTEXITCODE -ne 0 -or ($res -join "`n") -notmatch 'SQLITE_OK') {
            throw "Existing activity.sqlite3 failed verification: $($res -join ' | ')"
        }
        if (Repair-InheritedOwnerPrivateDacl -Path $dbPath) {
            Write-Host '[PASS] Repaired inherited DACL on existing P:\arx-prod\activity.sqlite3 to owner-private protected (retry after earlier ACL failure).'
        }
        Write-Host "[PASS] Verified existing P:\arx-prod\activity.sqlite3 (contents left untouched)."
    }
} finally {
    Remove-Item -LiteralPath $pyPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $sqlPath -Force -ErrorAction SilentlyContinue
}

# Verify database size, owner-private ACL, and absence of sidecars
$dbItem = Get-OrdinaryItem $dbPath
if ($dbItem.Length -lt 512 -or $dbItem.Length -gt (128L * $MiB)) {
    throw "activity.sqlite3 length ($($dbItem.Length) B) outside [512 B, 128 MiB]."
}
Assert-OwnerPrivateAcl -Path $dbPath
foreach ($sidecar in @('activity.sqlite3-wal', 'activity.sqlite3-journal', 'activity.sqlite3-shm')) {
    if (Test-Path -LiteralPath (Join-Path $prodRoot $sidecar)) {
        throw "Disallowed SQLite sidecar present after initialization: $sidecar"
    }
}

# Create or verify activity.lock with owner-private ACL
if (-not (Test-Path -LiteralPath $lockPath)) {
    $lockStream = [IO.FileSystemAclExtensions]::Create(
        [IO.FileInfo]::new($lockPath),
        [IO.FileMode]::CreateNew,
        [Security.AccessControl.FileSystemRights]::Write,
        [IO.FileShare]::None,
        4096,
        [IO.FileOptions]::None,
        (New-OwnerPrivateFileAcl)
    )
    $lockStream.Dispose()
    Write-Host '[PASS] Created P:\arx-prod\activity.lock with owner-private protected ACL.'
} else {
    $null = Get-OrdinaryItem $lockPath
    Assert-OwnerPrivateAcl -Path $lockPath
    Write-Host '[PASS] Verified existing P:\arx-prod\activity.lock.'
}

$dbId = Get-ArxFileIdentity -Path $dbPath
$lockId = Get-ArxFileIdentity -Path $lockPath
if ($dbId.volume -ne $lockId.volume -or (($dbId.file -join ',') -ceq ($lockId.file -join ','))) {
    throw 'activity.sqlite3 and activity.lock must be distinct files on the production volume.'
}

# --- 7. Populate exact 6-field ScopedVolume objects into enrollment JSON ------
$enroll.storage = [ordered]@{
    recipe = [ordered]@{
        root             = $recipeRoot
        root_identity    = Get-ArxFileIdentity -Path $recipeRoot
        volume_identity  = Get-ArxFileIdentity -Path $recipeDrive
        volume_guid      = $liveRecipeGuid
        backing          = $recipeBacking
        backing_identity = Get-ArxFileIdentity -Path $recipeBacking
    }
    production = [ordered]@{
        root             = $prodRoot
        root_identity    = Get-ArxFileIdentity -Path $prodRoot
        volume_identity  = Get-ArxFileIdentity -Path $prodDrive
        volume_guid      = $liveProdGuid
        backing          = $prodBacking
        backing_identity = Get-ArxFileIdentity -Path $prodBacking
    }
}

$jsonText = ($enroll | ConvertTo-Json -Depth 16) + "`n"
if ($jsonText -match '<FILL_FROM_OWNER_ELEVATED>') {
    throw 'Enrollment output still contains unresolved <FILL_FROM_OWNER_ELEVATED> placeholder.'
}
$jsonBytes = [Text.UTF8Encoding]::new($false).GetBytes($jsonText)

if (Test-Path -LiteralPath $outFull) {
    $null = Get-OrdinaryItem $outFull
    Assert-OwnerPrivateAcl -Path $outFull
    [IO.File]::WriteAllBytes($outFull, $jsonBytes)
    Set-ProtectedFileDacl -Path $outFull -Dacl (New-EnrollmentOnlyFileDacl)
} else {
    $outStream = [IO.FileSystemAclExtensions]::Create(
        [IO.FileInfo]::new($outFull),
        [IO.FileMode]::CreateNew,
        [Security.AccessControl.FileSystemRights]::Write,
        [IO.FileShare]::None,
        4096,
        [IO.FileOptions]::None,
        (New-EnrollmentOnlyFileAcl)
    )
    try {
        $outStream.Write($jsonBytes, 0, $jsonBytes.Length)
        $outStream.Flush($true)
    } finally {
        $outStream.Dispose()
    }
}
Assert-OwnerPrivateAcl -Path $outFull

# Verify JSON round-trip parse cleanly
$null = Get-Content -LiteralPath $outFull -Raw -Encoding utf8 | ConvertFrom-Json -Depth 16
Write-Host "[PASS] Populated $outFull with live 6-field ScopedVolume objects (owner-private protected ACL verified)."

$pendingMatches = [regex]::Matches($jsonText, '<PENDING[^>]*>')
if ($pendingMatches.Count -gt 0) {
    $uniquePending = @($pendingMatches | ForEach-Object { $_.Value } | Sort-Object -Unique)
    Write-Host ("[INFO] Remaining non-storage placeholders to populate before --full-test ({0} unique):" -f $uniquePending.Count)
    foreach ($tag in $uniquePending) {
        Write-Host "       - $tag"
    }
} else {
    Write-Host '[PASS] Zero <PENDING...> placeholders remain in enrollment JSON.'
}
