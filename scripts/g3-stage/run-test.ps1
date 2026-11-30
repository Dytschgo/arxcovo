#Requires -Version 7.4
# Option B1 port. The G3 plan pins enrollment, release, evidence root and DNS helper.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]$Layout,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$EnrollmentSha256,
    [switch]$BeforeDns,
    [switch]$Execute
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$GiB = [int64]1024 * 1024 * 1024
$MiB = [int64]1024 * 1024
$KiB = [int64]1024
$DiskCapBytes = 270L * $GiB
$OuterFloorBytes = 50L * $GiB
$WindowsRecipePeakBytes = 83L * $GiB
$CFloorBytes = 20000000000L
$MaxEnrollmentBytes = 16384L
$ProvisionerExpectedSize = 13816L
$ProvisionerExpectedSha256 = '1c832f7047ce76ede0ff1f627a646f294cf0fa01df2d39a2877b72f77aaa1544'

$EnrollmentPath = $Layout.Root + '\private\test-enrollment.json'
$EvidenceRoot = $Layout.Root + '\test'
$ScratchRoot = $Layout.Root + '\scratch'
$MinDnsWindowMinutes = 150
if ($BeforeDns -and $Execute) { throw 'ERR_G3_PREFLIGHT_MODE' }

# Launch gate (inlined; formerly an external coordinator script): live-VM thresholds.
$GateMinFreeRamGiB = $Layout.FreeRamFloorBytes / $GiB
$GateMinFreeCommitGiB = 10.0
$GateBudget = [TimeSpan]::FromMinutes(5)
$DnsHelperPath = $Layout.Root + '\dns-window.ps1'
$DnsHelperSha256 = $Layout.Scripts['dns-window.ps1']
$DnsHelperMaxBytes = 262144L
$RunDeadlineMargin = [TimeSpan]::FromMinutes(5)

# Identities accepted in private DACLs (native held_private allowlist: owner, SYSTEM, Administrators).
$CurrentUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$SystemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$AdminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')

$NativeSource = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class ArxG3TestFs {
    [StructLayout(LayoutKind.Sequential)]
    struct UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    struct OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
    [StructLayout(LayoutKind.Sequential)]
    struct IO_STATUS_BLOCK { public IntPtr Status; public IntPtr Information; }
    [StructLayout(LayoutKind.Sequential)]
    struct FILE_ATTRIBUTE_TAG_INFO { public uint FileAttributes; public uint ReparseTag; }
    [StructLayout(LayoutKind.Sequential)]
    struct FILE_STANDARD_INFO { public long AllocationSize; public long EndOfFile; public uint NumberOfLinks; public byte DeletePending; public byte Directory; }

    [DllImport("ntdll.dll")]
    static extern int NtCreateFile(out SafeFileHandle FileHandle, uint DesiredAccess, ref OBJECT_ATTRIBUTES ObjectAttributes,
        out IO_STATUS_BLOCK IoStatusBlock, IntPtr AllocationSize, uint FileAttributes, uint ShareAccess,
        uint CreateDisposition, uint CreateOptions, IntPtr EaBuffer, uint EaLength);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int cls, out FILE_ATTRIBUTE_TAG_INFO info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int cls, out FILE_STANDARD_INFO info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileSizeEx(SafeFileHandle h, out long size);
    [DllImport("advapi32.dll")]
    static extern uint GetSecurityInfo(SafeFileHandle h, int objectType, uint securityInfo, out IntPtr owner, out IntPtr group,
        out IntPtr dacl, out IntPtr sacl, out IntPtr securityDescriptor);
    [DllImport("advapi32.dll")]
    static extern uint GetSecurityDescriptorLength(IntPtr securityDescriptor);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr p);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint QueryDosDeviceW(string deviceName, char[] targetPath, uint max);

    const uint FILE_LIST_DIRECTORY = 0x1, FILE_READ_DATA = 0x1, FILE_TRAVERSE = 0x20, FILE_READ_ATTRIBUTES = 0x80;
    const uint READ_CONTROL = 0x20000, SYNCHRONIZE = 0x100000;
    const uint FILE_SHARE_READ = 0x1, FILE_SHARE_WRITE = 0x2;
    const uint FILE_OPEN = 1, FILE_CREATE = 2;
    const uint FILE_DIRECTORY_FILE = 0x1, FILE_SYNCHRONOUS_IO_NONALERT = 0x20, FILE_NON_DIRECTORY_FILE = 0x40, FILE_OPEN_REPARSE_POINT = 0x200000;
    const uint OBJ_CASE_INSENSITIVE = 0x40;
    public const uint FILE_ADD_SUBDIRECTORY = 0x4;
    public const int STATUS_OBJECT_NAME_NOT_FOUND = unchecked((int)0xC0000034);
    public const int STATUS_OBJECT_NAME_COLLISION = unchecked((int)0xC0000035);

    static int Create(SafeFileHandle parent, string name, uint access, uint share, uint disposition, uint options, byte[] sd, out SafeFileHandle handle) {
        if (name == null || name.Length == 0 || name.Length > 255) { throw new ArgumentException("invalid component"); }
        IntPtr nameBuf = IntPtr.Zero, us = IntPtr.Zero, sdPtr = IntPtr.Zero;
        bool addRef = false;
        try {
            nameBuf = Marshal.StringToHGlobalUni(name);
            us = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
            UNICODE_STRING u = new UNICODE_STRING();
            u.Length = (ushort)(name.Length * 2); u.MaximumLength = (ushort)(name.Length * 2 + 2); u.Buffer = nameBuf;
            Marshal.StructureToPtr(u, us, false);
            if (sd != null) { sdPtr = Marshal.AllocHGlobal(sd.Length); Marshal.Copy(sd, 0, sdPtr, sd.Length); }
            IntPtr rootPtr = IntPtr.Zero;
            if (parent != null) { parent.DangerousAddRef(ref addRef); rootPtr = parent.DangerousGetHandle(); }
            OBJECT_ATTRIBUTES oa = new OBJECT_ATTRIBUTES();
            oa.Length = Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES)); oa.RootDirectory = rootPtr; oa.ObjectName = us;
            oa.Attributes = OBJ_CASE_INSENSITIVE; oa.SecurityDescriptor = sdPtr;
            IO_STATUS_BLOCK iosb;
            return NtCreateFile(out handle, access | SYNCHRONIZE, ref oa, out iosb, IntPtr.Zero, 0, share, disposition,
                options | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, IntPtr.Zero, 0);
        } finally {
            if (addRef) { parent.DangerousRelease(); }
            if (sdPtr != IntPtr.Zero) { Marshal.FreeHGlobal(sdPtr); }
            if (us != IntPtr.Zero) { Marshal.FreeHGlobal(us); }
            if (nameBuf != IntPtr.Zero) { Marshal.FreeHGlobal(nameBuf); }
        }
    }

    const uint DirAccess = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL;

    // Held directory handles do not share delete, so a held component cannot be renamed or removed.
    public static int OpenVolumeRootD(out SafeFileHandle h) {
        return Create(null, "\\??\\D:\\", DirAccess, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, FILE_DIRECTORY_FILE, null, out h);
    }
    public static int OpenDir(SafeFileHandle parent, string name, uint extraAccess, out SafeFileHandle h) {
        if (parent == null) { throw new ArgumentNullException("parent"); }
        return Create(parent, name, DirAccess | extraAccess, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, FILE_DIRECTORY_FILE, null, out h);
    }
    public static int CreateDirExclusive(SafeFileHandle parent, string name, byte[] sd, out SafeFileHandle h) {
        if (parent == null || sd == null) { throw new ArgumentNullException("parent/sd"); }
        return Create(parent, name, DirAccess, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_CREATE, FILE_DIRECTORY_FILE, sd, out h);
    }
    public static int OpenFileRead(SafeFileHandle parent, string name, out SafeFileHandle h) {
        if (parent == null) { throw new ArgumentNullException("parent"); }
        return Create(parent, name, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE, null, out h);
    }
    // { attributes, reparseTag, numberOfLinks, deletePending, directory }
    public static long[] Facts(SafeFileHandle h) {
        FILE_ATTRIBUTE_TAG_INFO tag; FILE_STANDARD_INFO std;
        if (!GetFileInformationByHandleEx(h, 9, out tag, (uint)Marshal.SizeOf(typeof(FILE_ATTRIBUTE_TAG_INFO)))) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
        if (!GetFileInformationByHandleEx(h, 1, out std, (uint)Marshal.SizeOf(typeof(FILE_STANDARD_INFO)))) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
        return new long[] { tag.FileAttributes, tag.ReparseTag, std.NumberOfLinks, std.DeletePending, std.Directory };
    }
    public static long Size(SafeFileHandle h) {
        long size;
        if (!GetFileSizeEx(h, out size)) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
        return size;
    }
    public static byte[] SecurityDescriptor(SafeFileHandle h) {
        IntPtr owner, group, dacl, sacl, sd;
        uint rc = GetSecurityInfo(h, 1, 0x1 | 0x4, out owner, out group, out dacl, out sacl, out sd);
        if (rc != 0) { throw new Win32Exception((int)rc); }
        try {
            uint len = GetSecurityDescriptorLength(sd);
            byte[] b = new byte[len];
            Marshal.Copy(sd, b, 0, (int)len);
            return b;
        } finally { LocalFree(sd); }
    }
    public static string DosDevice(string drive) {
        char[] buf = new char[1024];
        uint n = QueryDosDeviceW(drive, buf, (uint)buf.Length);
        if (n == 0) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
        int end = Array.IndexOf(buf, '\0');
        return new string(buf, 0, end < 0 ? (int)n : end);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, char[] buf, uint len, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern uint GetDriveTypeW(string root);
    public const uint VOLUME_NAME_GUID = 0x1, VOLUME_NAME_NT = 0x2, DRIVE_FIXED = 3;
    // Name of the object behind a HELD handle (binds volume checks to the opened root).
    public static string FinalPath(SafeFileHandle h, uint flags) {
        char[] buf = new char[1024];
        uint n = GetFinalPathNameByHandleW(h, buf, (uint)buf.Length, flags);
        if (n == 0) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
        if (n >= buf.Length) { throw new Win32Exception(122); }
        return new string(buf, 0, (int)n);
    }
    public static uint DriveType(string volumeGuidRoot) { return GetDriveTypeW(volumeGuidRoot); }
}

// Qualifier process lifetime. NOT a Job Object, and the launcher creates none: the native qualifier
// refuses to run inside any job (paused/native.rs cpu_scope -> ReserveCheck::QualifierInJob on every
// live admission) and owns its own child processes' lifetime. The qualifier is created suspended and
// its process handle is held from creation, so its PID cannot be reused while held. Before
// ResumeThread the launcher may terminate the never-resumed child; after ResumeThread it never
// terminates anything: it only waits on the held handle and reads the exit code and exit time.
public sealed class ArxG3TestLauncher : IDisposable {
    [StructLayout(LayoutKind.Sequential)]
    struct STARTUPINFOW {
        public int cb; public IntPtr lpReserved; public IntPtr lpDesktop; public IntPtr lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize; public int dwXCountChars; public int dwYCountChars;
        public int dwFillAttribute; public int dwFlags; public short wShowWindow; public short cbReserved2;
        public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessW(string app, System.Text.StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags,
        IntPtr env, string cwd, ref STARTUPINFOW si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool QueryFullProcessImageNameW(IntPtr h, uint flags, System.Text.StringBuilder name, ref int size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint ResumeThread(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetProcessTimes(IntPtr h, out long c, out long e, out long k, out long u);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);

    const uint CREATE_SUSPENDED = 0x4, CREATE_NEW_PROCESS_GROUP = 0x200, WAIT_OBJECT_0 = 0, WAIT_TIMEOUT = 0x102, PROCESS_NAME_NATIVE = 1;
    // CREATE_NEW_PROCESS_GROUP keeps the qualifier attached to the owner console (its witness prompts
    // still print there) but starts it with the process group's CTRL+C ignore attribute set, so a
    // physical Ctrl+C in the owner console is not delivered to it. Ctrl+Break is not isolated.
    public const uint CreationFlags = CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP;

    IntPtr process, thread;
    // Only for the caller's own diagnostics and tests; the launcher never prints it.
    public readonly uint Pid;

    ArxG3TestLauncher(PROCESS_INFORMATION pi) { process = pi.hProcess; thread = pi.hThread; Pid = (uint)pi.dwProcessId; }

    static void AppendQuoted(System.Text.StringBuilder sb, string a) {
        if (a.Length > 0 && a.IndexOfAny(new char[] { ' ', '\t', '\n', '\v', '"' }) < 0) { sb.Append(a); return; }
        sb.Append('"');
        for (int i = 0; ; i++) {
            int bs = 0;
            while (i < a.Length && a[i] == '\\') { bs++; i++; }
            if (i == a.Length) { sb.Append('\\', bs * 2); break; }
            if (a[i] == '"') { sb.Append('\\', bs * 2 + 1); sb.Append('"'); }
            else { sb.Append('\\', bs); sb.Append(a[i]); }
        }
        sb.Append('"');
    }

    // Like Process.Start with UseShellExecute = false and no redirection (handle inheritance on, so the
    // owner console's standard handles reach the qualifier), but CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP with an exact
    // application path and no PATH search. The drive-letter path is kept: CreateProcessW refuses
    // \\?\Volume{GUID}\ image paths (ERROR_INVALID_PARAMETER), and the qualifier requires a drive-letter
    // current_exe() for its release pin. The caller binds the image with ImageNativePath() before Resume().
    public static ArxG3TestLauncher StartSuspended(string app, string[] args, string cwd) {
        if (app == null || app.Length == 0 || app.IndexOf('"') >= 0 || app.IndexOf('\0') >= 0) { throw new ArgumentException("invalid application path"); }
        System.Text.StringBuilder cmd = new System.Text.StringBuilder();
        cmd.Append('"').Append(app).Append('"');
        foreach (string a in args) {
            if (a == null || a.IndexOf('\0') >= 0) { throw new ArgumentException("invalid argument"); }
            cmd.Append(' ');
            AppendQuoted(cmd, a);
        }
        if (cmd.Length >= 32767) { throw new ArgumentException("command line too long"); }
        STARTUPINFOW si = new STARTUPINFOW();
        si.cb = Marshal.SizeOf(typeof(STARTUPINFOW));
        PROCESS_INFORMATION pi;
        if (!CreateProcessW(app, cmd, IntPtr.Zero, IntPtr.Zero, true, CreationFlags, IntPtr.Zero, cwd, ref si, out pi)) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        return new ArxG3TestLauncher(pi);
    }

    // True until the child is resumed or terminated before resume.
    public bool Suspended { get { return thread != IntPtr.Zero; } }

    // NT image name of the created process (\Device\HarddiskVolumeN\...), readable while suspended.
    public string ImageNativePath() {
        System.Text.StringBuilder sb = new System.Text.StringBuilder(1024);
        int size = sb.Capacity;
        if (!QueryFullProcessImageNameW(process, PROCESS_NAME_NATIVE, sb, ref size)) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
        return sb.ToString(0, size);
    }

    // Lets the child run. Returns false (the thread handle is kept, so the child stays a never-resumed
    // child the caller must terminate with TerminateSuspendedAndConfirm) if ResumeThread failed.
    public bool Resume() {
        if (thread == IntPtr.Zero) { throw new InvalidOperationException("not suspended"); }
        if (ResumeThread(thread) == 0xFFFFFFFF) { return false; }
        CloseHandle(thread); thread = IntPtr.Zero;
        return true;
    }

    // Pre-resume refusal only: ends the never-resumed child. Returns true only when (a) the held process
    // handle is already signaled (WaitForSingleObject(h, 0) == WAIT_OBJECT_0), or (b) TerminateProcess
    // returns true AND the handle is then signaled within waitMs. An unsignaled handle whose
    // TerminateProcess call fails returns false. The thread handle is released; the process handle stays
    // held until Dispose.
    public bool TerminateSuspendedAndConfirm(int waitMs) {
        if (thread == IntPtr.Zero) { throw new InvalidOperationException("not a suspended, never-resumed process"); }
        bool signaled = false;
        if (process != IntPtr.Zero) {
            if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0) {
                signaled = true;
            } else {
                bool terminated = TerminateProcess(process, 1);
                signaled = terminated && WaitForSingleObject(process, (uint)Math.Max(0, waitMs)) == WAIT_OBJECT_0;
            }
        }
        CloseHandle(thread); thread = IntPtr.Zero;
        return signaled;
    }

    public bool WaitExit(int ms) {
        uint r = WaitForSingleObject(process, (uint)Math.Max(0, ms));
        if (r == WAIT_OBJECT_0) { return true; }
        if (r == WAIT_TIMEOUT) { return false; }
        throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    public long ExitCode() {
        uint code;
        if (!GetExitCodeProcess(process, out code)) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
        return code;
    }

    // Kernel exit time (UTC FILETIME) of the exited qualifier.
    public long ExitTimeUtc() {
        long c, e, k, u;
        if (!GetProcessTimes(process, out c, out e, out k, out u)) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
        if (e == 0) { throw new InvalidOperationException("process has not exited"); }
        return e;
    }

    // A never-resumed child (stop request or failure before resume) is terminated without ever running.
    // A resumed qualifier is never terminated here: only its handles are released.
    public void Dispose() {
        if (thread != IntPtr.Zero) {
            if (process != IntPtr.Zero) { TerminateProcess(process, 1); WaitForSingleObject(process, 5000); }
            CloseHandle(thread); thread = IntPtr.Zero;
        }
        if (process != IntPtr.Zero) { CloseHandle(process); process = IntPtr.Zero; }
        GC.SuppressFinalize(this);
    }

    // A lost, never-resumed child is still terminated instead of being left suspended.
    ~ArxG3TestLauncher() { Dispose(); }
}
'@
$NativeTypeName = 'ArxG3TestFs'
$NativeLauncherTypeName = 'ArxG3TestLauncher'
if (-not ($NativeTypeName -as [type]) -or -not ($NativeLauncherTypeName -as [type])) { Add-Type -TypeDefinition $NativeSource -Language CSharp }
$Native = $NativeTypeName -as [type]
$NativeLauncher = $NativeLauncherTypeName -as [type]

# Local (not $script:) so a scriptblock invocation never writes the caller's script/global scope.
$PreflightFailures = [Collections.Generic.List[string]]::new()
$PreflightWarnings = [Collections.Generic.List[string]]::new()

function Add-Pass([string]$Msg) { Write-Host "[PASS] $Msg" }
function Add-Warn([string]$Msg) { $PreflightWarnings.Add($Msg); Write-Host "[WARN] $Msg" }
function Add-Fail([string]$Msg) { $PreflightFailures.Add($Msg); Write-Host "[FAIL] $Msg" }

function Test-IsElevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-LowerHex([object]$Value, [int]$Length) {
    return ($Value -is [string]) -and ($Value -cmatch "^[0-9a-f]{$Length}$")
}

function Format-NtStatus([int]$Status) {
    $name = switch ($Status) {
        -1073741772 { 'OBJECT_NAME_NOT_FOUND' }
        -1073741771 { 'OBJECT_NAME_COLLISION' }
        -1073741766 { 'OBJECT_PATH_NOT_FOUND' }
        -1073741790 { 'ACCESS_DENIED' }
        -1073741757 { 'SHARING_VIOLATION' }
        -1073741565 { 'NOT_A_DIRECTORY' }
        -1073741638 { 'FILE_IS_A_DIRECTORY' }
        default { 'NTSTATUS' }
    }
    return ('{0} 0x{1:X8}' -f $name, $Status)
}

# Syntax-only: a plain, absolute, canonical D:\ path; returns @{ Problem; Parts }.
function Get-DPathSyntax([object]$Path) {
    $bad = { param($m) @{ Problem = $m; Parts = @() } }
    if ($Path -isnot [string] -or [string]::IsNullOrWhiteSpace($Path)) { return (& $bad 'path is empty or not a string') }
    if ($Path.Length -gt 240) { return (& $bad 'path is too long') }
    if (-not [IO.Path]::IsPathFullyQualified($Path)) { return (& $bad 'path is not absolute') }
    if ($Path -cnotmatch '^[D]:\\[^:*?"<>|/]*[^\\:*?"<>|/ .]$') { return (& $bad 'path is not a plain D:\ path') }
    if ([IO.Path]::GetFullPath($Path) -cne $Path) { return (& $bad 'path is not canonical') }
    $parts = @($Path.Substring(3).Split('\'))
    foreach ($p in $parts) {
        if ([string]::IsNullOrEmpty($p) -or $p -ceq '.' -or $p -ceq '..' -or $p.EndsWith('.') -or $p.EndsWith(' ') -or $p.Length -gt 255) {
            return (& $bad 'path has an invalid component')
        }
    }
    return @{ Problem = $null; Parts = $parts }
}

# Stat-only report (no I/O custody): plain D:\ path with no reparse point at any existing level.
function Get-DPathProblem([object]$Path, [switch]$MustExist, [ValidateSet('Any', 'File', 'Directory')][string]$Kind = 'Any') {
    $syn = Get-DPathSyntax -Path $Path
    if ($syn.Problem) { return $syn.Problem }
    $cur = 'D:'
    for ($i = 0; $i -lt $syn.Parts.Count; $i++) {
        $cur = $cur + '\' + $syn.Parts[$i]
        $isLeaf = ($i -eq $syn.Parts.Count - 1)
        $attr = $null
        try { $attr = [IO.File]::GetAttributes($cur) } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { $attr = $null }
        if ($null -eq $attr) {
            if ($isLeaf -and -not $MustExist) { return $null }
            return 'path component does not exist'
        }
        if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return 'path contains a reparse point (junction/symlink/mount point)' }
        $isDir = (($attr -band [IO.FileAttributes]::Directory) -ne 0)
        if (-not $isLeaf -and -not $isDir) { return 'path ancestor is not a directory' }
        if ($isLeaf -and $Kind -eq 'File' -and $isDir) { return 'path is a directory, expected a file' }
        if ($isLeaf -and $Kind -eq 'Directory' -and -not $isDir) { return 'path is a file, expected a directory' }
    }
    return $null
}

function Close-HandleList([object]$Handles) {
    foreach ($h in @($Handles)) { if ($null -ne $h) { $h.Dispose() } }
}

function Assert-HandleKind([object]$Handle, [bool]$ExpectDirectory) {
    $f = $Native::Facts($Handle)
    if ((($f[0] -band 0x400) -ne 0) -or $f[1] -ne 0) { throw 'path contains a reparse point (junction/symlink/mount point)' }
    if ($f[3] -ne 0) { throw 'path object is pending deletion' }
    $isDir = (($f[0] -band 0x10) -ne 0)
    if ($ExpectDirectory -and -not $isDir) { throw 'path component is not a directory' }
    if (-not $ExpectDirectory -and $isDir) { throw 'path is a directory, expected a file' }
    return $f
}

# Binds the volume checks to the HELD D:\ root handle: the opened object must be the root of the
# device that D: names (QueryDosDevice), a local \Device\HarddiskVolumeN, and the volume GUID path
# of that same opened object must report a fixed drive.
function Assert-DRootHandle([object]$Handle) {
    $dev = $Native::DosDevice('D:')
    if ($dev -cnotmatch '^\\Device\\HarddiskVolume[0-9]+$') { throw 'D: is not a local hard-disk volume' }
    if ($Native::FinalPath($Handle, $Native::VOLUME_NAME_NT) -cne ($dev + '\')) { throw 'opened D:\ root is not the verified local hard-disk volume' }
    $guidRoot = $Native::FinalPath($Handle, $Native::VOLUME_NAME_GUID)
    if ($guidRoot -cnotmatch '^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$') { throw 'opened D:\ root has no volume GUID path' }
    if ($Native::DriveType($guidRoot) -ne $Native::DRIVE_FIXED) { throw 'D: is not a fixed local drive' }
}

# Opens D:\ and then each directory component relative to the previous held handle (no reparse
# traversal). Returns a List of held handles; the last one is the leaf directory. The caller
# disposes them with Close-HandleList.
function Open-DDirectoryParts([string[]]$Parts, [uint32]$LeafExtraAccess = 0) {
    $handles = [Collections.Generic.List[object]]::new()
    try {
        $h = $null
        $st = $Native::OpenVolumeRootD([ref]$h)
        if ($st -ne 0) { throw ('cannot open D:\ ({0})' -f (Format-NtStatus $st)) }
        $handles.Add($h)
        $null = Assert-HandleKind -Handle $h -ExpectDirectory $true
        Assert-DRootHandle -Handle $h
        for ($i = 0; $i -lt $Parts.Count; $i++) {
            $extra = if ($i -eq $Parts.Count - 1) { $LeafExtraAccess } else { [uint32]0 }
            $h = $null
            $st = $Native::OpenDir($handles[$handles.Count - 1], $Parts[$i], $extra, [ref]$h)
            if ($st -ne 0) { throw ('cannot open a path component ({0})' -f (Format-NtStatus $st)) }
            $handles.Add($h)
            $null = Assert-HandleKind -Handle $h -ExpectDirectory $true
        }
        return , $handles
    } catch {
        Close-HandleList $handles
        throw
    }
}

function Open-DDirectory([string]$Path, [uint32]$LeafExtraAccess = 0) {
    $syn = Get-DPathSyntax -Path $Path
    if ($syn.Problem) { throw $syn.Problem }
    return , (Open-DDirectoryParts -Parts $syn.Parts -LeafExtraAccess $LeafExtraAccess)
}

# Anchored read-only file open: @{ Chain = held parent handles; File = held file handle;
# Facts = long[] }. The file handle shares read only, so no writer can open it while held.
function Open-DFile([string]$Path, [switch]$RequireSingleLink) {
    $syn = Get-DPathSyntax -Path $Path
    if ($syn.Problem) { throw $syn.Problem }
    $parentParts = if ($syn.Parts.Count -gt 1) { [string[]]$syn.Parts[0..($syn.Parts.Count - 2)] } else { [string[]]@() }
    $chain = Open-DDirectoryParts -Parts $parentParts
    $fh = $null
    try {
        $st = $Native::OpenFileRead($chain[$chain.Count - 1], $syn.Parts[$syn.Parts.Count - 1], [ref]$fh)
        if ($st -ne 0) { throw ('cannot open file ({0})' -f (Format-NtStatus $st)) }
        $facts = Assert-HandleKind -Handle $fh -ExpectDirectory $false
        if ($RequireSingleLink -and $facts[2] -ne 1) { throw 'file has more than one hard link' }
        return @{ Chain = $chain; File = $fh; Facts = $facts }
    } catch {
        if ($null -ne $fh) { $fh.Dispose() }
        Close-HandleList $chain
        throw
    }
}

function Close-DFile([object]$Opened) {
    if ($null -eq $Opened) { return }
    if ($null -ne $Opened.File) { $Opened.File.Dispose() }
    Close-HandleList $Opened.Chain
}

# Owner = current user; DACL present (protected with -RequireProtected); every ACE is either
# access-denied or a plain access-allowed ACE for owner/SYSTEM/Administrators (mirrors native
# private_descriptor). Returns $null or a typed problem string.
function Get-PrivateSdProblem([byte[]]$Sd, [switch]$RequireProtected) {
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($Sd, 0)
    if ($null -eq $raw.Owner -or -not $raw.Owner.Equals($CurrentUserSid)) { return 'owner is not the current user' }
    if ($null -eq $raw.DiscretionaryAcl) { return 'DACL is null' }
    if ($RequireProtected -and (($raw.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0)) {
        return 'DACL is not protected'
    }
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($ace -is [Security.AccessControl.CommonAce] -and -not $ace.IsCallback) {
            if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessDenied) { continue }
            if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed) {
                $sid = $ace.SecurityIdentifier
                if ($sid.Equals($CurrentUserSid) -or $sid.Equals($SystemSid) -or $sid.Equals($AdminsSid)) { continue }
                return 'DACL allows a non-allowlisted identity'
            }
        }
        return 'DACL contains an unsupported ACE type'
    }
    return $null
}

# Final security descriptor for new private directories: owner = current user, protected DACL,
# FullControl for owner/SYSTEM/Administrators inherited by everything created inside.
function New-PrivateDirectorySd {
    $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    $ds = [Security.AccessControl.DirectorySecurity]::new()
    $ds.SetOwner($CurrentUserSid)
    $ds.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($CurrentUserSid, $SystemSid, $AdminsSid)) {
        $ds.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $sid, [Security.AccessControl.FileSystemRights]::FullControl, $inherit,
                [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow))
    }
    return , $ds.GetSecurityDescriptorBinaryForm()
}

# Exactly the three allow ACEs written by New-PrivateDirectorySd, protected, owner = current user.
function Get-ExactPrivateDirSdProblem([byte[]]$Sd) {
    $p = Get-PrivateSdProblem -Sd $Sd -RequireProtected
    if ($p) { return $p }
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($Sd, 0)
    $sids = @($raw.DiscretionaryAcl | ForEach-Object { $_.SecurityIdentifier.Value } | Sort-Object)
    $want = @($CurrentUserSid.Value, $SystemSid.Value, $AdminsSid.Value) | Sort-Object
    if (($sids -join ',') -cne ($want -join ',')) { return 'DACL is not exactly owner/SYSTEM/Administrators' }
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed -or $ace.AccessMask -ne 0x1F01FF) { return 'DACL entry is not an owner-private FullControl allow' }
    }
    return $null
}

function Get-HeldStreamSha256([IO.Stream]$Stream) {
    $Stream.Position = 0
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Stream)).ToLowerInvariant()
}

# Reads exactly the file's current size (bounded) from the anchored handle.
function Read-HeldFileBytes([object]$Opened, [int64]$MaxBytes) {
    $len = [int64]$Native::Size($Opened.File)
    if ($len -le 0 -or $len -gt $MaxBytes) { throw ('file size is outside (0, {0} B]' -f $MaxBytes) }
    $fs = [IO.FileStream]::new($Opened.File, [IO.FileAccess]::Read)
    $b = [byte[]]::new($len)
    $fs.ReadExactly($b)
    if ($fs.ReadByte() -ne -1) { throw 'file grew while being read' }
    return , $b
}

# Schema check that never prints unknown key names (enrollment text): only fixed expected names
# and a count of unexpected keys.
function Test-KeysExact([pscustomobject]$Obj, [string[]]$ExpectedKeys, [string]$Label) {
    $actual = @($Obj.PSObject.Properties.Name)
    $missing = @($ExpectedKeys | Where-Object { $_ -cnotin $actual })
    $extraCount = @($actual | Where-Object { $_ -cnotin $ExpectedKeys }).Count
    if ($missing.Count -gt 0 -or $extraCount -gt 0) {
        Add-Fail ("{0}: ERR_ENROLLMENT_SCHEMA (missing expected=[{1}], unexpected_keys count={2})" -f $Label, ($missing -join ','), $extraCount)
        return $false
    }
    return $true
}

# Typed, non-throwing read of an enrollment integer: returns [int64] only for a JSON integer
# (Int32/Int64, or an integral Decimal inside the Int64 range), else $null. Never converts other
# types, so a malformed value cannot reach a conversion error message.
function Get-EnrollmentInt64([object]$Value) {
    if ($Value -is [int] -or $Value -is [long]) { return [int64]$Value }
    if ($Value -is [decimal] -and $Value -ge [decimal][int64]::MinValue -and $Value -le [decimal][int64]::MaxValue -and [decimal]::Truncate($Value) -eq $Value) {
        return [int64]$Value
    }
    return $null
}

function Test-FileIdentityObject([object]$Obj, [string]$Label) {
    if ($null -eq $Obj -or $Obj -isnot [pscustomobject]) {
        Add-Fail "$Label must be a FileIdentity object { volume, file }."
        return $false
    }
    if (-not (Test-KeysExact -Obj $Obj -ExpectedKeys @('volume', 'file') -Label $Label)) {
        return $false
    }
    $isValidU64 = (
        ($Obj.volume -is [int] -or $Obj.volume -is [long] -or $Obj.volume -is [uint64] -or $Obj.volume -is [decimal] -or $Obj.volume -is [bigint]) -and
        ([bigint]$Obj.volume -ge [bigint]::Zero) -and ([bigint]$Obj.volume -le [bigint][uint64]::MaxValue)
    )
    if (-not $isValidU64) {
        Add-Fail "$Label.volume must be an unsigned 64-bit integer."
        return $false
    }
    if ($null -eq $Obj.file -or @($Obj.file).Count -ne 16) {
        Add-Fail "$Label.file must be a 16-byte array."
        return $false
    }
    foreach ($b in @($Obj.file)) {
        $bv = Get-EnrollmentInt64 $b
        if ($null -eq $bv -or $bv -lt 0 -or $bv -gt 255) {
            Add-Fail "${Label}: ERR_ENROLLMENT_SCHEMA (file must contain 16 integer bytes 0..255; value not shown)."
            return $false
        }
    }
    return $true
}

function Test-ScopedVolume([object]$Obj, [string]$Label) {
    if ($null -eq $Obj -or $Obj -isnot [pscustomobject]) {
        Add-Fail "$Label must be a ScopedVolume object (not a string placeholder)."
        return $null
    }
    $ok = Test-KeysExact -Obj $Obj -ExpectedKeys @(
        'root', 'root_identity', 'volume_identity', 'volume_guid', 'backing', 'backing_identity'
    ) -Label $Label
    if (-not $ok) { return $null }

    $null = Test-FileIdentityObject -Obj $Obj.root_identity -Label "$Label.root_identity"
    $null = Test-FileIdentityObject -Obj $Obj.volume_identity -Label "$Label.volume_identity"
    $null = Test-FileIdentityObject -Obj $Obj.backing_identity -Label "$Label.backing_identity"

    if ($Obj.volume_guid -isnot [string] -or $Obj.volume_guid -notmatch '^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$') {
        Add-Fail "$Label.volume_guid is not a canonical Windows volume GUID path."
    }
    if ($Obj.root -isnot [string] -or -not (Test-Path -LiteralPath $Obj.root -PathType Container)) {
        Add-Fail "$Label.root directory does not exist on disk."
    } else {
        $rItem = Get-Item -LiteralPath $Obj.root -Force
        if ($rItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            Add-Fail "$Label.root must not be a reparse point."
        }
    }
    $backingBytes = $null
    $bProblem = Get-DPathProblem -Path $Obj.backing -MustExist -Kind File
    if ($bProblem) {
        Add-Fail "$Label.backing VHDX rejected: $bProblem."
    } else {
        $backingBytes = [int64](Get-Item -LiteralPath $Obj.backing -Force).Length
    }
    return $backingBytes
}

# Declared size bound first (no open); then anchored open; observed size bound and digest are
# read through the same held handle.
function Test-PinnedAsset([object]$Obj, [string]$Label, [int64]$MaxBytes, [bool]$DoHash, [string]$RequiredLeaf = '') {
    if ($null -eq $Obj -or $Obj -isnot [pscustomobject]) {
        Add-Fail "$Label must be a { path, size, sha256 } object."
        return $false
    }
    if (-not (Test-KeysExact -Obj $Obj -ExpectedKeys @('path', 'size', 'sha256') -Label $Label)) {
        return $false
    }
    $p = $Obj.path
    $syn = Get-DPathSyntax -Path $p
    if ($syn.Problem) {
        Add-Fail "$Label.path rejected: $($syn.Problem)."
        return $false
    }
    if ($RequiredLeaf -and ($syn.Parts[$syn.Parts.Count - 1].ToLowerInvariant() -cne $RequiredLeaf.ToLowerInvariant())) {
        Add-Fail "$Label.path basename must be '$RequiredLeaf'."
        return $false
    }
    if (-not (Test-LowerHex -Value $Obj.sha256 -Length 64)) {
        Add-Fail "$Label.sha256 must be 64 lowercase hex digits."
        return $false
    }
    $expectedSize = Get-EnrollmentInt64 $Obj.size
    if ($null -eq $expectedSize) {
        Add-Fail "${Label}: ERR_ENROLLMENT_SCHEMA (size must be an integer byte count; value not shown)."
        return $false
    }
    if ($expectedSize -le 0 -or $expectedSize -gt $MaxBytes) {
        Add-Fail "$Label.size is outside the allowed range (0, $MaxBytes B]; not opened or hashed."
        return $false
    }
    $opened = $null
    try {
        try {
            $opened = Open-DFile -Path $p -RequireSingleLink
        } catch {
            Add-Fail ("{0}.path rejected: {1}." -f $Label, $_.Exception.Message)
            return $false
        }
        $observed = [int64]$Native::Size($opened.File)
        if ($observed -gt $MaxBytes) {
            Add-Fail "$Label on-disk size exceeds the allowed bound; not hashed."
            return $false
        }
        if ($observed -ne $expectedSize) {
            Add-Fail ("{0}: ERR_ASSET_SIZE_MISMATCH (observed={1} bytes; enrolled size not shown); not hashed." -f $Label, $observed)
            return $false
        }
        if ($DoHash) {
            $fs = [IO.FileStream]::new($opened.File, [IO.FileAccess]::Read)
            if ((Get-HeldStreamSha256 -Stream $fs) -cne $Obj.sha256) {
                Add-Fail "${Label}: on-disk SHA-256 mismatch against enrolled digest."
                return $false
            }
        }
    } finally {
        Close-DFile $opened
    }
    Add-Pass ("{0} verified ({1:N0} B{2})." -f $Label, $expectedSize, ($(if ($DoHash) { ', SHA-256 OK' } else { ', hash skipped' })))
    return $true
}

# Verifies the DNS recovery task with the reviewed helper's own verification functions, loaded
# from its SHA-256-pinned held bytes. Returns @{ Ok; Text; ExpiresUtc }. Fails closed on any
# missing, unreadable, disabled or mismatching task; there is no override.
function Test-DnsRecoveryTask([object]$WitnessIpv4, [int]$MinMinutes) {
    $fail = { param($m) @{ Ok = $false; Text = "DNS recovery task unverified: $m (code=ERR_DNS_TASK_UNVERIFIED). Run Step 3 (after resources are free) and retry."; ExpiresUtc = $null } }
    if ($WitnessIpv4 -isnot [string] -or [string]::IsNullOrWhiteSpace($WitnessIpv4)) { return (& $fail 'enrollment DNS witness unavailable') }
    $helperBytes = $null
    $opened = $null
    try {
        $opened = Open-DFile -Path $DnsHelperPath -RequireSingleLink
        $helperBytes = Read-HeldFileBytes -Opened $opened -MaxBytes $DnsHelperMaxBytes
    } catch {
        return (& $fail ('reviewed DNS helper could not be read: {0}' -f $_.Exception.Message))
    } finally {
        Close-DFile $opened
    }
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($helperBytes)).ToLowerInvariant() -cne $DnsHelperSha256) {
        return (& $fail 'reviewed DNS helper SHA-256 mismatch')
    }
    $tk = $null; $pe = $null
    $hAst = [System.Management.Automation.Language.Parser]::ParseInput([Text.UTF8Encoding]::new($false, $true).GetString($helperBytes), [ref]$tk, [ref]$pe)
    if ($pe.Count -ne 0) { return (& $fail 'reviewed DNS helper did not parse') }
    foreach ($fnName in @('Get-OptionalTaskProp', 'New-PinnedLauncherScript', 'Find-WatchdogScheduledTask', 'Get-WatchdogTaskSpec', 'Test-WatchdogTaskMatches')) {
        $defs = @($hAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $fnName }, $false))
        if ($defs.Count -ne 1) { return (& $fail 'reviewed DNS helper function set mismatch') }
        . ([scriptblock]::Create($defs[0].Extent.Text))
    }
    $Attempt = $Layout.Attempt
    $Adapter = $Layout.Adapter
    $OwnerSid = $Layout.OwnerSid
    $RuntimeScriptPath = "D:\ArxcovoG3Dns-$Attempt\dns-window.ps1"
    $ScriptPinnedPath = $DnsHelperPath
    $TaskName = "ArxcovoG3Dns-$Attempt"

    $task = $null
    try {
        $task = Find-WatchdogScheduledTask -QueryTask { Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop }
    } catch {
        return (& $fail 'task lookup failed or is not readable from this non-elevated token')
    }
    if ($null -eq $task) { return (& $fail 'task is missing') }
    $state = if ($null -ne $task.PSObject.Properties['State']) { [string]$task.State } else { '' }
    if ($state -in @('Disabled', '1') -or $null -eq $task.PSObject.Properties['Settings'] -or $null -eq $task.Settings -or $task.Settings.Enabled -ne $true) {
        return (& $fail 'task is disabled')
    }
    $userId = if ($null -ne $task.PSObject.Properties['Principal'] -and $null -ne $task.Principal) { [string]$task.Principal.UserId } else { '' }
    if ($userId -notin @('SYSTEM', 'NT AUTHORITY\SYSTEM', 'S-1-5-18')) { return (& $fail 'task principal is not SYSTEM') }
    $desc = if ($null -ne $task.PSObject.Properties['Description']) { [string]$task.Description } else { '' }
    $m = [regex]::Match($desc, ('^' + [regex]::Escape($TaskName) + ' receipt_id=([0-9a-f]{32}) start=([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z) sha256=' + $DnsHelperSha256 + '$'))
    if (-not $m.Success) { return (& $fail 'task description does not match the reviewed helper') }
    $actions = @($task.Actions)
    if ($actions.Count -ne 1) { return (& $fail 'task action count mismatch') }
    $exe = [string]$actions[0].Execute
    $selfPwsh = [Environment]::ProcessPath
    if (-not $exe.StartsWith('C:\Program Files\PowerShell\', [StringComparison]::OrdinalIgnoreCase) -or
        -not $exe.EndsWith('\pwsh.exe', [StringComparison]::OrdinalIgnoreCase) -or
        -not $exe.Equals($selfPwsh, [StringComparison]::OrdinalIgnoreCase)) {
        return (& $fail 'task action is not this PowerShell 7 pwsh.exe')
    }
    $spec = Get-WatchdogTaskSpec -PwshExePath $exe -ExpectedSha256 $DnsHelperSha256 -TaskReceiptId $m.Groups[1].Value -WitnessIp $WitnessIpv4 -StartBoundaryUtc $m.Groups[2].Value
    if (-not (Test-WatchdogTaskMatches -TaskObj $task -ExpectedSpec $spec)) {
        return (& $fail 'task settings, triggers or restore action do not match the reviewed helper')
    }
    $expires = [DateTimeOffset]::ParseExact($m.Groups[2].Value, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
    $remaining = ($expires - [DateTimeOffset]::UtcNow).TotalMinutes
    if ($remaining -lt $MinMinutes) {
        return @{ Ok = $false; ExpiresUtc = $expires; Text = ("DNS window has {0:N1} min left (< {1} min required) (code=ERR_DNS_WINDOW_SHORT). Run Step 5 (-Restore), free resources, then re-run Step 3 with -TimeoutMinutes 180." -f $remaining, $MinMinutes) }
    }
    return @{ Ok = $true; ExpiresUtc = $expires; Text = ("Verified enabled SYSTEM DNS recovery task (reviewed helper match); DNS window has {0:N1} min left (>= {1} min)." -f $remaining, $MinMinutes) }
}

function Get-LaunchGateSample {
    $sample = Get-G3Reserves $Layout -MeasureOnly
    $reservesOk = $true
    try { Assert-G3Reserves $sample $Layout } catch { $reservesOk = $false }
    return @{
        Ok   = $reservesOk
        Text = ("free RAM {0:N1} GiB, free commit {1:N1} GiB, C: {2:N2} GB" -f
            ($sample.free_ram_bytes / $GiB), ($sample.free_commit_bytes / $GiB), ($sample.c_free_bytes / 1e9))
    }
}

function Write-G3RamPreflight($Layout, [double]$FreeRamGiB, [double]$TotalRamGiB, [double]$FreeCommitGiB) {
    try { Assert-G3WaiverCurrent $Layout.OwnerWaiver }
    catch {
        Add-Fail 'The pinned owner RAM waiver is outside its UTC validity window (code=ERR_G3_OWNER_WAIVER_WINDOW).'
        return
    }
    $launchFloorGiB = $Layout.FreeRamFloorBytes / 1GB
    # Keep the one-GiB preflight warning band without falling below the owner reserve.
    $preflightFloorGiB = [Math]::Max(($G3OwnerRamReserve / 1GB), ($launchFloorGiB - 1.0))
    if ($FreeRamGiB -lt $preflightFloorGiB) {
        Add-Fail ("Live free RAM {0:N2} GiB < {1:N2} GiB required by G3 preflight. Pause concurrent workloads before running --full-test." -f $FreeRamGiB, $preflightFloorGiB)
        return
    }
    Add-Pass ("Live free RAM {0:N2} GiB / {1:N2} GiB total (>= {2:N2} GiB preflight floor; free commit {3:N2} GiB)." -f $FreeRamGiB, $TotalRamGiB, $preflightFloorGiB, $FreeCommitGiB)
    if ($FreeRamGiB -lt ($preflightFloorGiB + 1.0)) {
        Add-Warn ("Free RAM headroom above the {0:N1} GiB preflight floor is below 1.0 GiB. The -Execute launch gate requires at least {1:N1} GiB free." -f $preflightFloorGiB, $launchFloorGiB)
    }
}

# Monotonic, fail-closed wait: elapsed time is checked BEFORE starting each sample (no new sample
# once the budget is spent) and AFTER it (a sample read at or past the budget never passes); each
# sleep is capped by the remaining budget.
function Invoke-LaunchGate([TimeSpan]$Budget, [scriptblock]$Sample, [scriptblock]$Elapsed, [scriptblock]$Sleep) {
    $last = 'no sample taken'
    while ($true) {
        $before = [TimeSpan](& $Elapsed)
        if ($before -ge $Budget) {
            throw ("Launch gate TIMEOUT after {0:N0} s before starting a new sample (last: {1}); nothing was launched." -f $before.TotalSeconds, $last)
        }
        $s = & $Sample
        $last = $s.Text
        $after = [TimeSpan](& $Elapsed)
        if ($after -ge $Budget) {
            throw ("Launch gate TIMEOUT after {0:N0} s ({1}); nothing was launched." -f $after.TotalSeconds, $s.Text)
        }
        if ($s.Ok) {
            Write-Host ("Launch gate: clear ({0})." -f $s.Text)
            return $s
        }
        Write-Host ("Launch gate: waiting ({0})..." -f $s.Text)
        $remainingMs = ($Budget - $after).TotalMilliseconds
        $sleepMs = [Math]::Max(1.0, [Math]::Min([double](15000 + (Get-Random -Maximum 15000)), $remainingMs))
        & $Sleep ([int][Math]::Ceiling($sleepMs))
    }
}

# Launch-boundary admission from ONE wall-clock sample (taken after the caller's Stopwatch started):
# at least MinMinutes must remain before the verified watchdog fires. On the Stopwatch, the window
# stays >= MinMinutes while Elapsed <= MinWindowSlack, and the run budget (remainder - margin) ends no
# later than CutoffUtc (= watchdog - margin) because time before the sample is charged too.
function Get-LaunchAdmission([DateTimeOffset]$ExpiresUtc, [DateTimeOffset]$NowUtc, [int]$MinMinutes, [TimeSpan]$Margin) {
    $left = $ExpiresUtc - $NowUtc
    if ($left.TotalMinutes -lt $MinMinutes) {
        return @{ Ok = $false; Budget = [TimeSpan]::Zero; MinWindowSlack = [TimeSpan]::Zero; CutoffUtc = ($ExpiresUtc - $Margin); Text = ("DNS window has {0:N1} min left at the launch boundary (< {1} min required) (code=ERR_DNS_WINDOW_SHORT). Run Step 5 (-Restore), free resources, then re-run Step 3 with -TimeoutMinutes 180." -f $left.TotalMinutes, $MinMinutes) }
    }
    return @{
        Ok             = $true
        Budget         = ($left - $Margin)
        MinWindowSlack = ($left - [TimeSpan]::FromMinutes($MinMinutes))
        CutoffUtc      = ($ExpiresUtc - $Margin)
        Text           = ("DNS window has {0:N1} min left at the launch boundary (>= {1} min)." -f $left.TotalMinutes, $MinMinutes)
    }
}

# Pre-resume refusal: ends the never-resumed child and throws the refusal stating ONLY what was
# observed on its held process handle. No PID is printed: the child never ran, its image may not be
# the pinned qualifier, and it may already have exited, so no PID is ever offered for manual ending.
function Stop-SuspendedChild([object]$Proc, [string]$Refusal, [string]$EvidenceDir) {
    $exitConfirmed = $false
    try { $exitConfirmed = [bool]$Proc.TerminateSuspendedAndConfirm(5000) } catch { $exitConfirmed = $false }
    if ($exitConfirmed) {
        throw ("{0}; suspended process never ran; exit confirmed. Evidence directory '{1}' is consumed." -f $Refusal, $EvidenceDir)
    }
    throw ("{0}; suspended process never ran; exit NOT confirmed - inspect Task Manager for any suspended instance before retrying (Details tab: Status 'Suspended', Command line naming evidence directory '{1}'). Never end other processes, other qemu processes or existing VMs. Evidence directory '{1}' is consumed." -f $Refusal, $EvidenceDir)
}

# Starts the qualifier SUSPENDED and waits under ONE monotonic deadline carried in $Watch, which the
# caller started before the launch-boundary admission sample, so admission and creation count. While
# the child is still suspended (none of its code has run), the launcher verifies that its NT image name
# is the held, verified file, and immediately before ResumeThread re-checks that no stop (Ctrl+C) was
# requested, that the window is still >= 150 minutes (Elapsed <= MinWindowSlack) and that the budget is
# not spent; on any refusal the suspended child is terminated without ever being resumed.
# After ResumeThread the launcher only waits on the held handle: an exit counts as timely only if it was
# observed before the monotonic budget AND its readable kernel exit time is not after CutoffUtc. On
# budget expiry, a late or unreadable exit, a wait failure or a stop request the resumed qualifier is
# NEVER terminated: its handle is released and it keeps running (it owns its children's cleanup).
# Returns @{ TimedOut; ExitCode; State } with State 'exited', 'running', 'late' or 'unknown'.
function Invoke-QualifierWithDeadline {
    [CmdletBinding()]
    param(
        [string]$ApplicationPath, [string[]]$Arguments, [string]$WorkingDirectory, [string]$ExpectedImageNtPath, [string]$EvidenceDir,
        [TimeSpan]$Budget, [TimeSpan]$MinWindowSlack, [DateTimeOffset]$CutoffUtc, $Watch,
        [int]$PollMs = 1000, [scriptblock]$OnStarted = $null, [scriptblock]$Starter = $null, [scriptblock]$CheckBeforeResume = { $true }
    )
    if ($Watch.Elapsed -gt $MinWindowSlack -or ($Budget - $Watch.Elapsed) -le [TimeSpan]::Zero) {
        throw 'Refusing launch: fewer than 150 minutes of DNS window remained before process creation (code=ERR_DNS_WINDOW_SHORT); nothing was launched.'
    }
    $proc = $null
    try {
        # Direct assignment (not pipeline output), so a stop request cannot drop the created handle.
        if ($null -ne $Starter) { $proc = & $Starter $ApplicationPath $Arguments $WorkingDirectory } else { $proc = $NativeLauncher::StartSuspended($ApplicationPath, $Arguments, $WorkingDirectory) }
        if ($null -ne $OnStarted) { & $OnStarted $proc }
        $image = $null
        try { $image = [string]$proc.ImageNativePath() } catch { $image = $null }
        # Launch boundary: nothing of the qualifier has executed yet.
        $lastWindow = & $CheckBeforeResume
        $atResume = $Watch.Elapsed
        $refusal = $null
        if ($null -eq $image -or -not [string]::Equals($image, $ExpectedImageNtPath, [StringComparison]::OrdinalIgnoreCase)) {
            $refusal = 'Refusing launch: the created process image is not the held, verified arx-vm-qualify.exe (code=ERR_QUALIFIER_IMAGE_MISMATCH)'
        } elseif ($PSCmdlet.Stopping) {
            $refusal = 'Launch cancelled before the qualifier ran (code=ERR_QUALIFY_LAUNCH_CANCELLED)'
        } elseif (-not $lastWindow -or $atResume -gt $MinWindowSlack) {
            $refusal = 'Refusing launch: fewer than 150 minutes of DNS window remained when process creation finished (code=ERR_DNS_WINDOW_SHORT)'
        } elseif ($atResume -ge $Budget) {
            $refusal = 'Refusing launch: the DNS-window cutoff passed during process creation (code=ERR_QUALIFY_DNS_DEADLINE)'
        }
        if ($null -eq $refusal -and -not [bool]$proc.Resume()) {
            $refusal = 'Refusing launch: the suspended qualifier could not be resumed (code=ERR_QUALIFIER_RESUME_FAILED)'
        }
        if ($null -ne $refusal) { Stop-SuspendedChild -Proc $proc -Refusal $refusal -EvidenceDir $EvidenceDir }

        # Resumed: from here on the launcher never terminates the qualifier; it only waits and reads.
        while ($true) {
            $remaining = $Budget - $Watch.Elapsed
            if ($remaining -le [TimeSpan]::Zero) { break }
            $slice = [int][Math]::Max(1.0, [Math]::Min([double]$PollMs, [Math]::Ceiling($remaining.TotalMilliseconds)))
            $exited = $false
            try { $exited = [bool]$proc.WaitExit($slice) } catch { return @{ TimedOut = $true; ExitCode = $null; State = 'unknown' } }
            if ($exited) {
                $seenAt = $Watch.Elapsed
                $exitUtc = $null
                try { $exitUtc = [DateTimeOffset]::FromFileTime([int64]$proc.ExitTimeUtc()) } catch { $exitUtc = $null }
                if ($seenAt -lt $Budget -and $null -ne $exitUtc -and $exitUtc -le $CutoffUtc) {
                    return @{ TimedOut = $false; ExitCode = $proc.ExitCode(); State = 'exited' }
                }
                return @{ TimedOut = $true; ExitCode = $null; State = 'late' }
            }
        }
        $state = 'running'
        try { if ([bool]$proc.WaitExit(0)) { $state = 'late' } } catch { $state = 'unknown' }
        return @{ TimedOut = $true; ExitCode = $null; State = $state }
    } finally {
        # Never resumed (stop request or failure before resume): Dispose terminates the suspended child,
        # which never ran. Resumed: Dispose only releases the handles; the qualifier keeps running.
        if ($null -ne $proc) { $proc.Dispose() }
    }
}

# Reopens the qualifier through a held anchored chain and re-verifies its length and SHA-256 on the
# held file handle, then reads the held file's NT name for the suspended-image check. Runs $Prepare
# (evidence directory), then at the launch boundary starts ONE monotonic stopwatch, runs $Admit
# (fresh task verification and the minimum-window check from a wall-clock sample taken after the
# stopwatch started) and starts the qualifier. The parent chain and file handle stay held through
# hashing, process creation and the whole wait; both are released in finally. Returns @{ Run; EvidenceDir }.
function Invoke-HeldQualifierRun([string]$QualifierPath, [int64]$ExpectedSize, [string]$ExpectedSha256, [string]$WorkingDirectory,
    [scriptblock]$Prepare, [scriptblock]$Admit, [int]$PollMs = 1000, [scriptblock]$OnStarted = $null) {
    $qOpen = $null
    try {
        try {
            $qOpen = Open-DFile -Path $QualifierPath -RequireSingleLink
        } catch {
            throw ("Refusing launch: qualifier path rejected: {0}." -f $_.Exception.Message)
        }
        if ($ExpectedSize -gt (128L * $MiB) -or [int64]$Native::Size($qOpen.File) -ne $ExpectedSize) {
            throw 'Refusing launch: arx-vm-qualify.exe length changed after preflight.'
        }
        $qfs = [IO.FileStream]::new($qOpen.File, [IO.FileAccess]::Read)
        if ((Get-HeldStreamSha256 -Stream $qfs) -cne $ExpectedSha256) {
            throw 'Refusing launch: arx-vm-qualify.exe SHA-256 changed after preflight.'
        }
        $heldImage = $Native::FinalPath($qOpen.File, $Native::VOLUME_NAME_NT)
        Write-Host '[PASS] arx-vm-qualify.exe re-verified (length + SHA-256) through the held anchored launch handle; its parent chain stays held through launch.'

        $prep = & $Prepare
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $adm = & $Admit
        if (-not $adm.Ok) {
            throw ("Refusing launch: {0} Nothing was launched; evidence directory '{1}' is consumed." -f $adm.Text, $prep.EvidenceDir)
        }
        Write-Host ("[PASS] {0}" -f $adm.Text)
        Write-Host ("Launching: '{0}' {1} (hard deadline in {2:N1} min, 5 min before the DNS watchdog fires)" -f $QualifierPath, (($prep.Arguments | ForEach-Object { "'$_'" }) -join ' '), ($adm.Budget - $watch.Elapsed).TotalMinutes)
        $run = Invoke-QualifierWithDeadline -ApplicationPath $QualifierPath -Arguments $prep.Arguments -WorkingDirectory $WorkingDirectory -ExpectedImageNtPath $heldImage `
            -EvidenceDir $prep.EvidenceDir -Budget $adm.Budget -MinWindowSlack $adm.MinWindowSlack -CutoffUtc $adm.CutoffUtc -Watch $watch -PollMs $PollMs -OnStarted $OnStarted -CheckBeforeResume { (Test-DnsRecoveryTask -WitnessIpv4 $witnessDns -MinMinutes $MinDnsWindowMinutes).Ok }
        return @{ Run = $run; EvidenceDir = $prep.EvidenceDir }
    } finally {
        Close-DFile $qOpen
    }
}

# Fixed, honest deadline diagnostic. The launcher never terminates a resumed qualifier and prints no PID.
function Format-DeadlineError([string]$State, [string]$EvidenceDir) {
    $what = switch ($State) {
        'running' { 'arx-vm-qualify --full-test was still running when the DNS-window run budget expired (5 minutes before the DNS watchdog fires)' }
        'late' { 'arx-vm-qualify --full-test exited, but not in time: its exit was observed at or after the DNS-window run budget, or its kernel exit time was after the cutoff (5 minutes before the DNS watchdog fires) or unreadable' }
        default { 'the launcher could not observe whether arx-vm-qualify --full-test finished before the DNS-window run budget expired; treat it as still running' }
    }
    return ("{0} (code=ERR_QUALIFY_DNS_DEADLINE). The qualifier owns its child-process cleanup. Use Status to confirm its exit. The SYSTEM watchdog restores Ethernet IPv4 DNS at expiry. Follow the G3 run sheet to confirm restoration and reconcile this attempt before starting a fresh one. The consumed evidence directory is '{1}'." -f $what, $EvidenceDir)
}

function New-EvidenceDirName {
    $stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmssZ', [Globalization.CultureInfo]::InvariantCulture)
    $suffix = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(4)).ToLowerInvariant()
    return "full-test-$stamp-$suffix"
}

# Opens the evidence root through an anchored no-reparse chain, verifies its owner and protected
# DACL on the held handle, then creates the child EXCLUSIVELY relative to that same held handle
# with its final private security descriptor, and verifies the child through its own handle.
function New-PrivateEvidenceDir([string]$Root, [string]$Name = (New-EvidenceDirName)) {
    if ($Name -cnotmatch $G3EvidenceNamePattern) { throw 'Evidence directory name is malformed.' }
    $chain = $null
    $child = $null
    try {
        try {
            $chain = Open-DDirectory -Path $Root -LeafExtraAccess $Native::FILE_ADD_SUBDIRECTORY
        } catch {
            throw ('EvidenceRoot rejected: {0}; no evidence directory was created.' -f $_.Exception.Message)
        }
        $parent = $chain[$chain.Count - 1]
        $rootProblem = Get-PrivateSdProblem -Sd ($Native::SecurityDescriptor($parent)) -RequireProtected
        if ($rootProblem) { throw "EvidenceRoot custody rejected: $rootProblem; no evidence directory was created." }
        $st = $Native::CreateDirExclusive($parent, $Name, (New-PrivateDirectorySd), [ref]$child)
        if ($st -eq $Native::STATUS_OBJECT_NAME_COLLISION) {
            throw 'Evidence directory name already exists (code=ERR_EVIDENCE_NAME_COLLISION); use a fresh G3 attempt after recovery.'
        }
        if ($st -ne 0) { throw ('Evidence directory create failed ({0}).' -f (Format-NtStatus $st)) }
        $null = Assert-HandleKind -Handle $child -ExpectDirectory $true
        $childProblem = Get-ExactPrivateDirSdProblem -Sd ($Native::SecurityDescriptor($child))
        if ($childProblem) { throw "Created evidence directory failed custody verification: $childProblem." }
        return ($Root + '\' + $Name)
    } finally {
        if ($null -ne $child) { $child.Dispose() }
        Close-HandleList $chain
    }
}

# Scratch children: anchored open of the scratch root; each child is opened without reparse
# traversal, or created exclusively with the private descriptor; then verified on its handle.
function Initialize-ScratchDirs([string]$Root, [string[]]$Names) {
    $chain = Open-DDirectory -Path $Root -LeafExtraAccess $Native::FILE_ADD_SUBDIRECTORY
    try {
        $parent = $chain[$chain.Count - 1]
        foreach ($n in $Names) {
            $h = $null
            try {
                $st = $Native::OpenDir($parent, $n, [uint32]0, [ref]$h)
                if ($st -eq $Native::STATUS_OBJECT_NAME_NOT_FOUND) {
                    $st = $Native::CreateDirExclusive($parent, $n, (New-PrivateDirectorySd), [ref]$h)
                    if ($st -eq $Native::STATUS_OBJECT_NAME_COLLISION) { $st = $Native::OpenDir($parent, $n, [uint32]0, [ref]$h) }
                }
                if ($st -ne 0) { throw ('scratch directory open/create failed ({0})' -f (Format-NtStatus $st)) }
                $null = Assert-HandleKind -Handle $h -ExpectDirectory $true
                $sdProblem = Get-PrivateSdProblem -Sd ($Native::SecurityDescriptor($h))
                if ($sdProblem) { throw "scratch directory custody rejected: $sdProblem" }
            } finally {
                if ($null -ne $h) { $h.Dispose() }
            }
        }
    } finally {
        Close-HandleList $chain
    }
}

$tmpDir = $ScratchRoot + '\tmp'
$obsDir = $ScratchRoot + '\observer'
$env:TMP = $tmpDir
$env:TEMP = $tmpDir
$env:CARGO_TARGET_DIR = $ScratchRoot + '\target-qualify'
$env:ARX_SCRATCH_ROOT = $tmpDir
$env:ARX_OBSERVER_ROOT = $obsDir

Write-Host '=== Arxcovo M4 --full-test Preflight & Guarded Launcher ==='
Write-Host ("Mode       : {0}" -f ($(if ($Execute) { 'EXECUTE (if all gates pass)' } else { 'PREFLIGHT-ONLY (default safe mode)' })))
Write-Host ("Enrollment : {0}" -f $EnrollmentPath)
Write-Host ("D: Scratch : TMP={0}" -f $env:TMP)

# 1. Execution token check
if (Test-IsElevated) {
    Add-Fail 'Current process is elevated (Administrator); arx-vm-qualify refuses elevated tokens under current_user.'
} else {
    Add-Pass 'Non-elevated owner token confirmed.'
}

# 2. Disk free checks (C: floor is decimal 20 GB = 20,000,000,000 bytes, per docs/dev-scratch.md)
$cFreeBytes = [int64][IO.DriveInfo]::new('C:\').AvailableFreeSpace
$dFreeBytes = [int64][IO.DriveInfo]::new('D:\').AvailableFreeSpace
$dFreeGiB = $dFreeBytes / [double]$GiB
if ($cFreeBytes -le $CFloorBytes) {
    Add-Fail ("C: free space ({0:N2} GB) is <= 20 GB (20,000,000,000 B) safety floor." -f ($cFreeBytes / 1e9))
} else {
    Add-Pass ("C: free space {0:N2} GB (> 20 GB floor)." -f ($cFreeBytes / 1e9))
}
if ($dFreeBytes -lt $OuterFloorBytes) {
    Add-Fail ("D: free space ({0:N2} GiB) is below 50 GiB OUTER_FLOOR." -f $dFreeGiB)
} else {
    Add-Pass ("D: free space {0:N2} GiB (>= 50 GiB OUTER_FLOOR)." -f $dFreeGiB)
}

# 3. CPU and live RAM reserve checks
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$logicalCpus = [int]$cs.NumberOfLogicalProcessors
$totalRamGiB = ([double]$cs.TotalPhysicalMemory) / [double]$GiB
$freeRamGiB = ([double]$os.FreePhysicalMemory * 1024.0) / [double]$GiB
$freeCommitGiB = ([double]$os.FreeVirtualMemory * 1024.0) / [double]$GiB
$ownerCpuReserve = [int][Math]::Floor($logicalCpus / 2)

if ($logicalCpus -lt 4) {
    Add-Fail ("Logical CPUs ({0}) < 4; half-CPU reserve cannot fit a 2-vCPU TEST VM." -f $logicalCpus)
} else {
    Add-Pass ("Logical CPUs: {0} (owner half-CPU reserve={1}, VM budget={2} >= 2 vCPUs)." -f $logicalCpus, $ownerCpuReserve, ($logicalCpus - $ownerCpuReserve))
}
Write-G3RamPreflight $Layout $freeRamGiB $totalRamGiB $freeCommitGiB

# 4. Evidence root custody (anchored no-reparse chain; owner + protected DACL on the held handle)
$evChain = $null
try {
    $evChain = Open-DDirectory -Path $EvidenceRoot
    $evProblem = Get-PrivateSdProblem -Sd ($Native::SecurityDescriptor($evChain[$evChain.Count - 1])) -RequireProtected
    if ($evProblem) { Add-Fail "EvidenceRoot custody rejected: $evProblem." }
    else { Add-Pass 'EvidenceRoot opened through an anchored no-reparse chain; owner-private protected DACL verified on the held handle.' }
} catch {
    Add-Fail ("EvidenceRoot rejected: {0}." -f $_.Exception.Message)
} finally {
    Close-HandleList $evChain
}

# 5. Enrollment: anchored open, then owner/DACL/link/size checks on the SAME handle BEFORE reading it
$enroll = $null
$eOpened = $null
$eBytes = $null
try {
    try {
        $eOpened = Open-DFile -Path $EnrollmentPath -RequireSingleLink
    } catch {
        Add-Fail ("Enrollment file rejected: {0}; not read." -f $_.Exception.Message)
    }
    if ($null -ne $eOpened) {
        $eLen = [int64]$Native::Size($eOpened.File)
        $eSdProblem = Get-PrivateSdProblem -Sd ($Native::SecurityDescriptor($eOpened.File)) -RequireProtected
        if ($eLen -le 0 -or $eLen -gt $MaxEnrollmentBytes) {
            Add-Fail ("Enrollment file size ({0} B) is outside (0, {1} B]; not read." -f $eLen, $MaxEnrollmentBytes)
        } elseif ($eSdProblem) {
            Add-Fail "Enrollment file custody rejected: $eSdProblem; not read."
        } else {
            Add-Pass 'Enrollment file: anchored no-reparse open; owner-private protected DACL, single link and <= 1 MiB verified on the held handle.'
            try {
                $eBytes = Read-HeldFileBytes -Opened $eOpened -MaxBytes $MaxEnrollmentBytes
            } catch {
                Add-Fail ("Enrollment file read failed: {0} (code=ERR_ENROLLMENT_READ)." -f $_.Exception.Message)
            }
        }
    }
} finally {
    Close-DFile $eOpened
}
if ($null -ne $eBytes -and (Get-G3Sha256 $eBytes) -cne $EnrollmentSha256) {
    throw 'ERR_G3_ENROLLMENT_HASH'
}
if ($null -ne $eBytes) {
    $rawText = $null
    if ($eBytes.Length -ge 3 -and $eBytes[0] -eq 0xEF -and $eBytes[1] -eq 0xBB -and $eBytes[2] -eq 0xBF) {
        Add-Fail 'Enrollment file starts with a UTF-8 BOM (code=ERR_ENROLLMENT_BOM).'
    } else {
        try {
            $rawText = [Text.UTF8Encoding]::new($false, $true).GetString($eBytes)
        } catch {
            Add-Fail 'Enrollment file is not valid UTF-8 (code=ERR_ENROLLMENT_UTF8).'
        }
    }
    if ($null -ne $rawText) {
        if ($rawText -match '<PENDING') {
            $pendingCount = ([regex]::Matches($rawText, '<PENDING[^>]*>')).Count
            Add-Fail "Enrollment still contains $pendingCount unresolved <PENDING...> placeholder(s)."
        } else {
            Add-Pass 'Enrollment contains no <PENDING...> placeholders.'
        }
        try {
            $enroll = $rawText | ConvertFrom-Json -Depth 16
        } catch {
            $enroll = $null
            Add-Fail 'Enrollment JSON parse failed (code=ERR_ENROLLMENT_JSON).'
        }
        if ($null -ne $enroll -and $enroll -isnot [pscustomobject]) {
            $enroll = $null
            Add-Fail 'Enrollment JSON top level is not an object (code=ERR_ENROLLMENT_SHAPE).'
        }
    }
}

$doHash = $true
$qualifierExe = $null
$qualifierSize = $null
$qualifierSha = $null
$witnessDns = $null

if ($null -ne $enroll) {
    $expectedTop = @(
        'owner_sid', 'execution_profile', 'release', 'storage', 'network',
        'windows_setup_vars', 'windows_recipe', 'ubuntu_guest', 'witness_session',
        'stock_bundle', 'trial_root', 'trial_volume', 'trial_volume_guid',
        'trial_identity', 'outer_root', 'backing_file', 'backing_identity', 'aggregate_backing_cap_bytes'
    )
    if ($null -ne $Layout['OwnerWaiver']) { $expectedTop += 'owner_waiver' }
    $topOk = Test-KeysExact -Obj $enroll -ExpectedKeys $expectedTop -Label 'Enrollment'
    if ($topOk) {
        Add-Pass 'Enrollment top-level keys match G3 contract 5.'
    }
}

# Defense in depth: any unexpected error while validating enrollment fields is reported with a
# fixed ERR_ENROLLMENT_SCHEMA diagnostic and its exception type only, never the message text
# (which could quote a malformed enrollment value).
try {
if ($null -ne $enroll -and $topOk) {
    if ($enroll.aggregate_backing_cap_bytes -ne $DiskCapBytes) { Add-Fail 'G3 requires the explicit 270 GiB cap.' }
    if ($enroll.execution_profile -cne 'current_user') {
        Add-Fail "execution_profile must be 'current_user'."
    } else {
        Add-Pass "execution_profile = 'current_user'."
    }

    if ($enroll.owner_sid -isnot [string] -or $enroll.owner_sid -notmatch '^S-1-(5-21|12-1)-[0-9-]+$') {
        Add-Fail 'owner_sid is not a valid Windows user SID.'
    } elseif ($enroll.owner_sid -cne $CurrentUserSid.Value) {
        Add-Fail 'owner_sid does not match current non-elevated owner login SID.'
    } else {
        Add-Pass 'owner_sid matches current owner login.'
    }

    # Release pins
    if ($enroll.release -is [pscustomobject] -and (Test-KeysExact -Obj $enroll.release -ExpectedKeys @('daemon', 'qualifier') -Label 'release')) {
        $dOk = Test-PinnedAsset -Obj $enroll.release.daemon -Label 'release.daemon' -MaxBytes (128L * $MiB) -DoHash $doHash -RequiredLeaf 'arxd.exe'
        $qOk = Test-PinnedAsset -Obj $enroll.release.qualifier -Label 'release.qualifier' -MaxBytes (128L * $MiB) -DoHash $doHash -RequiredLeaf 'arx-vm-qualify.exe'
        if ($dOk -and $qOk) {
            if ($enroll.release.daemon.sha256 -ceq $enroll.release.qualifier.sha256) {
                Add-Fail 'release.daemon and release.qualifier must have distinct SHA-256 digests.'
            } else {
                # Canonical absolute D: path (verified above); bound to its enrolled length and digest.
                $qualifierExe = [string]$enroll.release.qualifier.path
                $qualifierSize = [int64]$enroll.release.qualifier.size
                $qualifierSha = [string]$enroll.release.qualifier.sha256
            }
        }
    } else {
        Add-Fail 'release must be an object with { daemon, qualifier }.'
    }

    # Trial volume + storage.recipe + storage.production + 270 GiB aggregate cap
    $trialBackingBytes = $null
    $tbProblem = Get-DPathProblem -Path $enroll.backing_file -MustExist -Kind File
    if ($tbProblem) {
        Add-Fail "backing_file (trial.vhdx) rejected: $tbProblem."
    } else {
        $trialBackingBytes = [int64](Get-Item -LiteralPath $enroll.backing_file -Force).Length
    }
    $null = Test-FileIdentityObject -Obj $enroll.trial_volume -Label 'trial_volume'
    $null = Test-FileIdentityObject -Obj $enroll.trial_identity -Label 'trial_identity'
    $null = Test-FileIdentityObject -Obj $enroll.backing_identity -Label 'backing_identity'

    if ($enroll.trial_root -is [string] -and (Test-Path -LiteralPath $enroll.trial_root -PathType Container)) {
        $pausedCwd = Join-Path $enroll.trial_root 'paused-cwd'
        if (-not (Test-Path -LiteralPath $pausedCwd -PathType Container)) {
            Add-Fail 'trial_root\paused-cwd directory is missing.'
        } elseif (@(Get-ChildItem -LiteralPath $pausedCwd -Force).Count -gt 0) {
            Add-Fail 'trial_root\paused-cwd must be empty before qualification.'
        } else {
            Add-Pass 'trial_root\paused-cwd exists and is empty.'
        }
        foreach ($marker in @('.arx-paused-trial-charge', '.arx-network-seed-charge', '.arx-recipes-charge')) {
            if (Test-Path -LiteralPath (Join-Path $enroll.trial_root $marker)) {
                Add-Fail "Stale qualification marker present under trial_root: $marker"
            }
        }
    } else {
        Add-Fail 'trial_root directory does not exist on disk.'
    }

    $recipeBackingBytes = $null
    $prodBackingBytes = $null
    if ($enroll.storage -is [pscustomobject] -and (Test-KeysExact -Obj $enroll.storage -ExpectedKeys @('recipe', 'production') -Label 'storage')) {
        $recipeBackingBytes = Test-ScopedVolume -Obj $enroll.storage.recipe -Label 'storage.recipe'
        $prodBackingBytes = Test-ScopedVolume -Obj $enroll.storage.production -Label 'storage.production'

        if ($enroll.storage.recipe -is [pscustomobject] -and $enroll.storage.recipe.root -is [string] -and (Test-Path -LiteralPath $enroll.storage.recipe.root -PathType Container)) {
            $rDrive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($enroll.storage.recipe.root))
            if ($rDrive.AvailableFreeSpace -lt $WindowsRecipePeakBytes) {
                Add-Fail ("storage.recipe volume free space ({0:N2} GiB) < 83 GiB Windows recipe PEAK." -f ($rDrive.AvailableFreeSpace / [double]$GiB))
            } else {
                Add-Pass ("storage.recipe volume free space {0:N2} GiB (>= 83 GiB Windows recipe PEAK)." -f ($rDrive.AvailableFreeSpace / [double]$GiB))
            }
        }

        if ($enroll.storage.production -is [pscustomobject] -and $enroll.storage.production.root -is [string] -and (Test-Path -LiteralPath $enroll.storage.production.root -PathType Container)) {
            $pRoot = $enroll.storage.production.root
            $dbPath = Join-Path $pRoot 'activity.sqlite3'
            $lockPath = Join-Path $pRoot 'activity.lock'
            if (-not (Test-Path -LiteralPath $dbPath -PathType Leaf)) {
                Add-Fail 'storage.production.root is missing initialized activity.sqlite3.'
            } else {
                $dbLen = (Get-Item -LiteralPath $dbPath -Force).Length
                if ($dbLen -lt 512 -or $dbLen -gt (128L * $MiB)) {
                    Add-Fail "storage.production.root\activity.sqlite3 size ($dbLen B) outside [512 B, 128 MiB]."
                } else {
                    Add-Pass "storage.production.root\activity.sqlite3 present ($dbLen B)."
                }
            }
            if (-not (Test-Path -LiteralPath $lockPath -PathType Leaf)) {
                Add-Fail 'storage.production.root is missing activity.lock.'
            } else {
                Add-Pass 'storage.production.root\activity.lock present.'
            }
            foreach ($sidecar in @('activity.sqlite3-wal', 'activity.sqlite3-journal', 'activity.sqlite3-shm')) {
                if (Test-Path -LiteralPath (Join-Path $pRoot $sidecar)) {
                    Add-Fail "Disallowed SQLite sidecar present in storage.production.root: $sidecar"
                }
            }
        }
    } else {
        Add-Fail 'storage must be an object with { recipe, production }.'
    }

    if ($null -ne $trialBackingBytes -and $null -ne $recipeBackingBytes -and $null -ne $prodBackingBytes) {
        $sumBytes = $trialBackingBytes + $recipeBackingBytes + $prodBackingBytes
        if ($sumBytes -gt $DiskCapBytes) {
            Add-Fail ("Aggregate VHDX backing size ({0:N2} GiB) EXCEEDS 270 GiB shared cap (trial={1:N2} + recipe={2:N2} + production={3:N2} GiB)." -f ($sumBytes / [double]$GiB), ($trialBackingBytes / [double]$GiB), ($recipeBackingBytes / [double]$GiB), ($prodBackingBytes / [double]$GiB))
        } else {
            Add-Pass ("Aggregate VHDX backing size {0:N2} GiB <= 270 GiB cap (trial={1:N2} + recipe={2:N2} + production={3:N2} GiB)." -f ($sumBytes / [double]$GiB), ($trialBackingBytes / [double]$GiB), ($recipeBackingBytes / [double]$GiB), ($prodBackingBytes / [double]$GiB))
        }
    }

    # Network & witnesses
    if ($enroll.network -is [pscustomobject] -and (Test-KeysExact -Obj $enroll.network -ExpectedKeys @('iso', 'kernel', 'initrd', 'witnesses') -Label 'network')) {
        $null = Test-PinnedAsset -Obj $enroll.network.iso -Label 'network.iso' -MaxBytes (8L * $GiB) -DoHash $doHash
        $null = Test-PinnedAsset -Obj $enroll.network.kernel -Label 'network.kernel' -MaxBytes (128L * $MiB) -DoHash $doHash
        $null = Test-PinnedAsset -Obj $enroll.network.initrd -Label 'network.initrd' -MaxBytes (512L * $MiB) -DoHash $doHash

        $w = $enroll.network.witnesses
        if ($w -is [pscustomobject] -and (Test-KeysExact -Obj $w -ExpectedKeys @('ipv4', 'ipv6', 'dns') -Label 'network.witnesses')) {
            $parsedV4 = $null
            if ($w.ipv4 -isnot [string] -or -not [Net.IPAddress]::TryParse($w.ipv4, [ref]$parsedV4) -or $parsedV4.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
                Add-Fail 'network.witnesses.ipv4 is not a valid IPv4 address.'
            }
            $parsedV6 = $null
            if ($w.ipv6 -isnot [string] -or -not [Net.IPAddress]::TryParse($w.ipv6, [ref]$parsedV6) -or $parsedV6.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6) {
                Add-Fail 'network.witnesses.ipv6 is not a valid IPv6 address.'
            }
            $parsedDns = $null
            if ($w.dns -isnot [string] -or -not [Net.IPAddress]::TryParse($w.dns, [ref]$parsedDns) -or $parsedDns.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $parsedDns.ToString() -cne $w.dns) {
                Add-Fail 'network.witnesses.dns is not a valid canonical IPv4 address.'
            } else {
                $witnessDns = [string]$w.dns
                $hostDns = @(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ } | Sort-Object -Unique)
                $localV4 = @(Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { $_.IPAddress } | Sort-Object -Unique)
                if ($hostDns.Count -ne 1 -or $hostDns[0] -cne $w.dns) {
                    Add-Fail ("network.witnesses.dns must equal the host's sole configured IPv4 DNS server (host unique IPv4 DNS count={0}, match={1})." -f $hostDns.Count, ($hostDns.Count -eq 1 -and $hostDns[0] -ceq $w.dns))
                } else {
                    Add-Pass 'network.witnesses.dns matches host sole configured IPv4 DNS server.'
                }
                if ($w.dns -notin $localV4) {
                    Add-Fail 'network.witnesses.dns is not a local host IPv4 interface address (arx-vm-qualify binds UDP 53 locally).'
                } else {
                    # Specific-IP UDP 53 bind can coexist with SharedAccess/ICS on 0.0.0.0:53; probe the exact bind directly without touching ICS.
                    $probeUdp = $null
                    try {
                        $probeUdp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($parsedDns, 53))
                        Add-Pass 'Local specific-IP UDP port 53 bind succeeded on the DNS witness address.'
                    } catch {
                        $sockCode = $_.Exception.GetBaseException()
                        $code = if ($sockCode -is [Net.Sockets.SocketException]) { [string]$sockCode.SocketErrorCode } else { $sockCode.GetType().Name }
                        Add-Fail ("Specific-IP UDP port 53 bind failed on the DNS witness address (code={0})." -f $code)
                    } finally {
                        if ($null -ne $probeUdp) { $probeUdp.Dispose() }
                    }
                }
            }
        } else {
            Add-Fail 'network.witnesses must be an object with { ipv4, ipv6, dns }.'
        }
    } else {
        Add-Fail 'network must be an object with { iso, kernel, initrd, witnesses }.'
    }

    # windows_setup_vars & ubuntu_guest
    $null = Test-PinnedAsset -Obj $enroll.windows_setup_vars -Label 'windows_setup_vars' -MaxBytes (16L * $MiB) -DoHash $doHash
    $null = Test-PinnedAsset -Obj $enroll.ubuntu_guest -Label 'ubuntu_guest' -MaxBytes (32L * $MiB) -DoHash $doHash

    # windows_recipe
    $wr = $enroll.windows_recipe
    if ($wr -is [pscustomobject] -and (Test-KeysExact -Obj $wr -ExpectedKeys @(
        'iso', 'driver_medium', 'driver_receipt', 'guest', 'index', 'name', 'edition_id',
        'build', 'language', 'architecture', 'esd', 'driver_files', 'winpe_driver_letter', 'provisioner'
    ) -Label 'windows_recipe')) {
        $null = Test-PinnedAsset -Obj $wr.iso -Label 'windows_recipe.iso' -MaxBytes (12L * $GiB) -DoHash $doHash
        $null = Test-PinnedAsset -Obj $wr.driver_medium -Label 'windows_recipe.driver_medium' -MaxBytes (2L * $GiB) -DoHash $doHash
        $null = Test-PinnedAsset -Obj $wr.driver_receipt -Label 'windows_recipe.driver_receipt' -MaxBytes (256L * $KiB) -DoHash $doHash
        $null = Test-PinnedAsset -Obj $wr.guest -Label 'windows_recipe.guest' -MaxBytes (32L * $MiB) -DoHash $doHash

        # Crucial validation: InstalledImage::from_edition requires 3 or 4 canonical u32 parts (e.g. 10.0.26300.9457)
        if ($wr.build -isnot [string] -or $wr.build -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?$') {
            Add-Fail 'windows_recipe.build must have 3 or 4 canonical numeric parts (e.g. 10.0.26300.9457); 2-part strings fail InstalledImage::from_edition.'
        } else {
            Add-Pass 'windows_recipe.build matches canonical 3/4-part version format.'
        }

        $letter = if ($wr.winpe_driver_letter -is [int] -or $wr.winpe_driver_letter -is [long]) { Get-EnrollmentInt64 $wr.winpe_driver_letter } else { $null }
        $letterOk = ($null -ne $letter) -and ($letter -ge 68) -and ($letter -le 90) -and ($letter -ne 88)
        if (-not $letterOk) {
            Add-Fail 'windows_recipe.winpe_driver_letter must be ASCII D..W or Y..Z (not X).'
        }

        if ($wr.provisioner -is [pscustomobject] -and (Test-KeysExact -Obj $wr.provisioner -ExpectedKeys @('size', 'sha256') -Label 'windows_recipe.provisioner')) {
            $provSize = Get-EnrollmentInt64 $wr.provisioner.size
            if ($null -eq $provSize -or -not (Test-LowerHex -Value $wr.provisioner.sha256 -Length 64)) {
                Add-Fail 'windows_recipe.provisioner: ERR_ENROLLMENT_SCHEMA (size must be an integer and sha256 64 lowercase hex digits; value not shown).'
            } elseif ($provSize -ne $ProvisionerExpectedSize -or $wr.provisioner.sha256 -cne $ProvisionerExpectedSha256) {
                Add-Fail 'windows_recipe.provisioner does not match in-tree PROVISIONER (13816 B, 1c832f70...a1544).'
            } else {
                Add-Pass 'windows_recipe.provisioner matches the reviewed Windows provisioner pin.'
            }
        } else {
            Add-Fail 'windows_recipe.provisioner must be { size, sha256 }.'
        }

        if ($wr.driver_files -is [System.Collections.IEnumerable] -and $wr.driver_files -isnot [string] -and @($wr.driver_files).Count -eq 3) {
            $drvIdx = 0
            $drvNames = @('viostor', 'vioserial', 'NetKVM')
            $extNames = @('inf', 'cat', 'sys')
            foreach ($grp in @($wr.driver_files)) {
                $grpArr = @($grp)
                if ($grpArr.Count -ne 3) {
                    Add-Fail ("windows_recipe.driver_files[{0}] ({1}) must have 3 pinned assets [inf, cat, sys]." -f $drvIdx, $drvNames[$drvIdx])
                } else {
                    for ($eIdx = 0; $eIdx -lt 3; $eIdx++) {
                        $null = Test-PinnedAsset -Obj $grpArr[$eIdx] -Label ("driver_files.{0}.{1}" -f $drvNames[$drvIdx], $extNames[$eIdx]) -MaxBytes (16L * $MiB) -DoHash $doHash
                    }
                }
                $drvIdx++
            }
        } else {
            Add-Fail 'windows_recipe.driver_files must be a 3x3 array [[inf, cat, sys], ...].'
        }
    } else {
        Add-Fail 'windows_recipe object missing or has key drift.'
    }

    # witness_session
    $ws = $enroll.witness_session
    if ($ws -is [pscustomobject] -and (Test-KeysExact -Obj $ws -ExpectedKeys @('user', 'domain') -Label 'witness_session')) {
        $validWs = ($ws.user -is [string] -and $ws.user.Length -gt 0 -and $ws.user.Length -le 128 -and $ws.user -notlike '*\*' -and $ws.user -notlike '*<PENDING*') -and
                   ($ws.domain -is [string] -and $ws.domain.Length -gt 0 -and $ws.domain.Length -le 128 -and $ws.domain -notlike '*\*' -and $ws.domain -notlike '*<PENDING*')
        if (-not $validWs) {
            Add-Fail 'witness_session.user/domain must be non-empty plain names (no backslashes or placeholders).'
        } elseif ($ws.user.ToLowerInvariant() -ceq $env:USERNAME.ToLowerInvariant()) {
            Add-Fail 'witness_session.user must be a distinct standard local account, not the owner login.'
        } else {
            Add-Pass 'witness_session shape valid and distinct from current login.'
        }
    } else {
        Add-Fail 'witness_session must be { user, domain }.'
    }

    # stock_bundle (plain path string matching Enrollment.stock_bundle; manifest pinned by STOCK_MANIFEST_1113_SHA256)
    $sb = $enroll.stock_bundle
    $sbSyn = Get-DPathSyntax -Path $sb
    if ($sbSyn.Problem) {
        Add-Fail "stock_bundle rejected: $($sbSyn.Problem)."
    } else {
        $rOpen = $null; $mOpen = $null
        try {
            $rOpen = Open-DFile -Path ($sb + '\RECEIPT.txt')
            $mOpen = Open-DFile -Path ($sb + '\MANIFEST.sha256')
            $rLen = [int64]$Native::Size($rOpen.File)
            $mLen = [int64]$Native::Size($mOpen.File)
            if ($rLen -ne 7438 -or $mLen -ne 11915) {
                Add-Fail 'stock_bundle RECEIPT.txt/MANIFEST.sha256 size mismatch; not hashed.'
            } else {
                $mfs = [IO.FileStream]::new($mOpen.File, [IO.FileAccess]::Read)
                if ((Get-HeldStreamSha256 -Stream $mfs) -cne 'f1cf73c8ecae163e31467a3985fc13749aee1f12a8747756eb136108a1015759') {
                    Add-Fail 'stock_bundle MANIFEST.sha256 STOCK_MANIFEST_1113_SHA256 digest mismatch.'
                } else {
                    Add-Pass 'stock_bundle RECEIPT.txt (7438 B) and MANIFEST.sha256 (11915 B, f1cf73c8...5759) verified.'
                }
            }
        } catch {
            Add-Fail ("stock_bundle RECEIPT.txt or MANIFEST.sha256 rejected: {0}." -f $_.Exception.Message)
        } finally {
            Close-DFile $rOpen
            Close-DFile $mOpen
        }
    }
}
} catch {
    Add-Fail ("Enrollment validation stopped on an unexpected {0}: ERR_ENROLLMENT_SCHEMA (details withheld; value not shown)." -f $_.Exception.GetType().Name)
}

# 6. Reviewed DNS recovery task (fails closed) and remaining DNS window
if (-not $BeforeDns) {
    $dnsTask = Test-DnsRecoveryTask -WitnessIpv4 $witnessDns -MinMinutes $MinDnsWindowMinutes
    if ($dnsTask.Ok) { Add-Pass $dnsTask.Text } else { Add-Fail $dnsTask.Text }
}

Write-Host ''
Write-Host ("=== Preflight Summary: {0} failure(s), {1} warning(s) ===" -f $PreflightFailures.Count, $PreflightWarnings.Count)
$qualCmdDisplay = if ($qualifierExe) { $qualifierExe } else { '<path-to-reviewed-arx-vm-qualify.exe>' }
Write-Host ("Planned command : '{0}' {1} '{2}' '{3}'" -f $qualCmdDisplay, (Get-G3TestMode $Layout $EnrollmentSha256), $EnrollmentPath, ($EvidenceRoot + '\full-test-<UTC timestamp>-<random suffix>'))
Write-Host 'Console witness : Follow the six stderr prompts in order; after prompt 6 leave the owner session unlocked and untouched for the full 600 s WTS idle window (any input restarts it).'
Write-Host 'Hardware status : Native --full-test qualification remains UNVERIFIED ON REAL HARDWARE until executed and independently reviewed.'

if ($PreflightFailures.Count -gt 0) {
    if ($Execute) {
        throw "Refusing -Execute: $($PreflightFailures.Count) preflight failure(s) must be resolved first."
    }
    throw "Preflight failed: $($PreflightFailures.Count) failure(s); resolve them before -Execute."
}

if (-not $Execute) {
    Write-Host 'Preflight-only mode complete. Re-run with -Execute when ready to launch arx-vm-qualify --full-test.'
    return
}

# Execute 1: inlined, monotonic launch gate (fail closed on timeout): no external script is executed.
Write-Host ("Launch gate: waiting up to {0:N0} min for free RAM >= {1} GiB, free commit >= {2} GiB, C: > 20 GB..." -f $GateBudget.TotalMinutes, $GateMinFreeRamGiB, $GateMinFreeCommitGiB)
$gateWatch = [Diagnostics.Stopwatch]::StartNew()
$null = Invoke-LaunchGate -Budget $GateBudget -Sample ${function:Get-LaunchGateSample} -Elapsed { $gateWatch.Elapsed }.GetNewClosure() -Sleep { param([int]$Ms) Start-Sleep -Milliseconds $Ms }

# Execute 2: the verified recovery task must still cover the run.
$dnsTask = Test-DnsRecoveryTask -WitnessIpv4 $witnessDns -MinMinutes $MinDnsWindowMinutes
if (-not $dnsTask.Ok) { throw ("Refusing launch: {0} Nothing was launched." -f $dnsTask.Text) }
Write-Host ("[PASS] {0}" -f $dnsTask.Text)

# Execute 3-5: held qualifier bytes and parent chain (re-verified length + SHA-256), a fresh
# exclusive evidence directory, then at the launch boundary a fresh task verification and
# 150-minute check under ONE monotonic deadline that also covers process startup.
$launch = Invoke-HeldQualifierRun -QualifierPath $qualifierExe -ExpectedSize $qualifierSize -ExpectedSha256 $qualifierSha -WorkingDirectory $tmpDir -Prepare {
    $d = New-PrivateEvidenceDir -Root $EvidenceRoot
    Write-Host ("[PASS] Evidence directory created exclusively with owner-private protected DACL: {0}" -f $d)
    $mode = Get-G3TestMode $Layout $EnrollmentSha256
    @{ EvidenceDir = $d; Arguments = [string[]]@($mode, $EnrollmentPath, $d) }
} -Admit {
    $t = Test-DnsRecoveryTask -WitnessIpv4 $witnessDns -MinMinutes $MinDnsWindowMinutes
    if (-not $t.Ok) { return @{ Ok = $false; Budget = [TimeSpan]::Zero; Text = $t.Text } }
    Get-LaunchAdmission -ExpiresUtc $t.ExpiresUtc -NowUtc ([DateTimeOffset]::UtcNow) -MinMinutes $MinDnsWindowMinutes -Margin $RunDeadlineMargin
}
$run = $launch.Run
$plannedEvidenceDir = $launch.EvidenceDir
if ($run.TimedOut) {
    throw (Format-DeadlineError -State $run.State -EvidenceDir $plannedEvidenceDir)
}
if ($run.ExitCode -ne 0) {
    throw ("arx-vm-qualify --full-test exited with code {0}; evidence directory '{1}' is consumed. Follow the G3 run sheet before starting a fresh attempt." -f $run.ExitCode, $plannedEvidenceDir)
}
Write-Host ("arx-vm-qualify --full-test exited 0; evidence directory: {0}" -f $plannedEvidenceDir)
# Affirmative Step 4 verdict: reached only for an exit code 0 observed before the monotonic budget with a
# readable kernel exit time at or before the cutoff. A dossier is eligible only with this line.
if (-not $run.TimedOut -and $run.State -ceq 'exited' -and $run.ExitCode -eq 0) {
    Write-Host ("STEP4_WRAPPER_PASS: timely completion verified (exit=0 within DNS cutoff); evidence={0}" -f $plannedEvidenceDir)
}
