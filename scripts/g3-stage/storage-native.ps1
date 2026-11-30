#Requires -Version 7.4
# Win32 custody, VHDX and token checks ported from the M4 owner helper.
if (-not ('ArxG3StorageNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public sealed class ArxG3FileFacts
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

public sealed class ArxG3VhdxFacts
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

public sealed class ArxG3VolumeExtent
{
    public uint DiskNumber;
    public long StartingOffset;
    public long ExtentLength;
}

public sealed class ArxG3DraftReadResult
{
    public byte[] ContentBytes;
    public byte[] SecurityDescriptorBytes;
    public ArxG3FileFacts Facts;
}

public sealed class ArxG3HeldDirResult
{
    public SafeFileHandle Handle;
    public ArxG3FileFacts Facts;
    public byte[] SecurityDescriptorBytes;
    public bool Created;
}

public static class ArxG3StorageNative
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern bool GetVolumeNameForVolumeMountPointW(string root, char[] name, uint count);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    static extern uint QueryDosDeviceW(string drive, char[] target, uint count);

    public static string ResolveFixedDriveGuid(string root)
    {
        var target = new char[1024];
        if (QueryDosDeviceW(root.Substring(0, 2), target, (uint)target.Length) == 0)
            throw new Win32Exception(Marshal.GetLastWin32Error());
        var device = new string(target, 0, Array.IndexOf(target, '\0'));
        if (!System.Text.RegularExpressions.Regex.IsMatch(device, @"^\\Device\\HarddiskVolume[0-9]+$"))
            throw new InvalidOperationException("Expected local unaliased volume");
        var name = new char[64];
        if (!GetVolumeNameForVolumeMountPointW(root, name, (uint)name.Length))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return new string(name, 0, Array.IndexOf(name, '\0'));
    }

    public static void CreateFreshDirectory(string path, byte[] descriptor)
    {
        var pinned = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
        try
        {
            var sa = new SECURITY_ATTRIBUTES
            {
                nLength = (uint)Marshal.SizeOf<SECURITY_ATTRIBUTES>(),
                lpSecurityDescriptor = pinned.AddrOfPinnedObject(),
                bInheritHandle = false
            };
            if (!CreateDirectoryW(path, ref sa)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        finally { pinned.Free(); }
    }

    public static bool IsConfirmedAbsentLeaf(string path)
    {
        if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) return false;
        int error = Marshal.GetLastWin32Error();
        if (error == ERROR_FILE_NOT_FOUND) return true;
        throw new Win32Exception(error, "Cannot confirm absent leaf");
    }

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

    public const uint TOKEN_DUPLICATE = 0x0002u;
    public const uint TOKEN_QUERY = 0x0008u;
    const int SecurityIdentification = 1;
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
    static extern bool DuplicateToken(IntPtr ExistingTokenHandle, int ImpersonationLevel, out IntPtr DuplicateTokenHandle);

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

    public static ArxG3FileFacts QueryHeldFileFacts(SafeFileHandle handle)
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
        return new ArxG3FileFacts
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

    static bool SameObject(ArxG3FileFacts a, ulong volumeSerial, byte[] fileId16)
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

    public static ArxG3FileFacts GetFileFacts(string path)
    {
        using (var h = OpenAttributesProbe(path))
        {
            return QueryHeldFileFacts(h);
        }
    }

    // Single-handle binding for draft ACL + link count + reparse + GUID path + bounded read
    public static ArxG3DraftReadResult ReadDraftSingleHandle(string path, int maxBytes)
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
            return new ArxG3DraftReadResult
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

    public static void AssertCurrentMediumOwner(string expectedOwnerSid)
    {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, out token))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            // CheckTokenMembership needs an impersonation token. Probe an
            // identification-level copy without impersonating the identity.
            IntPtr identity;
            if (!DuplicateToken(token, SecurityIdentification, out identity))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DuplicateToken failed");
            try { ValidateMediumOwnerToken(identity, expectedOwnerSid); }
            finally { CloseHandle(identity); }
        }
        finally { CloseHandle(token); }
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

    public static ArxG3VolumeExtent QueryVolumeGuardExtent(SafeFileHandle h)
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
        return new ArxG3VolumeExtent
        {
            DiskNumber = extents.Extent0.DiskNumber,
            StartingOffset = extents.Extent0.StartingOffset,
            ExtentLength = extents.Extent0.ExtentLength
        };
    }

    public static void AssertVolumeGuardExtent(SafeFileHandle volumeGuard, ArxG3VolumeExtent expected)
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

    public static ArxG3VolumeExtent GetSingleVolumeDiskExtent(string volumeGuidWithTrailingSlash)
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
    const uint FILE_CREATE = 2u;
    const uint FILE_DIRECTORY_FILE = 0x00000001u;
    const uint FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020u;
    const uint FILE_OPEN_REPARSE_POINT_OPT = 0x00200000u;
    const long FILE_CREATED = 2L;

    // NtCreateFile(FILE_CREATE, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT) of ONE path component relative to an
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
                FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_CREATE,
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
    public static ArxG3HeldDirResult CreateOrOpenOwnerPrivateChildDir(
        SafeFileHandle volumeGuard,
        ArxG3VolumeExtent expectedExtent,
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

                if (!created) throw new InvalidOperationException("G3 root already exists.");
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
                return new ArxG3HeldDirResult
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

    public static ArxG3VhdxFacts QueryVhdxHandle(IntPtr handle)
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

        return new ArxG3VhdxFacts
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
}
