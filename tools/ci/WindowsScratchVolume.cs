using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class WindowsScratchVolume
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share,
        IntPtr security, FileMode mode, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle,
        StringBuilder path, uint size, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetVolumeInformationByHandleW(SafeFileHandle handle,
        IntPtr name, uint nameSize, IntPtr serial, IntPtr maxComponent, IntPtr flags,
        StringBuilder fileSystem, uint fileSystemSize);

    public static SafeFileHandle OpenDirectory(string path)
    {
        // FILE_FLAG_BACKUP_SEMANTICS opens directories. Omit OPEN_REPARSE_POINT
        // so the handle refers to the target of any junction or volume mount.
        var handle = CreateFileW(path, 0x80 /* FILE_READ_ATTRIBUTES */,
            FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero, FileMode.Open,
            0x02000000, IntPtr.Zero);
        if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        return handle;
    }

    public static string FinalPath(SafeFileHandle handle)
    {
        var path = new StringBuilder(32768);
        // VOLUME_NAME_GUID also supports volumes without a drive letter.
        uint length = GetFinalPathNameByHandleW(handle, path, (uint)path.Capacity, 1);
        if (length == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (length >= path.Capacity) throw new IOException("Final scratch path exceeds buffer");
        return path.ToString();
    }

    public static string FileSystem(SafeFileHandle handle)
    {
        var name = new StringBuilder(261);
        if (!GetVolumeInformationByHandleW(handle, IntPtr.Zero, 0, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, name, (uint)name.Capacity))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return name.ToString();
    }
}
