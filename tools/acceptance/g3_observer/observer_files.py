"""Bounded reads and exclusive publication for private observer files."""

import os
import re
import stat
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path


class Refused(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


def ordinary(info):
    return not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def directory(path):
    path = Path(path).absolute()
    need(".." not in path.parts, "ordinary directory required")
    for entry in (*reversed(path.parents), path):
        info = entry.lstat()
        need(stat.S_ISDIR(info.st_mode) and ordinary(info), "ordinary directory required")


def regular_file(path, label):
    path = Path(path)
    directory(path.parent)
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and ordinary(info), f"{label}: regular file required")
    return info


def read_bounded(path, limit, label):
    path = Path(path)
    regular_file(path, label)
    flags = sum(getattr(os, name, 0) for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY"))
    with os.fdopen(os.open(path, os.O_RDONLY | flags), "rb") as handle:
        opened = os.fstat(handle.fileno())
        need(stat.S_ISREG(opened.st_mode) and ordinary(opened), f"{label}: regular file required")
        data = handle.read(limit + 1)
    need(len(data) <= limit, f"{label}: larger than {limit} bytes")
    return data


# Private keys have stricter custody than the other mailbox inputs. Resolve
# their names relative to directory handles and check permissions before I/O.
PRIVATE_SDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"
PRIVATE_FILE_SDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)"
SDDL = re.compile(r"O:(?P<owner>[^()]+?)D:(?P<flags>[A-Z_]*)(?P<aces>(?:\([^()]*\))*)")


def owner_only_sddl(sddl, user, protected):
    match = SDDL.fullmatch(sddl or "")
    if not match or "NO_ACCESS_CONTROL" in match["flags"] or (protected and "P" not in match["flags"]):
        return False
    if match["owner"] != user:
        return False
    trustees = {"SY", "BA", "OW", user}
    for ace in re.findall(r"\(([^()]*)\)", match["aces"]):
        parts = ace.split(";")
        if len(parts) != 6 or (parts[0] != "D" and (parts[0] != "A" or parts[5] not in trustees)):
            return False
    return True


if os.name == "nt":
    import _winapi
    import ctypes as c
    from ctypes import wintypes as w

    class UnicodeString(c.Structure):
        _fields_ = [("length", w.USHORT), ("capacity", w.USHORT), ("buffer", w.LPWSTR)]

    class ObjectAttributes(c.Structure):
        _fields_ = [("length", w.ULONG), ("root", w.HANDLE), ("name", c.POINTER(UnicodeString)),
                    ("flags", w.ULONG), ("security", c.c_void_p), ("qos", c.c_void_p)]

    class FileInformation(c.Structure):
        _fields_ = [("attributes", w.DWORD), ("times", w.FILETIME * 3), ("volume", w.DWORD),
                    ("size", w.DWORD * 2), ("links", w.DWORD), ("index", w.DWORD * 2)]

    kernel = c.WinDLL("kernel32", use_last_error=True)
    advapi = c.WinDLL("advapi32", use_last_error=True)
    ntdll = c.WinDLL("ntdll", use_last_error=True)
    pointer = c.c_void_p
    pointer_out = c.POINTER(pointer)

    kernel.GetFileInformationByHandle.argtypes = [w.HANDLE, c.POINTER(FileInformation)]
    kernel.GetCurrentProcess.restype = w.HANDLE
    kernel.LocalFree.argtypes = [pointer]
    kernel.LocalFree.restype = pointer
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        w.LPCWSTR, w.DWORD, pointer_out, c.POINTER(w.ULONG)]
    advapi.GetSecurityInfo.argtypes = [w.HANDLE, c.c_int, w.DWORD, pointer_out, pointer_out,
                                       pointer_out, pointer_out, pointer_out]
    advapi.GetSecurityInfo.restype = w.DWORD
    advapi.GetSecurityDescriptorOwner.argtypes = [pointer, pointer_out, c.POINTER(w.BOOL)]
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        pointer, w.DWORD, w.DWORD, c.POINTER(w.LPWSTR), c.POINTER(w.ULONG)]
    advapi.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, c.POINTER(w.HANDLE)]
    advapi.GetTokenInformation.argtypes = [w.HANDLE, c.c_int, pointer, w.DWORD, c.POINTER(w.DWORD)]
    advapi.ConvertSidToStringSidW.argtypes = [pointer, c.POINTER(w.LPWSTR)]
    ntdll.NtCreateFile.argtypes = [c.POINTER(w.HANDLE), w.DWORD, c.POINTER(ObjectAttributes), pointer,
                                   pointer, w.ULONG, w.ULONG, w.ULONG, w.ULONG, pointer, w.ULONG]
    ntdll.NtCreateFile.restype = w.LONG
    ntdll.RtlNtStatusToDosError.argtypes = [w.LONG]
    ntdll.RtlNtStatusToDosError.restype = w.ULONG

    @contextmanager
    def _windows_open(name, *, parent=None, folder=False, create=False):
        buffer = c.create_unicode_buffer(name)
        size = c.sizeof(buffer)
        need(size <= 65535, "private path is too long")
        text = UnicodeString(size - c.sizeof(c.c_wchar), size, c.cast(buffer, w.LPWSTR))
        with ExitStack() as cleanup:
            security = pointer()
            if create:
                dacl = PRIVATE_SDDL if folder else PRIVATE_FILE_SDDL
                # Select TokenUser at creation, independent of the token's default owner.
                sddl = f"O:{_user_sid()}{dacl}"
                if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl, 1, c.byref(security), None):
                    raise c.WinError(c.get_last_error())
                cleanup.callback(kernel.LocalFree, security)

            # OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE. For directory-relative
            # opens, name is a single component of the held parent.
            attrs = ObjectAttributes(c.sizeof(ObjectAttributes), parent, c.pointer(text), 0x1040, security, None)
            handle = w.HANDLE()
            io_status = (c.c_size_t * 2)()
            # SYNCHRONIZE | READ_CONTROL | FILE_READ_ATTRIBUTES, plus
            # FILE_TRAVERSE for directories or read/write data for keys.
            access = 0x120080 | (0x20 if folder else 0x2 if create else 0x1)
            # FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT and type.
            options = 0x200020 | (0x1 if folder else 0x40)
            share = 0x3 if folder else 0x1  # no renames, or concurrent writes to key data
            status = ntdll.NtCreateFile(c.byref(handle), access, c.byref(attrs), io_status,
                                       None, 0, share, 2 if create else 1, options, None, 0)
            if status < 0:
                raise c.WinError(ntdll.RtlNtStatusToDosError(status))
            cleanup.callback(_winapi.CloseHandle, handle.value)
            yield handle.value

    def _windows_information(handle, folder, label):
        info = FileInformation()
        if not kernel.GetFileInformationByHandle(handle, c.byref(info)):
            raise c.WinError(c.get_last_error())
        is_dir = bool(info.attributes & stat.FILE_ATTRIBUTE_DIRECTORY)
        need(is_dir == folder and not info.attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT,
             f"{label}: ordinary {'directory' if folder else 'file'} required")
        if not folder:
            need(info.links == 1 and any(info.index), f"{label}: single-link file identity required")
        return info.volume, tuple(info.index)

    def _windows_sddl(handle):
        descriptor = pointer()
        wanted = 0x1 | 0x4  # OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
        error = advapi.GetSecurityInfo(handle, 1, wanted, None, None, None, None, c.byref(descriptor))
        if error:
            raise c.WinError(error)
        try:
            return _render_private_sddl(descriptor)
        finally:
            kernel.LocalFree(descriptor)

    def _render_private_sddl(descriptor):
        # SDDL can render an owner as LA, BA, etc. Compare the actual SID to TokenUser.
        owner, defaulted = pointer(), w.BOOL()
        if not advapi.GetSecurityDescriptorOwner(descriptor, c.byref(owner), c.byref(defaulted)):
            raise c.WinError(c.get_last_error())
        need(owner.value, "Windows security descriptor has no owner")
        text = w.LPWSTR()
        if not advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor, 1, 0x4, c.byref(text), None):  # DACL_SECURITY_INFORMATION
            raise c.WinError(c.get_last_error())
        try:
            return f"O:{_sid_string(owner)}{text.value}"
        finally:
            kernel.LocalFree(text)

    def _sid_string(sid):
        text = w.LPWSTR()
        if not advapi.ConvertSidToStringSidW(sid, c.byref(text)):
            raise c.WinError(c.get_last_error())
        try:
            return text.value
        finally:
            kernel.LocalFree(text)

    def _user_sid():
        token = w.HANDLE()
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x8, c.byref(token)):
            raise c.WinError(c.get_last_error())
        try:
            size = w.DWORD()
            advapi.GetTokenInformation(token, 1, None, 0, c.byref(size))
            buffer = c.create_string_buffer(size.value)
            if not advapi.GetTokenInformation(token, 1, buffer, size, c.byref(size)):
                raise c.WinError(c.get_last_error())
            return _sid_string(pointer.from_buffer(buffer))
        finally:
            _winapi.CloseHandle(token.value)


def _private_path(path):
    path = Path(path).absolute()
    need(".." not in path.parts, "ordinary private path required")
    if os.name == "nt":
        need(len(path.drive) == 2 and path.drive[1] == ":"
             and all(":" not in part for part in path.parts[1:]), "ordinary local private path required")
    return path


@contextmanager
def _directory_handle(path):
    if os.name == "nt":
        with _windows_open("\\??\\" + str(path), folder=True) as handle:
            _windows_information(handle, True, "private path")
            yield handle
        return
    flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as cleanup:
        handle = os.open(path.anchor, flags)
        cleanup.callback(os.close, handle)
        for part in path.parts[1:]:
            handle = os.open(part, flags, dir_fd=handle)
            cleanup.callback(os.close, handle)
        yield handle


def _require_private(handle, label, folder):
    if os.name == "nt":
        identity = _windows_information(handle, folder, label)
        need(owner_only_sddl(_windows_sddl(handle), _user_sid(), protected=folder),
             f"{label}: owner-only DACL required")
        return identity
    info = os.fstat(handle)
    need((stat.S_ISDIR if folder else stat.S_ISREG)(info.st_mode), f"{label}: ordinary file or directory required")
    need(info.st_uid == os.getuid() and not info.st_mode & 0o077, f"{label}: owner-only mode required")
    need(folder or info.st_nlink == 1, f"{label}: single-link file identity required")
    return info.st_dev, info.st_ino


@contextmanager
def private_directory(path, *, create=False):
    path = _private_path(path)
    with ExitStack() as cleanup:
        if not create:
            handle = cleanup.enter_context(_directory_handle(path))
        else:
            parent = cleanup.enter_context(_directory_handle(path.parent))
            if os.name == "nt":
                handle = cleanup.enter_context(_windows_open(path.name, parent=parent, folder=True, create=True))
            else:
                os.mkdir(path.name, mode=0o700, dir_fd=parent)
                handle = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                cleanup.callback(os.close, handle)
        _require_private(handle, "rehearsal directory", folder=True)
        yield handle


@contextmanager
def _private_key_handle(path, parent, create=False):
    path = _private_path(path)
    with ExitStack() as cleanup:
        if parent is None:
            parent = cleanup.enter_context(_directory_handle(path.parent))
        if os.name == "nt":
            handle = cleanup.enter_context(_windows_open(path.name, parent=parent, create=create))
        else:
            flags = os.O_NOFOLLOW | os.O_NONBLOCK
            flags |= os.O_WRONLY | os.O_CREAT | os.O_EXCL if create else os.O_RDONLY
            if not create:
                entry = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
                need(stat.S_ISREG(entry.st_mode), "observer key: ordinary file required")
            handle = os.open(path.name, flags, 0o600, dir_fd=parent)
            cleanup.callback(os.close, handle)
        identity = _require_private(handle, "observer key", folder=False)
        if os.name != "nt" and not create:
            need(identity == (entry.st_dev, entry.st_ino), "observer key: identity changed while opening")
        yield handle, identity


def read_private_key(path, limit, *, parent=None):
    with _private_key_handle(path, parent) as (handle, identity):
        if os.name == "nt":
            data, error = _winapi.ReadFile(handle, limit + 1)
            if error:
                raise c.WinError(error)
        else:
            with open(handle, "rb", closefd=False) as stream:
                data = stream.read(limit + 1)
        need(_require_private(handle, "observer key", folder=False) == identity, "observer key: identity changed")
    need(0 < len(data) <= limit, f"observer key: expected 1..{limit} bytes")
    return data


def write_private_key(path, pem, *, parent=None):
    with _private_key_handle(path, parent, create=True) as (handle, _):
        if os.name == "nt":
            written, error = _winapi.WriteFile(handle, pem)
            if error:
                raise c.WinError(error)
            need(written == len(pem), "observer key: incomplete write")
        else:
            with open(handle, "wb", closefd=False) as stream:
                stream.write(pem)


def publish_noreplace(final, data):
    final = Path(final)
    directory(final.parent)
    fd, tmp = tempfile.mkstemp(prefix=f".{final.name}.", dir=final.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(tmp, final)
    finally:
        os.unlink(tmp)


def monotonic_ms():
    # Linux CLOCK_BOOTTIME, like the PC's GetTickCount64, includes suspend.
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
    return time.monotonic_ns() // 1_000_000


def deadline_from_file(path, seconds):
    """Use the atomic publication's file age, then keep the deadline monotonic."""
    info = regular_file(path, "deadline file")
    age = time.time_ns() - info.st_mtime_ns
    need(0 <= age < seconds * 1_000_000_000, f"{path.name}: expired or invalid file time")
    return monotonic_ms() + seconds * 1000 - (age + 999_999) // 1_000_000


def require_time(deadline):
    need(monotonic_ms() < deadline, "observer deadline expired")
