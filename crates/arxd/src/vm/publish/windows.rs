//! Windows path custody, process ownership, and readiness listener attribution.
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsHandle, AsRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};

use windows_sys::Win32::{
    Foundation::{ERROR_INVALID_PARAMETER, GENERIC_READ, GENERIC_WRITE, LocalFree, MAX_PATH},
    NetworkManagement::IpHelper::TCP_TABLE_OWNER_PID_ALL,
    Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        OWNER_SECURITY_INFORMATION, TOKEN_QUERY,
    },
    Storage::FileSystem::{
        CREATE_NEW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
    System::{
        Console::CTRL_BREAK_EVENT,
        JobObjects::{
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobObjectBasicAccountingInformation,
            QueryInformationJobObject,
        },
        Threading::{
            CREATE_NEW_PROCESS_GROUP, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
            EXTENDED_STARTUPINFO_PRESENT, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION, STARTF_USESHOWWINDOW,
            STARTF_USESTDHANDLES, STARTUPINFOEXW,
        },
    },
};

use crate::{
    vm::paths::LocalPath,
    win32::{
        Attributes, SidRef, TokenUserBuffer, current_process_token, drive_type, equal_sid,
        file_information, kill_on_close_job, owned, resume_thread, sid_wide, succeeded,
    },
};

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}

fn connector_environment(credential: &str) -> io::Result<Vec<u16>> {
    let root = crate::win32::system_windows_directory(usize::try_from(MAX_PATH).expect("path cap"))
        .map_err(|error| {
            if error.raw_os_error().is_some() {
                error
            } else {
                refuse()
            }
        })?;
    // Winsock needs SystemRoot to load its providers. Resolve it from Windows
    // instead of trusting a caller's environment or inheriting other variables.
    Ok("SystemRoot="
        .encode_utf16()
        .chain(root.iter().copied())
        .chain("\0TUNNEL_CRED_CONTENTS=".encode_utf16())
        .chain(credential.encode_utf16())
        .chain([0, 0])
        .collect())
}

fn refuse() -> io::Error {
    io::Error::other("connector custody refused")
}

pub(super) struct HeldPath {
    pub(super) path: PathBuf,
    pub(super) file: File,
    _parents: Vec<File>,
}

impl HeldPath {
    pub(super) fn open(path: &Path, directory: bool, private: bool) -> io::Result<Self> {
        let raw = path.to_str().ok_or_else(refuse)?;
        let local = LocalPath::parse(raw).map_err(|_| refuse())?;
        if local.is_drive_root() {
            return Err(refuse());
        }
        let path = PathBuf::from(local.as_str());
        let root = path.ancestors().last().ok_or_else(refuse)?;
        // DRIVE_FIXED. A drive-letter spelling alone also accepts mapped shares.
        if drive_type(&wide(root.as_os_str())) != 3 {
            return Err(refuse());
        }
        let mut parents: Vec<_> = path.ancestors().skip(1).collect();
        parents.reverse();
        let parents = parents
            .into_iter()
            .map(|parent| open_object(parent, true))
            .collect::<io::Result<_>>()?;
        let file = open_object(&path, directory)?;
        if private {
            require_owner(&file)?;
            crate::security::private(&path).map_err(|_| refuse())?;
        }
        Ok(Self {
            path,
            file,
            _parents: parents,
        })
    }
}

fn open_object(path: &Path, directory: bool) -> io::Result<File> {
    let flags = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;
    // Deny rename/delete throughout the retained ancestor chain. Deny leaf writes too.
    let sharing = FILE_SHARE_READ | if directory { FILE_SHARE_WRITE } else { 0 };
    let file = OpenOptions::new()
        .read(true)
        .share_mode(sharing)
        .custom_flags(flags)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        }
    {
        return Err(refuse());
    }
    if !directory {
        let info = file_information(file.as_handle()).ok_or_else(io::Error::last_os_error)?;
        if info.nNumberOfLinks != 1 {
            return Err(refuse());
        }
    }
    Ok(file)
}

/// A word-aligned `TOKEN_USER` buffer for the current process token.
fn token_user() -> io::Result<TokenUserBuffer> {
    TokenUserBuffer::query(&current_process_token(TOKEN_QUERY)?)
}

/// Creates `path` exclusively with `TokenUser` as owner and a protected DACL
/// granting only that user, in the creation call itself, so no instant exists
/// with inherited permissions or the token's default owner.
pub(in crate::vm) fn create_private(path: &Path) -> io::Result<File> {
    let user = token_user()?;
    // The SID lives in `user`, which outlives every use below.
    // SDDL SID strings are short and NUL-terminated. A conversion failure keeps
    // the OS error; a missing terminator is the same refusal as a bad path.
    let sid_text = match sid_wide(user.sid(), 256) {
        Ok(units) => String::from_utf16_lossy(&units),
        Err(error) if error.raw_os_error().is_some() => return Err(error),
        Err(_) => return Err(refuse()),
    };
    let descriptor =
        crate::win32::LocalSecurity::parse(&format!("O:{sid_text}D:P(A;;FA;;;{sid_text})"))?;
    let name = wide(path.as_os_str());
    // `create_file` records the OS error before `descriptor` is dropped.
    crate::win32::create_file(
        &name,
        FILE_GENERIC_WRITE | DELETE,
        0,
        Some(&descriptor),
        false,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map(File::from)
}

/// Marks a file this process created for deletion through its own handle, so
/// no by-path delete can race a concurrent reader. The file disappears when
/// the last handle closes; other opens fail meanwhile.
///
/// The extended disposition ignores a read-only attribute another same-login
/// handle may have set while the writer was open. Where it is unsupported,
/// the classic disposition is tried on the same handle. Failure is returned
/// to the caller, never retried through a reopened path.
pub(in crate::vm) fn delete_on_close(file: &File) -> io::Result<()> {
    // A witness can report the extended class as unsupported, as on an older
    // platform; the classic attempt below is then the real call.
    #[cfg(test)]
    let unsupported = EXTENDED_UNSUPPORTED.swap(false, std::sync::atomic::Ordering::SeqCst);
    #[cfg(not(test))]
    let unsupported = false;
    let marked = if unsupported {
        Err(io::Error::from_raw_os_error(
            ERROR_INVALID_PARAMETER.cast_signed(),
        ))
    } else {
        crate::win32::mark_delete_ex(
            file.as_handle(),
            FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        )
    };
    match marked {
        Err(error) if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER.cast_signed()) => {
            crate::win32::mark_delete(file.as_handle())
        }
        marked => marked,
    }
}

/// Reports the next extended disposition as unsupported, so the classic
/// same-handle disposition runs for real, for the residue witness.
#[cfg(test)]
pub(in crate::vm) static EXTENDED_UNSUPPORTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn require_owner(file: &File) -> io::Result<()> {
    let user = token_user()?;
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: the borrowed handle and out pointers live through the query. A
    // failed query allocates nothing. On success the owner SID points into
    // `descriptor`; both SIDs are compared while their buffers are live, and
    // the descriptor is then freed exactly once.
    let matches = unsafe {
        let status = GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut descriptor,
        );
        if status != 0 {
            return Err(refuse());
        }
        let owner_sid = SidRef::from_raw(owner);
        let matches = !owner_sid.is_null() && equal_sid(owner_sid, user.sid()) != 0;
        LocalFree(descriptor);
        matches
    };
    if matches { Ok(()) } else { Err(refuse()) }
}

pub(super) struct Process {
    job: OwnedHandle,
    handle: OwnedHandle,
    pid: u32,
}

impl Process {
    pub(super) fn spawn(
        executable: &Path,
        args: &[&str],
        cwd: &Path,
        credential: &str,
    ) -> io::Result<Self> {
        let job = kill_on_close_job()?;

        // The kernel null device is a bounded sink for both output streams. No
        // subprocess text enters a Rust buffer or an application log.
        let nul: Vec<u16> = "NUL".encode_utf16().chain(Some(0)).collect();
        let device = crate::win32::create_file(
            &nul,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            true,
            OPEN_EXISTING,
            0,
        )?;
        let job_handle = job.as_raw_handle();
        let io_handle = device.as_raw_handle();
        let mut attributes = Attributes::new(2)?;
        attributes.insert(PROC_THREAD_ATTRIBUTE_JOB_LIST as usize, &[job_handle])?;
        attributes.insert(PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize, &[io_handle])?;

        // These paths came through LocalPath. The remaining args are fixed flags
        // and a loopback address. There are no embedded quotes or trailing slashes.
        let image = executable.to_str().ok_or_else(refuse)?;
        let command = std::iter::once(image)
            .chain(args.iter().copied())
            .map(|part| format!("\"{part}\""))
            .collect::<Vec<_>>()
            .join(" ");
        let mut command = wide(OsStr::new(&command));
        let env = zeroize::Zeroizing::new(connector_environment(credential)?);
        let image = wide(executable.as_os_str());
        let cwd = wide(cwd.as_os_str());
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = struct_size_u32::<STARTUPINFOEXW>();
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        startup.StartupInfo.hStdInput = io_handle;
        startup.StartupInfo.hStdOutput = io_handle;
        startup.StartupInfo.hStdError = io_handle;
        startup.lpAttributeList = attributes.pointer();
        let mut info = PROCESS_INFORMATION::default();
        let flags = EXTENDED_STARTUPINFO_PRESENT
            | CREATE_SUSPENDED
            | CREATE_UNICODE_ENVIRONMENT
            | CREATE_NEW_PROCESS_GROUP;
        // SAFETY: every pointer names a live NUL-terminated buffer, the
        // attribute list or `info`, all outliving the call, and `command` is
        // writable as required. Success transfers fresh process and thread
        // handles, which are owned at once.
        let (process, thread) = unsafe {
            succeeded(CreateProcessW(
                image.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                1,
                flags,
                env.as_ptr().cast(),
                cwd.as_ptr(),
                &raw const startup.StartupInfo,
                &raw mut info,
            ))?;
            (owned(info.hProcess)?, owned(info.hThread)?)
        };
        // The initial thread can run only once the kernel assigned the Job.
        if resume_thread(&thread) != 1 {
            return Err(refuse());
        }
        Ok(Self {
            job,
            handle: process,
            pid: info.dwProcessId,
        })
    }

    pub(super) fn running(&self) -> bool {
        matches!(
            crate::win32::signaled(self.handle.as_handle(), 0),
            Ok(false)
        )
    }

    pub(super) fn empty(&self) -> io::Result<bool> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: the job is borrowed for the query, and the class matches the
        // writable accounting structure and its size.
        succeeded(unsafe {
            QueryInformationJobObject(
                self.job.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&raw mut info).cast(),
                u32::try_from(size_of_val(&info)).expect("size fits in u32"),
                null_mut(),
            )
        })?;
        Ok(info.ActiveProcesses == 0
            && matches!(crate::win32::signaled(self.handle.as_handle(), 0), Ok(true)))
    }

    pub(super) fn interrupt(&self) {
        // Works when the foreground supervisor and child share a console.
        // The caller still times out and kills the owned Job on any failure.
        if self.running() {
            let _ = crate::win32::generate_console_ctrl_event(CTRL_BREAK_EVENT, self.pid);
        }
    }

    pub(super) fn kill(&self) -> io::Result<()> {
        crate::win32::terminate_job(self.job.as_handle(), 1)
    }

    pub(super) fn owns_peer(&self, server: u16, client: u16) -> bool {
        // TCP_TABLE_OWNER_PID_ALL includes both the loopback listener and accepted connections.
        // Any table failure, including churn between sizing and reading, is no proof.
        let Ok(rows) = crate::win32::tcp_table(2, TCP_TABLE_OWNER_PID_ALL, 6) else {
            return false;
        };
        self.running()
            && rows.chunks_exact(6).any(|row| {
                let [state, local_addr, local_port, remote_addr, remote_port, pid] = *row else {
                    unreachable!("six DWORD fields in MIB_TCPROW_OWNER_PID")
                };
                // ESTABLISHED or CLOSE_WAIT/FIN_WAIT while the client socket is still held.
                matches!(state, 5..=8)
                    && local_addr.to_ne_bytes() == [127, 0, 0, 1]
                    && remote_addr.to_ne_bytes() == [127, 0, 0, 1]
                    && u16::from_be(u16::try_from(local_port & 0xffff).unwrap_or(0)) == server
                    && u16::from_be(u16::try_from(remote_port & 0xffff).unwrap_or(0)) == client
                    && pid == self.pid
            })
    }
}

/// Load one DPAPI ciphertext through retained, non-aliasing custody.
pub(in crate::vm) fn read_secret(
    path: &Path,
    limit: usize,
) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let _root = HeldPath::open(path.parent().ok_or_else(refuse)?, true, true)?;
    let held = HeldPath::open(path, false, true)?;
    let mut encrypted = Vec::new();
    (&held.file).take(16_385).read_to_end(&mut encrypted)?;
    if encrypted.len() > 16_384 {
        return Err(refuse());
    }
    crate::security::unprotect_current_user(&mut encrypted, limit).map_err(|_| refuse())
}

/// Native DNS uses the Windows HTTPS trust store and never uses the origin CA.
pub(in crate::vm) fn public_roots() -> io::Result<rustls::RootCertStore> {
    system_roots(1024)
}

/// The `ROOT` system store, refused when it holds more than `cap` entries or
/// no admissible certificate.
fn system_roots(cap: usize) -> io::Result<rustls::RootCertStore> {
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertFreeCertificateContext,
        CertOpenSystemStoreW,
    };
    // SAFETY: the store name is a static NUL-terminated wide literal.
    let store = unsafe { CertOpenSystemStoreW(0, windows_sys::w!("ROOT")) };
    if store.is_null() {
        return Err(refuse());
    }
    let mut roots = rustls::RootCertStore::empty();
    let mut previous = null();
    let mut count = 0;
    loop {
        // SAFETY: `store` stays open until the close below. Enumeration frees
        // `previous`, the context it last returned. A returned context and its
        // encoded bytes stay valid until the next enumeration, and `roots`
        // copies `der` before then. Enumeration never sees the over-cap
        // context again, so it is freed here.
        let der = unsafe {
            let cert = CertEnumCertificatesInStore(store, previous);
            if cert.is_null() {
                break;
            }
            count += 1;
            if count > cap {
                CertFreeCertificateContext(cert);
                roots.roots.clear();
                break;
            }
            previous = cert;
            let context = &*cert;
            if !context.pbCertEncoded.is_null() && (1..=16_384).contains(&context.cbCertEncoded) {
                Some(std::slice::from_raw_parts(
                    context.pbCertEncoded,
                    context.cbCertEncoded as usize,
                ))
            } else {
                None
            }
        };
        if let Some(der) = der {
            let _ = roots.add(rustls::pki_types::CertificateDer::from(der));
        }
    }
    // SAFETY: closes the store opened above exactly once. Enumeration or the
    // explicit free released every context, and the close releases the store
    // even when its bounded admission check fails.
    let closed = unsafe { CertCloseStore(store, 0) };
    if closed == 0 || roots.is_empty() {
        return Err(refuse());
    }
    Ok(roots)
}

fn struct_size_u32<T>() -> u32 {
    u32::try_from(std::mem::size_of::<T>()).expect("size fits in u32")
}

#[cfg(test)]
mod tests {
    use std::{
        net::{TcpListener, TcpStream},
        os::windows::ffi::OsStringExt,
        process::Command,
        time::{Duration, Instant},
    };

    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;

    use super::*;

    fn refused(error: &io::Error) -> bool {
        error.kind() == io::ErrorKind::Other && error.to_string() == "connector custody refused"
    }

    fn system32(name: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        Path::new(&root).join("System32").join(name)
    }

    fn exited_child() -> OwnedHandle {
        let mut child = Command::new(system32("cmd.exe"))
            .args(["/c", "exit"])
            .spawn()
            .unwrap();
        assert!(child.wait().unwrap().success());
        OwnedHandle::from(child)
    }

    /// The test process itself, inside a fresh empty Job it never joins.
    fn this_process() -> Process {
        Process {
            job: kill_on_close_job().unwrap(),
            handle: crate::win32::open_process(SYNCHRONIZE, std::process::id()).unwrap(),
            pid: std::process::id(),
        }
    }

    fn wait_empty(process: &Process) -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if process.empty().unwrap() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    #[test]
    fn owner_check_accepts_only_the_token_user_through_a_readable_handle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("owned.bin");
        drop(create_private(&path).unwrap());
        require_owner(&File::open(&path).unwrap()).unwrap();

        // TrustedInstaller owns system binaries.
        let foreign = File::open(system32("kernel32.dll")).unwrap();
        assert!(refused(&require_owner(&foreign).unwrap_err()));

        // Without READ_CONTROL the query itself fails, and that also refuses.
        let blind = OpenOptions::new().access_mode(0).open(&path).unwrap();
        assert!(refused(&require_owner(&blind).unwrap_err()));
    }

    #[test]
    fn peer_attribution_needs_the_exact_live_loopback_connection_and_pid() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap().port();
        let client = TcpStream::connect(("127.0.0.1", server)).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let local = client.local_addr().unwrap().port();

        let me = this_process();
        assert!(me.owns_peer(server, local));
        assert!(!me.owns_peer(server, 0));
        let other = Process {
            pid: u32::MAX,
            ..this_process()
        };
        assert!(!other.owns_peer(server, local));
        let exited = Process {
            handle: exited_child(),
            ..this_process()
        };
        assert!(!exited.owns_peer(server, local));
    }

    #[test]
    fn job_query_reports_empty_only_after_the_process_exits() {
        assert!(!this_process().empty().unwrap());
        let exited = Process {
            handle: exited_child(),
            ..this_process()
        };
        assert!(exited.empty().unwrap());
        let not_a_job = Process {
            job: crate::win32::create_event(false, false, false).unwrap(),
            ..this_process()
        };
        assert!(not_a_job.empty().unwrap_err().raw_os_error().is_some());
    }

    #[test]
    fn spawn_owns_a_resumed_process_in_its_job_and_kill_empties_it() {
        let dir = tempfile::tempdir().unwrap();
        let ping = system32("PING.EXE");
        let process = Process::spawn(&ping, &["-n", "30", "127.0.0.1"], dir.path(), "x").unwrap();
        assert!(process.running());
        assert!(!process.empty().unwrap());
        process.kill().unwrap();
        assert!(wait_empty(&process));
        assert!(!process.running());

        let quick = Process::spawn(&ping, &["-n", "1", "127.0.0.1"], dir.path(), "x").unwrap();
        assert!(wait_empty(&quick));
    }

    #[test]
    fn spawn_refusals_keep_their_error_class() {
        let dir = tempfile::tempdir().unwrap();
        let missing = Process::spawn(&dir.path().join("absent.exe"), &[], dir.path(), "x");
        assert!(missing.err().unwrap().raw_os_error().is_some());

        let unpaired = PathBuf::from(std::ffi::OsString::from_wide(&[u16::from(b'C'), 0xD800]));
        let invalid = Process::spawn(&unpaired, &[], dir.path(), "x");
        assert!(refused(&invalid.err().unwrap()));
    }

    #[test]
    fn root_store_loads_and_an_over_cap_store_refuses() {
        let roots = public_roots().unwrap();
        assert!(roots.len() > 1);
        assert!(refused(&system_roots(1).unwrap_err()));
    }
}
