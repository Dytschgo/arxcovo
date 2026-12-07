use super::dispatcher::{PORT_NAME, Phase, Port, PortInfo, on_control, port_name, serve_sessions};
use super::named_pipe::duplex_pipe;
use super::native::{create_event, event, inheritable, signal};
use super::overlapped::transfer;
use super::policy::{Hive, PolicyRule, read_policy, read_policy_value};
use super::*;
use arx_guest::{Request, Response, ScriptStatus, read_frame, serve, write_frame};
use std::fs::File;
use std::io::Read;
use windows_sys::Win32::{
    Foundation::{
        ERROR_BAD_TOKEN_TYPE, ERROR_CALL_NOT_IMPLEMENTED, ERROR_EXE_MACHINE_TYPE_MISMATCH,
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING, ERROR_NOT_SUPPORTED,
        ERROR_SHARING_VIOLATION, GENERIC_READ, NO_ERROR, SetLastError,
    },
    Security::{
        Authorization::SE_REGISTRY_KEY, CopySid, WinAuthenticatedUserSid, WinBuiltinUsersSid,
        WinWorldSid,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OVERLAPPED,
        FILE_SHARE_DELETE, SYNCHRONIZE, WriteFile,
    },
    System::{
        JobObjects::{JOBOBJECT_BASIC_PROCESS_ID_LIST, JobObjectBasicProcessIdList},
        Registry::HKEY_LOCAL_MACHINE,
        Services::{SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP},
        SystemServices::ACCESS_DENIED_ACE_TYPE,
        Threading::{
            EVENT_MODIFY_STATE, GetCurrentThreadId, GetProcessId, OpenEventW,
            PROCESS_QUERY_LIMITED_INFORMATION, SetEvent,
        },
    },
};

const GUARD: Duration = Duration::from_secs(10);

fn current_user_sid() -> [u32; 17] {
    let token = open_token(TokenSource::CurrentProcess, TOKEN_QUERY).unwrap();
    let buffer = token_buffer(&token, TokenBufferClass::User).unwrap();
    // SAFETY: TokenUser embeds a SID pointer into the live aligned buffer.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut sid = [0u32; 17];
    // SAFETY: SECURITY_MAX_SID_SIZE output and a valid source SID.
    assert_ne!(
        unsafe {
            CopySid(
                u32::try_from(size_of_val(&sid)).expect("size fits in u32"),
                sid.as_mut_ptr().cast(),
                user.User.Sid,
            )
        },
        0
    );
    sid
}

/// A test-owned work root under the task TMP. Like the production root it
/// carries no Low label, so scripts cannot write it.
struct TestRoot(PathBuf);

impl TestRoot {
    fn new(tag: &str) -> Self {
        static SERIAL: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "arx-guest-{tag}-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn entries(&self) -> usize {
        std::fs::read_dir(&self.0).unwrap().count()
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open_signal_event(name: &str) -> OwnedHandle {
    let name = wide(name);
    // SAFETY: the event name is NUL-terminated and lives through the call.
    // On success OpenEventW transfers a new owned handle.
    unsafe { handle(OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr())) }.unwrap()
}

#[test]
fn native_wait_preserves_timeout_cancellation_and_readiness_priority() {
    let ready = event().unwrap();
    let cancel = event().unwrap();
    let poll = || wait_for(ready.as_handle(), cancel.as_handle(), Some(Instant::now()));

    assert!(!signaled(ready.as_handle(), 0).unwrap());
    assert_eq!(poll().unwrap(), Wait::Deadline);
    signal(&cancel);
    assert_eq!(poll().unwrap(), Wait::Cancelled);
    signal(&ready);
    assert_eq!(poll().unwrap(), Wait::Ready);
    // Waiting does not consume the manual-reset signal.
    assert!(signaled(ready.as_handle(), 0).unwrap());
    assert!(signaled(cancel.as_handle(), 0).unwrap());
}

#[test]
fn native_wait_reports_os_errors_and_saturates_finite_timeouts() {
    let name = format!(r"Local\arx-guest-wait-test-{}", std::process::id());
    let ready = create_event(Some(&name), HandleInheritance::Disabled).unwrap();
    let signal_only = open_signal_event(&name);
    let cancel = event().unwrap();

    let access_denied = Some(ERROR_ACCESS_DENIED.cast_signed());
    assert_eq!(
        signaled(signal_only.as_handle(), 0)
            .unwrap_err()
            .raw_os_error(),
        access_denied
    );
    assert_eq!(
        wait_for(
            signal_only.as_handle(),
            cancel.as_handle(),
            Some(Instant::now())
        )
        .unwrap_err()
        .raw_os_error(),
        access_denied
    );
    signal(&signal_only);
    assert!(signaled(ready.as_handle(), 0).unwrap());

    assert_eq!(millis_left(Instant::now()), 0);
    let far = Duration::from_millis(u64::from(u32::MAX)) + GUARD;
    assert_eq!(millis_left(Instant::now() + far), u32::MAX - 1);
}

#[test]
fn checked_file_preserves_directory_checks_and_missing_file_error() {
    let root = TestRoot::new("native-open");
    let path = root.0.join("held.txt");
    std::fs::write(&path, b"held").unwrap();
    drop(checked_file(&root.0, true).unwrap());
    assert_eq!(
        checked_file(&path, true).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    drop(checked_file(&path, false).unwrap());
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        checked_file(&path, false).unwrap_err().raw_os_error(),
        Some(ERROR_FILE_NOT_FOUND.cast_signed())
    );
}

#[test]
fn denied_requires_exact_os_error_and_releases_successful_open() {
    denied(Err::<(), _>(io::Error::from_raw_os_error(
        ERROR_ACCESS_DENIED.cast_signed(),
    )))
    .unwrap();
    let unexpected = denied(Err::<(), _>(io::ErrorKind::PermissionDenied.into())).unwrap_err();
    assert_eq!(unexpected.kind(), io::ErrorKind::PermissionDenied);

    let root = TestRoot::new("unexpected-open");
    let path = root.0.join("held.txt");
    std::fs::write(&path, b"held").unwrap();
    let handle = checked_file(&path, false).unwrap();
    let unexpected = denied(Ok(handle)).unwrap_err();
    assert_eq!(unexpected.kind(), io::ErrorKind::PermissionDenied);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn native_overlapped_file_io_preserves_byte_counts() {
    let root = TestRoot::new("native-transfer");
    let path = root.0.join("roundtrip.txt");
    std::fs::write(&path, []).unwrap();
    let name = wide_path(&path).unwrap();
    let file = open_existing(
        &name,
        GENERIC_READ | GENERIC_WRITE,
        0,
        FILE_FLAG_OVERLAPPED,
        HandleInheritance::Disabled,
    )
    .unwrap();

    assert_eq!(
        std::fs::File::open(&path).unwrap_err().raw_os_error(),
        Some(ERROR_SHARING_VIOLATION.cast_signed())
    );

    let stop = event().unwrap();
    let deadline = Instant::now() + GUARD;
    assert_eq!(
        overlapped::write(&file, &stop, deadline, b"data".to_vec()).unwrap(),
        4
    );
    // Each transfer starts at offset zero; the read reports the short count.
    assert_eq!(
        overlapped::read(&file, &stop, Some(deadline), 8).unwrap(),
        b"data"
    );
    drop(file);
    assert_eq!(std::fs::read(&path).unwrap(), b"data");

    let unterminated = &name[..name.len() - 1];
    assert_eq!(
        open_existing(
            unterminated,
            GENERIC_READ,
            0,
            0,
            HandleInheritance::Disabled
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::InvalidInput
    );
}

/// The production identity derived from the runner's own token: the same
/// `restrict_token`, request directories, pipe DACL and child verification,
/// minus the `LocalService` and SCM checks only an owner host can provide.
fn test_profile(work: &Path) -> Profile {
    let source = open_token(TokenSource::CurrentProcess, TOKEN_SOURCE_ACCESS).unwrap();
    let token = restrict_token(&source, &[]).unwrap();
    let probe = impersonation_token(&token).unwrap();
    let (windows, system) = system_paths().unwrap();
    let child_user = token_user_string(&token).unwrap();
    Profile {
        token,
        probe,
        check: ChildCheck::Restrictions,
        launcher: Launcher {
            windows,
            system,
            work: work.to_owned(),
            child_user,
            pipe_client: current_user_sid(),
        },
        _held_paths: Vec::new(),
    }
}

// Keep the original test names, including the child-process fixture entry point.
include!("tests/transport.rs");
include!("tests/powershell.rs");
include!("tests/containment.rs");
