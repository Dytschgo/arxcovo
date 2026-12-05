use super::dispatcher::{PORT_NAME, Phase, Port, PortInfo, on_control, port_name, serve_sessions};
use super::native::{event, signal};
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
        GENERIC_READ, NO_ERROR, SetLastError,
    },
    Security::{
        Authorization::SE_REGISTRY_KEY, CopySid, WinAuthenticatedUserSid, WinBuiltinUsersSid,
        WinWorldSid,
    },
    Storage::FileSystem::{
        CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, FILE_SHARE_DELETE, PIPE_ACCESS_DUPLEX, WriteFile,
    },
    System::{
        JobObjects::{JOBOBJECT_BASIC_PROCESS_ID_LIST, JobObjectBasicProcessIdList},
        Registry::HKEY_LOCAL_MACHINE,
        Services::{SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP},
        SystemServices::ACCESS_DENIED_ACE_TYPE,
        Threading::{
            CreateEventW, EVENT_MODIFY_STATE, GetCurrentThreadId, GetProcessId, OpenEventW,
            PROCESS_QUERY_LIMITED_INFORMATION, SetEvent,
        },
    },
};

const GUARD: Duration = Duration::from_secs(10);

fn current_user_sid() -> [u32; 17] {
    let token = open_token(unsafe { GetCurrentProcess() }, TOKEN_QUERY).unwrap();
    let buffer = token_buffer(&token, TokenUser).unwrap();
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

/// The production identity derived from the runner's own token: the same
/// `restrict_token`, request directories, pipe DACL and child verification,
/// minus the `LocalService` and SCM checks only an owner host can provide.
fn test_profile(work: &Path) -> Profile {
    let source = open_token(unsafe { GetCurrentProcess() }, TOKEN_SOURCE_ACCESS).unwrap();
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
