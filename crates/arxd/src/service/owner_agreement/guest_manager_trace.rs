//! Advisory lookup discovery refusal only. No payload, UID, name, raw errno
//! or peer credentials enter the status. No TLS borrow spans a bus operation.
use std::cell::Cell;

// Match boots.py. Use only normal exits 128..=199, below systemd setup
// failures. The host rejects signal deaths even if their numbers coincide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Step {
    SocketPath,
    SocketOpen,
    SocketConnect,
    PeerCredentials,
    PeerCheck,
    AuthExternalSend,
    AuthExternalReply,
    NegotiateFd,
    HelloSend,
    HelloReply,
    NameAcquired,
    GetId,
    GetNameOwner,
    GetConnectionUnixProcessId,
    VerifyPidOne,
    GetConnectionUnixUser,
    VerifyRoot,
    GetNameOwnerRecheck,
}

thread_local! {
    static CURRENT: Cell<Option<(Step, u8)>> = const { Cell::new(None) };
}

struct Restore(Option<(Step, u8)>);

impl Drop for Restore {
    fn drop(&mut self) {
        CURRENT.set(self.0);
    }
}

pub(in super::super) fn capture<T>(
    run: impl FnOnce() -> super::Observation<T>,
) -> (super::Observation<T>, Option<i32>) {
    let _restore = Restore(CURRENT.replace(Some((Step::SocketPath, 0))));
    let result = run();
    let status = if result.is_err() {
        CURRENT
            .get()
            .map(|(step, class)| 128 + 4 * i32::from(step as u8) + i32::from(class))
    } else {
        None
    };
    (result, status)
}

impl Step {
    pub(super) fn enter(self) {
        if CURRENT.get().is_some() {
            CURRENT.set(Some((self, 0)));
        }
    }
}

// Zero means no reported syscall errno (including protocol refusals and
// elapsed deadlines). Never consult ambient errno after a validation error.
pub(in super::super) fn errno(error: i32) {
    if let Some((step, 0)) = CURRENT.get() {
        let class = match error {
            libc::EPERM | libc::EACCES => 1,
            libc::ENOENT | libc::ECONNREFUSED | libc::ECONNRESET | libc::EPIPE | libc::ENOTCONN => {
                2
            }
            _ => 3,
        };
        CURRENT.set(Some((step, class)));
    }
}

#[test]
fn only_the_failing_discovery_reports_its_own_bounded_error() {
    use super::Missing;
    use rustix::io::Errno;
    for (error, expected) in [
        (Errno::ACCESS, 137),
        (Errno::CONNREFUSED, 138),
        (Errno::INVAL, 139),
    ] {
        let (_, status) = capture::<()>(|| {
            Step::SocketConnect.enter();
            assert_eq!(capture::<()>(|| Err(Missing)).1, Some(128));
            Err(error.into())
        });
        assert_eq!(status, Some(expected));
        assert_eq!(CURRENT.get(), None);
    }
    assert_eq!(capture(|| Ok(())).1, None);
    assert_eq!(
        capture::<()>(|| {
            Step::GetNameOwnerRecheck.enter();
            Err(Errno::INVAL.into())
        })
        .1,
        Some(199)
    );
}
