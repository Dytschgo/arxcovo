//! Role-gated paths of the static `arxd` image (ADR 0101, Proof 3).
//!
//! `service run`, `service stop-cleanup` and `b1-actor` run only behind a
//! role-gate caller. Each caller reads `ARX_ENTRY_ROLE_GATE`, which only the
//! `_arx_entry` success edge of its own role writes, compares it with that
//! role's token and refuses with `exit_group(3)` + `ud2` otherwise.
//! `verify_entry --role-gate` audits that each gated target is reachable only
//! from its caller and only after that check:
//!
//! | Gated target | Caller | Token |
//! | --- | --- | --- |
//! | `arx_gated_service_run` | `arx_role_gate_service_run` | 1 |
//! | `arx_gated_stop_cleanup` | `arx_role_gate_stop_cleanup` | 2 |
//! | `arx_gated_b1_actor` | `arx_role_gate_b1_actor` | 4 |
//!
//! A gated target tail-jumps to its body with the caller's return address,
//! so the body returns straight to the Rust caller here. A panic in the body
//! is caught there and resumed here, outside the `extern "C"` frame.

use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::panic;

use super::ExitCode;

arx_entry::arx_entry_role_gate!(
    "arx_role_gate_service_run",
    "arx_gated_service_run",
    "1",
    service_run_body
);
arx_entry::arx_entry_role_gate!(
    "arx_role_gate_stop_cleanup",
    "arx_gated_stop_cleanup",
    "2",
    stop_cleanup_body
);
arx_entry::arx_entry_role_gate!(
    "arx_role_gate_b1_actor",
    "arx_gated_b1_actor",
    "4",
    b1_actor_body
);

unsafe extern "C" {
    /// Writes an [`Outcome`] to `out`, or exits 3 without returning.
    fn arx_role_gate_service_run(out: *mut c_void);
    /// Writes an [`Outcome`] to `out`, or exits 3 without returning.
    fn arx_role_gate_stop_cleanup(out: *mut c_void);
    /// Writes an `i32` exit status to `out`, or exits 3 without returning.
    fn arx_role_gate_b1_actor(out: *mut c_void);
}

type Outcome = std::thread::Result<ExitCode>;

fn resume(outcome: Outcome) -> ExitCode {
    match outcome {
        Ok(code) => code,
        Err(payload) => panic::resume_unwind(payload),
    }
}

/// Role 1: `service run`, after the entry grounded it.
pub(super) fn service_run() -> ExitCode {
    let mut out = MaybeUninit::<Outcome>::uninit();
    // SAFETY: the caller either exits or tail-calls `service_run_body`, which
    // initialises `out` before it returns.
    unsafe { arx_role_gate_service_run(out.as_mut_ptr().cast()) };
    // SAFETY: initialised above.
    resume(unsafe { out.assume_init() })
}

/// Role 2: `service stop-cleanup`, after the entry grounded it.
pub(super) fn stop_cleanup() -> ExitCode {
    let mut out = MaybeUninit::<Outcome>::uninit();
    // SAFETY: as for `service_run`.
    unsafe { arx_role_gate_stop_cleanup(out.as_mut_ptr().cast()) };
    // SAFETY: initialised by `stop_cleanup_body`.
    resume(unsafe { out.assume_init() })
}

/// Role 4: `b1-actor`, after the entry validated it.
pub(super) fn b1_actor() -> i32 {
    let mut out = MaybeUninit::<i32>::uninit();
    // SAFETY: the caller either exits or tail-calls `b1_actor_body`, which
    // initialises `out` before it returns.
    unsafe { arx_role_gate_b1_actor(out.as_mut_ptr().cast()) };
    // SAFETY: initialised by `b1_actor_body`.
    unsafe { out.assume_init() }
}

extern "C" fn service_run_body(out: *mut c_void) {
    let outcome = panic::catch_unwind(super::run);
    // SAFETY: `out` is the `MaybeUninit<Outcome>` of `service_run`.
    unsafe { out.cast::<Outcome>().write(outcome) };
}

extern "C" fn stop_cleanup_body(out: *mut c_void) {
    let outcome = panic::catch_unwind(super::native::ordinary::stop_cleanup);
    // SAFETY: `out` is the `MaybeUninit<Outcome>` of `stop_cleanup`.
    unsafe { out.cast::<Outcome>().write(outcome) };
}

/// Proof 3 Role 4: re-verify the exact vector and the empty environment, then run the
/// registration body over the inherited fd 3. Standalone, without B1's registration socket,
/// the body refuses with [`arxcovo_b1::protocol::BODY_REFUSED`]; a wrong vector exits 3. It
/// activates no privilege (D2-2 C2).
extern "C" fn b1_actor_body(out: *mut c_void) {
    let status = if b1_actor_vector_is_exact() {
        i32::from(role4())
    } else {
        3
    };
    // SAFETY: `out` is the `MaybeUninit<i32>` of `b1_actor`.
    unsafe { out.cast::<i32>().write(status) };
}

fn role4() -> u8 {
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: B1's held exec leaves descriptor 3 as the only inherited descriptor beyond
    // stdio, and nothing in this process has adopted or closed it before this single-
    // threaded body; `F_GETFD` first confirms it is open, so it is adopted exactly once.
    let socket = unsafe { (libc::fcntl(3, libc::F_GETFD) >= 0).then(|| OwnedFd::from_raw_fd(3)) };
    socket.map_or(
        arxcovo_b1::protocol::BODY_REFUSED,
        super::launch::role4_kernel::run,
    )
}

fn b1_actor_vector_is_exact() -> bool {
    use std::os::unix::ffi::OsStrExt;
    let args: Vec<_> = std::env::args_os().collect();
    args.len() == 3
        && args[0].as_bytes() == b"arxd"
        && args[1].as_bytes() == b"b1-actor"
        && args[2].as_bytes() == arx_entry::pins::UNIT_ABI_FLAG
        && std::env::vars_os().next().is_none()
}
