//! Pre-Tokio selection of the early Linux TEST bootstrap child (F-3 §2).
//!
//! The qualifier and guest providers exec `arxd --linux-test-bootstrap` with fd 0 set to the
//! actor's `SOCK_SEQPACKET` child channel. The selector takes exactly that argv. It refuses
//! unless fd 0 is a seqpacket socket and a one-use enrollment, staged in protected installed
//! state and bound to fd 0's cookie, is available. The installed provider does not stage that
//! enrollment yet (see `vm::linux_kvm_paused::native::InstalledQualifier::stage_bootstrap`), so
//! every selected invocation refuses before any descriptor, KVM or exec effect. Any other argv
//! is not selected, which leaves `service status` and ordinary dispatch byte-for-byte unchanged.
#![forbid(unsafe_code)]

pub(crate) const BOOTSTRAP_ARG: &str = "--linux-test-bootstrap";

/// `true` only for the exact bootstrap argv (arguments after argv\[0\]).
pub(crate) fn selected(args: &[std::ffi::OsString]) -> bool {
    args.len() == 1 && args[0] == BOOTSTRAP_ARG
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod native {
    use super::super::actor::{EXIT_REFUSED, EXIT_USAGE};
    use rustix::net::{SocketType, sockopt};
    use std::os::fd::AsFd;

    /// Whether the inherited fd 0 is a `SOCK_SEQPACKET` socket.
    pub(crate) fn stdin_is_seqpacket() -> bool {
        let stdin = std::io::stdin();
        sockopt::socket_type(stdin.as_fd()).is_ok_and(|kind| kind == SocketType::SEQPACKET)
    }

    /// Runs the selected bootstrap; `None` when the argv does not select it.
    pub(crate) fn entry(args: &[std::ffi::OsString]) -> Option<i32> {
        if !super::selected(args) {
            return None;
        }
        if !stdin_is_seqpacket() {
            return Some(EXIT_USAGE);
        }
        // No protected staged enrollment is composed for fd 0's cookie yet.
        Some(EXIT_REFUSED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_bootstrap_argv_is_selected() {
        let os = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        assert!(selected(&os(&["--linux-test-bootstrap"])));
        for argv in [
            &[][..],
            &["service", "status"][..],
            &["--linux-test-bootstrap", "x"][..],
            &["linux-test-bootstrap"][..],
            &["--linux-test-bootstrap="][..],
            &["linux-test-actor"][..],
        ] {
            assert!(!selected(&os(argv)), "{argv:?}");
        }
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    #[test]
    fn selected_bootstrap_without_seqpacket_or_staged_enrollment_refuses() {
        use super::super::actor::{EXIT_REFUSED, EXIT_USAGE};
        let os = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        assert_eq!(native::entry(&os(&["service", "status"])), None);
        let code = native::entry(&os(&["--linux-test-bootstrap"]));
        let expected = if native::stdin_is_seqpacket() {
            EXIT_REFUSED
        } else {
            EXIT_USAGE
        };
        assert_eq!(code, Some(expected));
    }
}
