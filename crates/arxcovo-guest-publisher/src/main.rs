//! Separate E1 artifact. Link the producer to the daemon's exact private codec.
#![forbid(unsafe_code)]
use std::process::ExitCode;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
fn main() -> ExitCode {
    // Take FD 3 exactly once, before any files open or worker threads start.
    // Reject listenfd's non-systemd overrides and optional PID semantics.
    if !activation(
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::process::id(),
    ) || std::env::var_os("LISTEN_FDS_FIRST_FD").is_some()
    {
        return ExitCode::FAILURE;
    }
    let Ok(Some(socket)) = listenfd::ListenFd::from_env().take_udp_socket(0) else {
        return ExitCode::FAILURE;
    };
    arxd::vm::guest_publisher_main(&socket)
}

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
)))]
fn main() -> ExitCode {
    ExitCode::FAILURE
}

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
fn activation(count: Option<&str>, pid: Option<&str>, expected: u32) -> bool {
    count == Some("1") && pid == Some(expected.to_string().as_str())
}

#[test]
fn only_one_descriptor_addressed_to_this_process_is_accepted() {
    assert!(activation(Some("1"), Some("234"), 234));
    for count in [
        None,
        Some(""),
        Some("0"),
        Some("2"),
        Some("01"),
        Some("many"),
    ] {
        assert!(!activation(count, Some("234"), 234));
    }
    for pid in [None, Some(""), Some("235"), Some("0234"), Some("invalid")] {
        assert!(!activation(Some("1"), pid, 234));
    }
}
