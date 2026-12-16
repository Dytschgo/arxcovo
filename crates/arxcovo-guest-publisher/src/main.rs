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
    arxd::vm::guest_publisher_main()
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
