//! Pre-relocation ELF entry validation for `arxd` and the static B1 attestor
//! `arxcovo-b1` (ADR 0101, owner decision 2026-12-13, Proof 3 entry grounding).
//!
//! The crate has two layers.
//!
//! * Layer A is the shared validator: role selection by exact `argv`, the
//!   closed environment allowlist for Roles 1 and 2 with its two-profile
//!   `systemd` table keyed by Manager `Version`, kernel grounding, and the
//!   bounded Decision B1 client of PID 1's private D-Bus endpoint. It is
//!   written against one host type, `host::Sys`, chosen at compile time: the
//!   raw-syscall Linux host in the entry, or the offline mock under
//!   `cfg(test)`. Dispatch is static. It uses no heap, no trait
//!   object, no function pointer, no panic path and no `memcmp`, `bcmp`,
//!   `memcpy` or `memset`.
//! * Layer B (`linux_raw`, Linux `x86_64` musl only) is the raw-syscall host,
//!   the `exit_group(3)` + `ud2` refusal, the role gate object and the
//!   `_arx_entry` trampolines that the binaries instantiate with
//!   `arx_entry_arxd!` and `arx_entry_b1!`, and the role-gate callers that
//!   `arx_entry_role_gate!` builds.
//!
//! On `x86_64-unknown-linux-musl` every function that the entry can reach
//! sits in `.text.arx_entry`, which `tools/ci/entry_verify/verify_entry.py`
//! audits instruction by instruction. The validator activates no privilege.
//!
//! Visibility is part of the audited code shape. Layer A and the Linux host
//! stay crate-private and free of trait impls: rustc keeps every reachable
//! or trait-impl item externally visible, and a PIC rlib calls an externally
//! visible function through the GOT, an indirect call that the entry audit
//! refuses. Only the `extern "C"` entry checks, the gate object, the macros,
//! the pins and two plain types are public.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
// Range `contains` and iterator adapters are generic library calls that the
// pre-relocation entry must not depend on being inlined.
#![allow(clippy::manual_range_contains, clippy::needless_range_loop)]
// The entry converts between the kernel's fixed-width ABI values (`-errno`
// results, descriptors, `socklen_t`, wire integers) with `as` casts after
// explicit range checks: `TryFrom` would add generic library calls and error
// paths to the audited code. Small accessors are `#[inline(always)]` so that
// none of them becomes an out-of-section call from `.text.arx_entry`.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::inline_always
)]

#[cfg(test)]
extern crate std;

#[cfg(any(test, arx_entry_text))]
mod client;
#[cfg(any(test, arx_entry_text))]
mod environment;
#[cfg(any(test, arx_entry_text))]
mod ground;
#[cfg(any(test, arx_entry_text))]
mod host;
#[cfg(any(test, arx_entry_text))]
mod profile;
mod refuse;
#[cfg(any(test, arx_entry_text))]
mod roles;
#[cfg(any(test, arx_entry_text))]
mod text;
#[cfg(any(test, arx_entry_text))]
mod wire;

#[cfg(all(arx_entry_text, not(test)))]
pub mod linux_raw;

#[cfg(test)]
mod tests;

pub use refuse::Refuse;

/// The role token the entry stores in `ARX_ENTRY_ROLE_GATE` on its success
/// edge. `Ordinary` stores nothing and leaves the gate at zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Token {
    /// Ordinary unprivileged dispatch.
    Ordinary = 0,
    /// Role 1, `service run` from PID 1's `ExecStart`.
    ServiceRun = 1,
    /// Role 2, `service stop-cleanup` from PID 1's `ExecStopPost`.
    StopCleanup = 2,
    /// Role 3, the static B1 attestor.
    B1Attestor = 3,
    /// Role 4, `arxd b1-actor` re-entered by Role 3.
    B1Actor = 4,
}
/// Compiled pins of the Proof 3 entry (ADR 0101).
pub mod pins {
    // The two audited Manager Version and sorted Environment rows, also used by deployment.
    pub const UBUNTU_VERSION: &[u8] = b"259.5-0ubuntu3";
    pub const UBUNTU_LANG: &[u8] = b"LANG=C.UTF-8";
    pub const UBUNTU_PATH: &[u8] = b"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin";
    pub const ARCH_VERSION: &[u8] = b"262.1-1-arch";
    pub const ARCH_LANG: &[u8] = b"LANG=en_US.UTF-8";
    pub const ARCH_PATH: &[u8] = b"PATH=/usr/local/sbin:/usr/local/bin:/usr/bin";

    /// The release's compiled unit ABI tag (`crates/arxd/src/service/owner_cli.rs`).
    pub const UNIT_ABI_FLAG: &[u8] = b"--unit-abi=d2-2";
    /// `argv[0]` of Roles 1 and 2, as `packaging/linux/arxd.service` runs it.
    pub const ARXD_PATH: &[u8] = b"/usr/local/libexec/arxcovo/arxd";
    pub const PINNED_UNIT_ID: &[u8] = b"arxd.service";
    pub const PINNED_UNIT_OBJECT: &[u8] = b"/org/freedesktop/systemd1/unit/arxd_2eservice";
    /// Base64 of `some 200000 2000000` and a NUL: the default threshold.
    pub const PINNED_MEMORY_PRESSURE_WRITE: &[u8] = b"c29tZSAyMDAwMDAgMjAwMDAwMAA=";
    /// The default `MemoryPressureThresholdUSec`.
    pub const PINNED_MEMORY_PRESSURE_THRESHOLD_USEC: u64 = 200_000;
    pub const NOTIFY_SOCKET: &[u8] = b"/run/systemd/notify";
    pub const RUNTIME_DIRECTORY: &[u8] = b"/run/arxcovo";
    pub const RUNTIME_DIRECTORY_NAME: &[u8] = b"arxcovo";
    pub const JOURNAL_STDOUT: &[u8] = b"/run/systemd/journal/stdout";
    pub const PRIVATE_BUS: &[u8] = b"/run/systemd/private";
    pub const MANAGER_OBJECT: &[u8] = b"/org/freedesktop/systemd1";
    /// Total entry validation budget, well within `TimeoutStartSec=30s` and
    /// `TimeoutStopSec=30s`.
    pub const BUDGET_NS: u64 = 5_000_000_000;
}
