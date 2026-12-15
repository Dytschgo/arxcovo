//! The `arxcovo-b1` library: the private ADR 0101 M1 registration wire and the B1 (Role 3)
//! transition, shared with `arxd` (D2-2 PR C2).
//!
//! - [`protocol`]: the nine fixed records, transcript hashing and portable parsers.
//! - [`elf`]: the static-PIE shape both sides require of a held image.
//! - [`manager`]: the minimal D-Bus wire to PID 1's private socket and the pure check of
//!   B1's independent live manager evidence.
//! - [`transition`]: B1's whole life after the entry, over a [`transition::Kernel`].
//! - `net` and `kernel` (Linux x86-64): strict credential/rights records, `SO_PEERPIDFD`,
//!   and the live kernel with the held `execveat`.
//!
//! The four portable modules forbid `unsafe`. Nothing here opens TEST, publishes a record
//! or carries a P2 byte; the production launch slot stays closed in `arxd`.

pub mod elf;
pub mod manager;
pub mod protocol;
pub mod transition;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod kernel;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod net;
