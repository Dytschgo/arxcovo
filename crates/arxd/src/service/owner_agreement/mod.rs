//! ADR 0101 account agreement. Proof 2 builds the test-linked roles from this
//! tree with each role's libc and trusted local adapters. Production Linux
//! builds compile it too, for the dormant D2-2 lookup service and client.
//! Native kernel transport is separate from live qualification.

mod account_codec;
mod account_exchange;
#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod guest_exec_uapi;
mod owner_compare;
mod owner_local;
mod owner_lookup;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod transport_uapi;

/// The `arx-lookup` binary's entry into the audited exchange (ADR 0101).
pub mod account_lookup {
    pub use super::account_exchange::production::{ENDPOINT, Host, LookupRefusal, Stopped, run};
}
