//! ADR 0101 proof 2. The installed crate includes this tree only in Linux
//! tests. A standalone proof must build it separately with each role's libc
//! and trusted local adapters. Native kernel transport is separate from live
//! qualification.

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
