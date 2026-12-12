//! ADR 0101 proof 2. The installed crate includes this tree only in Linux
//! tests. A standalone proof must build it separately with each role's libc
//! and trusted local adapters. No live qualification or transport is supplied.

mod account_codec;
mod account_exchange;
mod owner_compare;
mod owner_local;
mod owner_lookup;
