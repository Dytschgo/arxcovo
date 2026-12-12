//! ADR 0101 proof 2. Exercise the local decoder, linked-libc adapter and
//! three-view comparison together before any installed service wiring.
//!
//! All test data is synthetic. Live provider qualification, protected file
//! custody, the authenticated exchange and final revalidation are separate
//! prerequisites. These tests cannot establish either guest boot outcome.

mod account_codec;
mod owner_compare;
mod owner_local;
mod owner_lookup;
