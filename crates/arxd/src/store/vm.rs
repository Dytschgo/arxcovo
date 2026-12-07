//! The VM profile has its own activity schema and database version. The
//! shared and service openers have no route into this module.
//! Each VM opener rejects later versions.
//! Upgrades are forward-only. Upgraded state needs a matching or newer opener.

use crate::vm::{
    Action, Completion, FailureReason, Id, Refusal, ScriptResult, Status,
    paths::FileIdentity,
    reaper::{CleanupArtifact, CleanupKind, CleanupWork},
};
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
use crate::vm::{ArtifactEvidence, ArtifactSlot, OperationRef, PairSlots};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

mod artifacts;
mod connection;
pub(crate) mod installed_linux;
mod ledger;
pub(crate) mod linux_committed;
pub(crate) mod linux_test;
mod recovery;
mod schema;

#[path = "vm_publish.rs"]
pub(crate) mod publish;

#[path = "vm_snapshot.rs"]
pub(crate) mod snapshot;

#[path = "vm_compose.rs"]
pub(crate) mod compose;

#[path = "vm_static.rs"]
pub(crate) mod static_vm;

#[path = "vm_native.rs"]
pub(crate) mod native;

#[cfg(any(test, target_os = "linux"))]
pub(crate) use artifacts::abandon_inactive;
pub(crate) use artifacts::{
    abandon_build, abandon_build_with, cancel_untouched_build, created, disk_bytes,
    evidence_matches, fail_untouched_clone, identify, new_id, plan_clone, publish_build,
    reserve_build, sealed_pair, settle_clone,
};
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
use artifacts::{activate, plan};
#[cfg(test)]
pub(crate) use artifacts::{active_test_pair, has_test_generation};
use artifacts::{forget_generation, identity_bytes};
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use artifacts::{
    native_clone_verified, native_golden_pair, publish_native_build, sealed_golden,
};
#[cfg(test)]
use connection::open_sqlite;
#[cfg(any(test, target_os = "linux"))]
pub(crate) use connection::{CustodyHandles, open_custody_sqlite};
pub(crate) use connection::{
    DashboardCatalog, DashboardSnapshot, DashboardVm, VmStore, contended, count, full, headroom,
    require_headroom,
};
pub(crate) use ledger::{
    Binding, Replay, activity, finish, finish_with_script, operation_expiry_needs_clock_advance,
    operation_status, prune_retaining, refusal, refusal_for, retry_time, vm_status_rows,
};
#[cfg(test)]
pub(crate) use recovery::expiry_claims;
#[cfg(any(test, target_os = "linux"))]
pub(crate) use recovery::record_expired_scoped;
use recovery::settle_test_operation;
pub(crate) use recovery::{
    begin_recovery, claim_disposal, cleanup_kinds, cleanup_work, expired_status,
    expiry_claims_excluding, expiry_intents, has_failed_clone_cleanup, interrupt_pending,
    legacy_cleanup_uncertain, purge_tombstones, record_expired, record_recovered, recover,
    recovery_intents, settle_cleanup, settle_operation, settle_with_script, tombstone_proof,
    vault_test_expiry,
};

// The acceptance ledgers read this declaration from the built source.
const VM_SCHEMA_VERSION: u32 = 22;

pub(crate) const MAX_CALLER_PENDING: i64 = 8;
// One cleanup slot per live instance, shared by expiry and recovery. Cleanup
// stays available at caller saturation. At most 16 pending rows are visible.
pub(crate) const MAX_INSTANCES: i64 = 8;

#[derive(Debug)]
pub(crate) struct StateHeadroom;

impl std::fmt::Display for StateHeadroom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VM state headroom exhausted")
    }
}

impl std::error::Error for StateHeadroom {}

/// Why the nonblocking live connection was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LiveAccess {
    /// Another holder has the connection now. A later attempt can pass.
    Contended,
    /// A holder panicked, so the connection state is unknown.
    Poisoned,
}

impl std::fmt::Display for LiveAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Contended => "VM state busy",
            Self::Poisoned => "VM state unavailable",
        })
    }
}

impl std::error::Error for LiveAccess {}

/// Positive evidence that the open store handles are not the held custody.
#[cfg_attr(
    not(all(windows, target_arch = "x86_64")),
    allow(dead_code, reason = "Only the Windows identity read observes handles")
)]
#[derive(Debug)]
pub(crate) struct StoreIdentityMismatch;

impl std::fmt::Display for StoreIdentityMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VM store identity mismatch")
    }
}

impl std::error::Error for StoreIdentityMismatch {}

pub(crate) fn prune(db: &Connection) -> Result<()> {
    prune_retaining(db, None)
}

#[cfg(test)]
pub(crate) use tests::backup_owner_fixture;

#[cfg(test)]
mod tests;
