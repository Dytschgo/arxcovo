//! Durable storage side of the Linux TEST preparation contract.

use crate::vm::{Id, OperationRef};
use std::{io, time::SystemTime};

/// The operation receipt and its reserved generation. The activity identifies
/// the worker that the cleanup owner must fence and independently release.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(test, derive(serde::Deserialize, serde::Serialize))]
pub(in crate::vm) struct PreparationKey {
    pub operation: Id,
    pub activity: i64,
    pub generation: Id,
}

impl PreparationKey {
    pub(in crate::vm) fn from_reservation(operation: OperationRef, generation: Id) -> Self {
        Self {
            operation: operation.id,
            activity: operation.receipt.activity_id,
            generation,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm) struct ObjectIdentity {
    pub volume: u64,
    pub file: Id,
    /// Require a birth time for durable custody. Device and inode alone
    /// can be reused after the original object is unlinked.
    pub created: SystemTime,
}

#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Deserialize, serde::Serialize,
)]
pub(in crate::vm) enum PreparationLeaf {
    Seed,
    Vars,
    Disk,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub(in crate::vm) enum Checkpoint {
    Root(ObjectIdentity),
    Slot(ObjectIdentity),
    Leaf(PreparationLeaf, ObjectIdentity),
}

/// Only the current reservation writer may commit these checkpoints. Each
/// call must match the exact operation, worker and generation and persist
/// the new identity before returning success. A failed update leaves the
/// charge in place. An unidentified create is never adopted by recovery.
/// Before the first create, the adapter must bind both disk and VARS
/// reservations and their enrolled storage to a unique accounting scope
/// for this key. Scope membership follows allocations across renames and
/// restarts, including partial creates and open-but-unlinked objects.
pub(in crate::vm) trait PreparationJournal {
    fn checkpoint(&self, key: PreparationKey, change: Checkpoint) -> io::Result<()>;
}

/// Gate one bounded filesystem mutation or helper invocation. The closure
/// performs only that effect. Checkpoints commit separately after it returns.
pub(in crate::vm) trait PreparationEffects: PreparationJournal {
    fn effect(
        &self,
        key: PreparationKey,
        run: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()>;
}

/// Create and sync one object under the live gate, then persist its identity.
/// A crash or refusal before the checkpoint leaves the object charged and
/// unidentified. Success is returned only after both edges have committed.
pub(in crate::vm) fn create_checkpointed<T, E: From<io::Error>>(
    journal: &dyn PreparationEffects,
    key: PreparationKey,
    create: impl FnOnce() -> Result<(T, Checkpoint), E>,
) -> Result<T, E> {
    let (value, change) = preparation_effect(journal, key, create)?;
    journal.checkpoint(key, change)?;
    Ok(value)
}

/// Keep the runner's own error type across the bounded helper or write edge.
pub(in crate::vm) fn preparation_effect<T, E: From<io::Error>>(
    journal: &dyn PreparationEffects,
    key: PreparationKey,
    effect: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    run_edge(|run| journal.effect(key, run), effect)
}

fn run_edge<T, E: From<io::Error>>(
    authorize: impl FnOnce(&mut dyn FnMut() -> io::Result<()>) -> io::Result<()>,
    effect: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let mut effect = Some(effect);
    let mut outcome = None;
    let authorized = authorize(&mut || {
        let effect = effect.take().ok_or(io::ErrorKind::InvalidData)?;
        outcome = Some(effect());
        if matches!(outcome, Some(Err(_))) {
            return Err(io::ErrorKind::Other.into());
        }
        Ok(())
    });
    if let Some(Err(error)) = outcome {
        return Err(error);
    }
    authorized?;
    outcome.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?
}

#[derive(Debug, Eq, PartialEq)]
#[cfg_attr(test, derive(serde::Deserialize, serde::Serialize))]
pub(in crate::vm) struct RecoveryRecord {
    pub key: PreparationKey,
    pub root: ObjectIdentity,
    pub slot: Option<ObjectIdentity>,
    /// In seed, VARS, disk order. Only objects identified by the creator.
    pub leaves: [Option<ObjectIdentity>; 3],
}

/// Write-ahead disposal progress for the exact released claim. Leaves are
/// processed in seed, VARS, disk order. The slot intent follows a synced
/// empty directory. A checkpoint permits absence at that step or earlier.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
#[cfg_attr(test, derive(serde::Deserialize, serde::Serialize))]
pub(in crate::vm) enum DisposalProgress {
    #[default]
    NotStarted,
    Leaf(PreparationLeaf),
    Slot,
}

/// A checked-out reservation claim with independent worker and helper
/// release proof. Its implementation holds exclusive namespace and mount
/// custody and fences preparation for the lifetime of this guard.
pub(in crate::vm) trait ReleasedPreparation {
    fn record(&self) -> &RecoveryRecord;
    fn progress(&self) -> DisposalProgress;

    /// Reconcile held survivors' allocated bytes and inode count with
    /// independent accounting, including outstanding reservations.
    fn verify_allocation(&self, survivors: &[ObjectIdentity]) -> io::Result<()>;

    /// Reconcile the survivors and durably advance the claim before unlink.
    fn begin_disposal(
        &mut self,
        next: DisposalProgress,
        survivors: &[ObjectIdentity],
    ) -> io::Result<()>;

    /// Reconcile the survivors again under the exact owner before unlink,
    /// including when the intent was committed by a previous attempt.
    fn disposal_effect(
        &mut self,
        step: DisposalProgress,
        survivors: &[ObjectIdentity],
        effect: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()>;

    /// Keep the scope fenced through one durable transition that releases
    /// this exact claim and records its terminal receipt.
    fn settle(self) -> io::Result<()>;
}

/// Commit a new disposal intent if necessary, then use the exact fenced
/// owner while executing the unlink. Preserve the runner's own error type.
pub(in crate::vm) fn dispose_checkpointed<E: From<io::Error>>(
    fence: &mut impl ReleasedPreparation,
    step: DisposalProgress,
    survivors: &[ObjectIdentity],
    unlink: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    if fence.progress() < step {
        fence.begin_disposal(step, survivors)?;
    }
    run_edge(|run| fence.disposal_effect(step, survivors, run), unlink)
}

pub(in crate::vm) enum CleanupClaim<F> {
    Refused,
    Released(F),
    Settled(PreparationKey),
}

/// The native LH-03 adapter must supply the fence from the durable ledger
/// and designated cleanup owner before native recovery is enabled. It must
/// revalidate both storage enrollments, verify worker and helper release and
/// exclude other writers and scope reassignment. Saved intent alone confers
/// no authority. The adapter must reject legacy or unknown identity encodings.
pub(in crate::vm) trait PreparationCleanup {
    type Fence<'a>: ReleasedPreparation
    where
        Self: 'a;

    /// Return the exact terminal receipt on replay, even after a lost reply.
    fn claim_released(&self, key: PreparationKey) -> io::Result<CleanupClaim<Self::Fence<'_>>>;
}
