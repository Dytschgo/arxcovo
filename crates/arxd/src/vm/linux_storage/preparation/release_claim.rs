//! The designated owner must be selected before its release evidence is used
//! to pin the claim and read its durable preparation checkpoints.
#![forbid(unsafe_code)]

use super::{
    Allocation, ClaimScope, CleanupClaim, Connection, HeldClaim, PreparationKey, PreparationPhase,
    REFUSED, RecordedPreparation, ReleaseOwner, Result, ensure, linux_test, receipt,
};
use crate::store::vm::VmStore;

pub(in crate::vm::linux_storage) trait ClaimTransactions {
    fn transact<T>(&self, run: impl FnOnce(&Connection) -> Result<T>) -> Result<T>;
}

impl ClaimTransactions for VmStore {
    fn transact<T>(&self, run: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.transact(|db| run(db))
    }
}

pub(in crate::vm::linux_storage) struct ClaimedPreparation {
    pub(super) scope: ClaimScope,
    pub(in crate::vm::linux_storage) owner: ReleaseOwner,
    pub(super) stored: RecordedPreparation,
    pub(super) phase: PreparationPhase,
}

pub(in crate::vm::linux_storage) fn claim_released(
    transactions: &impl ClaimTransactions,
    allocation: Allocation,
    journal: [u8; 32],
    now: i64,
    check: impl Fn(&Connection, Option<(ClaimScope, ReleaseOwner)>) -> Result<HeldClaim>,
) -> Result<CleanupClaim<ClaimedPreparation>> {
    let selected = transactions.transact(|db| {
        if receipt(db, allocation, journal)? {
            return Ok(CleanupClaim::Settled(PreparationKey {
                operation: allocation.operation,
                activity: allocation.activity,
                generation: allocation.generation,
            }));
        }
        let claim = check(db, None)?;
        let Some(owner) =
            linux_test::designate_disposal(db, allocation.operation, claim.scope.id, now)?
        else {
            return Ok(CleanupClaim::Refused);
        };
        Ok(CleanupClaim::Released((claim.scope, owner)))
    })?;
    let (scope, owner) = match selected {
        CleanupClaim::Settled(key) => return Ok(CleanupClaim::Settled(key)),
        CleanupClaim::Refused => return Ok(CleanupClaim::Refused),
        CleanupClaim::Released(selected) => selected,
    };
    transactions.transact(|db| {
        let claim = check(db, Some((scope, owner)))?;
        ensure!(claim.scope == scope, REFUSED);
        let phase = match claim.state.as_str() {
            "prepared" => PreparationPhase::Complete,
            "preparing" => PreparationPhase::InProgress,
            _ => return Err(REFUSED.into()),
        };
        linux_test::pin_disposal_release(db, allocation.operation, scope.id, owner)?;
        db.execute(
            "UPDATE linux_test_allocation_v1 SET recovering=1 WHERE operation=?1",
            [allocation.operation],
        )?;
        Ok(CleanupClaim::Released(ClaimedPreparation {
            scope,
            owner,
            stored: RecordedPreparation::load(db, scope)?,
            phase,
        }))
    })
}
