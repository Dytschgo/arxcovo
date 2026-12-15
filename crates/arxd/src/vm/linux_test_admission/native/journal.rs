//! Object-safe guest attempt journal: the fence's only route to the protected
//! guest ledger, and F-3's service-proxy seam. `transition`/`reconcile` take
//! `AttemptTransition` by value, so `MarkClosed` stays sealed across it.
#![forbid(unsafe_code)]

use std::{sync::Arc, time::Instant};

use super::{
    super::{AdmissionError, Disposition, Id, Result},
    ActiveCapacityCharge, AttemptRecord, AttemptTransition, LedgerAuthority, ReplayQuery,
    ReserveAttempt,
    ledger::GuestLedger,
};
use crate::store::vm::VmStore;

/// Borrowed access to the runtime's single `VmStore` (one per state
/// directory per process). The journal never opens a store itself.
pub(in crate::vm) trait VmStoreHandle: Send + Sync {
    fn vm_store(&self) -> &VmStore;
}

/// Mirror of `GuestLedger`'s operations. Implementations must re-read the
/// row inside their write transaction; no method accepts an `AttemptRecord`.
pub(in crate::vm) trait GuestJournal: Send + Sync {
    fn authenticate_replay(
        &self,
        q: &ReplayQuery,
        auth: &LedgerAuthority,
    ) -> Result<Option<Disposition>>;
    fn read_attempt(
        &self,
        q: &ReplayQuery,
        auth: &LedgerAuthority,
    ) -> Result<Option<AttemptRecord>>;
    fn active_charge(
        &self,
        inst: Id,
        auth: &LedgerAuthority,
    ) -> Result<Option<ActiveCapacityCharge>>;
    fn reserve(
        &self,
        req: &ReserveAttempt,
        auth: &LedgerAuthority,
    ) -> std::result::Result<AttemptRecord, AdmissionError>;
    fn transition(
        &self,
        target: (Id, Id, i64),
        auth: &LedgerAuthority,
        tr: AttemptTransition,
    ) -> Result<AttemptRecord>;
    fn reconcile(
        &self,
        target: (Id, Id, i64),
        auth: &LedgerAuthority,
        tr: AttemptTransition,
    ) -> Result<AttemptRecord>;
}

/// In-process journal over R1's `GuestLedger` and the shared store handle.
pub(in crate::vm) struct LocalGuestJournal {
    handle: Arc<dyn VmStoreHandle>,
}

impl LocalGuestJournal {
    /// Creates or validates the private ledger table once.
    pub(in crate::vm) fn new(handle: Arc<dyn VmStoreHandle>) -> Result<Self> {
        GuestLedger::open_private(handle.vm_store())?;
        Ok(Self { handle })
    }

    pub(in crate::vm) fn records(
        &self,
        auth: &LedgerAuthority,
        query: Option<&ReplayQuery>,
    ) -> Result<Option<AttemptRecord>> {
        GuestLedger::read_records(self.handle.vm_store(), auth, query)
    }

    /// Service mutations must remain bounded even if storage blocks after dispatch.
    pub(in crate::vm) fn ledger_before(&self, cutoff: Instant) -> Result<GuestLedger<'_>> {
        GuestLedger::open_until(self.handle.vm_store(), Some(cutoff))
    }

    /// A borrowed ledger over the shared store. `GuestLedger` exposes only
    /// its validating constructor, so each call re-checks the table schema.
    fn ledger(&self) -> Result<GuestLedger<'_>> {
        GuestLedger::open_private(self.handle.vm_store())
    }
}

impl GuestJournal for LocalGuestJournal {
    fn authenticate_replay(
        &self,
        q: &ReplayQuery,
        auth: &LedgerAuthority,
    ) -> Result<Option<Disposition>> {
        self.ledger()?.authenticate_replay(q, auth)
    }
    fn read_attempt(
        &self,
        q: &ReplayQuery,
        auth: &LedgerAuthority,
    ) -> Result<Option<AttemptRecord>> {
        self.ledger()?.read_attempt(q, auth)
    }
    fn active_charge(
        &self,
        inst: Id,
        auth: &LedgerAuthority,
    ) -> Result<Option<ActiveCapacityCharge>> {
        self.ledger()?.active_charge(inst, auth)
    }
    fn reserve(
        &self,
        req: &ReserveAttempt,
        auth: &LedgerAuthority,
    ) -> std::result::Result<AttemptRecord, AdmissionError> {
        self.ledger()
            .map_err(AdmissionError::Refused)?
            .reserve(req, auth)
    }
    fn transition(
        &self,
        (inst, op, rev): (Id, Id, i64),
        auth: &LedgerAuthority,
        tr: AttemptTransition,
    ) -> Result<AttemptRecord> {
        self.ledger()?.transition(inst, op, rev, auth, tr)
    }
    fn reconcile(
        &self,
        (inst, op, rev): (Id, Id, i64),
        auth: &LedgerAuthority,
        tr: AttemptTransition,
    ) -> Result<AttemptRecord> {
        self.ledger()?.reconcile(inst, op, rev, auth, tr)
    }
}

/// The service's own store (ADR 0100 Step 3c-2 P3 ledger).
impl VmStoreHandle for VmStore {
    fn vm_store(&self) -> &VmStore {
        self
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{GuestJournal, LocalGuestJournal, VmStoreHandle};
    use crate::{
        service::application::tests::private_temp,
        store::vm::VmStore,
        vm::linux_test_admission::{
            Disposition,
            native::{
                AttemptPhase,
                tests::{
                    INSTALLATION, NOW_MS, WRITER_BINDING_1, make_authority, sample_reserve,
                    seed_origin, seed_writer,
                },
            },
        },
    };

    #[test]
    fn local_journal_shares_one_store_handle_and_mirrors_the_ledger() {
        let dir = private_temp();
        let store = Arc::new(VmStore::open(dir.path(), NOW_MS).unwrap());
        seed_writer(&store, 1, WRITER_BINDING_1);
        let auth = make_authority(1, WRITER_BINDING_1);
        let handle: Arc<dyn VmStoreHandle> = store.clone();
        // A second journal over the same handle never reopens the store.
        let journal = LocalGuestJournal::new(Arc::clone(&handle)).unwrap();
        let again = LocalGuestJournal::new(handle).unwrap();
        let mut req = sample_reserve(0x31, &auth);
        seed_origin(&store, &mut req, 0x31);
        let rec = journal.reserve(&req, &auth).unwrap();
        let read = again.read_attempt(&req.query, &auth).unwrap().unwrap();
        assert_eq!(
            (read.operation_id(), read.revision),
            (rec.operation_id(), 1)
        );
        assert!(again.active_charge(INSTALLATION, &auth).unwrap().is_some());
        let target = (INSTALLATION, rec.operation_id(), 0);
        let stale = journal.transition(target, &auth, super::AttemptTransition::SpawnIntent);
        assert!(stale.is_err());
        let replay = again.authenticate_replay(&req.query, &auth).unwrap();
        assert!(replay == Some(Disposition::Pending) && read.phase == AttemptPhase::Reserved);
    }
}
