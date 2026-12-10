//! Writer acquisition and epoch turnover in the private VM store.
#![forbid(unsafe_code)]

use super::{
    Allocation, Cell, Connection, Denied, Enrollment, EnrollmentEvidence, Id, OptionalExtension,
    REFUSED, Refusal, Result, StorageEffects, StorageWriter, VmStore, WriterCustody, WriterEpoch,
    dispose, params,
};

impl<'a, G: StorageEffects> StorageWriter<'a, G> {
    /// Resolve an old journal while holding fresh descriptor custody, then
    /// leave writer rebinding to ordinary acquisition after this commits.
    pub(in crate::vm::linux_storage) fn recover_previous_boot(
        store: &VmStore,
        enrollment: &Enrollment<'_>,
        held: &dyn EnrollmentEvidence,
        custody: &impl WriterCustody<Guard = G>,
        allocation: Allocation,
        now: i64,
    ) -> Result<()> {
        enrollment
            .check_binding(held)
            .map_err(|_| Denied(Refusal::DiskCeilingUnverified))?;
        let binding = enrollment.binding();
        let mut guard = custody.acquire(enrollment.bound.workspace, binding)?;
        let check = |db: &Connection, guard: &G| {
            enrollment.check_binding(held).map_err(|_| REFUSED)?;
            let predecessor: Id = db
                .query_row(
                    "SELECT boot_id FROM linux_test_writer_v1
                 WHERE singleton=1 AND journal=?1 AND boot_id<>?2",
                    params![enrollment.journal_binding(), enrollment.boot],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or(REFUSED)?;
            guard.verify_previous_boot_recovery(predecessor)?;
            Ok(())
        };
        dispose(
            store,
            &mut guard,
            allocation,
            enrollment.journal_binding(),
            now,
            check,
        )
    }

    pub(in crate::vm::linux_storage) fn acquire(
        store: &'a VmStore,
        enrollment: &'a Enrollment<'a>,
        held: &'a dyn EnrollmentEvidence,
        custody: &impl WriterCustody<Guard = G>,
    ) -> Result<Self> {
        Self::acquire_gated(store, enrollment, held, custody, |_| Ok(()))
    }

    /// A turnover decision and epoch advance share one immediate transaction.
    pub(in crate::vm::linux_storage) fn acquire_gated(
        store: &'a VmStore,
        enrollment: &'a Enrollment<'a>,
        held: &'a dyn EnrollmentEvidence,
        custody: &impl WriterCustody<Guard = G>,
        gate: impl FnOnce(&Connection) -> Result<()>,
    ) -> Result<Self> {
        enrollment
            .check_binding(held)
            .map_err(|_| Denied(Refusal::DiskCeilingUnverified))?;
        let binding = enrollment.binding();
        let guard = custody.acquire(enrollment.bound.workspace, binding)?;
        let epoch = store.transact(|db| {
            guard.check(binding)?;
            enrollment
                .check_binding(held)
                .map_err(|_| Denied(Refusal::DiskCeilingUnverified))?;
            let prior_boot = db
                .query_row(
                    "SELECT boot_id FROM linux_test_writer_v1
                     WHERE singleton=1 AND journal=?1 AND boot_id<>?2",
                    params![enrollment.journal_binding(), enrollment.boot],
                    |row| row.get::<_, Id>(0),
                )
                .optional()?;
            let verified_recovery =
                prior_boot.is_some_and(|boot| guard.verify_previous_boot_recovery(boot).is_ok());
            WriterEpoch::advance_gated_in(db, enrollment, verified_recovery, gate)
        })?;
        Ok(Self {
            enrollment,
            held,
            store,
            guard,
            epoch,
            invalidated: Cell::new(false),
        })
    }
}

impl WriterEpoch {
    /// The existing epoch upsert. Custody takes its gate and commits the
    /// accompanying lease on the same connection before sending helper IPC.
    pub(in crate::vm::linux_storage) fn advance_gated_in(
        db: &Connection,
        enrollment: &Enrollment<'_>,
        verified_recovery: bool,
        gate: impl FnOnce(&Connection) -> Result<()>,
    ) -> Result<Self> {
        gate(db)?;
        let binding = enrollment.binding();
        let number = db
            .query_row(
                "INSERT INTO linux_test_writer_v1 VALUES (1,?1,?2,?3,1)
                 ON CONFLICT(singleton) DO UPDATE SET
                    boot_id=excluded.boot_id,binding=excluded.binding,epoch=epoch+1
                 WHERE journal=excluded.journal AND epoch<9223372036854775807
                   AND (binding=excluded.binding OR (boot_id<>excluded.boot_id
                     AND (?4 OR NOT EXISTS(SELECT 1 FROM linux_test_allocation_v1
                                            WHERE held_generation IS NOT NULL))))
                 RETURNING epoch",
                params![
                    enrollment.journal_binding(),
                    enrollment.boot,
                    binding,
                    verified_recovery
                ],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(Denied(Refusal::CleanupUnconfirmed))?;
        Ok(Self { binding, number })
    }
}
