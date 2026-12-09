//! Durable writer epochs for one disposable Linux TEST allocation. The shared
//! VM store owns the full charge. The Linux journal holds the claim and exact
//! generation until the descriptor backend proves release.

use super::{
    super::DirectoryIdentity,
    enrollment::{Enrollment, EnrollmentEvidence},
};
use crate::{
    store::vm::{
        VmStore,
        linux_test::{self, ReleaseOwner},
    },
    vm::{Id, Refusal},
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use std::{cell::Cell, fmt};

type Binding = [u8; 32];

#[derive(Debug)]
pub(in crate::vm::linux_storage) struct Denied(pub(in crate::vm::linux_storage) Refusal);

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Linux TEST storage refused: {:?}", self.0)
    }
}

impl std::error::Error for Denied {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct WriterEpoch {
    pub(in crate::vm::linux_storage) binding: Binding,
    pub(in crate::vm::linux_storage) number: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct Allocation {
    pub(in crate::vm::linux_storage) operation: Id,
    pub(in crate::vm::linux_storage) generation: Id,
    pub(in crate::vm::linux_storage) activity: i64,
    pub(in crate::vm::linux_storage) vars: Id,
    pub(in crate::vm::linux_storage) key: Id,
}

/// A pre-provisioned, exclusive quota domain, independent of the named slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct ClaimScope {
    pub(in crate::vm::linux_storage) id: Id,
    pub(in crate::vm::linux_storage) gid: u32,
    pub(in crate::vm::linux_storage) anchor: Id,
    pub(in crate::vm::linux_storage) baseline_objects: u64,
    pub(in crate::vm::linux_storage) baseline_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct ClaimAllocation {
    pub(in crate::vm::linux_storage) live_objects: u64,
    pub(in crate::vm::linux_storage) charged_bytes: u64,
}

impl ClaimAllocation {
    pub(in crate::vm::linux_storage) fn excluding(self, scope: ClaimScope) -> Option<Self> {
        Some(Self {
            live_objects: self.live_objects.checked_sub(scope.baseline_objects)?,
            charged_bytes: self.charged_bytes.checked_sub(scope.baseline_bytes)?,
        })
    }
}

/// Non-reusable object identity during the enrolled boot. A name or a
/// reusable inode alone cannot identify an allocated object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) struct ObjectIdentity(pub(in crate::vm::linux_storage) Id);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum Presence {
    Absent,
    /// Exact named inode and its allocated bytes from the held descriptor.
    Owned(ObjectIdentity, u64),
    Foreign,
}

/// Hold namespace and writer custody for the whole guard lifetime.
pub(in crate::vm::linux_storage) trait WriterCustody {
    type Guard: StorageEffects;

    fn acquire(
        &self,
        workspace: DirectoryIdentity,
        binding: [u8; 32],
    ) -> Result<Self::Guard, Denied>;
}

pub(in crate::vm::linux_storage) trait StorageEffects {
    type Staged;

    fn check(&self, binding: [u8; 32]) -> Result<(), Denied>;

    /// Create an anonymous, empty object. Closing it before publication must
    /// leave no name or durable allocation for recovery to find.
    fn stage_empty(&mut self, scope: ClaimScope) -> Result<(Self::Staged, ObjectIdentity), Denied>;

    /// Link only the staged descriptor, without replacing existing names.
    fn publish(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        staged: Self::Staged,
        identity: ObjectIdentity,
    ) -> Result<(), Denied>;

    /// Write to the exact object and sync data and directory metadata.
    fn write(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        identity: ObjectIdentity,
        data: &[u8],
    ) -> Result<(), Denied>;

    /// Require a backend that can attribute objects independently of old
    /// mount IDs and that has proved custody after a genuine fresh boot.
    fn verify_previous_boot_recovery(&self, _: Id) -> Result<(), Denied> {
        Err(Denied(Refusal::CleanupUnconfirmed))
    }

    fn check_admission(&self) -> Result<(), Denied>;

    fn bind_reservation(&self, epoch: WriterEpoch, allocation: Allocation) -> Result<(), Denied>;

    fn check_headroom(&self, bytes: u64, objects: u64) -> Result<(), Denied>;

    fn check_empty_plan(&self, scope: ClaimScope) -> Result<(), Denied>;

    /// Select a provisioned scope before handing out any allocation permission.
    fn select_scope(&self, allocation: Allocation) -> Result<ClaimScope, Denied>;

    fn check_scope(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied>;

    /// Fence and independently prove release of the exact worker, helpers and
    /// every writable reference. The guard keeps the fence through settlement.
    fn check_released(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied>;

    /// Return the held-name observation, including membership in the scope.
    fn presence(&self, allocation: Allocation, scope: ClaimScope) -> Result<Presence, Denied>;

    /// Independently account for all residual inodes and allocated/reserved
    /// bytes in this scope. Includes anonymous and relocated objects.
    fn observe_allocation(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
    ) -> Result<ClaimAllocation, Denied>;

    fn remove(
        &mut self,
        allocation: Allocation,
        scope: ClaimScope,
        expected: ObjectIdentity,
        owner: ReleaseOwner,
    ) -> Result<(), Denied>;

    fn verify_disposal_owner(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        owner: ReleaseOwner,
    ) -> Result<(), Denied>;

    fn sync_parent(&self, allocation: Allocation, scope: ClaimScope) -> Result<(), Denied>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vm::linux_storage) enum CloneLayout {
    Flat,
    Prepared,
}

impl CloneLayout {
    pub(super) const fn objects(self) -> u64 {
        match self {
            Self::Flat => 1,
            Self::Prepared => super::super::preparation::CLAIM_INODES,
        }
    }
}

pub(in crate::vm::linux_storage) struct StorageWriter<'a, G> {
    pub(in crate::vm::linux_storage) enrollment: &'a Enrollment<'a>,
    pub(in crate::vm::linux_storage) held: &'a dyn EnrollmentEvidence,
    pub(in crate::vm::linux_storage) store: &'a VmStore,
    pub(in crate::vm::linux_storage) guard: G,
    epoch: WriterEpoch,
    invalidated: Cell<bool>,
}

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
        enrollment
            .check_binding(held)
            .map_err(|_| Denied(Refusal::DiskCeilingUnverified))?;
        let binding = enrollment.binding();
        let guard = custody.acquire(enrollment.bound.workspace, binding)?;
        let number: i64 = store.transact(|db| {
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
            db.query_row(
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
            .ok_or_else(|| Denied(Refusal::CleanupUnconfirmed).into())
        })?;
        Ok(Self {
            enrollment,
            held,
            store,
            guard,
            epoch: WriterEpoch { binding, number },
            invalidated: Cell::new(false),
        })
    }

    pub(in crate::vm::linux_storage) fn epoch(&self) -> WriterEpoch {
        self.epoch
    }

    pub(in crate::vm::linux_storage) fn check(&self, epoch: WriterEpoch) -> Result<()> {
        self.store.read_only(|db| self.check_in(db, epoch))
    }

    pub(in crate::vm::linux_storage) fn check_in(
        &self,
        db: &Connection,
        epoch: WriterEpoch,
    ) -> Result<()> {
        ensure!(epoch == self.epoch, Denied(Refusal::CleanupUnconfirmed));
        check_epoch(db, epoch)?;
        self.check_live()
    }

    pub(super) fn check_live(&self) -> Result<()> {
        ensure!(!self.invalidated.get(), Denied(Refusal::CleanupUnconfirmed));
        let result = self.guard.check(self.epoch.binding).and_then(|()| {
            self.enrollment
                .check_binding(self.held)
                .map_err(|_| Denied(Refusal::DiskCeilingUnverified))?;
            self.guard.check(self.epoch.binding)
        });
        if result.is_err() {
            self.invalidated.set(true);
        }
        result.map_err(Into::into)
    }

    pub(super) fn charged_bytes(&self) -> Result<u64> {
        self.store.read_only(|db| {
            Ok(db.query_row(
                "SELECT coalesce(sum(c.persistent+c.staging),0)
                 FROM linux_test_allocation_v1 a JOIN vm_disk_claims c ON c.activity_id=a.activity_id
                 WHERE a.held_generation IS NOT NULL",
                [],
                |row| row.get(0),
            )?)
        })
    }

    pub(super) fn outstanding(&self) -> Result<Option<Allocation>> {
        self.store.read_only(|db| {
            Ok(db
                .query_row(
                    "SELECT operation,generation,object_key,activity_id,vars_key FROM linux_test_allocation_v1
                 WHERE held_generation IS NOT NULL",
                    [],
                    |row| {
                        Ok(Allocation {
                            operation: row.get(0)?,
                            generation: row.get(1)?,
                            key: row.get(2)?,
                            activity: row.get(3)?,
                            vars: row.get(4)?,
                        })
                    },
                )
                .optional()?)
        })
    }

    pub(in crate::vm::linux_storage) fn plan(
        &self,
        epoch: WriterEpoch,
        allocation: Allocation,
        bytes: u64,
    ) -> Result<()> {
        self.plan_with_layout(epoch, allocation, bytes, CloneLayout::Flat)
    }

    pub(in crate::vm::linux_storage) fn plan_preparation(
        &self,
        epoch: WriterEpoch,
        allocation: Allocation,
        bytes: u64,
    ) -> Result<()> {
        self.plan_with_layout(epoch, allocation, bytes, CloneLayout::Prepared)
    }

    fn plan_with_layout(
        &self,
        epoch: WriterEpoch,
        allocation: Allocation,
        bytes: u64,
        layout: CloneLayout,
    ) -> Result<()> {
        let scope = self.guard.select_scope(allocation)?;
        let state = match layout {
            CloneLayout::Flat => "pending",
            CloneLayout::Prepared => "preparing",
        };
        self.store.transact(|db| {
            self.check_in(db, epoch)?;
            self.guard.check_scope(allocation, scope)?;
            self.guard.check_empty_plan(scope)?;
            self.guard.check_headroom(bytes, layout.objects())?;
            record_scope(db, self.enrollment.journal_binding(), scope)?;
            ensure!(
                db.execute(
                    "INSERT INTO linux_test_allocation_v1 (
                         singleton,operation,vm,activity_id,generation,object_key,vars_key,
                         scope_id,principal,writer_epoch,identity,state,held_generation)
                     SELECT 1,o.operation_id,o.vm,o.activity_id,?2,?3,?6,?7,o.principal,
                            ?4,NULL,?9,?2
                     FROM vm_operations o
                     JOIN vm_disk_claims c ON c.vm=o.vm AND c.activity_id=o.activity_id
                     JOIN vm_generations g ON g.vm_id=o.vm AND g.id=?2
                     JOIN vm_artifacts a ON a.generation_id=g.id AND a.object_key=?3
                     JOIN vm_artifacts v ON v.generation_id=g.id AND v.object_key=?6
                     WHERE o.operation_id=?1 AND o.activity_id=?8 AND o.binding_kind='template'
                       AND o.action=1 AND o.status=0 AND c.snapshot IS NULL
                       AND c.persistent+c.staging=?5 AND g.static_id IS NULL
                       AND g.active=0 AND a.role='disk' AND a.state='planned'
                       AND v.role='vars' AND v.state='planned'
                     ON CONFLICT(singleton) DO UPDATE SET operation=excluded.operation,
                         vm=excluded.vm,activity_id=excluded.activity_id,principal=excluded.principal,
                         generation=excluded.generation,object_key=excluded.object_key,
                         vars_key=excluded.vars_key,scope_id=excluded.scope_id,
                         writer_epoch=excluded.writer_epoch,identity=NULL,state=excluded.state,
                         recovering=0,dispose_intent=0,flat_cleanup_owner=NULL,
                         held_generation=excluded.held_generation
                     WHERE state='settled' AND operation<>excluded.operation",
                    params![
                        allocation.operation, allocation.generation, allocation.key,
                        epoch.number, bytes, allocation.vars, scope.id, allocation.activity, state
                    ],
                )? == 1,
                REFUSED
            );
            if layout == CloneLayout::Prepared {
                db.execute("INSERT INTO linux_test_preparation_v1(scope_id) VALUES (?1)", [scope.id])?;
            }
            Ok(())
        })
    }

    pub(in crate::vm::linux_storage) fn stage(
        &mut self,
        db: &Connection,
        epoch: WriterEpoch,
        allocation: Allocation,
    ) -> Result<(G::Staged, ObjectIdentity)> {
        let scope = self.require_edge(db, epoch, allocation, "pending", None)?;
        let staged = self.guard.stage_empty(scope)?;
        self.check_live()?;
        Ok(staged)
    }

    pub(in crate::vm::linux_storage) fn identify(
        &self,
        epoch: WriterEpoch,
        allocation: Allocation,
        identity: ObjectIdentity,
    ) -> Result<()> {
        ensure!(identity.0 != [0; 16], Denied(Refusal::CleanupUnconfirmed));
        self.store.transact(|db| {
            self.require_edge(db, epoch, allocation, "pending", None)?;
            db.execute(
                "UPDATE linux_test_allocation_v1 SET identity=?1,state='identified' WHERE singleton=1",
                [identity.0],
            )?;
            Ok(())
        })
    }

    /// Mark the first edge that can attach a name. After this commit, absence
    /// alone cannot settle the charge even if the publication attempt fails.
    pub(in crate::vm::linux_storage) fn intend_publish(
        &self,
        epoch: WriterEpoch,
        allocation: Allocation,
        identity: ObjectIdentity,
    ) -> Result<()> {
        self.store.transact(|db| {
            self.require_edge(db, epoch, allocation, "identified", Some(identity))?;
            db.execute(
                "UPDATE linux_test_allocation_v1 SET state='linking' WHERE singleton=1",
                [],
            )?;
            Ok(())
        })
    }

    pub(in crate::vm::linux_storage) fn publish(
        &mut self,
        db: &Connection,
        epoch: WriterEpoch,
        allocation: Allocation,
        staged: G::Staged,
        identity: ObjectIdentity,
    ) -> Result<()> {
        let scope = self.require_edge(db, epoch, allocation, "linking", Some(identity))?;
        self.guard.publish(allocation, scope, staged, identity)?;
        self.check_live()?;
        db.execute(
            "UPDATE linux_test_allocation_v1 SET state='active' WHERE singleton=1",
            [],
        )?;
        Ok(())
    }

    pub(in crate::vm::linux_storage) fn write(
        &mut self,
        db: &Connection,
        epoch: WriterEpoch,
        allocation: Allocation,
        identity: ObjectIdentity,
        data: &[u8],
    ) -> Result<()> {
        let scope = self.require_edge(db, epoch, allocation, "active", Some(identity))?;
        self.guard.write(allocation, scope, identity, data)?;
        self.check_live()
    }

    pub(in crate::vm::linux_storage) fn recover(
        &mut self,
        allocation: Allocation,
        now: i64,
    ) -> Result<()> {
        let Self {
            enrollment,
            held,
            store,
            guard,
            epoch,
            invalidated,
        } = self;
        let check = |db: &Connection, guard: &G| {
            check_epoch(db, *epoch)?;
            guard.check(epoch.binding)?;
            check_live(enrollment, *held, invalidated)
        };
        dispose(
            store,
            guard,
            allocation,
            enrollment.journal_binding(),
            now,
            check,
        )
    }

    fn require_edge(
        &self,
        db: &Connection,
        epoch: WriterEpoch,
        allocation: Allocation,
        state: &str,
        identity: Option<ObjectIdentity>,
    ) -> Result<ClaimScope> {
        self.check_in(db, epoch)?;
        let record = load_claim(db, allocation, self.enrollment.journal_binding())?;
        ensure!(
            record.epoch == epoch.number
                && record.state == state
                && record.identity == identity
                && !record.recovering,
            REFUSED
        );
        self.guard.check_scope(allocation, record.scope)?;
        Ok(record.scope)
    }
}

pub(in crate::vm::linux_storage) const REFUSED: Denied = Denied(Refusal::CleanupUnconfirmed);

fn check_epoch(db: &Connection, epoch: WriterEpoch) -> Result<()> {
    let current: (Binding, i64) = db.query_row(
        "SELECT binding,epoch FROM linux_test_writer_v1 WHERE singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    ensure!(current == (epoch.binding, epoch.number), REFUSED);
    Ok(())
}

fn check_live(
    enrollment: &Enrollment<'_>,
    held: &dyn EnrollmentEvidence,
    invalidated: &Cell<bool>,
) -> Result<()> {
    ensure!(!invalidated.get(), REFUSED);
    if enrollment.check_binding(held).is_err() {
        invalidated.set(true);
        return Err(Denied(Refusal::DiskCeilingUnverified).into());
    }
    Ok(())
}

fn record_scope(db: &Connection, journal: Binding, scope: ClaimScope) -> Result<()> {
    ensure!(scope.id != [0; 16] && scope.anchor != [0; 16], REFUSED);
    db.execute(
        "INSERT INTO linux_test_scope_v1 VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            scope.id,
            journal,
            scope.gid,
            scope.anchor,
            scope.baseline_objects,
            scope.baseline_bytes
        ],
    )?;
    Ok(())
}

pub(in crate::vm::linux_storage) struct HeldClaim {
    pub(in crate::vm::linux_storage) scope: ClaimScope,
    pub(in crate::vm::linux_storage) state: String,
    identity: Option<ObjectIdentity>,
    pub(in crate::vm::linux_storage) epoch: i64,
    pub(in crate::vm::linux_storage) recovering: bool,
    intent: bool,
}

pub(in crate::vm::linux_storage) fn load_claim(
    db: &Connection,
    allocation: Allocation,
    journal: Binding,
) -> Result<HeldClaim> {
    Ok(db.query_row(
        "SELECT s.id,s.gid,s.anchor,s.baseline_objects,s.baseline_bytes,
                a.state,a.identity,a.writer_epoch,a.recovering,a.dispose_intent
         FROM linux_test_allocation_v1 a
         JOIN linux_test_scope_v1 s ON s.id=a.scope_id
         WHERE a.operation=?1 AND a.generation=?2 AND a.object_key=?3
           AND a.activity_id=?4 AND a.vars_key=?5 AND s.journal=?6
           AND a.held_generation IS NOT NULL",
        params![
            allocation.operation,
            allocation.generation,
            allocation.key,
            allocation.activity,
            allocation.vars,
            journal
        ],
        |row| {
            Ok(HeldClaim {
                scope: ClaimScope {
                    id: row.get(0)?,
                    gid: row.get(1)?,
                    anchor: row.get(2)?,
                    baseline_objects: row.get(3)?,
                    baseline_bytes: row.get(4)?,
                },
                state: row.get(5)?,
                identity: row.get::<_, Option<Id>>(6)?.map(ObjectIdentity),
                epoch: row.get(7)?,
                recovering: row.get(8)?,
                intent: row.get(9)?,
            })
        },
    )?)
}

pub(in crate::vm::linux_storage) fn receipt(
    db: &Connection,
    allocation: Allocation,
    journal: Binding,
) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM linux_test_disposal_v1 r
         JOIN linux_test_scope_v1 s ON s.id=r.scope_id
         JOIN vm_operations o ON o.operation_id=r.operation AND o.vm=r.vm
            AND o.activity_id=r.activity_id AND o.principal=r.principal
         WHERE r.operation=?1 AND r.generation=?2 AND r.object_key=?3
           AND r.activity_id=?4 AND r.vars_key=?5 AND s.journal=?6)",
        params![
            allocation.operation,
            allocation.generation,
            allocation.key,
            allocation.activity,
            allocation.vars,
            journal
        ],
        |row| row.get(0),
    )?)
}

fn dispose<G: StorageEffects>(
    store: &VmStore,
    guard: &mut G,
    allocation: Allocation,
    journal: Binding,
    now: i64,
    check: impl Fn(&Connection, &G) -> Result<()>,
) -> Result<()> {
    let Some((claim, owner)) = store.transact(|db| {
        if receipt(db, allocation, journal)? {
            return Ok(None);
        }
        check(db, guard)?;
        let held = load_claim(db, allocation, journal)?;
        ensure!(
            matches!(
                held.state.as_str(),
                "pending" | "identified" | "linking" | "active"
            ),
            REFUSED
        );
        guard.check_released(allocation, held.scope)?;
        let owner = linux_test::designate_disposal(db, allocation.operation, held.scope.id, now)?
            .ok_or(REFUSED)?;
        linux_test::pin_flat_disposal(db, allocation.operation, held.scope.id, owner)?;
        Ok(Some((held, owner)))
    })?
    else {
        return Ok(());
    };
    let scope = claim.scope;
    let check_claim = |db: &Connection, guard: &G| {
        check(db, guard)?;
        let current = load_claim(db, allocation, journal)?;
        ensure!(current.scope == scope && current.recovering, REFUSED);
        linux_test::require_disposal_release(db, allocation.operation, scope.id, owner)?;
        guard.verify_disposal_owner(allocation, scope, owner)?;
        Ok(())
    };
    let disk_identity = store.transact(|db| {
        check_claim(db, guard)?;
        let accounting = guard.observe_allocation(allocation, scope)?;
        match guard.presence(allocation, scope)? {
            Presence::Owned(found, bytes)
                if Some(found) == claim.identity
                    && matches!(claim.state.as_str(), "linking" | "active")
                    && accounting.live_objects == 1
                    && accounting.charged_bytes == bytes =>
            {
                db.execute(
                    "UPDATE linux_test_allocation_v1 SET dispose_intent=1 WHERE operation=?1",
                    [allocation.operation],
                )?;
                Ok(Some(found))
            }
            Presence::Absent
                if (claim.intent || claim.state != "active")
                    && accounting.live_objects == 0
                    && accounting.charged_bytes == 0 =>
            {
                Ok(None)
            }
            _ => Err(REFUSED.into()),
        }
    })?;
    if let Some(found) = disk_identity {
        store.transact(|db| {
            check_claim(db, guard)?;
            guard.remove(allocation, scope, found, owner)?;
            Ok(())
        })?;
    }
    guard.sync_parent(allocation, scope)?;
    let settlement = store.transact(|db| {
        check_claim(db, guard)?;
        let final_accounting = guard.observe_allocation(allocation, scope)?;
        ensure!(
            guard.presence(allocation, scope)? == Presence::Absent
                && final_accounting.live_objects == 0
                && final_accounting.charged_bytes == 0,
            REFUSED
        );
        linux_test::settle_released(db, allocation.operation, owner, now)
    });
    if settlement.is_err() && store.read_only(|db| receipt(db, allocation, journal))? {
        return Ok(());
    }
    settlement
}
