//! Scoped settlement of an installed offline clone using custody's writer.
#![forbid(unsafe_code)]

use super::{
    helper::WriterLink,
    journal::{StorageTx, SupervisorJournal},
    recovery::{self, Recovery},
    session::{Session, Target, active_grant},
    store_recovery::StoreRecovery,
};
use crate::{
    mcp::vm::linux_test_run::{OfflineTestVm, OwnedTestVm},
    store::vm::{
        VmStore,
        installed_linux::{InstalledScope, storage_expiry_receipt},
        linux_test::{ReleaseOwner, ReleaseRoute, current_boot, disposal_owner},
    },
    vm::{
        Id,
        linux_storage::{
            clone::writer::{Allocation, ClaimScope, CloneLayout, Denied, receipt},
            native::{
                installed::UNCONFIRMED,
                sweep::{
                    self, Candidate, CleanupLedger, CleanupRequest, Halt, Outcome, Resource,
                    SweepStorage, Trigger,
                },
            },
        },
    },
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, Row, named_params};
use std::{path::Path, time::Instant};

/// The outer guest reply can only confirm a completed sweep. It cannot
/// cause a second storage effect after the nested authorization has ended.
pub(super) fn confirmed(
    store: &VmStore,
    scope: &InstalledScope,
    offline: OfflineTestVm,
    binding: super::session::WriterBinding,
) -> Result<bool> {
    store.read_only(|db| {
        binding.check(db)?;
        Ok(StoreCleanup {
            store,
            scope,
            offline,
        }
        .lookup(db, binding.journal)?
        .is_some_and(|(candidate, _)| candidate.settled))
    })
}

pub(super) fn settle(
    store: &VmStore,
    session: &Session,
    link: &mut WriterLink,
    scope: &InstalledScope,
    offline: OfflineTestVm,
    timing: (i64, Instant),
) -> Result<(bool, bool)> {
    let (now, by) = timing;
    let ledger = StoreCleanup {
        store,
        scope,
        offline,
    };
    let journal = session.binding.journal;
    let mut writer = ScopedWriter {
        store,
        session,
        link,
        scope,
        by,
    };
    let Some(request) = store.read_only(|db| ledger.request(db, journal))? else {
        return Ok((false, false));
    };
    let settled = matches!(
        sweep::sweep(&request, &ledger, &mut writer, Path::new(""), now),
        Ok(Outcome::Settled(_) | Outcome::AlreadySettled)
    );
    Ok((settled, settled))
}

pub(super) fn target(
    store: &VmStore,
    scope: &InstalledScope,
    offline: OfflineTestVm,
    journal: [u8; 32],
) -> Result<Option<Target>> {
    let ledger = StoreCleanup {
        store,
        scope,
        offline,
    };
    store.read_only(|db| {
        Ok(ledger
            .lookup(db, journal)?
            .filter(|(claim, _)| !claim.settled)
            .map(|(claim, _)| Target {
                scope: claim.scope,
                allocation: Some(claim.allocation),
            }))
    })
}

struct StoreCleanup<'a> {
    store: &'a VmStore,
    scope: &'a InstalledScope,
    offline: OfflineTestVm,
}

impl StoreCleanup<'_> {
    fn request(&self, db: &Connection, journal: [u8; 32]) -> Result<Option<CleanupRequest>> {
        let Some((candidate, owner)) = self.lookup(db, journal)? else {
            return Ok(None);
        };
        Ok(Some(CleanupRequest {
            journal,
            operation: candidate.allocation.operation,
            generation: candidate.allocation.generation,
            claim: candidate.scope.id,
            owner,
            trigger: Trigger::Scheduler,
        }))
    }

    fn lookup(
        &self,
        db: &Connection,
        journal: [u8; 32],
    ) -> Result<Option<(Candidate, ReleaseOwner)>> {
        let OwnedTestVm {
            owner,
            vm_id,
            generation,
            claim,
        } = self.offline.vm();
        ensure!(owner == self.scope.owner_id, UNCONFIRMED);
        let args = named_params! {
            ":vm": vm_id, ":generation": generation, ":claim": claim, ":journal": journal,
            ":enrollment": self.scope.enrollment_id, ":owner": owner, ":principal": self.scope.principal,
            ":template": self.scope.template_id, ":golden": self.scope.golden_generation,
        };
        let held = db
            .query_row(
                "SELECT a.operation,a.generation,a.activity_id,a.vars_key,a.object_key,
                    s.id,s.gid,s.anchor,s.baseline_objects,s.baseline_bytes
             FROM installed_linux_vms v
             JOIN installed_linux_operations o ON o.operation_id=v.create_operation
              AND o.enrollment_id=v.enrollment_id AND o.owner_id=v.owner_id AND o.vm_id=v.vm_id
              AND o.principal=v.principal
             JOIN linux_test_allocation_v1 a ON a.vm=v.vm_id AND a.operation=v.create_operation
              AND a.activity_id=v.create_activity_id AND a.scope_id=v.claim_scope
              AND a.held_generation=v.generation AND a.generation=v.generation
              AND a.principal=v.principal AND a.state='prepared'
             JOIN linux_test_scope_v1 s ON s.id=a.scope_id AND s.journal=:journal
             JOIN linux_test_clone_origin c ON c.operation=a.operation AND c.generation=a.generation
              AND c.activity_id=a.activity_id AND c.scope_id=s.id AND c.principal=a.principal
              AND c.vars_key=a.vars_key AND c.disk_key=a.object_key AND c.template=v.template_id
              AND c.golden=v.golden_generation
             WHERE v.vm_id=:vm AND v.generation=:generation AND v.claim_scope=:claim
               AND v.enrollment_id=:enrollment AND v.owner_id=:owner AND v.principal=:principal
               AND v.template_id=:template AND v.golden_generation=:golden",
                args,
                decode_candidate,
            )
            .optional()?;
        if let Some((allocation, scope)) = held {
            let Some(owner) = disposal_owner(db, allocation.operation, scope.id)? else {
                return Ok(None);
            };
            let run = current_boot(db, scope.id)?;
            ensure!(
                owner.route == ReleaseRoute::Expiry
                    && owner.boot == run
                    && self.offline.release().map(|r| r.boot().boot_id)
                        == run.map(|boot| boot.request.boot)
                    && self
                        .offline
                        .release()
                        .is_none_or(|r| r.boot().vm == self.offline.vm()),
                UNCONFIRMED
            );
            return Ok(Some((
                clone_candidate(journal, allocation, scope, owner, false),
                owner,
            )));
        }
        let saved = db.query_row(
            "SELECT d.operation,d.generation,d.activity_id,d.vars_key,d.object_key,
                    s.id,s.gid,s.anchor,s.baseline_objects,s.baseline_bytes,t.cleanup_activity_id
             FROM installed_linux_tombstones t
             JOIN vm_tombstones x ON x.id=t.vm_id AND x.principal=t.principal AND x.activity_id=t.cleanup_activity_id
             JOIN linux_test_disposal_v1 d ON d.vm=t.vm_id AND d.generation=t.generation AND d.principal=t.principal
             JOIN linux_test_scope_v1 s ON s.id=d.scope_id AND s.journal=:journal
             JOIN activity k ON k.id=t.cleanup_activity_id AND k.vm=t.vm_id AND k.action=7 AND k.status=1
             WHERE t.vm_id=:vm AND t.generation=:generation AND s.id=:claim
               AND t.enrollment_id=:enrollment AND t.owner_id=:owner AND t.principal=:principal
               AND t.template_id=:template AND t.golden_generation=:golden
               AND (SELECT count(*) FROM linux_test_disposal_v1 r
                    WHERE r.vm=t.vm_id AND r.generation=t.generation AND r.principal=t.principal)=1",
            args,
            |r| Ok((decode_candidate(r)?, r.get(10)?)),
        ).optional()?;
        let Some(((allocation, scope), activity)) = saved else {
            return Ok(None);
        };
        ensure!(
            receipt(db, allocation, journal)?
                && storage_expiry_receipt(db, self.scope, vm_id, activity)?,
            UNCONFIRMED
        );
        let owner = ReleaseOwner {
            activity,
            route: ReleaseRoute::Expiry,
            boot: None,
        };
        Ok(Some((
            clone_candidate(journal, allocation, scope, owner, true),
            owner,
        )))
    }
}

impl CleanupLedger for StoreCleanup<'_> {
    fn candidates(&self, journal: [u8; 32], operation: Id) -> Result<Vec<Candidate>, Denied> {
        self.store
            .read_only(|db| {
                if crate::store::vm::linux_test::qualification::private_operation(db, operation)? {
                    return Ok(Vec::new());
                }
                let item = self
                    .lookup(db, journal)?
                    .map(|(candidate, _)| candidate)
                    .filter(|candidate| candidate.allocation.operation == operation);
                Ok(item.into_iter().collect())
            })
            .map_err(|_| UNCONFIRMED)
    }

    fn commit(
        &self,
        target: &Candidate,
        owner: ReleaseOwner,
        trigger: Trigger,
    ) -> Result<i64, Denied> {
        // The canonical settlement commits the receipt, tombstone and activity
        // together. Confirm all three instead of minting a second cleanup.
        self.store
            .read_only(|db| {
                ensure!(
                    !crate::store::vm::linux_test::qualification::private_operation(
                        db,
                        target.allocation.operation,
                    )?,
                    UNCONFIRMED
                );
                let (saved, terminal_owner) =
                    self.lookup(db, target.journal)?.ok_or(UNCONFIRMED)?;
                ensure!(
                    trigger == Trigger::Scheduler
                        && saved.settled
                        && saved.allocation == target.allocation
                        && saved.scope == target.scope
                        && terminal_owner.activity == owner.activity
                        && terminal_owner.route == owner.route,
                    UNCONFIRMED
                );
                Ok(terminal_owner.activity)
            })
            .map_err(|_| UNCONFIRMED)
    }
}

fn decode_candidate(row: &Row<'_>) -> rusqlite::Result<(Allocation, ClaimScope)> {
    Ok((
        Allocation {
            operation: row.get(0)?,
            generation: row.get(1)?,
            activity: row.get(2)?,
            vars: row.get(3)?,
            key: row.get(4)?,
        },
        ClaimScope {
            id: row.get(5)?,
            gid: row.get(6)?,
            anchor: row.get(7)?,
            baseline_objects: row.get(8)?,
            baseline_bytes: row.get(9)?,
        },
    ))
}

fn clone_candidate(
    journal: [u8; 32],
    allocation: Allocation,
    scope: ClaimScope,
    owner: ReleaseOwner,
    settled: bool,
) -> Candidate {
    Candidate {
        journal,
        allocation,
        scope,
        resource: Resource::TestClone,
        layout: CloneLayout::Prepared,
        owner: Some(owner),
        settled,
    }
}

struct ScopedWriter<'a> {
    store: &'a VmStore,
    session: &'a Session,
    link: &'a mut WriterLink,
    scope: &'a InstalledScope,
    by: Instant,
}

impl SweepStorage for ScopedWriter<'_> {
    fn journal(&self) -> [u8; 32] {
        self.session.binding.journal
    }

    fn admit(&self, target: &Candidate, owner: ReleaseOwner) -> Result<bool> {
        self.link.check()?;
        let service = SupervisorJournal(self.store);
        self.store.read_only(|db| {
            let grant = active_grant(&service, db, self.session)?;
            let a = grant.pin.assignment;
            ensure!(
                a.allocation == Some(target.allocation)
                    && a.scope == target.scope
                    && owner.route == ReleaseRoute::Expiry,
                UNCONFIRMED
            );
            service
                .released(StorageTx::within(db), grant.pin.lease)?
                .require(&grant.pin, Some(owner))?;
            receipt(db, target.allocation, target.journal)
        })
    }

    fn release(&mut self, target: &Candidate, _: &Path, now: i64) -> Result<(), Halt> {
        let binding = self.session.binding;
        let prior = self
            .store
            .read_only(|db| {
                let selection = Recovery::held(db, binding.journal, self.session.target)?;
                ensure!(
                    selection.allocation == target.allocation
                        && selection.boot == binding.boot
                        && selection.binding == binding.epoch.binding
                        && selection.epoch == binding.epoch.number,
                    UNCONFIRMED
                );
                Ok(selection)
            })
            .map_err(|_| Halt::Refused)?;
        let journal = StoreRecovery::new(self.store, self.scope, now, None, target.owner);
        recovery::run(
            self.store,
            &journal,
            &prior,
            self.session.activation,
            self.link,
            self.by,
        )
        .map_err(|_| Halt::Retained)
    }

    fn has_receipt(&self, allocation: Allocation) -> Result<bool> {
        self.store
            .read_only(|db| receipt(db, allocation, self.journal()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::{
        installed_linux_tests::Setup,
        linux_storage::{
            clone::writer::{WriterEpoch, load_claim},
            native::{
                guest::epoch_digest,
                installed::custody::{
                    helper::{
                        effect_wire::{Activation, Effect, PreparedStep, Reply},
                        fixture,
                    },
                    journal::tests::candidate,
                    session::WriterBinding,
                },
                lease::tests::assignment,
            },
        },
    };
    use std::{sync::Arc, time::Duration};

    #[test]
    fn offline_sweep_checks_published_clone_owner_and_replays_the_exact_terminal_receipt()
    -> Result<()> {
        let fixture_setup = Setup::open()?;
        let vm = [74; 16];
        let scope_id = [75; 16];
        let create = fixture_setup.create_and_publish(vm, scope_id, 19)?;
        let now = create.expires_ms + 1;
        let scope = &fixture_setup.scope;
        let expiry = fixture_setup.ctrl.installed_begin_expiry(scope, now)?;
        assert_eq!(expiry.len(), 1);
        let store = fixture_setup.ctrl.share_native_store();
        let allocation = Allocation {
            operation: create.operation.id,
            generation: create.slots.disk.generation,
            activity: create.operation.receipt.activity_id,
            vars: create.slots.vars.key,
            key: create.slots.disk.key,
        };
        let ((journal, boot, binding, epoch), claim_scope) = store.read_only(|db| {
            let writer: ([u8; 32], Id, [u8; 32], i64) = db.query_row(
                "SELECT journal,boot_id,binding,epoch FROM linux_test_writer_v1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
            Ok((writer, load_claim(db, allocation, writer.0)?.scope))
        })?;
        let mut a = assignment();
        a.enrollment.journal = journal;
        a.enrollment.boot = boot;
        a.enrollment.binding = binding;
        a.scope = claim_scope;
        a.allocation = Some(allocation);
        a.limits.objects = claim_scope.baseline_objects + 4;
        let mut grant = candidate(a, 53, 1);
        grant.facts.live_inodes = claim_scope.baseline_objects;
        let leases = SupervisorJournal(&store);
        leases.grant(StorageTx::open(), &a, grant)?;
        let activation = Activation {
            epoch,
            lease: grant.pin.lease,
            generation: 1,
            previous_boot: None,
            cleanup: None,
        };
        let epoch = WriterEpoch {
            binding,
            number: epoch,
        };
        let session = Session {
            binding: WriterBinding {
                identity: epoch_digest(epoch),
                epoch,
                journal,
                boot,
            },
            activation,
            target: Target {
                scope: claim_scope,
                allocation: Some(allocation),
            },
        };
        let owned = OwnedTestVm {
            owner: scope.owner_id,
            vm_id: vm,
            generation: allocation.generation,
            claim: scope_id,
        };
        let offline = OfflineTestVm::unstarted(owned);
        let other = OfflineTestVm::unstarted(OwnedTestVm {
            owner: [76; 16],
            ..owned
        });
        let wrong_claim = OfflineTestVm::unstarted(OwnedTestVm {
            claim: [77; 16],
            ..owned
        });
        let mut ledger = StoreCleanup {
            scope,
            store: &store,
            offline: other,
        };
        assert!(ledger.candidates(journal, allocation.operation).is_err());
        ledger.offline = wrong_claim;
        assert!(ledger.candidates(journal, allocation.operation)?.is_empty());
        ledger.offline = offline;
        assert!(ledger.candidates(journal, [78; 16])?.is_empty());

        let by = Instant::now() + Duration::from_secs(5);
        let (mut link, writer) = fixture::pair(claim_scope, activation);
        let log_store = Arc::clone(&store);
        let worker = std::thread::spawn(move || {
            let mut order = Vec::new();
            writer.serve(by, |work, _, _| {
                assert_eq!(work.allocation, allocation);
                assert!(!log_store.read_only(|db| receipt(db, allocation, journal))?);
                order.push(match work.effect {
                    Effect::RemovePrepared { step } => Some(step),
                    Effect::SyncPreparedAbsence => None,
                    _ => anyhow::bail!(
                        "offline sweep may only remove checkpointed members or sync absence"
                    ),
                });
                Ok(Reply::Complete)
            })?;
            Ok::<_, anyhow::Error>(order)
        });
        fixture::connect(&link, activation, by)?;
        let _exclusion = store.storage_admission()?;
        assert_eq!(
            settle(&store, &session, &mut link, scope, offline, (now, by))?,
            (true, true)
        );
        assert_eq!(
            settle(&store, &session, &mut link, scope, offline, (now, by))?,
            (true, true)
        );
        let terminal = fixture_setup.ctrl.installed_get(scope, vm)?.unwrap();
        assert_eq!(terminal.state, "expired");
        assert_eq!(terminal.cleanup_activity, Some(expiry[0].1.activity_id));
        fixture_setup
            .ctrl
            .installed_complete_expiry(scope, expiry[0].1, None, now)?;
        let wrong = crate::vm::ExpiryClaim {
            activity_id: expiry[0].1.activity_id + 1,
            ..expiry[0].1
        };
        assert!(
            fixture_setup
                .ctrl
                .installed_complete_expiry(scope, wrong, None, now)
                .is_err()
        );
        drop(link);
        assert_eq!(
            worker.join().unwrap()?,
            [
                Some(PreparedStep::Seed),
                Some(PreparedStep::Vars),
                Some(PreparedStep::Disk),
                Some(PreparedStep::Slot),
                None,
            ]
        );
        Ok(())
    }
}
