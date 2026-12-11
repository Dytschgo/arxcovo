//! Store-backed fixtures for the supervisor's recovery transaction edges.
#![forbid(unsafe_code)]

use super::super::helper::effect_wire::PreparedReadback;
use super::*;
use crate::vm::{
    linux_preparation::{Checkpoint, ObjectIdentity, PreparationLeaf},
    linux_storage::preparation::PreparationPhase,
};
use crate::{
    store::vm::linux_test,
    vm::linux_storage::{
        clone::writer::{ClaimAllocation, CloneLayout},
        native::{
            lease::GrantFacts,
            sweep::fixture::{DISK, Fixture, NOW},
        },
    },
};
use std::time::UNIX_EPOCH;

struct FlatJournal;

impl RecoveryJournal for FlatJournal {
    fn open(&self, _: &Connection, prior: &Recovery) -> Result<Activation> {
        Ok(Activation {
            epoch: prior.epoch,
            lease: [7; 16],
            generation: 1,
            previous_boot: Some(prior.boot),
            cleanup: None,
        })
    }

    fn authorize(
        &self,
        db: &Connection,
        prior: &Recovery,
        _: Activation,
        effect: RecoveryEffect,
    ) -> Result<Work> {
        let allocation = prior.allocation;
        let scope = prior.scope.id;
        let owner = linux_test::designate_disposal(db, allocation.operation, scope, NOW)?
            .ok_or(UNCONFIRMED)?;
        linux_test::pin_flat_disposal(db, allocation.operation, scope, owner)?;
        let effect = match effect {
            RecoveryEffect::InspectFlat => Effect::InspectFlat,
            RecoveryEffect::SyncFlat => Effect::SyncFlatAbsence,
            RecoveryEffect::RemoveFlat(object) => {
                db.execute(
                    "UPDATE linux_test_allocation_v1 SET dispose_intent=1 WHERE operation=?1",
                    [allocation.operation],
                )?;
                Effect::RemoveFlat { object }
            }
            RecoveryEffect::RemovePrepared(_) | RecoveryEffect::SyncPrepared => {
                return Err(UNCONFIRMED.into());
            }
        };
        Ok(work(prior, effect, Some(owner)))
    }

    fn confirm(
        &self,
        db: &Connection,
        prior: &Recovery,
        _: Activation,
        effect: RecoveryEffect,
        _: &Reply,
    ) -> Result<()> {
        let operation = prior.allocation.operation;
        let scope = prior.scope.id;
        let owner = linux_test::disposal_owner(db, operation, scope)?.ok_or(UNCONFIRMED)?;
        linux_test::require_disposal_release(db, operation, scope, owner)?;
        if effect != RecoveryEffect::InspectFlat {
            linux_test::settle_released(db, operation, owner, NOW)?;
        }
        Ok(())
    }

    fn next_prepared(&self, _: &Connection, _: &Recovery, _: Activation) -> Result<RecoveryEffect> {
        Err(UNCONFIRMED.into())
    }
}

fn work(prior: &Recovery, effect: Effect, owner: Option<linux_test::ReleaseOwner>) -> Work {
    Work {
        effect,
        allocation: prior.allocation,
        grant: GrantFacts {
            unlinked_bytes: 0,
            reserved_bytes: 0,
            live_inodes: 1,
            peak: ClaimAllocation {
                live_objects: 4,
                charged_bytes: 16_384,
            },
            legacy_mounts: [1, 2],
            backing: [6; 16],
        },
        owner,
        prepared: None,
    }
}

fn predecessor(fixture: &Fixture, allocation: Allocation) -> Recovery {
    let journal = fixture.enrollment.journal_binding();
    fixture
        .store()
        .read_only(|db| {
            let target = Target {
                allocation: Some(allocation),
                scope: load_claim(db, allocation, journal)?.scope,
            };
            Recovery::read(db, journal, [99; 16], target)
        })
        .unwrap()
        .unwrap()
}

#[test]
fn flat_recovery_requires_each_crash_rows_identity_intent_and_usage() {
    let fixture = Fixture::new();
    let writer = fixture.writer();
    let allocation = fixture.reserve(&writer, CloneLayout::Flat).allocation();
    writer
        .plan(writer.epoch(), allocation, DISK.total().unwrap())
        .unwrap();
    let planned = predecessor(&fixture, allocation);
    let identity = [31; 16];
    let absent = Reply::Flat {
        object: None,
        live_objects: 0,
        charged_bytes: 0,
        named_bytes: 0,
    };
    let observed = |object, live_objects, charged_bytes, named_bytes| Reply::Flat {
        object: Some(object),
        live_objects,
        charged_bytes,
        named_bytes,
    };
    for (layout, recorded, intent, should_sync, should_remove) in [
        (Layout::Pending, None, false, true, false),
        (Layout::Identified, Some(identity), false, true, false),
        (Layout::Identified, Some([0; 16]), false, false, false),
        (Layout::Identified, Some(identity), true, false, false),
        (Layout::Linking, Some(identity), false, true, true),
        (Layout::Linking, Some(identity), true, true, true),
        (Layout::Active, Some(identity), false, false, true),
        (Layout::Active, Some(identity), true, true, true),
        (Layout::Preparing, Some(identity), false, false, false),
        (Layout::Prepared, Some(identity), false, false, false),
    ] {
        let row = Recovery {
            layout,
            identity: recorded,
            intent,
            ..planned
        };
        assert_eq!(
            row.flat_effect(absent).ok(),
            should_sync.then_some(RecoveryEffect::SyncFlat)
        );
        assert_eq!(
            row.flat_effect(observed(identity, 1, 4096, 4096)).ok(),
            should_remove.then_some(RecoveryEffect::RemoveFlat(identity))
        );
        assert!(row.flat_effect(observed([32; 16], 1, 4096, 4096)).is_err());
        assert!(row.flat_effect(observed(identity, 2, 4096, 4096)).is_err());
        assert!(row.flat_effect(observed(identity, 1, 8192, 4096)).is_err());
    }
}

#[test]
fn pending_recovery_only_syncs_absence_and_settles_after_confirmation() {
    let fixture = Fixture::new();
    let writer = fixture.writer();
    let allocation = fixture.reserve(&writer, CloneLayout::Flat).allocation();
    writer
        .plan(writer.epoch(), allocation, DISK.total().unwrap())
        .unwrap();
    let prior = predecessor(&fixture, allocation);
    let store = fixture.store();
    let active = prior.activate(store, &FlatJournal).unwrap();
    let mut syncs = 0;
    recover_with(
        store,
        &FlatJournal,
        &prior,
        active,
        |work| {
            store.transact_guarded(|_| Ok(()), |db| prior.check(db))?;
            assert!(!fixture.receipt(allocation));
            match work.effect {
                Effect::InspectFlat => Ok(Reply::Flat {
                    object: None,
                    live_objects: 0,
                    charged_bytes: 0,
                    named_bytes: 0,
                }),
                Effect::SyncFlatAbsence => {
                    assert_eq!(fixture.journal_row(), (1, true, false));
                    syncs += 1;
                    Ok(Reply::Complete)
                }
                _ => panic!("an absent pending claim cannot create or unlink"),
            }
        },
        || Ok(()),
    )
    .unwrap();
    assert_eq!(syncs, 1);
    assert!(fixture.receipt(allocation));
    assert_eq!(
        store
            .read_only(|db| super::writer(db, prior.journal))
            .unwrap()
            .2,
        prior.epoch
    );
}

#[test]
fn timely_recovery_reply_cannot_settle_after_waiting_past_the_fence_deadline() {
    use std::{sync::mpsc, time::Duration};

    let f = Fixture::new();
    let writer = f.writer();
    let allocation = f.reserve(&writer, CloneLayout::Flat).allocation();
    writer
        .plan(writer.epoch(), allocation, DISK.total().unwrap())
        .unwrap();
    let prior = predecessor(&f, allocation);
    let store = f.store();
    let active = prior.activate(store, &FlatJournal).unwrap();
    let (occupy, requested) = mpsc::channel::<Instant>();
    let (entered, locked) = mpsc::channel();
    let by = std::cell::Cell::new(None);
    std::thread::scope(|threads| {
        let busy = threads.spawn(move || {
            let deadline = requested.recv().unwrap();
            store
                .transact(|_| {
                    entered.send(())?;
                    std::thread::sleep(
                        deadline.saturating_duration_since(Instant::now())
                            + Duration::from_millis(50),
                    );
                    Ok(())
                })
                .unwrap();
        });
        let outcome = recover_with(
            store,
            &FlatJournal,
            &prior,
            active,
            |work| match work.effect {
                Effect::InspectFlat => Ok(Reply::Flat {
                    object: None,
                    live_objects: 0,
                    charged_bytes: 0,
                    named_bytes: 0,
                }),
                Effect::SyncFlatAbsence => {
                    let deadline = Instant::now() + Duration::from_millis(500);
                    by.set(Some(deadline));
                    occupy.send(deadline)?;
                    locked.recv_timeout(Duration::from_millis(400))?;
                    assert!(Instant::now() < deadline);
                    Ok(Reply::Complete)
                }
                _ => panic!("unexpected effect"),
            },
            || {
                ensure!(
                    by.get().is_none_or(|deadline| Instant::now() < deadline),
                    UNCONFIRMED
                );
                Ok(())
            },
        );
        assert!(outcome.is_err());
        busy.join().unwrap();
    });
    assert!(!f.receipt(allocation));
    assert_eq!(f.journal_row().0, 1);
}

#[test]
fn pending_recovery_runs_over_the_same_qualified_helper_channel_as_normal_effects() {
    use super::super::helper::fixture;
    use std::time::Duration;

    let f = Fixture::new();
    let writer = f.writer();
    let allocation = f.reserve(&writer, CloneLayout::Flat).allocation();
    writer
        .plan(writer.epoch(), allocation, DISK.total().unwrap())
        .unwrap();
    let prior = predecessor(&f, allocation);
    let store = f.store();
    let active = prior.activate(store, &FlatJournal).unwrap();
    let (mut link, helper) = fixture::pair(prior.scope, active);
    let by = Instant::now() + Duration::from_secs(3);
    std::thread::scope(|threads| {
        let server = threads.spawn(move || {
            helper.serve(by, |request, fds, _| {
                assert!(fds.is_empty());
                assert!(request.owner.is_some());
                store.transact_guarded(|_| Ok(()), |db| prior.check(db))?;
                match request.effect {
                    Effect::InspectFlat => Ok(Reply::Flat {
                        object: None,
                        live_objects: 0,
                        charged_bytes: 0,
                        named_bytes: 0,
                    }),
                    Effect::SyncFlatAbsence => Ok(Reply::Complete),
                    _ => panic!("unexpected recovery effect"),
                }
            })
        });
        fixture::connect(&link, active, by).unwrap();
        run(store, &FlatJournal, &prior, active, &mut link, by).unwrap();
        drop(link);
        server.join().unwrap().unwrap();
    });
    assert!(f.receipt(allocation));
}

#[test]
fn linking_removal_has_durable_intent_and_a_lost_reply_retains_the_charge() {
    let fixture = Fixture::new();
    let writer = fixture.writer();
    let allocation = fixture.reserve(&writer, CloneLayout::Flat).allocation();
    writer
        .plan(writer.epoch(), allocation, DISK.total().unwrap())
        .unwrap();
    let identity = [45; 16];
    let store = fixture.store();
    store
        .transact(|db| {
            db.execute(
                "UPDATE linux_test_allocation_v1 SET state='linking',identity=?1",
                [identity],
            )?;
            Ok(())
        })
        .unwrap();
    let prior = predecessor(&fixture, allocation);
    let active = prior.activate(store, &FlatJournal).unwrap();
    let result = recover_with(
        store,
        &FlatJournal,
        &prior,
        active,
        |work| match work.effect {
            Effect::InspectFlat => Ok(Reply::Flat {
                object: Some(identity),
                live_objects: 1,
                charged_bytes: 4096,
                named_bytes: 4096,
            }),
            Effect::RemoveFlat { object } => {
                assert_eq!(object, identity);
                assert_eq!(fixture.journal_row(), (1, true, true));
                Err(UNCONFIRMED.into())
            }
            _ => panic!("unexpected recovery operation"),
        },
        || Ok(()),
    );
    assert!(result.is_err());
    assert_eq!(fixture.journal_row(), (1, true, true));
    assert!(!fixture.receipt(allocation));
}

#[test]
fn absence_with_a_foreign_object_or_residual_usage_refuses() {
    let fixture = Fixture::new();
    let writer = fixture.writer();
    let allocation = fixture.reserve(&writer, CloneLayout::Flat).allocation();
    writer
        .plan(writer.epoch(), allocation, DISK.total().unwrap())
        .unwrap();
    let prior = predecessor(&fixture, allocation);
    for (object, live_objects, charged_bytes) in
        [(Some([7; 16]), 1, 0), (None, 0, 4096), (None, 1, 0)]
    {
        assert!(
            prior
                .flat_effect(Reply::Flat {
                    object,
                    live_objects,
                    charged_bytes,
                    named_bytes: 0,
                })
                .is_err()
        );
    }
}

struct CloneJournal;

impl RecoveryJournal for CloneJournal {
    fn open(&self, db: &Connection, prior: &Recovery) -> Result<Activation> {
        FlatJournal.open(db, prior)
    }

    fn authorize(
        &self,
        db: &Connection,
        prior: &Recovery,
        _: Activation,
        effect: RecoveryEffect,
    ) -> Result<Work> {
        let RecoveryEffect::RemovePrepared(step) = effect else {
            return Err(UNCONFIRMED.into());
        };
        let (leaf, progress) = match step {
            PreparedStep::Seed => (PreparationLeaf::Seed, 1),
            PreparedStep::Vars => (PreparationLeaf::Vars, 2),
            _ => return Err(UNCONFIRMED.into()),
        };
        db.execute(
            "INSERT INTO linux_test_preparation_v1(scope_id,progress) VALUES(?1,?2)
             ON CONFLICT(scope_id) DO UPDATE SET progress=excluded.progress",
            params![prior.scope.id, progress],
        )?;
        let object = |tag| ObjectIdentity {
            volume: 1,
            file: [tag; 16],
            created: UNIX_EPOCH,
        };
        let target = Checkpoint::Leaf(leaf, object(3));
        let owner = linux_test::ReleaseOwner {
            activity: 1,
            route: if prior.layout == Layout::Preparing {
                linux_test::ReleaseRoute::Staging
            } else {
                linux_test::ReleaseRoute::Expiry
            },
            boot: None,
        };
        let mut request = work(prior, Effect::RemovePrepared { step }, Some(owner));
        request.prepared = Some(PreparedReadback {
            phase: if prior.layout == Layout::Preparing {
                PreparationPhase::InProgress
            } else {
                PreparationPhase::Complete
            },
            target,
            members: vec![
                (Checkpoint::Root(object(1)), [1; 16]),
                (Checkpoint::Slot(object(2)), [2; 16]),
                (target, [3; 16]),
            ],
        });
        Ok(request)
    }

    fn confirm(
        &self,
        _: &Connection,
        _: &Recovery,
        _: Activation,
        _: RecoveryEffect,
        _: &Reply,
    ) -> Result<()> {
        Ok(())
    }

    fn next_prepared(
        &self,
        db: &Connection,
        prior: &Recovery,
        _: Activation,
    ) -> Result<RecoveryEffect> {
        let progress = db
            .query_row(
                "SELECT progress FROM linux_test_preparation_v1 WHERE scope_id=?1",
                [prior.scope.id],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0);
        Ok(RecoveryEffect::RemovePrepared(if progress == 0 {
            PreparedStep::Seed
        } else {
            PreparedStep::Vars
        }))
    }
}

#[test]
fn preparing_and_prepared_keep_clone_progress_durable_across_lost_replies() {
    for layout in [Layout::Preparing, Layout::Prepared] {
        let fixture = Fixture::new();
        let writer = fixture.writer();
        let allocation = fixture.reserve(&writer, CloneLayout::Prepared).allocation();
        writer
            .plan_preparation(writer.epoch(), allocation, DISK.total().unwrap())
            .unwrap();
        let store = fixture.store();
        if layout == Layout::Prepared {
            store
                .transact(|db| {
                    db.execute("UPDATE linux_test_allocation_v1 SET state='prepared'", [])?;
                    Ok(())
                })
                .unwrap();
        }
        let prior = predecessor(&fixture, allocation);
        assert_eq!(prior.layout, layout);
        let active = prior.activate(store, &CloneJournal).unwrap();
        for step in [PreparedStep::Seed, PreparedStep::Vars] {
            let result = recover_with(
                store,
                &CloneJournal,
                &prior,
                active,
                |request| {
                    assert_eq!(request.effect, Effect::RemovePrepared { step });
                    let readback = request.prepared.unwrap();
                    assert!(matches!(
                        (readback.phase, layout),
                        (PreparationPhase::InProgress, Layout::Preparing)
                            | (PreparationPhase::Complete, Layout::Prepared)
                    ));
                    assert_eq!(
                        store.read_only(|db| CloneJournal.next_prepared(db, &prior, active))?,
                        RecoveryEffect::RemovePrepared(PreparedStep::Vars)
                    );
                    Err(UNCONFIRMED.into())
                },
                || Ok(()),
            );
            assert!(result.is_err());
            assert_eq!(fixture.journal_row().0, 1);
            assert!(!fixture.receipt(allocation));
        }
    }
}
