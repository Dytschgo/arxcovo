//! Transaction and socket composition without relying on an installed host.
#![forbid(unsafe_code)]

use super::*;
use crate::service::linux_test_installed::runtime::CloneGrant;
use crate::vm::{
    linux_preparation::{Checkpoint, ObjectIdentity},
    linux_storage::{
        clone::writer::{ClaimAllocation, CloneLayout},
        native::lease::GrantFacts,
    },
};
use helper::{
    effect_wire::{Effect, Work},
    fixture,
};
use std::{sync::mpsc, time::UNIX_EPOCH};

struct CheckpointJournal {
    work: Option<Work>,
    confirmed: bool,
}

impl EffectJournal for CheckpointJournal {
    fn authorize(&mut self, db: &Connection, _: Activation) -> Result<(Work, Option<OwnedFd>)> {
        let work = self.work.take().ok_or(UNCONFIRMED)?;
        let state: String = db.query_row(
            "SELECT state FROM linux_test_allocation_v1 WHERE operation=?1",
            [work.allocation.operation],
            |row| row.get(0),
        )?;
        ensure!(state == "preparing", UNCONFIRMED);
        Ok((work, None))
    }

    fn confirm(&mut self, db: &Connection, _: Activation, reply: &Reply) -> Result<()> {
        ensure!(*reply == member(), UNCONFIRMED);
        db.execute("UPDATE preparation_checkpoint SET confirmed=1", [])?;
        self.confirmed = true;
        Ok(())
    }
}

fn member() -> Reply {
    Reply::Member {
        checkpoint: Checkpoint::Root(ObjectIdentity {
            volume: 1,
            file: [8; 16],
            created: UNIX_EPOCH,
        }),
        incarnation: [9; 16],
    }
}

fn setup(f: &Fixture) -> (Session, CheckpointJournal, [u8; 16]) {
    f.store()
        .transact(|db| {
            db.execute_batch(
                "CREATE TEMP TABLE preparation_checkpoint (confirmed INTEGER NOT NULL);
                 INSERT INTO preparation_checkpoint VALUES (0);",
            )?;
            Ok(())
        })
        .unwrap();
    let writer = f.writer();
    let claim = f.reserve(&writer, CloneLayout::Prepared).allocation();
    let epoch = writer.epoch();
    writer
        .plan_preparation(epoch, claim, DISK.total().unwrap())
        .unwrap();
    let journal = f.enrollment.journal_binding();
    let (target, vm) = f
        .store()
        .read_only(|db| {
            let vm = db.query_row(
                "SELECT vm FROM linux_test_allocation_v1 WHERE operation=?1",
                [claim.operation],
                |row| row.get(0),
            )?;
            Ok((held_target(db, journal)?.unwrap(), vm))
        })
        .unwrap();
    let binding = WriterBinding {
        identity: epoch_digest(epoch),
        epoch,
        journal,
        boot: f.enrollment.boot,
    };
    let activation = Activation {
        epoch: epoch.number,
        lease: [7; 16],
        generation: 1,
        previous_boot: None,
        cleanup: None,
    };
    let work = Work {
        effect: Effect::InspectPreparationRoot,
        allocation: claim,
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
        owner: None,
        prepared: None,
    };
    (
        Session {
            target,
            binding,
            activation,
        },
        CheckpointJournal {
            work: Some(work),
            confirmed: false,
        },
        vm,
    )
}

#[test]
fn guarded_commit_completes_while_the_authenticated_helper_awaits_its_effect() {
    let f = Fixture::new();
    let (session, mut journal, vm) = setup(&f);
    let (mut link, writer) = fixture::pair(session.target.scope, session.activation);
    let published = PublishedWriter::default();
    published
        .set(Some((session.binding, link.health())))
        .unwrap();
    let store = f.store();
    let (dispatched, entered) = mpsc::channel();
    let (release, proceed) = mpsc::channel();
    let by = Instant::now() + Duration::from_secs(3);
    std::thread::scope(|threads| {
        let helper = threads.spawn(move || {
            writer.serve(by, |work, fds, _| {
                assert_eq!(work.effect, Effect::InspectPreparationRoot);
                assert!(fds.is_empty());
                dispatched.send(())?;
                proceed.recv_timeout(Duration::from_secs(2))?;
                Ok(member())
            })
        });
        fixture::connect(&link, session.activation, by).unwrap();
        let operation = threads.spawn(move || {
            let grant = CloneGrant::fixture(vm, claim(&session)).0;
            let edge = grant.edge(vm, claim(&session), by).unwrap();
            let reply = dispatch(
                store,
                &session,
                &mut link,
                &mut journal,
                edge.deadline(),
                Some(&edge),
            )
            .unwrap();
            assert!(journal.confirmed);
            reply
        });
        entered.recv_timeout(Duration::from_secs(2)).unwrap();
        store
            .transact_guarded(|_| Ok(()), |db| published.get()?.check(db))
            .unwrap();
        release.send(()).unwrap();
        assert_eq!(operation.join().unwrap(), member());
        helper.join().unwrap().unwrap();
    });
}

#[test]
fn lost_effect_reply_keeps_the_preparing_charge_and_fences_the_link() {
    let f = Fixture::new();
    let (session, mut journal, vm) = setup(&f);
    let (mut link, writer) = fixture::pair(session.target.scope, session.activation);
    std::thread::scope(|threads| {
        let startup = Instant::now() + Duration::from_secs(3);
        let helper = threads.spawn(move || {
            writer.serve(startup, |_, _, by| {
                std::thread::sleep(
                    by.saturating_duration_since(Instant::now()) + Duration::from_millis(10),
                );
                Ok(member())
            })
        });
        fixture::connect(&link, session.activation, startup).unwrap();
        let by = Instant::now() + Duration::from_millis(300);
        let grant = CloneGrant::fixture(vm, claim(&session)).0;
        let edge = grant.edge(vm, claim(&session), by).unwrap();
        assert!(
            dispatch(
                f.store(),
                &session,
                &mut link,
                &mut journal,
                edge.deadline(),
                Some(&edge)
            )
            .is_err()
        );
        assert!(link.check().is_err());
        assert!(!journal.confirmed);
        assert!(helper.join().unwrap().is_err());
    });
    assert!(
        f.store()
            .read_only(|db| Ok(held_target(db, session.binding.journal)? == Some(session.target)))
            .unwrap()
    );
}

fn claim(session: &Session) -> [u8; 16] {
    session.target.allocation.unwrap().operation
}

#[test]
fn shutdown_at_the_final_guard_delivers_revoke_after_checkpoint_commit() {
    let f = Fixture::new();
    let (session, _, vm) = setup(&f);
    let by = Instant::now() + Duration::from_secs(3);
    let (grant, registry) = CloneGrant::fixture(vm, claim(&session));
    let edge = grant.edge(vm, claim(&session), by).unwrap();
    let checkpoint = |db: &rusqlite::Transaction<'_>| -> Result<()> {
        db.execute(
            "UPDATE preparation_checkpoint SET confirmed=confirmed+1",
            [],
        )?;
        Ok(())
    };
    f.store()
        .transact_guarded(checkpoint, |_| {
            let guard = hold_authority(Some(&edge), by)?;
            registry.request_close();
            assert_eq!(registry.take_revoke(), None);
            Ok(guard)
        })
        .unwrap();
    assert_eq!(registry.take_revoke(), Some(1));
    assert!(
        f.store()
            .transact_guarded(checkpoint, |_| hold_authority(Some(&edge), by))
            .is_err()
    );
    let count: i64 = f
        .store()
        .read_only(|db| {
            Ok(
                db.query_row("SELECT confirmed FROM preparation_checkpoint", [], |row| {
                    row.get(0)
                })?,
            )
        })
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn revoking_the_exact_grant_during_helper_work_rolls_back_the_checkpoint() {
    let f = Fixture::new();
    let (session, mut journal, vm) = setup(&f);
    let (mut link, writer) = fixture::pair(session.target.scope, session.activation);
    let (grant, registry) = CloneGrant::fixture(vm, claim(&session));
    let (entered, waiting) = mpsc::sync_channel(1);
    let (release, proceed) = mpsc::sync_channel(1);
    let by = Instant::now() + Duration::from_secs(3);
    assert!(grant.edge(vm, [99; 16], by).is_none());
    assert!(
        grant
            .edge(session.binding.boot, claim(&session), by)
            .is_none()
    );
    std::thread::scope(|threads| {
        let helper = threads.spawn(move || {
            writer.serve(by, |_, _, _| {
                entered.send(())?;
                proceed.recv_timeout(Duration::from_secs(1))?;
                Ok(member())
            })
        });
        fixture::connect(&link, session.activation, by).unwrap();
        let store = f.store();
        let dispatch = threads.spawn(move || {
            let edge = grant.edge(vm, claim(&session), by).unwrap();
            assert!(
                dispatch(
                    store,
                    &session,
                    &mut link,
                    &mut journal,
                    edge.deadline(),
                    Some(&edge)
                )
                .is_err()
            );
            assert!(journal.confirmed);
            assert!(link.check().is_err());
        });
        waiting.recv_timeout(Duration::from_secs(1)).unwrap();
        registry.close();
        release.send(()).unwrap();
        dispatch.join().unwrap();
        helper.join().unwrap().unwrap();
    });
    assert!(
        !f.store()
            .read_only(|db| {
                Ok(
                    db.query_row("SELECT confirmed FROM preparation_checkpoint", [], |row| {
                        row.get::<_, bool>(0)
                    })?,
                )
            })
            .unwrap()
    );
}

impl CloneGrant {
    /// Put a real helper and prepared allocation behind the runtime's registry.
    /// The returned probe runs after the failure, while the grant is still in lease.
    pub(crate) fn arm_storage_probe(&self, digest: [u8; 32]) -> impl FnOnce() + use<> {
        let f = Fixture::new();
        let (session, mut journal, vm) = setup(&f);

        self.arm_native_fixture(vm, claim(&session), digest, move |edge| {
            let by = edge.deadline();
            let (mut link, writer) = fixture::pair(session.target.scope, session.activation);
            let published = PublishedWriter::default();
            published
                .set(Some((session.binding, link.health())))
                .unwrap();
            std::thread::scope(|threads| {
                let helper = threads.spawn(move || {
                    writer.serve(by, |_, _, _| panic!("helper received withdrawn work"))
                });
                fixture::connect(&link, session.activation, by).unwrap();
                assert!(published.withdraw(Some(edge), by).is_err());
                assert!(published.get().is_ok());
                assert!(
                    dispatch(f.store(), &session, &mut link, &mut journal, by, Some(edge)).is_err()
                );
                assert!(!journal.confirmed);
                // A request that passed the first check before withdrawal must
                // still refuse at the socket, before any packet goes out.
                let work = journal.work.take().expect("refused before authorization");
                let mut checked = false;
                assert!(
                    link.perform_guarded(session.activation, work, None, by, || {
                        checked = true;
                        ensure!(edge.is_live(), UNCONFIRMED);
                        Ok(())
                    })
                    .is_err()
                );
                assert!(checked);
                drop(link);
                helper.join().unwrap().unwrap();
            });
            assert!(
                f.store()
                    .transact_guarded(
                        |db| Ok(db.execute("UPDATE preparation_checkpoint SET confirmed=1", [])?),
                        |_| hold_authority(Some(edge), by),
                    )
                    .is_err()
            );
            assert!(
                !f.store()
                    .read_only(|db| {
                        Ok(db.query_row(
                            "SELECT confirmed FROM preparation_checkpoint",
                            [],
                            |row| row.get::<_, bool>(0),
                        )?)
                    })
                    .unwrap()
            );
            assert!(Instant::now() < by);
        })
    }
}
