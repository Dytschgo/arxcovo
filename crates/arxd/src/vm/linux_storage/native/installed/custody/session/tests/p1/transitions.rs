#![forbid(unsafe_code)]

use super::*;
use crate::{
    mcp::vm::linux_test_run::OwnedTestVm,
    service::linux_test_installed::runtime::CloneGrant,
    vm::{ArtifactSlot, DiskClaim, InstalledCreatePlan, OperationRef, PairSlots, Receipt, Status},
};

#[test]
fn empty_ledger_probe_retains_the_p1_identity_while_advancing_the_writer() {
    let f = Fixture::new();
    let published = PublishedWriter::default();
    let manager = Manager::default();
    let mut service = custody(&f, &manager, &published);
    let (ready, started) = mpsc::sync_channel::<Result<()>>(1);
    let (sender, queue) = mpsc::sync_channel::<Call>(1);
    let (done, completed) = mpsc::sync_channel::<Result<()>>(1);
    let sample = published.clone();
    std::thread::scope(|threads| {
        let requester = threads.spawn(move || {
            started
                .recv_timeout(Duration::from_secs(4))
                .unwrap()
                .unwrap();
            let first = sample.get().unwrap();
            sender
                .send(Call {
                    by: deadline(),
                    request: Request::Probe(4096, 1, done),
                })
                .unwrap();
            completed
                .recv_timeout(Duration::from_secs(4))
                .unwrap()
                .unwrap();
            let successor = sample.get().unwrap();
            assert_eq!(sample.bootstrap_identity(), Some(first.identity));
            assert_eq!(successor.epoch.number, first.epoch.number + 1);
            assert_ne!(successor.identity, first.identity);
        });
        service
            .run(Some(&JOURNAL), &ready, &queue, deadline())
            .unwrap();
        requester.join().unwrap();
    });
    service
        .slot
        .retire(|link| manager.drain(link, deadline()))
        .unwrap();
    f.store().read_only(|db| assert_tables_empty(db)).unwrap();
    assert_eq!(
        *manager.events.borrow(),
        [
            Event::Start(PROBE.id, None, false),
            Event::Drain,
            Event::Start(PROBE.id, Some(CLAIM), false),
            Event::Drain,
        ]
    );
}

#[test]
fn missing_manager_provisioner_preserves_the_predecessor_epoch() {
    let f = Fixture::new();
    let before = f.writer().epoch();
    let manager = Manager {
        no_provisioner: true,
        ..Manager::default()
    };
    let published = PublishedWriter::default();
    assert!(
        custody(&f, &manager, &published)
            .bootstrap(Some(&JOURNAL), deadline())
            .is_err()
    );
    let epoch = f
        .store()
        .read_only(|db| {
            Ok(
                db.query_row("SELECT epoch FROM linux_test_writer_v1", [], |row| {
                    row.get::<_, i64>(0)
                })?,
            )
        })
        .unwrap();
    assert_eq!(epoch, before.number);
    assert!(manager.events.borrow().is_empty());
}

#[test]
fn probe_to_vm_turnover_and_same_boot_restart_keep_the_exact_held_assignment() {
    let f = Fixture::new();
    let prior = f.writer();
    let allocation = f.reserve(&prior, CloneLayout::Prepared).allocation();
    prior
        .plan_preparation(prior.epoch(), allocation, DISK.total().unwrap())
        .unwrap();
    let journal = f.enrollment.journal_binding();
    let vm = f
        .store()
        .read_only(|db| held_target(db, journal))
        .unwrap()
        .unwrap();
    assert_eq!(vm.allocation, Some(allocation));
    assert_ne!(vm.scope.gid, PROBE.gid);
    assert_ne!(vm.scope.anchor, PROBE.anchor);
    hide_held(f.store());
    f.store()
        .transact(|db| {
            db.execute_batch(
                "CREATE TEMP TABLE p1_prepares (observed INTEGER NOT NULL);
             INSERT INTO p1_prepares VALUES (0);",
            )?;
            Ok(())
        })
        .unwrap();
    let manager = Manager::default();
    let published = PublishedWriter::default();
    let mut service = custody(&f, &manager, &published);
    let store = f.store();
    let initial_epoch = prior.epoch().number + 1;
    run_queue(&mut service, &JOURNAL, |requests| {
        let initial = published.get().unwrap();
        assert_eq!(initial.epoch.number, initial_epoch);
        assert_eq!(published.bootstrap_identity(), Some(initial.identity));
        restore_held(store);
        request_preparation(requests, store, allocation);
        refuse_restart(requests);
        assert_eq!(published.get().unwrap().epoch.number, initial_epoch + 1);
        assert_eq!(published.bootstrap_identity(), Some(initial.identity));
    });

    let next_publication = PublishedWriter::default();
    let mut successor = custody(&f, &manager, &next_publication);
    run_queue(&mut successor, &JOURNAL, |requests| {
        let reopened = next_publication.get().unwrap();
        assert_eq!(reopened.epoch.number, initial_epoch + 2);
        assert_eq!(
            next_publication.bootstrap_identity(),
            Some(reopened.identity)
        );
        request_preparation(requests, store, allocation);
        assert_eq!(next_publication.get().unwrap().identity, reopened.identity);
        let observed = store
            .read_only(|db| {
                Ok(db.query_row("SELECT observed FROM p1_prepares", [], |row| {
                    row.get::<_, i64>(0)
                })?)
            })
            .unwrap();
        assert_eq!(observed, 2);
    });
    assert_eq!(
        *manager.events.borrow(),
        [
            Event::Start(PROBE.id, None, false),
            Event::Drain,
            Event::Start(vm.scope.id, Some(allocation), false),
            Event::Drain,
            Event::Start(vm.scope.id, Some(allocation), false),
            Event::Drain,
        ]
    );
}

#[test]
fn revoked_queued_prepare_preserves_probe_writer_epoch_and_manager_events() {
    let f = Fixture::new();
    let prior = f.writer();
    let allocation = f.reserve(&prior, CloneLayout::Prepared).allocation();
    prior
        .plan_preparation(prior.epoch(), allocation, DISK.total().unwrap())
        .unwrap();
    let store = f.store();
    hide_held(store);
    let published = PublishedWriter::default();
    let manager = Manager::default();
    let mut service = custody(&f, &manager, &published);
    run_queue(&mut service, &JOURNAL, |requests| {
        let initial = published.get().unwrap();
        restore_held(store);
        let error = queue_preparation(requests, store, allocation, true);
        assert_eq!(error.to_string(), UNCONFIRMED.to_string());
        assert_eq!(published.get().unwrap().identity, initial.identity);
        store.read_only(|db| initial.check(db)).unwrap();
    });
    assert_eq!(
        *manager.events.borrow(),
        [Event::Start(PROBE.id, None, false), Event::Drain]
    );
}

fn request_preparation(requests: &mpsc::SyncSender<Call>, store: &VmStore, allocation: Allocation) {
    let error = queue_preparation(requests, store, allocation, false);
    assert_eq!(
        error.to_string(),
        "fixture stopped after the verified root checkpoint"
    );
}

fn queue_preparation(
    requests: &mpsc::SyncSender<Call>,
    store: &VmStore,
    allocation: Allocation,
    revoked: bool,
) -> anyhow::Error {
    let operation = allocation.operation;
    let generation = allocation.generation;
    let vm_id = store
        .read_only(|db| {
            Ok(
                db.query_row("SELECT vm FROM linux_test_allocation_v1", [], |row| {
                    row.get(0)
                })?,
            )
        })
        .unwrap();
    let plan = InstalledCreatePlan {
        owned_vm: OwnedTestVm {
            owner: [1; 16],
            vm_id,
            generation,
            claim: operation,
        },
        operation: OperationRef {
            id: operation,
            receipt: Receipt {
                activity_id: allocation.activity,
                status: Status::Pending,
            },
        },
        slots: PairSlots {
            disk: ArtifactSlot {
                generation,
                role: "disk",
                key: allocation.key,
            },
            vars: ArtifactSlot {
                generation,
                role: "vars",
                key: allocation.vars,
            },
        },
        disk: DiskClaim {
            images: 16_384,
            staging: 0,
            metadata: 0,
        },
        expires_ms: i64::MAX,
    };
    let grants: CloneGrantSource = if revoked {
        let (grant, registry) = CloneGrant::fixture(vm_id, operation);
        registry.close();
        let queued = Mutex::new(Some(grant));
        Arc::new(move || queued.lock().unwrap().take())
    } else {
        Arc::new(move || Some(CloneGrant::fixture(vm_id, operation).0))
    };
    let (done, reply) = tokio::sync::oneshot::channel();
    requests
        .send(Call {
            by: deadline(),
            request: Request::Prepare(Box::new(plan), grants, done),
        })
        .unwrap();
    reply.blocking_recv().unwrap().unwrap_err()
}

fn refuse_restart(requests: &mpsc::SyncSender<Call>) {
    let (done, reply) = mpsc::sync_channel(1);
    requests
        .send(Call {
            by: deadline(),
            request: Request::Restart(done),
        })
        .unwrap();
    assert!(reply.recv_timeout(Duration::from_secs(4)).unwrap().is_err());
}

fn hide_held(store: &VmStore) {
    store
        .transact(|db| {
            db.execute_batch(
                "CREATE TEMP TABLE p1_held AS SELECT * FROM linux_test_allocation_v1;
             DELETE FROM linux_test_allocation_v1;",
            )?;
            Ok(())
        })
        .unwrap();
}

fn restore_held(store: &VmStore) {
    store
        .transact(|db| {
            db.execute_batch("INSERT INTO linux_test_allocation_v1 SELECT * FROM p1_held;")?;
            Ok(())
        })
        .unwrap();
}

fn run_queue(
    service: &mut Custody<'_>,
    journal: &dyn RecoveryJournal,
    request: impl FnOnce(&mpsc::SyncSender<Call>) + Send,
) {
    let (ready, started) = mpsc::sync_channel::<Result<()>>(1);
    let (sender, queue) = mpsc::sync_channel::<Call>(1);
    std::thread::scope(|threads| {
        let requester = threads.spawn(move || {
            started
                .recv_timeout(Duration::from_secs(4))
                .unwrap()
                .unwrap();
            request(&sender);
        });
        service
            .run(Some(journal), &ready, &queue, deadline())
            .unwrap();
        requester.join().unwrap();
    });
    service
        .slot
        .retire(|link| service.manager.drain(link, deadline()))
        .unwrap();
}

#[test]
fn held_probe_plan_reopens_only_the_exact_claim() {
    for matches in [true, false] {
        let f = Fixture::new();
        let prior = f.writer();
        let allocation = f.reserve(&prior, CloneLayout::Flat).allocation();
        prior
            .plan(prior.epoch(), allocation, DISK.total().unwrap())
            .unwrap();
        let held = f
            .store()
            .read_only(|db| held_target(db, f.enrollment.journal_binding()))
            .unwrap()
            .unwrap();
        let planned = if matches {
            allocation
        } else {
            Allocation {
                key: [98; 16],
                ..allocation
            }
        };
        let journal = Journal {
            planned: Some(planned),
        };
        hide_held(f.store());
        let manager = Manager::default();
        let published = PublishedWriter::default();
        let mut service = custody(&f, &manager, &published);
        service.probe = held.scope;
        let store = f.store();
        run_queue(&mut service, &journal, |requests| {
            let before = published.get().unwrap();
            restore_held(store);
            let (done, reply) = mpsc::sync_channel(1);
            requests
                .send(Call {
                    by: deadline(),
                    request: Request::Probe(4096, 1, done),
                })
                .unwrap();
            assert_eq!(
                reply.recv_timeout(Duration::from_secs(4)).unwrap().is_ok(),
                matches
            );
            assert_eq!(
                published.get().unwrap().epoch.number,
                before.epoch.number + i64::from(matches)
            );
        });
        let events = manager.events.borrow();
        if matches {
            assert!(matches!(events.as_slice(), [
                Event::Start(_, None, false), Event::Drain, Event::Start(_, Some(found), false), Event::Drain,
            ] if *found == allocation));
        } else {
            assert!(matches!(
                events.as_slice(),
                [Event::Start(_, None, false), Event::Drain]
            ));
        }
    }
}

#[test]
fn prior_boot_matrix_drains_each_recovery_before_advancing_to_normal_p1() {
    for layout in [
        Layout::Pending,
        Layout::Linking,
        Layout::Preparing,
        Layout::Prepared,
    ] {
        let f = Fixture::new();
        let prior = f.writer();
        let clone_layout = if matches!(layout, Layout::Preparing | Layout::Prepared) {
            CloneLayout::Prepared
        } else {
            CloneLayout::Flat
        };
        let claim = f.reserve(&prior, clone_layout).allocation();
        let bytes = DISK.total().unwrap();
        match clone_layout {
            CloneLayout::Flat => prior.plan(prior.epoch(), claim, bytes),
            CloneLayout::Prepared => prior.plan_preparation(prior.epoch(), claim, bytes),
        }
        .unwrap();
        f.store()
            .transact(|db| {
                db.execute("UPDATE linux_test_writer_v1 SET boot_id=?1", [[99_u8; 16]])?;
                if layout == Layout::Linking {
                    db.execute(
                        "UPDATE linux_test_allocation_v1 SET state='linking',identity=?1",
                        [[4_u8; 16]],
                    )?;
                }
                if layout == Layout::Prepared {
                    db.execute("UPDATE linux_test_allocation_v1 SET state='prepared'", [])?;
                }
                Ok(())
            })
            .unwrap();
        let manager = Manager {
            present: layout == Layout::Linking,
            ..Manager::default()
        };
        let published = PublishedWriter::default();
        let mut service = custody(&f, &manager, &published);
        let session = service.bootstrap(Some(&JOURNAL), deadline()).unwrap();
        assert!(session.target.allocation.is_none() && session.target.scope == PROBE);
        assert_eq!(session.binding.epoch.number, prior.epoch().number + 1);
        assert!(f.receipt(claim));
        let events = manager.events.borrow();
        assert!(matches!(events.as_slice(), [
            Event::Start(_, Some(found), true), Event::Drain, Event::Start(_, None, false)
        ] if *found == claim));
        drop(events);
        service
            .slot
            .retire(|link| manager.drain(link, deadline()))
            .unwrap();
    }
}
