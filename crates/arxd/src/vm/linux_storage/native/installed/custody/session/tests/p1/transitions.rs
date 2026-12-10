#![forbid(unsafe_code)]

use super::*;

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
            .run(Some(&Journal), &ready, &queue, deadline())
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
            .bootstrap(Some(&Journal), deadline())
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
    let allocation = f.reserve(&prior, CloneLayout::Flat).allocation();
    let journal = f.enrollment.journal_binding();
    let vm = f
        .store()
        .read_only(|db| held_target(db, journal))
        .unwrap()
        .unwrap();
    assert_eq!(vm.allocation, Some(allocation));
    assert_ne!(vm.scope.gid, PROBE.gid);
    assert_ne!(vm.scope.anchor, PROBE.anchor);
    f.store()
        .transact(|db| {
            db.execute_batch(
                "CREATE TEMP TABLE p1_held AS SELECT * FROM linux_test_allocation_v1;
            DELETE FROM linux_test_allocation_v1;",
            )?;
            Ok(())
        })
        .unwrap();
    let manager = Manager::default();
    let published = PublishedWriter::default();
    let mut service = custody(&f, &manager, &published);
    let mut session = service.bootstrap(Some(&Journal), deadline()).unwrap();
    assert!(session.target.allocation.is_none() && session.target.scope == PROBE);
    published.publish_bootstrap(session.binding).unwrap();
    let initial = session.binding;

    f.store()
        .transact(|db| {
            db.execute_batch("INSERT INTO linux_test_allocation_v1 SELECT * FROM p1_held;")?;
            Ok(())
        })
        .unwrap();
    service
        .on_assignment(
            &Journal,
            &mut session,
            vm,
            Selection::Held,
            deadline(),
            |_| Ok(()),
        )
        .unwrap();
    assert!(session.target == vm);
    assert_eq!(session.binding.epoch.number, initial.epoch.number + 1);
    assert_eq!(published.bootstrap_identity(), Some(initial.identity));
    service
        .slot
        .retire(|link| manager.drain(link, deadline()))
        .unwrap();

    let next_publication = PublishedWriter::default();
    let mut successor = custody(&f, &manager, &next_publication);
    let reopened = successor.bootstrap(Some(&Journal), deadline()).unwrap();
    assert!(reopened.target == vm);
    assert_eq!(
        reopened.binding.epoch.number,
        session.binding.epoch.number + 1
    );
    assert_eq!(
        *manager.events.borrow(),
        [
            Event::Start(PROBE.id, None, false),
            Event::Drain,
            Event::Start(vm.scope.id, Some(allocation), false),
            Event::Drain,
            Event::Start(vm.scope.id, Some(allocation), false),
        ]
    );
    successor
        .slot
        .retire(|link| manager.drain(link, deadline()))
        .unwrap();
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
        let claim = f
            .reserve(
                &prior,
                if matches!(layout, Layout::Preparing | Layout::Prepared) {
                    CloneLayout::Prepared
                } else {
                    CloneLayout::Flat
                },
            )
            .allocation();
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
        let session = service.bootstrap(Some(&Journal), deadline()).unwrap();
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
