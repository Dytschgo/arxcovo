use super::*;

#[test]
fn start_refusal_observes_the_already_locked_pair_through_the_consumer() {
    let temp = tempfile::tempdir().unwrap();
    let (production, ws, owner, _) = held_test_workspace(temp.path(), [1; 16]);
    let (active, paths) = start_pair(&ws);
    let binding = ws.binding();
    let writer = |path: &LocalPath| std::fs::OpenOptions::new().write(true).open(path.as_str());
    let acquire = |binding| hold_workspace_under(&production, sid_ptr(&owner), binding);
    let deadline = || Instant::now() + Duration::from_secs(5);

    // Validation, plan construction, and the last pre-create refresh all
    // return through the held failure seam.
    for reason in [
        NativeRefusal::PathCustodyUnverified,
        NativeRefusal::QualificationMissing,
        NativeRefusal::ReservesUnverified,
        NativeRefusal::JobUnverified,
    ] {
        let mut refused =
            StartRefusal::while_held(&ws, Some(active), || Err::<(), _>(reason.into()))
                .err()
                .unwrap();
        assert_eq!(refused.reason(), reason);
        assert!(refused.can_progress());
        refused.with_observation(
            deadline(),
            &|| false,
            |_| panic!("tried to reacquire the already locked lease"),
            |observed| {
                let observed = observed.expect("held observation");
                assert!(std::ptr::eq(observed.workspace(), &raw const ws));
                assert_eq!(observed.pair(), Some(active));
                assert!(acquire(binding).is_err());
                let released = observed.release.expect("unchanged, exclusive pair");
                assert!(released.matches_start(binding, active));
                assert!(paths.iter().all(|path| writer(path).is_err()));
                drop(released);
                assert!(paths.iter().all(|path| writer(path).is_ok()));
            },
        );
    }

    let observe = |pair, cutoff, stop: &dyn Fn() -> bool| {
        let mut refused = StartRefusal::before_create(
            Some(&ws),
            binding,
            Some(pair),
            NativeRefusal::QualificationMissing,
        );
        refused.with_observation(
            cutoff,
            stop,
            |_| panic!("tried to reacquire the already locked lease"),
            |observed| {
                let held = observed.expect("retain held workspace even without clean release");
                assert!(std::ptr::eq(held.workspace, &raw const ws));
                assert!(held.release().is_none());
            },
        );
    };
    observe(active, deadline(), &|| true);
    observe(active, Instant::now(), &|| false);
    let mut wrong_directory = active;
    wrong_directory.evidence[0].directory[0] ^= 1;
    observe(wrong_directory, deadline(), &|| false);

    // A later caller deadline cannot extend the cutoff fixed at construction.
    let mut expired = StartRefusal::before_create(
        Some(&ws),
        binding,
        Some(active),
        NativeRefusal::QualificationMissing,
    );
    expired.scope.cutoff = Instant::now();
    expired.with_observation(
        deadline(),
        &|| false,
        |_| panic!("tried to reacquire the already locked lease"),
        |observed| assert!(observed.expect("held").release().is_none()),
    );
    assert!(!expired.can_progress(), "an expired held refusal hands off");

    let open_writer = writer(&paths[1]).unwrap();
    observe(active, deadline(), &|| false);
    drop(open_writer);
    // Preserve the file identity and length while changing its digest.
    std::fs::write(
        paths[0].as_str(),
        vec![255; usize::try_from(active.evidence[0].pin.size).unwrap()],
    )
    .unwrap();
    observe(active, deadline(), &|| false);
    drop(ws);
    assert!(acquire(binding).is_ok());
}

#[test]
fn start_refusal_proof_is_bound_to_the_requested_pair_and_its_digests() {
    let temp = tempfile::tempdir().unwrap();
    let (_production, ws, _, _) = held_test_workspace(temp.path(), [4; 16]);
    let binding = ws.binding();
    let (first, _) = start_pair(&ws);
    let mut slots = pair(binding.generation);
    slots.disk.key = [3; 16];
    slots.vars.key = [4; 16];
    let (second, _) = start_pair_at(&ws, slots, b"second synthetic pair under the lease");
    assert_ne!(first.evidence[0].identity, second.evidence[0].identity);
    let mut changed = first;
    changed.evidence[1].pin.sha256[0] ^= 1;
    let mixed = StartPair {
        slots: first.slots,
        evidence: second.evidence,
    };
    let deadline = || Instant::now() + Duration::from_secs(5);
    let observe = |binding, pair, consume: &dyn Fn(Option<HeldStartRefusal<'_>>)| {
        let mut refused = StartRefusal::before_create(
            Some(&ws),
            binding,
            Some(pair),
            NativeRefusal::QualificationMissing,
        );
        refused.with_observation(
            deadline(),
            &|| false,
            |_| panic!("tried to reacquire the already locked lease"),
            consume,
        );
    };

    // Each real pair under the same lease yields proof for only that pair
    // and its exact digests. The identity-only live matcher refuses it.
    for (requested, other) in [(first, second), (second, first)] {
        observe(binding, requested, &|observed| {
            let held = observed.expect("held observation");
            assert_eq!(held.pair(), Some(requested));
            let released = held.release().expect("unchanged requested pair");
            assert!(released.matches_start(binding, requested));
            for refused in [other, changed, mixed] {
                assert!(!released.matches_start(binding, refused));
            }
            let ids = requested.evidence.map(|file| file.identity);
            assert!(!released.matches(binding, requested.slots, ids));
        });
    }
    // Changed digests for the same identities, or another pair's files under
    // these slots, never produce clean proof.
    for refused in [changed, mixed] {
        observe(binding, refused, &|observed| {
            assert!(observed.expect("held").release().is_none());
        });
    }
    // A refusal cannot be rebound to another workspace scope.
    let mut foreign = binding;
    foreign.lease.file[0] ^= 1;
    observe(foreign, first, &|observed| assert!(observed.is_none()));

    // The plan's pair files must be the files named by the bound evidence.
    let ids = |pair: StartPair| pair.evidence.map(|file| file.identity);
    assert!(check_start_evidence(None, None).is_ok());
    assert!(check_start_evidence(Some(first), Some((first.slots, ids(first)))).is_ok());
    for (start, bound) in [
        (Some(first), Some((first.slots, ids(second)))),
        (Some(first), Some((second.slots, ids(first)))),
        (Some(changed), Some((first.slots, ids(second)))),
        (Some(first), None),
        (None, Some((first.slots, ids(first)))),
    ] {
        assert!(check_start_evidence(start, bound).is_err());
    }
}

#[test]
fn start_refusal_before_acquisition_spends_its_single_attempt() {
    use std::cell::RefCell;
    let temp = tempfile::tempdir().unwrap();
    let (production, ws, owner, _) = held_test_workspace(temp.path(), [2; 16]);
    let (active, paths) = start_pair(&ws);
    let binding = ws.binding();
    let attempts = RefCell::new(Vec::new());
    let acquire = |requested| {
        attempts.borrow_mut().push(requested);
        hold_workspace_under(&production, sid_ptr(&owner), requested)
    };
    let deadline = || Instant::now() + Duration::from_secs(5);
    let refuse = || {
        StartRefusal::before_create(
            None,
            binding,
            Some(active),
            NativeRefusal::PathCustodyUnverified,
        )
    };

    // A failed attempt spends the token even after the holder goes away.
    let mut contended = refuse();
    assert!(contended.can_progress(), "one later attempt remains");
    contended.with_observation(deadline(), &|| false, acquire, |obs| {
        assert!(obs.is_none(), "a foreign holder must remain exclusive");
    });
    assert!(
        !contended.can_progress(),
        "a spent attempt cannot prove release"
    );
    drop(ws);
    contended.with_observation(deadline(), &|| false, acquire, |obs| {
        assert!(obs.is_none(), "a spent refusal reopened its acquisition");
    });
    assert_eq!(*attempts.borrow(), [binding]);

    // Cancellation or the expired original cutoff spend it without opening.
    let mut cancelled = refuse();
    cancelled.with_observation(deadline(), &|| true, acquire, |obs| assert!(obs.is_none()));
    let mut expired = refuse();
    expired.scope.cutoff = Instant::now();
    expired.with_observation(deadline(), &|| false, acquire, |obs| assert!(obs.is_none()));
    for refused in [&mut cancelled, &mut expired] {
        refused.with_observation(deadline(), &|| false, acquire, |obs| assert!(obs.is_none()));
        assert!(!refused.can_progress());
    }
    assert_eq!(*attempts.borrow(), [binding]);

    // One successful later attempt opens only the bound scope and keeps that
    // lease for the refusal's lifetime without reopening it.
    let mut later = refuse();
    later.with_observation(deadline(), &|| false, acquire, |obs| {
        let held = obs.expect("one later acquisition");
        assert_eq!(held.workspace().binding(), binding);
        let released = held.release.unwrap();
        assert!(released.matches_start(binding, active));
        assert!(hold_workspace_under(&production, sid_ptr(&owner), binding).is_err());
        for path in &paths {
            assert!(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(path.as_str())
                    .is_err()
            );
        }
    });
    later.with_observation(
        deadline(),
        &|| false,
        |_| panic!("reopened the lease it already holds"),
        |obs| assert!(obs.expect("still held").release().is_some()),
    );
    assert!(
        later.can_progress(),
        "the acquired lease stays with the refusal"
    );
    assert_eq!(*attempts.borrow(), [binding, binding]);
    assert!(hold_workspace_under(&production, sid_ptr(&owner), binding).is_err());
    drop(later);
    assert!(hold_workspace_under(&production, sid_ptr(&owner), binding).is_ok());
}

#[tokio::test]
async fn start_refusal_after_create_never_proves_an_unchanged_start() {
    let temp = tempfile::tempdir().unwrap();
    let (production, ws, owner, _) = held_test_workspace(temp.path(), [3; 16]);
    let (active, _) = start_pair(&ws);
    let binding = ws.binding();
    let assert_fenced = |refused: &mut StartRefusal<'_>| {
        refused.with_observation(
            Instant::now() + Duration::from_secs(5),
            &|| false,
            |_| panic!("post-create refusal tried to acquire the lease again"),
            |obs| {
                let held = obs.expect("exact workspace observation");
                assert!(
                    held.release.is_none(),
                    "post-create refusal cannot mint clean proof"
                );
                assert_eq!(held.workspace().binding(), binding);
                assert!(hold_workspace_under(&production, sid_ptr(&owner), binding).is_err());
            },
        );
    };

    let spawn_failed = |stage| {
        HoldRefusal::from_spawn((
            at(stage)(io::Error::other("injected create edge refusal")),
            Job::new(256 * 1024 * 1024, None).unwrap(),
        ))
    };
    let pre_create = StartRefusal::while_held(&ws, Some(active), || {
        Err::<(), _>(spawn_failed(SpawnStage::Create))
    })
    .err()
    .unwrap();
    assert_eq!(pre_create.creation(), StartCreation::NeverCreated);
    assert!(pre_create.can_progress());
    let mut unknown = StartRefusal::while_held(&ws, Some(active), || {
        Err::<(), _>(spawn_failed(SpawnStage::Verify))
    })
    .err()
    .unwrap();
    assert_fenced(&mut unknown);
    assert_eq!(unknown.creation(), StartCreation::Unconfirmed);
    assert!(
        !unknown.can_progress(),
        "unconfirmed custody hands off to recovery"
    );
    assert!(
        unknown
            .settle_created(tokio::time::Instant::now())
            .await
            .is_err()
    );

    for fail_in_attach in [false, true] {
        assert_created_start_refusal_settles_dirty(
            &ws,
            active,
            binding,
            fail_in_attach,
            &assert_fenced,
        )
        .await;
    }
}

async fn assert_created_start_refusal_settles_dirty(
    ws: &ProductionWorkspace,
    active: StartPair,
    binding: WorkspaceBinding,
    fail_in_attach: bool,
    assert_fenced: &impl Fn(&mut StartRefusal<'_>),
) {
    let child = refused_child();
    let (release, blocker) = std::sync::mpsc::channel();
    let mut refused = StartRefusal::while_held(ws, Some(active), || {
        attach_checked_child(
            child,
            |_| {
                if fail_in_attach {
                    Ok(())
                } else {
                    Err(NativeRefusal::JobUnverified)
                }
            },
            |workers| {
                assert!(fail_in_attach);
                workers.workers.push(
                    Worker::start("refused-start-fixture", move || {
                        blocker.recv().map_err(io::Error::other)
                    })
                    .unwrap(),
                );
                Err(NativeRefusal::QmpUnverified)
            },
        )
    })
    .err()
    .unwrap();
    assert_fenced(&mut refused);
    assert_eq!(refused.creation(), StartCreation::Created);
    assert!(
        refused.can_progress(),
        "a created child keeps retry ownership"
    );
    if fail_in_attach {
        assert!(
            refused
                .settle_created(tokio::time::Instant::now())
                .await
                .is_err()
        );
        let LaunchCreation::Created(child) = &refused.failure.creation else {
            panic!("lost created-child custody");
        };
        assert_eq!(child.workers.workers.len(), 1);
    }
    let _ = release.send(());
    refused
        .settle_created(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert!(!refused.worker_failed());
    refused.with_observation(
        Instant::now() + Duration::from_secs(5),
        &|| false,
        |_| panic!("settled created child tried to acquire the held lease"),
        |observation| {
            let held = observation.unwrap();
            let proof = held
                .release()
                .expect("held teardown proves writer quiescence");
            assert!(proof.matches(
                binding,
                active.slots,
                active.evidence.map(|pin| pin.identity)
            ));
            assert!(!proof.matches_start(binding, active));
            assert_eq!(proof.stop_disposition, Some(StopDisposition::DirtyRelease));
        },
    );
}

#[tokio::test]
async fn refused_attach_settles_after_one_worker_fails_and_another_exits() {
    let temp = tempfile::tempdir().unwrap();
    let (_production, ws, _, _) = held_test_workspace(temp.path(), [5; 16]);
    let (active, _) = start_pair(&ws);
    let (finish, finished) = std::sync::mpsc::channel::<()>();
    let mut refused = StartRefusal::while_held(&ws, Some(active), || {
        attach_checked_child(
            refused_child(),
            |_| Ok(()),
            |workers| {
                // The failing worker is joined first.
                workers.workers.push(
                    Worker::start("refused-start-error", || {
                        Err(io::Error::other("injected stdio worker failure"))
                    })
                    .unwrap(),
                );
                workers.workers.push(
                    Worker::start("refused-start-exit", move || {
                        let _ = finished.recv();
                        Ok(())
                    })
                    .unwrap(),
                );
                Err(NativeRefusal::QmpUnverified)
            },
        )
    })
    .err()
    .unwrap();
    assert_eq!(refused.creation(), StartCreation::Created);
    let workers = |refused: &StartRefusal<'_>| match &refused.failure.creation {
        LaunchCreation::Created(child) => child.workers.workers.len(),
        _ => panic!("lost created-child custody"),
    };

    // An unfinished worker keeps both handles, including the failed one.
    assert!(
        refused
            .settle_created(tokio::time::Instant::now())
            .await
            .is_err()
    );
    assert_eq!(workers(&refused), 2);
    assert!(!refused.worker_failed());

    // Once both end, settlement drains every handle and confirms, while the
    // worker failure stays separately visible. A repeat settlement agrees.
    finish.send(()).unwrap();
    let deadline = || tokio::time::Instant::now() + Duration::from_secs(5);
    refused.settle_created(deadline()).await.unwrap();
    assert_eq!(workers(&refused), 0);
    assert!(refused.worker_failed());
    refused.settle_created(deadline()).await.unwrap();
    assert!(refused.worker_failed());
    // Settled custody proves writer quiescence, never an unchanged start: a
    // failed stdio worker still yields only a held dirty release.
    refused.with_observation(
        Instant::now() + Duration::from_secs(5),
        &|| false,
        |_| panic!("post-create refusal tried to acquire the lease again"),
        |obs| {
            let held = obs.expect("held");
            let proof = held
                .release()
                .expect("settled child proves writer quiescence");
            assert!(!proof.matches_start(held.workspace().binding(), active));
            assert_eq!(proof.stop_disposition, Some(StopDisposition::DirtyRelease));
        },
    );
}
