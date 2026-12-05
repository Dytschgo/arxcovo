use super::*;

/// I19/T61: a release that moved after admission is stale. Before the
/// candidate exists, the first claim revalidation refuses; after the copy,
/// the commit refuses it inside its own transaction.
#[test]
fn stale_release_refuses_before_any_write_and_again_at_commit() {
    assert_admission_closed();
    for at_commit in [false, true] {
        let fx = SweepFixture::new();
        let source = FakeSource::new(Instant::now());
        let golden = seal_golden(&fx, 3);
        let vm = active_vm(&fx, &golden, 3, "alice", LEASE_MS);
        let baseline = disk_bytes(&fx);
        let admitted = admit(&fx, vm, 1, &Request::Create(None));
        let candidate = admitted.work.candidate.unwrap();
        // A stale worker view: another epoch released the same bytes,
        // through the exact release commit before the copy, or as a ledger
        // race while the copy holds its inputs.
        let restale = || move_release(&fx, vm, [0x5a; 16]);
        let case = if at_commit {
            Case {
                before_commit: &restale,
                ..Case::default()
            }
        } else {
            Case {
                after_hold: &restale,
                ..Case::default()
            }
        };
        let (result, seen) = run(&fx, &source, &admitted, case);
        assert!(
            result.is_err(),
            "stale release accepted (at_commit={at_commit})"
        );
        assert_eq!(seen.fail_holds_free, Some(true));
        assert_eq!(fx.count("SELECT count(*) FROM vm_restore_points"), 0);
        if !at_commit {
            assert!(!exists(&fx.gen_dir(candidate.disk.generation)));
            assert_eq!(seen.failed, Some([StagedLeaf::Untouched; 2]));
        }
        assert_eq!(
            receipt_status(&fx, admitted.operation.receipt.activity_id),
            2
        );
        sweep(&fx);
        assert!(!exists(&fx.gen_dir(candidate.disk.generation)));
        assert_eq!(generation_rows(&fx, candidate.disk.generation), 0);
        assert_eq!(disk_bytes(&fx), baseline);
    }
}

/// I22/T61: a swapped directory, lease or leaf refuses at the hold; a
#[derive(Clone, Copy, Debug)]
enum SwapCase {
    Directory,
    Lease,
    Leaf,
    Static,
    Roles,
    Source,
}

fn apply_swap_case(fx: &SweepFixture, admitted: &Admitted, swap: SwapCase, work: &mut Work) {
    let candidate = admitted.work.candidate.unwrap();
    let pair = admitted.work.active.pair.0;
    let dir = fx.gen_dir(pair.disk.generation);
    match swap {
        SwapCase::Directory => {
            let recorded = scope_of(fx, pair.disk.generation);
            std::fs::remove_dir_all(&dir).unwrap();
            // A look-alike directory with the same leaf names.
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join(GENERATION_LEASE), b"").unwrap();
            for slot in [pair.disk, pair.vars] {
                std::fs::write(fx.slot_file(slot), b"look-alike").unwrap();
            }
            let replacement = open_relative(
                &fx.production.leaf,
                &hex::encode(pair.disk.generation),
                Node::Directory,
                false,
                false,
            )
            .unwrap();
            assert_ne!(
                file_identity(&replacement, true).unwrap().0,
                recorded.workspace
            );
        }
        SwapCase::Lease => {
            let lease = fx.lease_file(pair.disk.generation);
            std::fs::remove_file(&lease).unwrap();
            std::fs::write(&lease, b"").unwrap();
        }
        SwapCase::Leaf => {
            let vars = fx.slot_file(pair.vars);
            let bytes = std::fs::read(&vars).unwrap();
            std::fs::remove_file(&vars).unwrap();
            std::fs::write(&vars, bytes).unwrap();
        }
        SwapCase::Static => work.is_static = true,
        SwapCase::Roles => {
            work.candidate = Some(PairSlots {
                disk: ArtifactSlot {
                    role: "vars",
                    ..candidate.vars
                },
                vars: ArtifactSlot {
                    role: "disk",
                    ..candidate.disk
                },
            });
        }
        SwapCase::Source => work.source = admitted.work.active.golden.unwrap(),
    }
}

/// Static or swapped-role work item refuses before any custody effect. No
/// staging is created, and every refusal settles through disposal.
#[test]
fn swapped_dir_lease_or_pair_and_static_or_swapped_roles_refuse_without_staging() {
    assert_admission_closed();
    for swap in [
        SwapCase::Directory,
        SwapCase::Lease,
        SwapCase::Leaf,
        SwapCase::Static,
        SwapCase::Roles,
        SwapCase::Source,
    ] {
        let fx = SweepFixture::new();
        let source = FakeSource::new(Instant::now());
        let golden = seal_golden(&fx, 4);
        let vm = active_vm(&fx, &golden, 4, "alice", LEASE_MS);
        let baseline = disk_bytes(&fx);
        let admitted = admit(&fx, vm, 1, &Request::Create(None));
        let candidate = admitted.work.candidate.unwrap();
        let mut work = same_work(&admitted.work);
        apply_swap_case(&fx, &admitted, swap, &mut work);
        let refused_early = matches!(swap, SwapCase::Static | SwapCase::Roles | SwapCase::Source);
        let (result, seen) = run(
            &fx,
            &source,
            &admitted,
            Case {
                work: Some(work),
                ..Case::default()
            },
        );
        assert!(result.is_err(), "{swap:?} accepted");
        assert_eq!(seen.holds, u32::from(!refused_early), "{swap:?}");
        assert_eq!(seen.checkpoints, 0, "{swap:?}");
        let static_work = matches!(swap, SwapCase::Static);
        assert_eq!(
            seen.failed,
            (!static_work).then_some([StagedLeaf::Untouched; 2]),
            "{swap:?}"
        );
        assert!(!exists(&fx.gen_dir(candidate.disk.generation)), "{swap:?}");
        assert_eq!(fx.count("SELECT count(*) FROM vm_restore_points"), 0);
        if static_work {
            assert_static_snapshot_adapter_refuses(&fx, &admitted, candidate, baseline);
            continue;
        }
        sweep(&fx);
        assert_eq!(
            generation_rows(&fx, candidate.disk.generation),
            0,
            "{swap:?}"
        );
        assert_eq!(fx.count("SELECT count(*) FROM vm_snapshot_work"), 0);
        assert_eq!(disk_bytes(&fx), baseline, "{swap:?}");
    }
}

fn assert_static_snapshot_adapter_refuses(
    fx: &SweepFixture,
    admitted: &Admitted,
    candidate: PairSlots,
    baseline: u64,
) {
    let mut work = same_work(&admitted.work);
    work.is_static = true;
    let ledger = ControllerSnapshot {
        controller: fx.ctl(),
        worker: &admitted.worker,
        work: &work,
        host: &host,
        resources: resources(),
    };
    let proof = [work.active.pair.1[0], work.active.pair.1[1]];
    for result in [
        ledger.checkpoint(),
        ledger.leaf_verified(candidate.disk, proof[0]),
        ledger.commit(proof),
        ledger.fail([StagedLeaf::Untouched; 2]),
    ] {
        assert_eq!(
            result.unwrap_err().to_string(),
            "native TEST snapshot adapter refuses Static work"
        );
    }
    assert_eq!(
        fx.count("SELECT count(*) FROM vm_snapshot_work WHERE phase='copy'"),
        1
    );
    assert_eq!(receipt_status(fx, work.activity), 0);
    assert_eq!(disk_bytes(fx), baseline + work.claim.total().unwrap());
}

/// I19/T61 (review: claim revalidation after lease acquisition): a claim
/// that moved while the input leases were acquired refuses before the
/// candidate workspace exists.
#[test]
fn claim_lost_during_lease_acquisition_refuses_before_the_candidate_exists() {
    assert_admission_closed();
    let fx = SweepFixture::new();
    let source = FakeSource::new(Instant::now());
    let golden = seal_golden(&fx, 7);
    let vm = active_vm(&fx, &golden, 7, "alice", LEASE_MS);
    let baseline = disk_bytes(&fx);
    let admitted = admit(&fx, vm, 1, &Request::Create(None));
    let candidate = admitted.work.candidate.unwrap();
    // While the leases are held, a stale ledger view moves the release.
    let moved = || move_release(&fx, vm, [0x77; 16]);
    let (result, seen) = run(
        &fx,
        &source,
        &admitted,
        Case {
            after_hold: &moved,
            ..Case::default()
        },
    );
    assert!(result.is_err());
    assert_eq!(seen.holds, 1);
    assert_eq!(seen.checkpoints, 1);
    assert_eq!(seen.inspections, 0);
    assert_eq!(seen.fail_holds_free, Some(true));
    assert!(!exists(&fx.gen_dir(candidate.disk.generation)));
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM vm_native_generations WHERE generation=x'{}'",
            hex::encode(candidate.disk.generation)
        )),
        0
    );
    sweep(&fx);
    assert_eq!(generation_rows(&fx, candidate.disk.generation), 0);
    assert_eq!(disk_bytes(&fx), baseline);
}

/// I22: a snapshot copy permit names only the admitted candidate's own disk
/// or VARS slot and its exact content; any other slot, role or generation
/// refuses, and the consumed authority names only what it was minted for.
#[test]
fn snapshot_copy_permits_are_scoped_to_the_candidate_disk_and_vars() {
    assert_admission_closed();
    let fx = SweepFixture::new();
    let source = FakeSource::new(Instant::now());
    let golden = seal_golden(&fx, 13);
    let vm = active_vm(&fx, &golden, 13, "alice", LEASE_MS);
    let admitted = admit(&fx, vm, 1, &Request::Create(None));
    let candidate = admitted.work.candidate.unwrap();
    let issuer = TestIssuer::open(&Installation::fixture(), fx.ctl(), &source, &config()).unwrap();
    let cancel = Shutdown::default();
    // A writer epoch never names a snapshot copy.
    assert!(
        issuer
            .intent(
                &admitted.worker,
                NativeTarget {
                    generation: candidate.disk.generation,
                    writer_epoch: Some(admitted.work.active.epoch),
                },
                &cancel,
            )
            .is_err()
    );
    let issuer = TestIssuer::open(&Installation::fixture(), fx.ctl(), &source, &config()).unwrap();
    let intent = issuer
        .intent(
            &admitted.worker,
            NativeTarget {
                generation: candidate.disk.generation,
                writer_epoch: None,
            },
            &cancel,
        )
        .unwrap();
    let pin = admitted.work.source.1[0].pin;
    let active = admitted.work.active.pair.0;
    for slot in [
        active.disk,
        golden.slots.disk,
        ArtifactSlot {
            role: "seed",
            ..candidate.disk
        },
        ArtifactSlot {
            role: "static_disk",
            ..candidate.disk
        },
    ] {
        assert!(intent.copy(slot, pin).is_err(), "{slot:?}");
    }
    let other = ArtifactPin {
        size: pin.size,
        sha256: [0x0f; 32],
    };
    assert!(
        intent
            .copy(candidate.disk, pin)
            .unwrap()
            .consume(candidate.disk, other)
            .is_err()
    );
    let authority = intent
        .copy(candidate.vars, admitted.work.source.1[1].pin)
        .unwrap()
        .consume(candidate.vars, admitted.work.source.1[1].pin)
        .unwrap();
    assert!(authority.names(candidate.vars, admitted.work.source.1[1].pin));
    assert!(!authority.names(candidate.disk, admitted.work.source.1[1].pin));
    // One permit per durable effect: the same slot cannot mint twice.
    assert!(
        intent
            .copy(candidate.vars, admitted.work.source.1[1].pin)
            .is_err()
    );
}
