use super::*;

/// T66/T71/I17/I18: ordinary expiry on a fake 30-minute lease, swept at 40
/// minutes, reaps points and the retired pair before the final active pair,
/// keeps each charge visible until that object's absence is proved, and
/// leaves a tombstone and exactly the golden inventory.
#[test]
fn ordinary_expiry_on_fake_time_sweeps_points_and_retired_pairs_before_the_active_pair() {
    assert_admission_closed();
    let fx = SweepFixture::new();
    let source = FakeSource::new(Instant::now());
    let golden = seal_golden(&fx, 9);
    let vm = active_vm(&fx, &golden, 9, "alice", LEASE_MS);
    let golden_only = disk_bytes(&fx) - VM_CLAIM;
    let (points, retired, live) = points_and_retired(&fx, &source, &golden, vm);
    fx.clock.advance(SWEEP_AT_MS, 0);
    let generations: Vec<Id> = points
        .iter()
        .map(|pair| pair.disk.generation)
        .chain([retired, live.disk.generation])
        .collect();
    let mut gone_at = vec![None; generations.len()];
    for turn in 0..16 {
        sweep(&fx);
        for (at, generation) in generations.iter().enumerate() {
            let present = exists(&fx.gen_dir(*generation));
            if !present && gone_at[at].is_none() {
                gone_at[at] = Some(turn);
            }
            if present {
                // Charges stay visible until this object's absence proof.
                let charged = fx.count(&format!(
                    "SELECT (SELECT count(*) FROM vm_restore_points WHERE generation=x'{0}')
                        +(SELECT count(*) FROM vm_snapshot_work WHERE expected=x'{0}')
                        +(SELECT count(*) FROM vm_disk_claims c JOIN vm_generations g
                            ON g.vm_id=c.vm AND g.active=1 AND g.id=x'{0}')",
                    hex::encode(generation)
                ));
                assert_eq!(charged, 1, "turn {turn}: generation {at} lost its charge");
            }
        }
        if gone_at.iter().all(Option::is_some) {
            break;
        }
    }
    let gone: Vec<usize> = gone_at
        .iter()
        .map(|turn| turn.expect("every generation disposed"))
        .collect();
    let active_turn = gone[generations.len() - 1];
    assert!(
        gone[..generations.len() - 1]
            .iter()
            .all(|turn| *turn < active_turn),
        "the active pair goes last: {gone:?}"
    );
    assert!(
        fx.ctl().expired_status("alice", vm).unwrap().is_some(),
        "tombstone"
    );
    assert_eq!(
        fx.store()
            .transact(|db| store::tombstone_proof(db, "alice", vm))
            .unwrap()
            .map(|(_, confirmed)| confirmed),
        Some(Some(true))
    );
    assert_eq!(fx.count("SELECT count(*) FROM vm_disk_claims"), 0);
    assert_eq!(fx.count("SELECT count(*) FROM vm_restore_points"), 0);
    assert_eq!(disk_bytes(&fx), golden_only);
    assert_exact_inventory(&fx, &[golden.slots]);
}

/// The live owner of one TEST generation: its witness, its Job's writer
/// handle and the order of the reaper's calls.
struct LiveExpiry<'a> {
    fx: &'a SweepFixture,
    vm: Id,
    epoch: Id,
    witness: Cell<bool>,
    owned: RefCell<Option<File>>,
    quarantine: Cell<bool>,
    calls: RefCell<Vec<&'static str>>,
}

impl ReaperRuntime for LiveExpiry<'_> {
    fn quiesce(&self, work: &CleanupWork, _: Instant) -> Quiesced {
        let ours = matches!(work.kind, CleanupKind::Expiry { vm, .. } if vm == self.vm);
        if ours && self.owned.borrow().is_some() {
            // Withdraw the public witness before any teardown wait.
            if self.witness.replace(false) {
                self.calls.borrow_mut().push("withdraw");
            }
            return Quiesced::OwnedTestJob;
        }
        Quiesced::Offline
    }

    fn graceful_stop(&self, work: &CleanupWork, _: Instant) -> StopDisposition {
        assert!(work.release_only && !self.witness.get());
        self.calls.borrow_mut().push("graceful");
        StopDisposition::ChargedQuarantine
    }

    fn force_reap(&self, work: &CleanupWork, _: Instant) -> StopDisposition {
        assert!(work.release_only && !self.witness.get());
        self.calls.borrow_mut().push("force");
        if self.quarantine.replace(false) {
            return StopDisposition::ChargedQuarantine;
        }
        // Fixture stand-in for confirmed Job exit: the writer closes, then
        // the owned stop path commits the exact epoch's release.
        drop(self.owned.borrow_mut().take().expect("owned writer"));
        commit_release(self.fx, self.vm, self.epoch, false);
        StopDisposition::DirtyRelease
    }
}

/// T51/T66/I11: expiry of a live generation withdraws its witness before
/// the owned stop's teardown waits, commits the exact release on its own
/// turn while every point and the active pair stay charged, and only then
/// sweeps the points before the active pair.
#[test]
fn ordinary_expiry_quiesces_a_live_generation_before_any_point_disposal() {
    assert_admission_closed();
    let fx = SweepFixture::new();
    let source = FakeSource::new(Instant::now());
    let golden = seal_golden(&fx, 10);
    let vm = active_vm(&fx, &golden, 10, "alice", LEASE_MS);
    let (points, retired, live) = points_and_retired(&fx, &source, &golden, vm);
    // The generation goes live: a running writer epoch and its open writer.
    let epoch = [0xa1; 16];
    begin_epoch(&fx, vm, epoch);
    fx.store()
        .transact(|db| {
            db.execute("UPDATE vm_instances SET state=2 WHERE id=?1", [vm])?;
            Ok(())
        })
        .unwrap();
    let writer = std::fs::OpenOptions::new()
        .write(true)
        .open(fx.slot_file(live.disk))
        .unwrap();
    let runtime = LiveExpiry {
        fx: &fx,
        vm,
        epoch,
        witness: Cell::new(true),
        owned: RefCell::new(Some(writer)),
        quarantine: Cell::new(true),
        calls: RefCell::default(),
    };
    let charged = disk_bytes(&fx);
    let guards = GenerationGuards::default();
    let ledger = LedgerDisposal { store: fx.store() };
    let custody = fx.disposal(&ledger, &guards);
    fx.clock.advance(SWEEP_AT_MS, 0);
    // A quarantined stop and the release-only retry both preserve every pair.
    for released in [false, true] {
        fx.clock.advance(0, 61);
        assert!(fx.ctl().sweep_with(&runtime, &custody).unwrap());
        assert_eq!(runtime.owned.borrow().is_none(), released);
        assert_eq!(
            fx.count("SELECT count(*) FROM vm_snapshot_release WHERE disposition='dirty'"),
            i64::from(released)
        );
        for pair in points.iter().chain([&live]) {
            assert!(exists(&fx.slot_file(pair.disk)) && exists(&fx.slot_file(pair.vars)));
        }
        assert!(
            exists(&fx.gen_dir(retired)),
            "retired pair disposed on release turn"
        );
        assert_eq!(disk_bytes(&fx), charged, "charges visible before proof");
    }
    assert_eq!(
        *runtime.calls.borrow(),
        ["withdraw", "graceful", "force", "graceful", "force"]
    );
    // Later turns sweep the points, then the active pair.
    let mut active_gone = None;
    for turn in 0..12 {
        fx.clock.advance(0, 61);
        assert!(fx.ctl().sweep_with(&runtime, &custody).unwrap());
        let points_left = points
            .iter()
            .filter(|pair| exists(&fx.gen_dir(pair.disk.generation)))
            .count();
        if !exists(&fx.gen_dir(live.disk.generation)) {
            assert_eq!(points_left, 0, "the active pair goes last");
            assert!(
                !exists(&fx.gen_dir(retired)),
                "retired pair goes before active"
            );
            active_gone = Some(turn);
            break;
        }
    }
    assert!(active_gone.is_some());
    assert_eq!(runtime.calls.borrow().len(), 5, "no stop after release");
    assert_eq!(fx.count("SELECT count(*) FROM vm_disk_claims"), 0);
    assert!(fx.ctl().expired_status("alice", vm).unwrap().is_some());
    assert_exact_inventory(&fx, &[golden.slots]);
}

/// I23/T51: a targeted vault release and the ordinary sweep run at the same
/// time over one controller and one process-wide guard set. Both converge
/// with no dropped claim, the points before the active pair, and exactly
/// the golden left.
#[test]
fn targeted_vault_release_and_simultaneous_ordinary_sweep_converge() {
    assert_admission_closed();
    let fx = SweepFixture::new();
    let source = FakeSource::new(Instant::now());
    let golden = seal_golden(&fx, 11);
    let vm = active_vm(&fx, &golden, 11, "alice", LEASE_MS);
    let vault = active_vm(&fx, &golden, 12, "arxd", LEASE_MS);
    let (points, retired, live) = points_and_retired(&fx, &source, &golden, vm);
    fx.clock.advance(SWEEP_AT_MS, 0);
    fx.ctl().expire_vault_test(vault).unwrap();
    let guards = GenerationGuards::default();
    let done = std::sync::atomic::AtomicBool::new(false);
    let outcome = std::thread::scope(|scope| {
        let ordinary = scope.spawn(|| {
            let ledger = LedgerDisposal { store: fx.store() };
            let custody = fx.disposal(&ledger, &guards);
            for _ in 0..40 {
                fx.ctl().sweep_with(&OfflineReaper, &custody).unwrap();
                if !exists(&fx.gen_dir(live.disk.generation)) {
                    break;
                }
                fx.clock.advance(0, 61);
                std::thread::sleep(Duration::from_millis(5));
            }
            done.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        let targeted = scope.spawn(|| {
            let ledger = LedgerDisposal { store: fx.store() };
            let custody = fx.disposal(&ledger, &guards);
            let fenced = std::sync::atomic::AtomicBool::new(false);
            let mut turn = fx.ctl().prioritize_vault_sweep(
                vault,
                Duration::from_secs(3_600),
                Duration::from_secs(3_600),
            );
            for _ in 0..4_000 {
                if let Some(result) = fx
                    .ctl()
                    .sweep_vault_test_with(vault, &OfflineReaper, &custody, &mut turn, &fenced)
                    .unwrap()
                {
                    return Some(result);
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            None
        });
        let result = targeted.join().unwrap();
        ordinary.join().unwrap();
        result
    });
    assert!(done.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(outcome, Some(VaultTestCleanup::Confirmed));
    assert!(fx.ctl().vault_test_released(vault).unwrap());
    for pair in &points {
        assert!(!exists(&fx.gen_dir(pair.disk.generation)));
    }
    assert!(!exists(&fx.gen_dir(retired)));
    assert!(!exists(&fx.gen_dir(live.disk.generation)));
    assert!(fx.ctl().expired_status("alice", vm).unwrap().is_some());
    assert_eq!(fx.count("SELECT count(*) FROM vm_disk_claims"), 0);
    assert_eq!(fx.count("SELECT count(*) FROM vm_snapshot_work"), 0);
    assert_exact_inventory(&fx, &[golden.slots]);
    // No guard leaked from either sweep.
    for pair in points.iter().chain([&live]) {
        drop(guards.acquire(pair.disk.generation).unwrap());
    }
}

#[test]
fn test_delete_disposes_one_point_and_static_backup_delete_is_refused() {
    assert_admission_closed();
    let fx = SweepFixture::new();
    let source = FakeSource::new(Instant::now());
    let golden = seal_golden(&fx, 17);
    let vm = active_vm(&fx, &golden, 17, "alice", LEASE_MS);
    let baseline = disk_bytes(&fx);
    let point = admit(&fx, vm, 1, &Request::Create(None));
    run(&fx, &source, &point, Case::default()).0.unwrap();
    let pair = point.work.candidate.unwrap();
    let charged = disk_bytes(&fx);
    let delete = admit(&fx, vm, 2, &Request::Delete(point.work.target));
    assert!(delete.work.candidate.is_none());
    assert_eq!(disk_bytes(&fx), charged);
    assert_eq!(receipt_status(&fx, delete.work.activity), 0);
    assert!(exists(&fx.gen_dir(pair.disk.generation)));
    sweep(&fx);
    assert!(!exists(&fx.gen_dir(pair.disk.generation)));
    assert_eq!(
        receipt_status(&fx, delete.work.activity),
        Status::Succeeded.code()
    );
    assert_eq!(disk_bytes(&fx), baseline);
    assert_exact_inventory(&fx, &[golden.slots, active(&fx, vm).pair.0]);

    use crate::vm::static_web::{StaticName, StaticProvenance};
    let static_vm = [0x67; 16];
    let backup = [0x68; 16];
    let slots = fx
        .store()
        .transact(|db| {
            let slots = store::static_vm::reserve(
                db,
                static_vm,
                &StaticName::parse("fixture-static").unwrap(),
                "alice",
                golden.template,
                StaticProvenance {
                    source_generation: pair.disk.generation,
                    recipe_digest: [0x52; 32],
                    disk_digest: [0x44; 32],
                    vars_digest: [0x56; 32],
                },
                crate::vm::DiskClaim {
                    images: 64,
                    ..Default::default()
                },
            )?;
            db.execute(
                "INSERT INTO vm_restore_points
                 (id,static_vm,host,captured_ms,state,provenance,generation,lineage,charge)
             VALUES(?1,?2,(SELECT id FROM vm_state_host WHERE singleton=1),?3,'ready',?4,?4,?5,64)",
                params![backup, static_vm, NOW, slots.disk.generation, [0x4cu8; 32]],
            )?;
            Ok(slots)
        })
        .unwrap();
    let charged = disk_bytes(&fx);
    assert_eq!(
        fx.ctl()
            .foreground_snapshot_precheck("alice", static_vm, &Request::Delete(backup))
            .unwrap(),
        Err(crate::store::vm::snapshot::Refused::Plain(
            crate::vm::Refusal::StaticBackupDeleteForbidden
        ))
    );
    let guards = GenerationGuards::default();
    let ledger = LedgerDisposal { store: fx.store() };
    let work = CleanupWork {
        kind: CleanupKind::Snapshot {
            vm: static_vm,
            generation: slots.disk.generation,
        },
        pending_worker: None,
        snapshot_phase: Some("delete".into()),
        artifacts: [slots.disk, slots.vars]
            .into_iter()
            .map(|slot| CleanupArtifact {
                generation: slot.generation,
                role: slot.role.into(),
                key: slot.key,
                state: "sealed".into(),
                directory: None,
                identity: None,
                retain: false,
            })
            .collect(),
        accounted: true,
        release_only: false,
    };
    assert_eq!(
        fx.disposal(&ledger, &guards)
            .dispose_cleanup(&work, Instant::now() + Duration::from_secs(1)),
        Err(PATH)
    );
    assert_eq!(
        fx.count("SELECT count(*) FROM vm_restore_points WHERE static_vm IS NOT NULL"),
        1
    );
    assert_eq!(disk_bytes(&fx), charged);
}

#[test]
fn lease_extension_preserves_points_and_refuses_after_expiry_is_claimed() {
    assert_admission_closed();
    let fx = SweepFixture::new();
    let source = FakeSource::new(Instant::now());
    let golden = seal_golden(&fx, 18);
    let vm = active_vm(&fx, &golden, 18, "alice", LEASE_MS);
    let point = admit(&fx, vm, 1, &Request::Create(None));
    run(&fx, &source, &point, Case::default()).0.unwrap();
    let charged = disk_bytes(&fx);
    let seconds = 60 * 60;
    let end = fx
        .ctl()
        .extend_lease("alice", vm, fresh_key(2), seconds)
        .unwrap()
        .unwrap();
    assert_eq!(end, NOW + i64::try_from(seconds).unwrap() * 1000);
    fx.clock.advance(SWEEP_AT_MS, 0);
    sweep(&fx);
    assert!(exists(
        &fx.gen_dir(point.work.candidate.unwrap().disk.generation)
    ));
    assert_eq!(disk_bytes(&fx), charged);
    fx.clock.advance(SWEEP_AT_MS, 0);
    sweep(&fx);
    assert_eq!(
        fx.ctl()
            .extend_lease("alice", vm, fresh_key(3), seconds)
            .unwrap(),
        Err(crate::vm::Refusal::Expired)
    );
}
