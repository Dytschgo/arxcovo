use super::*;

/// T64/I18: a copy write failure and a commit whose SQL transaction rolls
/// back both drop every hold before the failed settlement, publish nothing,
/// keep the original active pointer and retire the identified staging
/// through the shared disposal route.
#[test]
fn copy_failure_and_sql_rollback_drop_holds_first_and_retire_through_disposal() {
    assert_admission_closed();
    for rollback in [false, true] {
        let fx = SweepFixture::new();
        let source = FakeSource::new(Instant::now());
        let golden = seal_golden(&fx, 5);
        let vm = active_vm(&fx, &golden, 5, "alice", LEASE_MS);
        let captured = admit(&fx, vm, 1, &Request::Create(None));
        run(&fx, &source, &captured, Case::default()).0.unwrap();
        run_guest(&fx, &golden, vm, 0x55);
        let before = active(&fx, vm);
        let baseline = disk_bytes(&fx);
        let admitted = admit(&fx, vm, 2, &Request::Restore(captured.work.target));
        let candidate = admitted.work.candidate.unwrap();
        // The commit transaction applies the pointer CAS and the fresh pair's
        // activation, then fails at the initial release row and rolls all of
        // it back.
        let abort = || {
            fx.store()
                .transact(|db| {
                    db.execute_batch(
                        "CREATE TEMP TRIGGER rollback_fault BEFORE INSERT ON main.vm_snapshot_release
                         BEGIN SELECT RAISE(ABORT,'injected commit fault'); END;",
                    )?;
                    Ok(())
                })
                .unwrap();
        };
        let case = if rollback {
            Case {
                before_commit: &abort,
                ..Case::default()
            }
        } else {
            WRITE_FAULT.set(Some(WriteFault::Partial));
            Case::default()
        };
        let (result, seen) = run(&fx, &source, &admitted, case);
        WRITE_FAULT.set(None);
        if rollback {
            fx.store()
                .transact(|db| Ok(db.execute_batch("DROP TRIGGER temp.rollback_fault")?))
                .unwrap();
        }
        assert!(result.is_err());
        assert_eq!(seen.fail_holds_free, Some(true), "rollback={rollback}");
        let Some([StagedLeaf::Identified(..), vars]) = seen.failed else {
            panic!("identified staging expected: {seen:?}");
        };
        assert!(
            matches!(vars, StagedLeaf::Identified(..)),
            "rollback={rollback}"
        );
        let after = active(&fx, vm);
        assert!(after.pair == before.pair && after.epoch == before.epoch);
        assert_eq!(
            query::<u64>(&fx, "SELECT persistent FROM vm_disk_claims WHERE vm=?1", vm),
            VM_CLAIM
        );
        assert_eq!(
            receipt_status(&fx, admitted.operation.receipt.activity_id),
            2
        );
        assert!(exists(&fx.slot_file(candidate.disk)));
        assert_eq!(
            disk_bytes(&fx),
            baseline + admitted.work.claim.total().unwrap()
        );
        sweep(&fx);
        assert!(!exists(&fx.gen_dir(candidate.disk.generation)));
        assert_eq!(generation_rows(&fx, candidate.disk.generation), 0);
        assert_eq!(disk_bytes(&fx), baseline);
        assert_exact_inventory(
            &fx,
            &[
                golden.slots,
                captured.work.candidate.unwrap(),
                before.pair.0,
            ],
        );
    }
}

/// Fails the VARS identity checkpoint after its create-new: the object
/// exists without a recorded identity.
struct LoseVarsIdentity<'a>(LedgerCheckpoints<'a>);

impl CustodyCheckpoints for LoseVarsIdentity<'_> {
    fn intend_workspace(
        &self,
        generation: Id,
        production: FileIdentity,
    ) -> Result<Option<FileIdentity>, Q> {
        self.0.intend_workspace(generation, production)
    }
    fn workspace_directory(&self, generation: Id, directory: FileIdentity) -> Result<(), Q> {
        self.0.workspace_directory(generation, directory)
    }
    fn workspace_bound(&self, binding: WorkspaceBinding) -> Result<(), Q> {
        self.0.workspace_bound(binding)
    }
    fn confirm_bound(&self, binding: WorkspaceBinding) -> Result<(), Q> {
        self.0.confirm_bound(binding)
    }
    fn workspace_intent_settled(
        &self,
        generation: Id,
        leaf: crate::store::vm::native::WorkspaceLeaf,
        presence: crate::store::vm::native::Presence,
    ) -> Result<(), Q> {
        self.0.workspace_intent_settled(generation, leaf, presence)
    }
    fn confirm_start_pair(&self, binding: WorkspaceBinding, pair: StartPair) -> Result<(), Q> {
        self.0.confirm_start_pair(binding, pair)
    }
    fn intend_slot(&self, binding: WorkspaceBinding, slot: ArtifactSlot) -> Result<(), Q> {
        self.0.intend_slot(binding, slot)
    }
    fn slot_identified(
        &self,
        binding: WorkspaceBinding,
        slot: ArtifactSlot,
        identity: FileIdentity,
    ) -> Result<(), Q> {
        if slot.role == "vars" {
            return Err(PATH);
        }
        self.0.slot_identified(binding, slot, identity)
    }
    fn confirm_identified(
        &self,
        binding: WorkspaceBinding,
        slot: ArtifactSlot,
        identity: FileIdentity,
    ) -> Result<(), Q> {
        self.0.confirm_identified(binding, slot, identity)
    }
    fn slot_verified(
        &self,
        binding: WorkspaceBinding,
        slot: ArtifactSlot,
        evidence: ArtifactEvidence,
    ) -> Result<(), Q> {
        self.0.slot_verified(binding, slot, evidence)
    }
    fn slot_intent_settled(
        &self,
        binding: WorkspaceBinding,
        slot: ArtifactSlot,
        present: bool,
    ) -> Result<(), Q> {
        self.0.slot_intent_settled(binding, slot, present)
    }
}

/// I18/T64/T68: an unidentified present staging leaf is never adopted or
/// deleted. Its candidate stays charged across sweeps; the identified disk
/// is not freed on its own either, since the claim covers the pair.
#[test]
fn unidentified_present_staging_leaf_stays_charged() {
    assert_admission_closed();
    let fx = SweepFixture::new();
    let source = FakeSource::new(Instant::now());
    let golden = seal_golden(&fx, 6);
    let vm = active_vm(&fx, &golden, 6, "alice", LEASE_MS);
    let baseline = disk_bytes(&fx);
    let admitted = admit(&fx, vm, 1, &Request::Create(None));
    let candidate = admitted.work.candidate.unwrap();
    let lossy = LoseVarsIdentity(LedgerCheckpoints {
        store: fx.store(),
        origin: Origin::Restore,
    });
    let (result, seen) = run(
        &fx,
        &source,
        &admitted,
        Case {
            custody: Some(&lossy),
            ..Case::default()
        },
    );
    assert!(result.is_err());
    assert_eq!(seen.fail_holds_free, Some(true));
    assert!(matches!(
        seen.failed,
        Some([StagedLeaf::Identified(..), StagedLeaf::Untouched])
    ));
    assert!(exists(&fx.slot_file(candidate.vars)));
    for _ in 0..3 {
        sweep(&fx);
    }
    assert!(exists(&fx.slot_file(candidate.vars)), "unknown leaf kept");
    assert_eq!(
        query::<String>(
            &fx,
            "SELECT state FROM vm_native_slots WHERE object_key=?1",
            candidate.vars.key
        ),
        "quarantined"
    );
    assert_eq!(
        disk_bytes(&fx),
        baseline + admitted.work.claim.total().unwrap(),
        "the candidate's claim stays charged"
    );
    assert!(active(&fx, vm).pair == admitted.work.active.pair);
}

/// T70/T72/T73: a crash mid-copy, mid-restore (before its commit) and
/// mid-disposal leaves only durable state. A fresh controller with no
/// volatile state recovers the interrupted receipt, keeps the original
/// active pair and point, and the ordinary sweep converges exactly.
#[test]
fn restart_mid_copy_mid_restore_and_mid_disposal_converges_without_volatile_state() {
    assert_admission_closed();
    for crash in ["copy", "restore", "disposal"] {
        let mut fx = SweepFixture::new();
        let source = FakeSource::new(Instant::now());
        let golden = seal_golden(&fx, 8);
        let vm = active_vm(&fx, &golden, 8, "alice", LEASE_MS);
        let captured = admit(&fx, vm, 1, &Request::Create(None));
        run(&fx, &source, &captured, Case::default()).0.unwrap();
        let point_pair = captured.work.candidate.unwrap();
        run_guest(&fx, &golden, vm, 0x88);
        let before = active(&fx, vm);
        let baseline = disk_bytes(&fx);
        let admitted = admit(&fx, vm, 2, &Request::Restore(captured.work.target));
        let candidate = admitted.work.candidate.unwrap();
        let case = match crash {
            "copy" => Case {
                inspection: InspectionFlags {
                    fails: true,
                    ..InspectionFlags::default()
                },
                lose_failure: true,
                ..Case::default()
            },
            "restore" => Case {
                lose_commit: true,
                lose_failure: true,
                ..Case::default()
            },
            _ => Case::default(),
        };
        let (result, _) = run(&fx, &source, &admitted, case);
        assert_eq!(result.is_ok(), crash == "disposal", "{crash}");
        if crash == "disposal" {
            // Crash after the first slot's absence checkpoint of the retired
            // pair.
            assert!(fx.sweep(Some(Fault::After("slot_disposed", 1))));
        } else {
            assert_eq!(
                receipt_status(&fx, admitted.operation.receipt.activity_id),
                0,
                "{crash}: the settlement was lost"
            );
        }
        fx.reopen();
        if crash != "disposal" {
            assert_eq!(
                receipt_status(&fx, admitted.operation.receipt.activity_id),
                3,
                "{crash}: recovery interrupts the receipt"
            );
        }
        for _ in 0..3 {
            sweep(&fx);
        }
        let now = active(&fx, vm);
        let (kept, retired) = if crash == "disposal" {
            assert_eq!(now.pair.0, candidate);
            (candidate, before.pair.0.disk.generation)
        } else {
            assert!(
                now.pair == before.pair && now.epoch == before.epoch,
                "{crash}"
            );
            (before.pair.0, candidate.disk.generation)
        };
        assert!(!exists(&fx.gen_dir(retired)), "{crash}");
        assert_eq!(generation_rows(&fx, retired), 0, "{crash}");
        assert_eq!(fx.count("SELECT count(*) FROM vm_snapshot_work"), 0);
        let expected = if crash == "disposal" {
            baseline - VM_CLAIM + admitted.work.claim.persistent().unwrap()
        } else {
            baseline
        };
        assert_eq!(disk_bytes(&fx), expected, "{crash}");
        assert_exact_inventory(&fx, &[golden.slots, point_pair, kept]);
    }
}

#[test]
fn mid_copy_cancel_and_mismatched_authority_abandon_exact_staging() {
    assert_admission_closed();
    for cancel in [true, false] {
        let fx = SweepFixture::new();
        let source = FakeSource::new(Instant::now());
        let golden = seal_golden(&fx, 16);
        let vm = active_vm(&fx, &golden, 16, "alice", LEASE_MS);
        let baseline = disk_bytes(&fx);
        let admitted = admit(&fx, vm, 1, &Request::Create(None));
        let candidate = admitted.work.candidate.unwrap();
        // The writer was admitted before cancellation. The first payload
        // write grows the candidate, making cancellation deterministic.
        let disk = fx.slot_file(candidate.disk);
        let wrote = Cell::new(false);
        let cancelled = || {
            if cancel && disk.metadata().is_ok_and(|info| info.len() > 0) {
                wrote.set(true);
            }
            wrote.get()
        };
        let mut wrong = admitted.work.source.1[0].pin;
        wrong.sha256[0] ^= 1;
        let (result, seen) = run(
            &fx,
            &source,
            &admitted,
            Case {
                cancelled: &cancelled,
                copy_content: (!cancel).then_some(wrong),
                ..Case::default()
            },
        );
        let error = result.unwrap_err().to_string();
        assert_eq!(wrote.get(), cancel);
        let failed = seen.failed.unwrap();
        if cancel {
            assert_eq!(error, "snapshot copy refused: Cancelled");
            assert!(
                failed
                    .iter()
                    .all(|leaf| matches!(leaf, StagedLeaf::Identified(..)))
            );
        } else {
            assert_eq!(failed, [StagedLeaf::Untouched; 2]);
            assert!(!exists(&disk), "mismatched authority reached slot creation");
        }
        assert_eq!(seen.fail_holds_free, Some(true));
        assert_eq!(fx.count("SELECT count(*) FROM vm_restore_points"), 0);
        sweep(&fx);
        assert_eq!(disk_bytes(&fx), baseline);
        assert_exact_inventory(&fx, &[golden.slots, admitted.work.active.pair.0]);
    }
}
