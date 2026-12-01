use super::*;

/// T61/T62/I19: a capture holds the exact released pair and golden, writes
/// only after its permits and identity checkpoints, and publishes one point
/// with its exact charge while every hold is live. A replay mints nothing.
#[tokio::test]
async fn native_capture_publishes_one_point_with_exact_lineage_charge_and_replay() {
    let driver = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || assert_native_capture(&driver))
        .await
        .unwrap();
}

fn assert_native_capture(driver: &tokio::runtime::Handle) {
    assert_admission_closed();
    let fx = SweepFixture::new();
    let source = FakeSource::new(Instant::now());
    let golden = seal_golden(&fx, 1);
    let vm = active_vm(&fx, &golden, 1, "alice", LEASE_MS);
    let before = active(&fx, vm);
    let charged = disk_bytes(&fx);
    let golden_bytes = std::fs::read(fx.slot_file(golden.slots.disk)).unwrap();

    let admitted = admit(&fx, vm, 1, &Request::Create(None));
    let (result, seen) = run(
        &fx,
        &source,
        &admitted,
        Case {
            inspection_driver: Some(driver),
            ..Case::default()
        },
    );
    result.unwrap();
    assert_eq!(seen.holds, 1);
    assert!(seen.checkpoints >= 2, "{seen:?}");
    assert_eq!(seen.inspections, 2, "source and staging inspected");
    assert_eq!(seen.commit_holds_live, Some(true));
    assert_eq!(seen.fail_holds_free, None);

    let candidate = admitted.work.candidate.unwrap();
    let point = admitted.work.target;
    assert_eq!(
        receipt_status(&fx, admitted.operation.receipt.activity_id),
        1
    );
    assert_eq!(
        query::<String>(
            &fx,
            "SELECT state FROM vm_restore_points WHERE id=?1",
            point
        ),
        "ready"
    );
    assert_eq!(
        query::<Id>(
            &fx,
            "SELECT generation FROM vm_restore_points WHERE id=?1",
            point
        ),
        candidate.disk.generation
    );
    let charge: u64 = query(
        &fx,
        "SELECT charge FROM vm_restore_points WHERE id=?1",
        point,
    );
    assert_eq!(charge, admitted.work.claim.persistent().unwrap());
    assert_eq!(disk_bytes(&fx), charged + charge, "staging released");
    assert_eq!(fx.count("SELECT count(*) FROM vm_snapshot_work"), 0);
    // Byte-identical point under its own bound scope, verified natively.
    for (slot, original) in [candidate.disk, candidate.vars]
        .into_iter()
        .zip([before.pair.0.disk, before.pair.0.vars])
    {
        assert_eq!(
            std::fs::read(fx.slot_file(slot)).unwrap(),
            std::fs::read(fx.slot_file(original)).unwrap()
        );
    }
    assert_eq!(
        fx.count(&format!(
            "SELECT count(*) FROM vm_native_slots WHERE state='verified' AND generation=x'{}'",
            hex::encode(candidate.disk.generation)
        )),
        2
    );
    // The active pair, epoch and golden are unchanged.
    let after = active(&fx, vm);
    assert!(after.pair == before.pair && after.epoch == before.epoch);
    assert_eq!(after.lineage, before.lineage);
    assert_eq!(
        std::fs::read(fx.slot_file(golden.slots.disk)).unwrap(),
        golden_bytes
    );
    assert!(lease_free(&fx, golden.scope));
    // Same-request replay returns the first receipt and admits nothing.
    assert!(matches!(
        fx.ctl().admit_snapshot(
            "alice",
            admitted.key,
            vm,
            5,
            &Request::Create(None),
            None,
            host(),
            resources()
        ),
        Ok(Err(crate::vm::Refusal::Busy))
    ));
    let replay = fx
        .ctl()
        .foreground_replay("alice", admitted.key, Request::Create(None).binding(vm), 5)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(replay.operation.id, admitted.operation.id);
    assert_eq!(fx.count("SELECT count(*) FROM vm_restore_points"), 1);
    assert_exact_inventory(&fx, &[golden.slots, before.pair.0, candidate]);
}

/// T63/I19: a restore moves the active pointer and charge atomically to the
/// verified fresh pair with an initial clean epoch, persists the old
/// generation's retirement, and keeps the point and golden. The ordinary
/// sweep then retires the old pair through the shared disposal route.
#[test]
fn native_restore_moves_the_pointer_retires_the_old_generation_and_keeps_lineage() {
    assert_admission_closed();
    let fx = SweepFixture::new();
    let source = FakeSource::new(Instant::now());
    let golden = seal_golden(&fx, 2);
    let vm = active_vm(&fx, &golden, 2, "alice", LEASE_MS);
    let captured = admit(&fx, vm, 1, &Request::Create(None));
    run(&fx, &source, &captured, Case::default()).0.unwrap();
    let point = captured.work.target;
    let point_pair = captured.work.candidate.unwrap();
    run_guest(&fx, &golden, vm, 0x22);
    let old = active(&fx, vm);
    assert_ne!(
        std::fs::read(fx.slot_file(old.pair.0.disk)).unwrap(),
        std::fs::read(fx.slot_file(point_pair.disk)).unwrap()
    );
    let charged = disk_bytes(&fx);

    let restored = admit(&fx, vm, 2, &Request::Restore(point));
    let (result, seen) = run(&fx, &source, &restored, Case::default());
    result.unwrap();
    assert_eq!(seen.commit_holds_live, Some(true));
    let fresh = restored.work.candidate.unwrap();
    let now = active(&fx, vm);
    assert_eq!(now.pair.0, fresh);
    assert!(now.clean);
    assert_eq!(now.epoch, fresh.disk.generation, "initial clean epoch");
    assert_eq!(now.lineage, old.lineage, "golden lineage kept");
    assert_eq!(
        std::fs::read(fx.slot_file(fresh.disk)).unwrap(),
        std::fs::read(fx.slot_file(point_pair.disk)).unwrap()
    );
    // Retirement is durable: the old pair keeps its charge until disposal.
    let old_generation = old.pair.0.disk.generation;
    assert_eq!(
        query::<String>(
            &fx,
            "SELECT phase FROM vm_snapshot_work WHERE expected=?1",
            old_generation
        ),
        "retire"
    );
    let restore_charge = restored.work.claim.persistent().unwrap();
    assert_eq!(
        query::<u64>(&fx, "SELECT persistent FROM vm_disk_claims WHERE vm=?1", vm),
        restore_charge
    );
    assert_eq!(
        disk_bytes(&fx),
        charged - VM_CLAIM + restore_charge + VM_CLAIM,
        "the retired pair stays charged until its proof"
    );
    assert!(exists(&fx.gen_dir(old_generation)));
    // The ordinary sweep retires the old pair through checked disposal.
    sweep(&fx);
    assert!(!exists(&fx.gen_dir(old_generation)));
    assert_eq!(generation_rows(&fx, old_generation), 0);
    assert_eq!(fx.count("SELECT count(*) FROM vm_snapshot_work"), 0);
    assert_eq!(disk_bytes(&fx), charged - VM_CLAIM + restore_charge);
    assert_eq!(
        fx.count("SELECT count(*) FROM vm_snapshot_reconciliation WHERE cause='retired'"),
        1
    );
    // The point and golden are untouched and the point stays restorable.
    assert_eq!(
        query::<String>(
            &fx,
            "SELECT state FROM vm_restore_points WHERE id=?1",
            point
        ),
        "ready"
    );
    assert_exact_inventory(&fx, &[golden.slots, point_pair, fresh]);
}

#[test]
fn dirty_release_refuses_capture_and_allows_restore() {
    assert_admission_closed();
    let fx = SweepFixture::new();
    let source = FakeSource::new(Instant::now());
    let golden = seal_golden(&fx, 15);
    let vm = active_vm(&fx, &golden, 15, "alice", LEASE_MS);
    let point = admit(&fx, vm, 1, &Request::Create(None));
    run(&fx, &source, &point, Case::default()).0.unwrap();
    let epoch = [0x57; 16];
    begin_epoch(&fx, vm, epoch);
    commit_release(&fx, vm, epoch, false);
    assert!(!active(&fx, vm).clean);
    assert_eq!(
        fx.ctl()
            .admit_snapshot(
                "alice",
                fresh_key(2),
                vm,
                5,
                &Request::Create(None),
                None,
                host(),
                resources()
            )
            .unwrap()
            .err(),
        Some(crate::vm::Refusal::SnapshotOfflineRequired)
    );
    assert_eq!(fx.count("SELECT count(*) FROM vm_snapshot_work"), 0);
    let restore = admit(&fx, vm, 3, &Request::Restore(point.work.target));
    run(&fx, &source, &restore, Case::default()).0.unwrap();
    assert_eq!(active(&fx, vm).pair.0, restore.work.candidate.unwrap());
    assert!(active(&fx, vm).clean);
}
