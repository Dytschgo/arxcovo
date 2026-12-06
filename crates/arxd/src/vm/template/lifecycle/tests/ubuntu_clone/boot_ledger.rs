use super::*;

fn published_clone(journey: &UbuntuJourney) -> (Id, PairSlots) {
    let (_, digest) = journey.build();
    let mut rt = journey.runtime();
    let golden = journey.golden(&mut rt, digest);
    let CloneResult::Created(linked, _) = journey
        .lifecycle(CLONE_HEADROOM)
        .linked_clone(&mut rt, &golden, pinned_clone_request(&golden, 1))
        .unwrap()
    else {
        panic!("expected a published Ubuntu clone");
    };
    let LinkedSlot::Clone(vm, slots) = linked.slot else {
        panic!("expected clone-owned slots");
    };
    (vm, slots)
}

fn admit(journey: &UbuntuJourney, vm: Id, nonce: u64, operation: Operation<'_>) -> Admission {
    let disk = if matches!(operation, Operation::Start) {
        DiskClaim {
            staging: CLONE.staging,
            ..DiskClaim::default()
        }
    } else {
        DiskClaim::default()
    };
    let lifecycle = journey.lifecycle(CLONE_HEADROOM + CLONE.staging);
    journey
        .ctl
        .admit(
            &Request {
                principal: PRINCIPAL,
                request_id: key(nonce),
                vm,
                operation,
                disk,
            },
            lifecycle.host,
            lifecycle.resources,
        )
        .unwrap()
}

fn pending(admission: Admission, journey: &UbuntuJourney) -> (PendingOperation, Id) {
    let Admission::Admitted(worker) = admission else {
        panic!("expected fresh admission, got {admission:?}");
    };
    let epoch = journey
        .ctl
        .foreground_operation_ref(PRINCIPAL, worker.activity_id())
        .unwrap();
    (worker, epoch)
}

fn vm_charge(journey: &UbuntuJourney, vm: Id) -> (u64, u64) {
    db(journey.root.path())
        .query_row(
            "SELECT sum(persistent),sum(staging) FROM vm_disk_claims WHERE vm=?1",
            [vm],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

#[test]
fn ubuntu_clone_stop_checks_reopened_pair_and_current_epoch_after_restart() {
    let journey = UbuntuJourney::new();
    let (vm, slots) = published_clone(&journey);
    let custody = FixtureCustody::open(journey.root.path()).unwrap();
    let read_pair = || {
        (
            slots,
            [slots.disk, slots.vars].map(|slot| custody.read(slot, CLONE.images).unwrap().0),
        )
    };
    let ctl = &journey.ctl;
    let (first, first_epoch) = pending(admit(&journey, vm, 3, Operation::Start), &journey);
    // The generic controller accepts settlement as an input. This fixture
    // exercises its stop/restart ledger and exact-file proof.
    assert_eq!(
        ctl.finish(&first, Completion::Succeeded).unwrap(),
        Status::Succeeded
    );
    let (stop, _) = pending(admit(&journey, vm, 4, Operation::Stop), &journey);
    assert_eq!(
        ctl.finish_fixture_stop(
            &stop,
            vm,
            first_epoch,
            Some(read_pair()),
            StopDisposition::CleanRelease
        )
        .unwrap(),
        Status::Succeeded
    );
    assert_eq!(
        ctl.active_release_epoch(vm, false).unwrap(),
        Some((slots.disk.generation, first_epoch))
    );

    let (second, second_epoch) = pending(admit(&journey, vm, 5, Operation::Start), &journey);
    assert_ne!(first_epoch, second_epoch);
    assert_eq!(
        ctl.finish(&second, Completion::Succeeded).unwrap(),
        Status::Succeeded
    );
    let (stop, stop_id) = pending(admit(&journey, vm, 6, Operation::Stop), &journey);
    let finish = |epoch| {
        ctl.finish_fixture_stop(
            &stop,
            vm,
            epoch,
            Some(read_pair()),
            StopDisposition::CleanRelease,
        )
    };

    assert!(
        finish(first_epoch)
            .unwrap_err()
            .to_string()
            .contains("writer epoch changed")
    );
    for slot in [slots.disk, slots.vars] {
        let path = custody.path(slot.role, slot.key);
        let saved = path.with_extension("saved");
        let (expected, bytes) = custody.read(slot, CLONE.images).unwrap();
        fs::rename(&path, &saved).unwrap();
        let replaced = custody.stage(slot, &bytes).unwrap();
        assert_eq!(expected.pin, replaced.pin);
        assert_ne!(expected.identity, replaced.identity);
        assert!(
            finish(second_epoch)
                .unwrap_err()
                .to_string()
                .contains("artifact identity changed")
        );
        fs::remove_file(&path).unwrap();
        fs::rename(&saved, &path).unwrap();
    }
    assert_eq!(
        ctl.operation_status(PRINCIPAL, stop_id)
            .unwrap()
            .unwrap()
            .state,
        Status::Pending
    );
    assert_eq!(
        ctl.get_status(PRINCIPAL, vm).unwrap().unwrap().state,
        "running"
    );
    assert_eq!(ctl.active_release_epoch(vm, false).unwrap(), None);
    assert_eq!(finish(second_epoch).unwrap(), Status::Succeeded);
    assert_eq!(
        ctl.get_status(PRINCIPAL, vm).unwrap().unwrap().state,
        "stopped"
    );
    assert_eq!(
        ctl.active_release_epoch(vm, false).unwrap(),
        Some((slots.disk.generation, second_epoch))
    );
    assert_eq!(journey.claim(), (CLONE.persistent().unwrap(), 0));
}

#[test]
fn reopening_pending_ubuntu_clone_start_enters_recovery_and_keeps_charge() {
    let journey = UbuntuJourney::new();
    let (vm, _) = published_clone(&journey);
    let (_, epoch) = pending(admit(&journey, vm, 3, Operation::Start), &journey);
    let full_charge = (CLONE.persistent().unwrap(), CLONE.staging);
    assert_eq!(vm_charge(&journey, vm), full_charge);

    // Controller reopen chooses recovery for the pending start.
    let journey = journey.reopen();
    let [recovery]: [crate::vm::RecoveryClaim; 1] = journey
        .ctl
        .recovery_intents()
        .unwrap()
        .try_into()
        .expect("one recovery claim");
    assert_eq!(recovery.vm, vm);
    let receipt = journey
        .ctl
        .operation_status(PRINCIPAL, epoch)
        .unwrap()
        .unwrap();
    assert_eq!(receipt.state, Status::Interrupted);
    assert_eq!(receipt.cleanup, Some("unconfirmed"));

    assert_eq!(vm_charge(&journey, vm), full_charge);
    let custody = FixtureCustody::open(journey.root.path()).unwrap();
    assert!(
        journey
            .ctl
            .sweep_with(&CandidateRuntime::new(None), &custody)
            .unwrap()
    );
    let state = journey.ctl.get_status(PRINCIPAL, vm).unwrap().unwrap();
    assert_eq!(state.state, "recovering");
    assert_eq!(state.cleanup, Some("unconfirmed"));
    assert_eq!(journey.ctl.recovery_intents().unwrap(), [recovery]);
    assert!(matches!(
        admit(&journey, vm, 4, Operation::Start),
        Admission::Refused(Refusal::Busy)
    ));

    assert_eq!(vm_charge(&journey, vm), full_charge);
}
