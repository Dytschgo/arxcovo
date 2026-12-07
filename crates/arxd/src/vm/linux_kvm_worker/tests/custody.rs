use super::*;

#[test]
fn foreign_leaf_members_quarantine_without_a_group_kill_or_release() {
    let mut fixture = Fixture::new();
    fixture.start();
    fixture.to(Phase::Observing);
    fixture.fault(Fault::WorkerDead);
    fixture.fault(Fault::ForeignLeafMember);
    fixture.fault(Fault::WaitBlocked);
    let receipt = fixture.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    fixture.assert_count(Effect::Kill, 0);
    fixture.assert_count(Effect::Wait, 0);
    fixture.clear(Fault::ForeignLeafMember);
    fixture.clear(Fault::WaitBlocked);
    assert_eq!(fixture.step(), Some(receipt));
    assert_eq!(fixture.step(), Some(receipt));
    assert!(fixture.record().reap.is_some());
    assert!(fixture.kernel.borrow().task.is_none());
    fixture.assert_count(Effect::Wait, 1);
    fixture.assert_count(Effect::Release, 0);
    assert!(fixture.charged());
    assert_eq!(fixture.kernel.borrow().sibling, SIBLING);
}

#[test]
fn quarantine_reaping_keeps_the_pending_terminal_write_intact_after_a_lost_ack() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Observing);
    fx.fault(Fault::WorkerDead);
    fx.fault(Fault::ForeignLeafMember);
    fx.fault(Fault::WaitBlocked);
    fx.to(Phase::Stopping);
    fx.step();
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::AfterUnreadable);
    assert_eq!(fx.actor().step(), Err(Error::Storage));

    fx.clear(Fault::WaitBlocked);
    let receipt = fx.step().unwrap();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(fx.step(), Some(receipt));
    assert!(fx.record().reap.is_some());
    fx.assert_count(Effect::Wait, 1);
    fx.assert_no_release();
}

#[test]
fn permanent_scope_turnover_withholds_group_kill_reaps_child_and_unwedges_supervisor() {
    // Case 1: identified child awaiting Go exits after channel close while scope stays retired.
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Ready);
    fx.fault(Fault::UnitRebound);
    fx.fault(Fault::WorkerDead);
    fx.fault(Fault::WaitBlocked);
    fx.to(Phase::Stopping);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    fx.assert_count(Effect::Kill, 0);
    fx.assert_count(Effect::Wait, 0);

    // Child exits on channel close; original parent reaps it without group signaling.
    fx.kernel.borrow_mut().task.as_mut().unwrap().zombie = true;
    fx.fault(Fault::Exited);
    fx.clear(Fault::WaitBlocked);
    assert_eq!(fx.step(), Some(receipt));
    assert_eq!(fx.step(), Some(receipt));
    let reap = fx.record().reap.unwrap();
    assert_eq!(reap.code, WaitCode::Exited);
    assert!(fx.kernel.borrow().task.is_none());
    fx.assert_count(Effect::Kill, 0);
    fx.assert_count(Effect::Wait, 1);
    fx.assert_no_release();

    // Supervisor is no longer wedged as Busy; capacity enforcement still holds the charge.
    let mut next_plan = plan();
    next_plan.attempt = AttemptId([2; 16]);
    next_plan.claim = [20; 16];
    assert_eq!(
        fx.actor().start(next_plan, Instant::now() + SETUP).err(),
        Some(Error::Capacity)
    );

    // Case 2: child already exited before first Stopping tick reaps immediately without Kill.
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Ready);
    fx.fault(Fault::UnitRebound);
    fx.fault(Fault::WorkerDead);
    fx.fault(Fault::Exited);
    fx.kernel.borrow_mut().task.as_mut().unwrap().zombie = true;
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert_eq!(fx.record().reap.unwrap().code, WaitCode::Exited);
    fx.assert_count(Effect::Kill, 0);
    fx.assert_count(Effect::Wait, 1);
    fx.assert_no_release();
}

#[test]
fn retryable_wait_error_keeps_polling_until_child_is_reaped() {
    // Case 1: quarantined identified child keeps polling across Wait::Error.
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Ready);
    fx.fault(Fault::UnitRebound);
    fx.fault(Fault::WorkerDead);
    fx.fault(Fault::WaitError);
    fx.kernel.borrow_mut().task.as_mut().unwrap().zombie = true;

    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    for _ in 0..3 {
        assert_eq!(fx.step(), Some(receipt));
        assert!(fx.actor().live.is_some());
        assert!(fx.record().reap.is_none());
        assert!(fx.actor().host.retired.is_empty());
        fx.assert_count(Effect::Wait, 0);
    }

    fx.clear(Fault::WaitError);
    fx.fault(Fault::Exited);
    assert_eq!(fx.step(), Some(receipt));
    assert_eq!(fx.step(), Some(receipt));
    assert_eq!(fx.record().reap.unwrap().code, WaitCode::Exited);
    assert!(fx.actor().live.is_none());
    assert_eq!(fx.actor().host.retired, [ID]);
    fx.assert_count(Effect::Wait, 1);
    fx.assert_no_release();

    // Case 2: live Phase::Stopping retries across Wait::Error without WaitLost.
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Observing);
    fx.fault(Fault::WorkerDead);
    fx.fault(Fault::WaitError);
    fx.to(Phase::Stopping);
    assert!(fx.step().is_none());
    assert_eq!(fx.record().phase, Phase::Stopping);
    fx.clear(Fault::WaitError);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Failed);
    assert_eq!(receipt.cause(), Cause::WorkerLost);
    fx.assert_count(Effect::Wait, 1);

    // Case 3: definitive Wait::LostCustody finishes quarantined polling cleanly.
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Ready);
    fx.fault(Fault::UnitRebound);
    fx.fault(Fault::WorkerDead);
    fx.fault(Fault::WaitBlocked);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert!(fx.actor().live.is_some());
    fx.clear(Fault::WaitBlocked);
    fx.fault(Fault::WaitLost);
    assert_eq!(fx.step(), Some(receipt));
    assert!(fx.actor().live.is_none());
    assert_eq!(fx.actor().host.retired, [ID]);
    assert!(fx.record().reap.is_none());
    fx.assert_no_release();
}

#[test]
fn ambiguous_spawn_refuses_new_reservations_even_with_spare_capacity() {
    let mut fx = Fixture::with_capacity(2048);
    fx.start();
    fx.fault(Fault::SpawnUnknown);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::SpawnUnknown);
    assert!(fx.actor().live.is_some());
    assert!(!fx.actor().host.ready_for_start());
    assert!(fx.actor().host.retired.is_empty());
    assert_eq!(fx.kernel.borrow().asset_anchor, Some(ID));
    fx.assert_no_release();

    let mut next_plan = plan();
    next_plan.attempt = AttemptId([9; 16]);
    next_plan.claim = [19; 16];
    assert_eq!(
        fx.actor()
            .start(next_plan.clone(), Instant::now() + SETUP)
            .err(),
        Some(Error::Busy)
    );
    assert_eq!(fx.actor().receipt(next_plan.attempt).unwrap(), None);
    assert_eq!(fx.actor().open_attempt().unwrap(), None);
    fx.assert_no_release();
}

#[test]
fn pre_clone_foreign_membership_quarantines_without_blocking_spare_capacity() {
    let mut fx = Fixture::with_capacity(2048);
    fx.start();
    fx.fault(Fault::PreCloneForeignMember);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert!(fx.charged());
    assert!(fx.kernel.borrow().leaf.is_some());
    assert!(fx.actor().live.is_none());
    assert!(fx.actor().host.ready_for_start());
    assert_eq!(fx.actor().host.retired, [ID]);
    fx.assert_count(Effect::Clone, 0);
    fx.assert_no_release();

    // Spare capacity permits a different attempt once the pre-clone quarantine
    // is durable, while the quarantined attempt's leaf and charge stay held.
    fx.clear(Fault::PreCloneForeignMember);
    let mut next_plan = plan();
    next_plan.attempt = AttemptId([9; 16]);
    next_plan.claim = [19; 16];
    let _observer = fx
        .actor()
        .start(next_plan.clone(), Instant::now() + SETUP)
        .unwrap();
    assert_eq!(fx.actor().open_attempt().unwrap(), Some(next_plan.attempt));
    assert_eq!(fx.actor().receipt(ID).unwrap(), Some(receipt));
    assert!(fx.charged());

    // Without spare capacity the quarantined charge still enforces Capacity
    // (never permanent Busy).
    let mut tight = Fixture::with_capacity(1024);
    tight.start();
    tight.fault(Fault::PreCloneForeignMember);
    let tight_receipt = tight.finish();
    assert_eq!(tight_receipt.disposition(), Disposition::Quarantined);
    assert_eq!(tight_receipt.cause(), Cause::RecoveryIdentity);
    assert!(tight.actor().live.is_none());
    assert!(tight.actor().host.ready_for_start());
    tight.clear(Fault::PreCloneForeignMember);
    assert_eq!(
        tight.actor().start(next_plan, Instant::now() + SETUP).err(),
        Some(Error::Capacity)
    );
}

#[test]
fn inconsistent_enrolled_unit_is_rejected_before_leaf_creation() {
    let mut mismatched = scope();
    mismatched.unit = "other.service".into();
    // Historical rows without unit-in-delegation remain decodable, while fresh
    // admission refuses them before reserving or creating any leaf.
    assert!(mismatched.valid());
    assert!(!mismatched.valid_for_new_attempt());

    let mut fx = Fixture::new();
    fx.fault(Fault::UnitMismatch);
    assert_eq!(
        fx.actor().start(plan(), Instant::now() + SETUP).err(),
        Some(Error::Invalid)
    );
    assert_eq!(fx.actor().open_attempt().unwrap(), None);
    assert_eq!(fx.actor().receipt(ID).unwrap(), None);
    assert!(fx.kernel.borrow().leaf.is_none());
    fx.assert_count(Effect::Create, 0);

    // A previously persisted Reserved row whose unit is absent from delegation
    // must still decode cleanly, reach conservative charged quarantine on
    // replay (never Error::Storage), and avoid wedging spare-capacity starts.
    let mut legacy = Fixture::with_capacity(2048);
    legacy.start();
    let mut legacy_record = serde_json::to_value(legacy.record()).unwrap();
    legacy_record["scope"]["unit"] = serde_json::json!("other.service");
    let evidence = serde_json::to_string(&legacy_record).unwrap();
    let db = Connection::open(legacy.host().db).unwrap();
    db.execute(
        "UPDATE attempt SET evidence = ?1 WHERE id = ?2",
        rusqlite::params![evidence, ID.0],
    )
    .unwrap();
    drop(db);

    legacy.actor = None;
    legacy.observer = None;
    legacy.open_with_capacity(2048);
    assert_eq!(legacy.actor().open_attempt().unwrap(), Some(ID));
    let receipt = legacy.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert!(legacy.charged());
    legacy.assert_no_release();
    assert_eq!(legacy.actor().open_attempt().unwrap(), None);

    let mut next_plan = plan();
    next_plan.attempt = AttemptId([9; 16]);
    next_plan.claim = [19; 16];
    let _observer = legacy
        .actor()
        .start(next_plan.clone(), Instant::now() + SETUP)
        .unwrap();
    assert_eq!(
        legacy.actor().open_attempt().unwrap(),
        Some(next_plan.attempt)
    );
    assert_eq!(legacy.actor().receipt(ID).unwrap(), Some(receipt));
    assert!(legacy.charged());
}

#[test]
fn quarantine_blocks_slot_reuse_until_qmp_observer_closes_and_retains_charge() {
    let mut fx = Fixture::with_capacity(2048);
    fx.start();
    fx.to(Phase::Observing);
    fx.fault(Fault::WorkerDead);
    fx.fault(Fault::ForeignLeafMember);
    fx.fault(Fault::ObserverPending);

    // Quarantine and reap complete, but the QMP observer endpoint is still
    // open so the live slot must stay occupied and refuse new starts.
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert!(fx.record().reap.is_none());
    assert_eq!(fx.step(), Some(receipt));
    assert_eq!(fx.step(), Some(receipt));
    assert!(fx.record().reap.is_some());

    let mut next_plan = plan();
    next_plan.attempt = AttemptId([8; 16]);
    next_plan.claim = [18; 16];
    for _ in 0..3 {
        assert_eq!(fx.step(), Some(receipt));
        assert!(fx.actor().live.is_some());
        assert!(!fx.actor().host.ready_for_start());
        assert!(fx.actor().host.retired.is_empty());
        assert!(fx.charged());
        fx.assert_no_release();
        assert_eq!(
            fx.actor()
                .start(next_plan.clone(), Instant::now() + SETUP)
                .err(),
            Some(Error::Busy)
        );
    }

    // Once the cancelled observer finishes and closes its QMP endpoint, the
    // next tick retires the actor slot while keeping the quarantined charge.
    fx.clear(Fault::ObserverPending);
    assert_eq!(fx.step(), Some(receipt));
    assert!(fx.actor().live.is_none());
    assert!(fx.actor().host.ready_for_start());
    assert_eq!(fx.actor().host.retired, [ID]);
    assert!(fx.charged());
    fx.assert_no_release();

    let _observer = fx
        .actor()
        .start(next_plan.clone(), Instant::now() + SETUP)
        .unwrap();
    assert_eq!(fx.actor().open_attempt().unwrap(), Some(next_plan.attempt));
    assert_eq!(fx.actor().receipt(ID).unwrap(), Some(receipt));
    assert!(fx.charged());
    fx.assert_no_release();
}

#[test]
fn invalid_unit_mismatch_at_pending_empty_rollback_holds_charge_until_valid_attestation_returns() {
    // Confirmed pre-commit rollback at Empty followed by an invalid live scope
    // sample (unit absent from delegation) must keep the durable Empty row and
    // live.pending transition intact (never Quarantined(RecoveryIdentity)).
    let mut fx = Fixture::new();
    fx.start();
    fx.fault(Fault::CloneNeverCreated);
    fx.to(Phase::Empty);
    assert_eq!(fx.step(), None); // Stage Terminal(Undispatched) in live.pending.
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::Before);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    assert_eq!(fx.record().phase, Phase::Empty);
    assert_eq!(fx.record().receipt(), None);
    assert!(fx.charged());
    fx.assert_no_release();

    fx.fault(Fault::UnitMismatch);
    for _ in 0..3 {
        assert_eq!(fx.actor().step().unwrap(), None);
        assert_eq!(fx.record().phase, Phase::Empty);
        assert_eq!(fx.record().receipt(), None);
        assert!(fx.actor().live.as_ref().unwrap().pending.is_some());
        assert!(fx.charged());
        fx.assert_no_release();
    }

    // Restoring valid attestation commits the original settlement cleanly.
    fx.clear(Fault::UnitMismatch);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Undispatched);
    assert_eq!(fx.actor().receipt(ID).unwrap(), Some(receipt));
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 1);

    // Control: a valid replacement scope (unit in delegation, new invocation)
    // on the same confirmed rollback boundary still quarantines cleanly.
    let mut retired = Fixture::new();
    retired.start();
    retired.fault(Fault::CloneNeverCreated);
    retired.to(Phase::Empty);
    assert_eq!(retired.step(), None);
    retired
        .actor()
        .journal
        .fault(Phase::Terminal, CommitFault::Before);
    assert_eq!(retired.actor().step(), Err(Error::Storage));
    retired.fault(Fault::UnitRebound);
    let receipt = retired.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert!(retired.charged());
    retired.assert_no_release();
}
