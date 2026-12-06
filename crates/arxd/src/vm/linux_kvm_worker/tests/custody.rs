use super::*;

#[test]
fn population_only_occupancy_on_no_clone_leaf_quarantines_without_sticky_host_bit() {
    // Case 1: same-boot replay on LeafBound sees empty PID list + populated=1
    // (host returns Some(true) without setting leaf_foreign).
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::LeafBound);
    fx.restart(false);

    fx.fault(Fault::PopulatedOnly);
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert!(fx.actor().recovery_foreign.is_empty());
    assert_eq!(fx.actor().host.retired, [ID]);
    fx.assert_no_release();
    assert!(fx.kernel.borrow().leaf.is_some());

    // Subsequent empty reads still cannot release the charge or remove the leaf.
    fx.clear(Fault::PopulatedOnly);
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
    fx.assert_no_release();
    assert!(fx.kernel.borrow().leaf.is_some());

    // Case 2: live Phase::Reaped with no_child=true (CloneNeverCreated) also
    // treats population-only occupancy as immediate foreign quarantine.
    let mut fx = Fixture::new();
    fx.start();
    fx.fault(Fault::CloneNeverCreated);
    fx.to(Phase::Reaped);
    fx.fault(Fault::PopulatedOnly);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    fx.clear(Fault::PopulatedOnly);
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
    fx.assert_no_release();
    assert!(fx.kernel.borrow().leaf.is_some());
}

#[test]
fn failed_quarantine_write_survives_same_scope_supervisor_reopen_after_foreign_departure() {
    for foreign_fault in [Fault::PopulatedOnly, Fault::PopulatedForeign] {
        let mut fx = Fixture::new();
        fx.start();
        fx.to(Phase::LeafBound);
        fx.restart(false);

        fx.fault(foreign_fault);
        fx.actor()
            .journal
            .fault(Phase::Terminal, CommitFault::Before);
        assert_eq!(fx.actor().replay(ID), Err(Error::Storage));
        assert!(fx.actor().recovery_foreign.contains(&ID.0));
        fx.assert_no_release();

        // The foreign member departs AND a fresh supervisor + fresh adapter are
        // constructed under the SAME authenticated actor scope.
        fx.clear(foreign_fault);
        fx.restart(false);
        assert!(fx.actor().recovery_foreign.is_empty());
        assert!(!fx.actor().host.leaf_foreign.get());

        let receipt = fx.actor().replay(ID).unwrap().unwrap();
        assert_eq!(receipt.disposition(), Disposition::Quarantined);
        assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
        assert!(fx.actor().recovery_foreign.is_empty());
        assert_eq!(fx.actor().host.retired, [ID]);
        assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
        fx.assert_no_release();
        assert!(fx.kernel.borrow().leaf.is_some());
    }

    // Also cover failed pre-commit quarantine during live no-clone Phase::Reaped
    // followed by foreign departure and fresh same-scope supervisor reopen.
    let mut fx = Fixture::new();
    fx.start();
    fx.fault(Fault::CloneNeverCreated);
    fx.to(Phase::Reaped);
    fx.fault(Fault::PopulatedOnly);
    fx.step(); // Stage Terminal(Quarantined) in live.pending.
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::Before);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    fx.assert_no_release();

    fx.clear(Fault::PopulatedOnly);
    fx.restart(false);
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    fx.assert_no_release();
    assert!(fx.kernel.borrow().leaf.is_some());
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

#[tokio::test(start_paused = true)]
async fn unknown_scope_attestation_keeps_live_empty_settlement_pending_and_charged() {
    // Case 1: attestation error in Phase::Empty holds the charge pending.
    let mut fx = Fixture::new();
    fx.start();
    fx.report(Peer::Valid).await;
    fx.to(Phase::Empty);
    fx.fault(Fault::AttestUnavailable);
    for _ in 0..3 {
        assert_eq!(fx.step(), None);
        assert_eq!(fx.record().phase, Phase::Empty);
        assert_eq!(fx.actor().receipt(ID).unwrap(), None);
        fx.assert_no_release();
    }
    fx.clear(Fault::AttestUnavailable);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Qualified);
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 1);

    // Case 2: invalid attested scope in Phase::Empty also holds pending until
    // a valid scope (or confirmed retired scope) is observed.
    let mut fx = Fixture::new();
    fx.fault(Fault::LeafNeverCreated);
    fx.start();
    fx.to(Phase::Empty);
    fx.fault(Fault::AttestInvalid);
    for _ in 0..3 {
        assert_eq!(fx.step(), None);
        assert_eq!(fx.record().phase, Phase::Empty);
        fx.assert_no_release();
    }
    fx.clear(Fault::AttestInvalid);
    fx.fault(Fault::UnitRebound);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    fx.assert_no_release();
}

#[test]
fn clean_no_clone_reaped_recovers_and_releases_across_reboot() {
    let mut fx = Fixture::new();
    fx.start();
    fx.fault(Fault::CloneNeverCreated);
    fx.to(Phase::Reaped);
    fx.assert_no_release();
    fx.clear(Fault::CloneNeverCreated);

    fx.restart(true);
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::RecoveredRelease);
    assert!(!fx.charged());
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
    assert_eq!(fx.actor().next_housekeeping(None).unwrap(), None);
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 0);
    assert!(fx.kernel.borrow().leaf.is_some());

    // Also verify prior-boot release intent survives transient attestation loss
    // after a clean no-clone Reaped reboot.
    let mut fx = Fixture::new();
    fx.start();
    fx.fault(Fault::CloneNeverCreated);
    fx.to(Phase::Reaped);
    fx.clear(Fault::CloneNeverCreated);
    fx.restart(true);

    fx.fault(Fault::ReleaseAckLost);
    assert_eq!(fx.actor().replay(ID).unwrap(), None);
    assert!(fx.charged());
    fx.assert_count(Effect::Release, 1);

    fx.fault(Fault::AttestUnavailable);
    assert_eq!(fx.actor().replay(ID).unwrap(), None);
    fx.restart(false);
    assert_eq!(fx.actor().replay(ID).unwrap(), None);
    assert!(fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::VerifyReleased, 0);
    fx.assert_count(Effect::Remove, 0);

    fx.clear(Fault::AttestUnavailable);
    fx.clear(Fault::ReleaseAckLost);
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::RecoveredRelease);
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::VerifyReleased, 1);
    fx.assert_count(Effect::Remove, 0);
    assert!(fx.kernel.borrow().leaf.is_some());
}

#[test]
fn scope_loss_while_empty_terminal_write_is_pending_keeps_charge_until_attestation_returns() {
    // Case 1: confirmed pre-commit storage error leaves durable row at Empty;
    // unavailable scope attestation on retry must keep the attempt pending and
    // charged until attestation returns, then complete cleanly.
    let mut fx = Fixture::new();
    fx.start();
    fx.fault(Fault::CloneNeverCreated);
    fx.to(Phase::Empty);
    fx.step(); // Stage Terminal(Undispatched) in live.pending.
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::Before);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    assert_eq!(fx.record().phase, Phase::Empty);
    assert_eq!(fx.record().receipt(), None);
    fx.assert_no_release();

    fx.fault(Fault::AttestUnavailable);
    for _ in 0..3 {
        assert_eq!(fx.actor().step().unwrap(), None);
        assert_eq!(fx.record().phase, Phase::Empty);
        assert_eq!(fx.record().receipt(), None);
        assert!(fx.charged());
        fx.assert_no_release();
    }

    fx.clear(Fault::AttestUnavailable);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Undispatched);
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 1);

    // Case 2: retired scope on retry of a known-uncommitted terminal write
    // quarantines instead of clearing the charge.
    let mut fx = Fixture::new();
    fx.start();
    fx.fault(Fault::CloneNeverCreated);
    fx.to(Phase::Empty);
    fx.step();
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::Before);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    assert_eq!(fx.record().phase, Phase::Empty);
    fx.assert_no_release();

    fx.fault(Fault::UnitRebound);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert!(fx.charged());
    fx.assert_no_release();
    assert!(fx.kernel.borrow().leaf.is_some());

    // Case 3: confirming an already-committed receipt (AfterUnreadable) under
    // unavailable attestation accepts the durable receipt while still refusing
    // anchor release until attestation returns.
    let mut fx = Fixture::new();
    fx.start();
    fx.fault(Fault::CloneNeverCreated);
    fx.to(Phase::Empty);
    fx.step();
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::AfterUnreadable);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    fx.assert_count(Effect::Release, 0);
    fx.assert_count(Effect::Remove, 0);

    fx.fault(Fault::AttestUnavailable);
    assert_eq!(fx.actor().step().unwrap(), None);
    assert_eq!(fx.record().phase, Phase::Terminal);
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 0);
    fx.assert_count(Effect::Remove, 0);

    fx.clear(Fault::AttestUnavailable);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Undispatched);
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 1);
}
