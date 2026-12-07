use super::*;

#[test]
fn reboot_keeps_the_charge_until_idempotent_anchor_absence_is_confirmed() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Ready);
    fx.restart(true);
    fx.fault(Fault::LostEnrollment);
    assert_eq!(fx.actor().replay(ID).unwrap(), None);
    fx.assert_no_release();
    fx.clear(Fault::LostEnrollment);

    fx.fault(Fault::ReleaseAckLost);
    assert_eq!(fx.actor().replay(ID).unwrap(), None);
    assert!(fx.charged());
    assert_eq!(fx.kernel.borrow().asset_anchor, None);
    fx.assert_count(Effect::Release, 1);

    fx.restart(false);
    fx.clear(Fault::ReleaseAckLost);
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::RecoveredRelease);
    assert!(!fx.charged());
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
    assert_eq!(fx.actor().next_housekeeping(None).unwrap(), None);
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::VerifyReleased, 1);
    fx.assert_count(Effect::Remove, 0);
}

#[test]
fn journal_access_holds_the_service_permit_and_refuses_revoked_access() {
    struct ServiceFence {
        allowed: Cell<bool>,
        held: Cell<bool>,
        directory: PathBuf,
    }

    struct Permit<'a>(&'a ServiceFence);

    impl Drop for Permit<'_> {
        fn drop(&mut self) {
            assert!(self.0.held.replace(false));
            assert!(self.0.directory.join("issuer.lock").is_file());
            assert!(self.0.directory.join("attempts.sqlite3").is_file());
        }
    }

    impl JournalAuthority for &ServiceFence {
        type Permit<'a>
            = Permit<'a>
        where
            Self: 'a;

        fn journal_permit(&self, directory: &Path) -> Result<Self::Permit<'_>, Error> {
            if !self.allowed.get() || self.directory != directory {
                return Err(Error::Storage);
            }
            assert!(!self.held.replace(true));
            Ok(Permit(self))
        }
    }

    let directory = private_temp();
    let fence = ServiceFence {
        allowed: Cell::new(false),
        held: Cell::new(false),
        directory: directory.path().to_owned(),
    };
    assert!(matches!(
        super::super::recovery::JournalStore::open(&fence, directory.path()),
        Err(Error::Storage)
    ));
    assert!(!directory.path().join("issuer.lock").exists());
    fence.allowed.set(true);
    let mut journal = super::super::recovery::JournalStore::open(&fence, directory.path()).unwrap();
    assert!(!fence.held.get());
    journal
        .write_access(|journal| {
            assert!(fence.held.get());
            journal.reserve(plan(), scope(), 1024)?;
            Ok(())
        })
        .unwrap();
    assert!(!fence.held.get());
    assert_eq!(
        journal
            .read_access(|journal| {
                assert!(fence.held.get());
                journal.open_attempt()
            })
            .unwrap(),
        Some(ID)
    );
    fence.allowed.set(false);
    assert_eq!(
        journal.read_access(|_| -> Result<(), Error> { unreachable!() }),
        Err(Error::Storage)
    );
    assert_eq!(
        journal.write_access(|_| -> Result<(), Error> { unreachable!() }),
        Err(Error::Storage)
    );
}

#[test]
fn same_boot_recovery_foreign_between_bind_and_populated_is_sticky_across_write_faults() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::LeafBound);
    fx.restart(false);

    // bind_leaf sees an empty leaf; populated observes a foreign member.
    // Even if the quarantine journal write fails AND the foreign member departs
    // before the next replay, the attempt cannot finish Undispatched or release.
    fx.fault(Fault::PopulatedForeign);
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::Before);
    assert_eq!(fx.actor().replay(ID), Err(Error::Storage));
    fx.assert_no_release();

    fx.clear(Fault::PopulatedForeign);
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
    fx.assert_no_release();
}

#[test]
fn prior_boot_release_intent_survives_transient_attestation_loss() {
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Ready);
    fx.restart(true);

    fx.fault(Fault::ReleaseAckLost);
    assert_eq!(fx.actor().replay(ID).unwrap(), None);
    assert!(fx.charged());
    fx.assert_count(Effect::Release, 1);

    // Transient attestation loss must keep the outstanding prior-boot release
    // intent pending and charged with zero effects (never terminal Quarantined).
    fx.fault(Fault::AttestUnavailable);
    assert_eq!(fx.actor().replay(ID).unwrap(), None);
    fx.restart(false);
    assert_eq!(fx.actor().replay(ID).unwrap(), None);
    assert!(fx.charged());
    assert_eq!(fx.actor().open_attempt().unwrap(), Some(ID));
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::VerifyReleased, 0);
    fx.assert_count(Effect::Remove, 0);

    // Once current-boot custody returns, reconciliation completes and releases charge.
    fx.clear(Fault::AttestUnavailable);
    fx.clear(Fault::ReleaseAckLost);
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::RecoveredRelease);
    assert!(!fx.charged());
    assert_eq!(fx.actor().next_housekeeping(None).unwrap(), None);
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::VerifyReleased, 1);
    fx.assert_count(Effect::Remove, 0);
}

#[test]
fn population_only_occupancy_on_no_clone_leaf_quarantines_without_sticky_host_bit() {
    // Same-boot replay on LeafBound sees empty PID list + populated=1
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
    assert_eq!(fx.actor().host.retired, [ID]);
    fx.clear(Fault::PopulatedOnly);
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
    fx.assert_no_release();
    assert!(fx.kernel.borrow().leaf.is_some());
}

#[test]
fn live_cleanup_retains_sticky_foreign_membership_after_subsequent_empty_read() {
    // Reaped child observes sticky foreign membership on Phase::Reaped, then
    // the foreign member departs before a retry or later empty check. The live
    // path must quarantine instead of advancing to Empty or releasing.
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Observing);
    fx.fault(Fault::WorkerDead);
    fx.to(Phase::Reaped);

    fx.fault(Fault::PopulatedForeign);
    assert_eq!(fx.step(), None); // Stages Terminal(Quarantined) in live.pending.
    assert!(fx.actor().host.leaf_foreign.get());
    assert_eq!(fx.record().phase, Phase::Reaped);
    assert!(fx.charged());

    // Foreign member departs while sticky host latch remains set; retry still
    // quarantines and never advances to Empty or releases anchors.
    fx.clear(Fault::PopulatedForeign);
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::Before);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    assert_eq!(fx.record().phase, Phase::Reaped);
    assert!(fx.charged());
    fx.assert_no_release();

    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert!(fx.charged());
    assert_eq!(fx.actor().host.retired, [ID]);
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
    fx.assert_no_release();
    assert!(fx.kernel.borrow().leaf.is_some());

    // Also verify a pre-latched sticky foreign bit on a live leaf prevents
    // Phase::Reaped from ever advancing even when populated() immediately reads empty.
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Observing);
    fx.fault(Fault::WorkerDead);
    fx.to(Phase::Reaped);
    fx.actor().host.leaf_foreign.set(true);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert!(fx.charged());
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

fn forged_new_boot_terminal(
    base: &Record,
    new_boot: Token,
    issuer: i64,
    intent: Option<Token>,
    recovery_issuer: Option<i64>,
) -> Record {
    let mut value = serde_json::to_value(base).unwrap();
    let revision = value["revision"].as_i64().unwrap() + 1;
    value["issuer"] = serde_json::json!(issuer);
    value["revision"] = serde_json::json!(revision);
    value["phase"] = serde_json::json!(Phase::Terminal);
    value["cleanup"] = serde_json::json!(false);
    value["terminal"] = serde_json::json!({
        "disposition": Disposition::RecoveredRelease,
        "cause": Cause::Recovered,
        "proof": Proof::NewBoot(new_boot),
        "last_phase": base.phase,
        "revision": revision,
    });
    match intent {
        Some(boot) => value["boot_release_intent"] = serde_json::json!(boot),
        None => {
            value.as_object_mut().unwrap().remove("boot_release_intent");
        }
    }
    match recovery_issuer {
        Some(marker) => value["recovery_issuer"] = serde_json::json!(marker),
        None => {
            value.as_object_mut().unwrap().remove("recovery_issuer");
        }
    }
    serde_json::from_value(value).unwrap()
}

#[test]
fn new_boot_record_validation_requires_matching_intent_for_marked_rows() {
    let new_boot = [21u8; 16];
    let wrong_boot = [22u8; 16];

    // Record validation on read rejects marked NewBoot rows missing a matching
    // boot_release_intent (both mismatched-issuer and same-issuer), while
    // preserving legacy unmarked NewBoot receipts.
    for (issuer, intent, recovery_issuer, expect_valid) in [
        (2, None, Some(1), false),
        (2, Some(wrong_boot), Some(1), false),
        (2, None, Some(2), false),
        (2, Some(new_boot), Some(1), true),
        (2, None, None, true),
    ] {
        let mut fx = Fixture::new();
        fx.start();
        fx.fault(Fault::CloneNeverCreated);
        fx.to(Phase::Reaped);
        fx.restart(true);
        let base = fx.record();
        let forged = forged_new_boot_terminal(&base, new_boot, issuer, intent, recovery_issuer);
        let evidence = serde_json::to_string(&forged).unwrap();
        let revision = serde_json::to_value(&forged).unwrap()["revision"]
            .as_i64()
            .unwrap();
        let db = Connection::open(fx.host().db).unwrap();
        db.execute(
            "UPDATE attempt SET issuer = ?1, revision = ?2, phase = ?3, verdict = 4,
                 charged = 0, cleanup = 0, evidence = ?4 WHERE id = ?5",
            rusqlite::params![issuer, revision, Phase::Terminal as i64, evidence, ID.0],
        )
        .unwrap();
        drop(db);

        let read = fx.actor().receipt(ID);
        if expect_valid {
            let receipt = read.unwrap().unwrap();
            assert_eq!(receipt.disposition(), Disposition::RecoveredRelease);
        } else {
            assert_eq!(read, Err(Error::Storage));
        }
    }
}

#[test]
fn fresh_new_boot_write_requires_inherited_durable_intent() {
    let new_boot = [21u8; 16];
    let wrong_boot = [22u8; 16];

    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Ready);
    fx.restart(true);
    let prior = fx.record();

    // Unmarked fresh NewBoot write with no intent is rejected.
    let no_intent = forged_new_boot_terminal(&prior, new_boot, 2, None, None);
    assert_eq!(
        fx.actor()
            .journal
            .write_access(|journal| journal.write(&prior, &no_intent)),
        Err(Error::Stale)
    );

    // Setting boot_release_intent and Proof::NewBoot in the same write without
    // a prior durable intent row is rejected.
    let same_write_intent = forged_new_boot_terminal(&prior, new_boot, 2, Some(new_boot), None);
    assert_eq!(
        fx.actor()
            .journal
            .write_access(|journal| journal.write(&prior, &same_write_intent)),
        Err(Error::Stale)
    );

    // Persisting a different boot token as prior intent still rejects NewBoot(new_boot).
    let mut wrong_intent_val = serde_json::to_value(&prior).unwrap();
    wrong_intent_val["issuer"] = serde_json::json!(2);
    wrong_intent_val["revision"] =
        serde_json::json!(wrong_intent_val["revision"].as_i64().unwrap() + 1);
    wrong_intent_val["boot_release_intent"] = serde_json::json!(wrong_boot);
    let wrong_intent_prior: Record = serde_json::from_value(wrong_intent_val).unwrap();
    fx.actor()
        .journal
        .write_access(|journal| journal.write(&prior, &wrong_intent_prior))
        .unwrap();
    let mismatched_new_boot =
        forged_new_boot_terminal(&wrong_intent_prior, new_boot, 2, Some(new_boot), None);
    assert_eq!(
        fx.actor()
            .journal
            .write_access(|journal| journal.write(&wrong_intent_prior, &mismatched_new_boot)),
        Err(Error::Stale)
    );

    // Persisting matching prior intent but dropping intent on the NewBoot write
    // is also rejected.
    let mut good_intent_val = serde_json::to_value(&wrong_intent_prior).unwrap();
    good_intent_val["revision"] =
        serde_json::json!(good_intent_val["revision"].as_i64().unwrap() + 1);
    good_intent_val["boot_release_intent"] = serde_json::json!(new_boot);
    let good_intent_prior: Record = serde_json::from_value(good_intent_val).unwrap();
    fx.actor()
        .journal
        .write_access(|journal| journal.write(&wrong_intent_prior, &good_intent_prior))
        .unwrap();
    let dropped_intent = forged_new_boot_terminal(&good_intent_prior, new_boot, 2, None, None);
    assert_eq!(
        fx.actor()
            .journal
            .write_access(|journal| journal.write(&good_intent_prior, &dropped_intent)),
        Err(Error::Stale)
    );

    // The real recover_new_boot flow inherits the durable matching intent and succeeds.
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::RecoveredRelease);
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 0);
}

#[tokio::test(start_paused = true)]
async fn unknown_scope_attestation_keeps_live_empty_settlement_pending_and_charged() {
    // Case 1: attestation error at Phase::Empty holds the charge pending.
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

    // Case 2: invalid attested scope at Phase::Empty also holds pending until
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
        assert!(fx.actor().live.as_ref().unwrap().pending.is_some());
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
    // unavailable attestation and leaf-occupancy faults consumes live.pending
    // and installs the durable receipt immediately, while still refusing anchor
    // release until attestation returns.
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

    let durable_text: String =
        Connection::open_with_flags(&fx.host().db, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row(
                "SELECT evidence FROM attempt WHERE id = ?1",
                [ID.0],
                |row| row.get(0),
            )
            .unwrap();
    let durable: Record = serde_json::from_str(&durable_text).unwrap();
    let durable_receipt = durable.receipt().unwrap();
    assert_eq!(durable.phase, Phase::Terminal);
    assert_eq!(durable_receipt.disposition(), Disposition::Undispatched);
    {
        let live = fx.actor().live.as_ref().unwrap();
        assert!(live.pending.is_some());
        assert_eq!(live.record.phase, Phase::Empty);
        assert_eq!(live.record.receipt(), None);
    }

    let empty_before = fx.kernel.borrow().effected(Effect::Empty);
    fx.fault(Fault::AttestUnavailable);
    fx.fault(Fault::PopulatedOnly);
    assert_eq!(fx.actor().step().unwrap(), None);
    {
        let live = fx.actor().live.as_ref().unwrap();
        assert!(live.pending.is_none());
        assert!(live.record == durable);
        assert_eq!(live.record.receipt(), Some(durable_receipt));
    }
    assert!(fx.record() == durable);
    assert!(!fx.charged());
    fx.assert_count(Effect::Empty, empty_before);
    fx.assert_count(Effect::Release, 0);
    fx.assert_count(Effect::Remove, 0);

    fx.clear(Fault::PopulatedOnly);
    fx.clear(Fault::AttestUnavailable);
    let receipt = fx.finish();
    assert_eq!(receipt, durable_receipt);
    assert_eq!(receipt.disposition(), Disposition::Undispatched);
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 1);
}

#[tokio::test(start_paused = true)]
async fn late_leaf_occupancy_and_unknown_leaf_at_pending_terminal_boundary_hold_charge() {
    // Case 1: clean no-clone attempt reaches Empty, first terminal write rolls
    // back (CommitFault::Before), then a foreign task occupies the held leaf
    // while the sticky host flag is still clear. Retry must observe live leaf
    // occupancy and quarantine rather than clearing the charge.
    for foreign_fault in [Fault::PopulatedOnly, Fault::PopulatedForeign] {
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
        assert!(!fx.actor().host.leaf_foreign.get());
        fx.assert_no_release();

        fx.fault(foreign_fault);
        let receipt = fx.finish();
        assert_eq!(receipt.disposition(), Disposition::Quarantined);
        assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
        assert!(fx.charged());
        assert_eq!(fx.actor().host.retired, [ID]);
        fx.assert_no_release();
        assert!(fx.kernel.borrow().leaf.is_some());

        fx.clear(foreign_fault);
        assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
        fx.assert_no_release();
        assert!(fx.kernel.borrow().leaf.is_some());
    }

    // Case 2: unknown/unreadable leaf evidence on retry of a known-uncommitted
    // charge-clearing write leaves the durable row uncommitted and charged
    // until leaf emptiness is re-confirmed.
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

    fx.fault(Fault::EventsMalformed);
    for _ in 0..3 {
        assert_eq!(fx.actor().step().unwrap(), None);
        assert_eq!(fx.record().phase, Phase::Empty);
        assert_eq!(fx.record().receipt(), None);
        assert!(fx.actor().live.as_ref().unwrap().pending.is_some());
        assert!(fx.charged());
        fx.assert_no_release();
    }

    fx.clear(Fault::EventsMalformed);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Undispatched);
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 1);

    // Case 3: late leaf occupancy after a reaped child reaches Empty and its
    // first terminal write rolls back also quarantines rather than qualifying.
    let mut fx = Fixture::new();
    fx.start();
    fx.report(Peer::Valid).await;
    fx.to(Phase::Empty);
    fx.step();
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::Before);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    assert_eq!(fx.record().phase, Phase::Empty);
    assert!(!fx.actor().host.leaf_foreign.get());
    fx.assert_no_release();

    fx.fault(Fault::PopulatedOnly);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert!(fx.charged());
    fx.assert_no_release();
    assert!(fx.kernel.borrow().leaf.is_some());
}

#[tokio::test(start_paused = true)]
async fn fresh_qualification_requires_owner_provenance_and_cpu_policy_while_historical_receipts_decode()
 {
    // Missing or zero owner_provenance refuses reservation with zero effects.
    for fault in [Fault::MissingOwnerProvenance, Fault::ZeroOwnerProvenance] {
        let fx = Fixture::new();
        fx.fault(fault);
        let mut fx = fx;
        assert_eq!(
            fx.actor().start(plan(), Instant::now() + SETUP).err(),
            Some(Error::Invalid)
        );
        assert_eq!(fx.actor().open_attempt().unwrap(), None);
        assert_eq!(fx.actor().receipt(ID).unwrap(), None);
        assert!(fx.kernel.borrow().audit.is_empty());
    }

    // Missing or zero cpu_policy refuses fresh leaf binding and quarantines.
    for fault in [Fault::MissingCpuPolicy, Fault::ZeroCpuPolicy] {
        let mut fx = Fixture::new();
        fx.fault(fault);
        fx.start();
        let receipt = fx.finish();
        assert_eq!(receipt.disposition(), Disposition::Quarantined);
        assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
        assert!(fx.charged());
        assert_eq!(fx.actor().host.retired, [ID]);
        fx.assert_no_release();
        fx.assert_count(Effect::Clone, 0);
    }

    // Historical terminal Qualified receipts without owner_provenance or
    // cpu_policy still decode cleanly and preserve their original verdict.
    let mut fx = Fixture::new();
    fx.start();
    fx.report(Peer::Valid).await;
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Qualified);
    let record = fx.record();
    let mut legacy = serde_json::to_value(&record).unwrap();
    legacy["scope"]
        .as_object_mut()
        .unwrap()
        .remove("owner_provenance");
    legacy["leaf"].as_object_mut().unwrap().remove("cpu_policy");
    let evidence = serde_json::to_string(&legacy).unwrap();
    let db = Connection::open(fx.host().db).unwrap();
    db.execute(
        "UPDATE attempt SET evidence = ?1 WHERE id = ?2",
        rusqlite::params![evidence, ID.0],
    )
    .unwrap();
    drop(db);

    let decoded = fx.record();
    assert_eq!(decoded.scope.owner_provenance, None);
    assert_eq!(decoded.leaf.unwrap().cpu_policy, None);
    assert_eq!(fx.actor().receipt(ID).unwrap(), Some(receipt));
}

#[test]
fn journal_write_validates_persisted_predecessor_and_forbids_intent_clearing_or_stale_terminal_revision()
 {
    let new_boot = [21u8; 16];

    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Ready);
    fx.restart(true);
    let actual_persisted = fx.record();

    // Forged caller `prior` claiming boot_release_intent=Some(new_boot) with
    // the same id/issuer/phase/revision must be rejected because the actual
    // persisted SQLite row lacks that intent.
    let mut forged_prior_val = serde_json::to_value(&actual_persisted).unwrap();
    forged_prior_val["boot_release_intent"] = serde_json::json!(new_boot);
    let forged_prior: Record = serde_json::from_value(forged_prior_val).unwrap();
    let forged_terminal =
        forged_new_boot_terminal(&forged_prior, new_boot, 2, Some(new_boot), None);
    assert_eq!(
        fx.actor()
            .journal
            .write_access(|journal| journal.write(&forged_prior, &forged_terminal)),
        Err(Error::Stale)
    );
    assert!(fx.charged());
    assert!(fx.record() == actual_persisted);

    // Persist a genuine boot_release_intent intermediate row.
    let mut intent_val = serde_json::to_value(&actual_persisted).unwrap();
    intent_val["issuer"] = serde_json::json!(2);
    intent_val["revision"] = serde_json::json!(intent_val["revision"].as_i64().unwrap() + 1);
    intent_val["boot_release_intent"] = serde_json::json!(new_boot);
    let with_intent: Record = serde_json::from_value(intent_val).unwrap();
    fx.actor()
        .journal
        .write_access(|journal| journal.write(&actual_persisted, &with_intent))
        .unwrap();

    // Clearing a previously set boot_release_intent on an intermediate write is rejected.
    let mut cleared_val = serde_json::to_value(&with_intent).unwrap();
    cleared_val["revision"] = serde_json::json!(cleared_val["revision"].as_i64().unwrap() + 1);
    cleared_val
        .as_object_mut()
        .unwrap()
        .remove("boot_release_intent");
    let cleared: Record = serde_json::from_value(cleared_val).unwrap();
    assert_eq!(
        fx.actor()
            .journal
            .write_access(|journal| journal.write(&with_intent, &cleared)),
        Err(Error::Stale)
    );
    assert!(fx.record() == with_intent);

    // A first terminal write with terminal.revision < next.revision is rejected
    // (cannot bypass the fresh-receipt marked-issuer check).
    let mut stale_rev_val = serde_json::to_value(&with_intent).unwrap();
    let next_rev = stale_rev_val["revision"].as_i64().unwrap() + 1;
    stale_rev_val["revision"] = serde_json::json!(next_rev);
    stale_rev_val["phase"] = serde_json::json!(Phase::Terminal);
    stale_rev_val["cleanup"] = serde_json::json!(false);
    stale_rev_val["terminal"] = serde_json::json!({
        "disposition": Disposition::RecoveredRelease,
        "cause": Cause::Recovered,
        "proof": Proof::NewBoot(new_boot),
        "last_phase": with_intent.phase,
        "revision": next_rev - 1,
    });
    let stale_rev_terminal: Record = serde_json::from_value(stale_rev_val).unwrap();
    assert_eq!(
        fx.actor()
            .journal
            .write_access(|journal| journal.write(&with_intent, &stale_rev_terminal)),
        Err(Error::Stale)
    );
    assert!(fx.charged());
    assert!(fx.record() == with_intent);

    // Genuine replay still succeeds and settles cleanly.
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::RecoveredRelease);
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 0);
}

#[tokio::test(start_paused = true)]
async fn reaped_child_failed_quarantine_write_survives_same_boot_issuer_turnover() {
    // Case 1: reaped child observes foreign membership at Phase::Reaped, its
    // quarantine terminal write rolls back, the foreign member departs, and a
    // fresh issuer opens with a clean host latch and empty leaf. Replay must
    // still quarantine, retain the SQLite charge, and perform zero releases.
    let mut fx = Fixture::new();
    fx.start();
    fx.to(Phase::Observing);
    fx.fault(Fault::WorkerDead);
    fx.to(Phase::Reaped);
    assert!(fx.record().reap.is_some());
    assert!(!fx.record().no_child);

    fx.fault(Fault::PopulatedForeign);
    assert_eq!(fx.step(), None); // Stage Terminal(Quarantined) in live.pending.
    assert!(fx.actor().host.leaf_foreign.get());
    assert!(fx.actor().live.as_ref().unwrap().pending.is_some());
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::Before);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    assert_eq!(fx.record().phase, Phase::Reaped);
    assert_eq!(fx.record().receipt(), None);
    assert!(fx.charged());
    fx.assert_no_release();

    fx.clear(Fault::PopulatedForeign);
    fx.restart(false);
    assert!(!fx.actor().host.leaf_foreign.get());
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert_eq!(fx.actor().receipt(ID).unwrap(), Some(receipt));
    assert_eq!(fx.actor().host.retired, [ID]);
    assert!(fx.charged());
    assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
    fx.assert_no_release();
    assert!(fx.kernel.borrow().leaf.is_some());

    // Case 2: reaped child reaches Phase::Empty, foreign occupancy appears on
    // the staging tick and quarantine commit rolls back, then foreign member
    // departs and a fresh same-boot issuer reopens. Must still quarantine.
    let mut fx = Fixture::new();
    fx.start();
    fx.report(Peer::Valid).await;
    fx.to(Phase::Empty);
    fx.fault(Fault::PopulatedOnly);
    assert_eq!(fx.step(), None); // Stage Terminal(Quarantined) in live.pending.
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::Before);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    assert_eq!(fx.record().phase, Phase::Empty);
    assert_eq!(fx.record().receipt(), None);
    assert!(fx.charged());
    fx.assert_no_release();

    fx.clear(Fault::PopulatedOnly);
    fx.restart(false);
    assert!(!fx.actor().host.leaf_foreign.get());
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::Quarantined);
    assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
    assert_eq!(fx.actor().receipt(ID).unwrap(), Some(receipt));
    assert!(fx.charged());
    fx.assert_no_release();
    assert!(fx.kernel.borrow().leaf.is_some());

    // Case 3: a marked reaped-child row still reconciles cleanly after reboot.
    let mut fx = Fixture::new();
    fx.start();
    fx.report(Peer::Valid).await;
    fx.to(Phase::Reaped);
    fx.restart(true);
    let receipt = fx.actor().replay(ID).unwrap().unwrap();
    assert_eq!(receipt.disposition(), Disposition::RecoveredRelease);
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 0);
    assert!(fx.kernel.borrow().leaf.is_some());
}

#[tokio::test(start_paused = true)]
async fn staging_tick_occupancy_quarantines_and_unknown_occupancy_stages_nothing() {
    // Case 1: transient occupancy confined strictly to the Phase::Empty
    // staging tick (cleared before the commit tick) must quarantine rather
    // than staging or committing a release.
    for foreign_fault in [Fault::PopulatedOnly, Fault::PopulatedForeign] {
        let mut fx = Fixture::new();
        fx.start();
        fx.report(Peer::Valid).await;
        fx.to(Phase::Empty);
        assert!(fx.actor().live.as_ref().unwrap().pending.is_none());
        assert!(!fx.actor().host.leaf_foreign.get());

        fx.fault(foreign_fault);
        assert_eq!(fx.step(), None); // Staging tick observes transient occupancy.
        {
            let pending = fx.actor().live.as_ref().unwrap().pending.as_ref().unwrap();
            let staged = pending.receipt().unwrap();
            assert_eq!(staged.disposition(), Disposition::Quarantined);
            assert_eq!(staged.cause(), Cause::RecoveryIdentity);
        }
        assert_eq!(fx.record().phase, Phase::Empty);
        assert_eq!(fx.record().receipt(), None);
        assert!(fx.charged());
        fx.assert_no_release();

        // Transient occupancy clears BEFORE the commit tick.
        fx.clear(foreign_fault);
        let receipt = fx.finish();
        assert_eq!(receipt.disposition(), Disposition::Quarantined);
        assert_eq!(receipt.cause(), Cause::RecoveryIdentity);
        assert_eq!(fx.actor().receipt(ID).unwrap(), Some(receipt));
        assert!(fx.charged());
        assert_eq!(fx.actor().host.retired, [ID]);
        assert_eq!(fx.actor().replay(ID).unwrap(), Some(receipt));
        fx.assert_no_release();
        assert!(fx.kernel.borrow().leaf.is_some());
    }

    // Case 2: unknown/unreadable occupancy at the Phase::Empty staging tick
    // must stage no pending terminal write and retain the SQLite charge until
    // emptiness is readable again.
    let mut fx = Fixture::new();
    fx.start();
    fx.report(Peer::Valid).await;
    fx.to(Phase::Empty);
    fx.fault(Fault::EventsMalformed);
    for _ in 0..3 {
        assert_eq!(fx.step(), None);
        assert!(fx.actor().live.as_ref().unwrap().pending.is_none());
        assert_eq!(fx.record().phase, Phase::Empty);
        assert_eq!(fx.record().receipt(), None);
        assert!(fx.charged());
        fx.assert_no_release();
    }

    fx.clear(Fault::EventsMalformed);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Qualified);
    assert_eq!(fx.actor().receipt(ID).unwrap(), Some(receipt));
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 1);
}

#[tokio::test(start_paused = true)]
async fn missing_live_owner_provenance_holds_charge_as_unknown_and_recovers_on_retry() {
    // Case 1: missing owner_provenance on a live sample at Phase::Empty
    // staging must be treated as Unknown (no quarantine, no staged release),
    // then cleanly qualify once provenance is readable again.
    let mut fx = Fixture::new();
    fx.start();
    fx.report(Peer::Valid).await;
    fx.to(Phase::Empty);
    fx.fault(Fault::MissingOwnerProvenance);
    for _ in 0..3 {
        assert_eq!(fx.step(), None);
        assert!(fx.actor().live.as_ref().unwrap().pending.is_none());
        assert_eq!(fx.record().phase, Phase::Empty);
        assert_eq!(fx.record().receipt(), None);
        assert!(fx.charged());
        fx.assert_no_release();
    }
    fx.clear(Fault::MissingOwnerProvenance);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Qualified);
    assert_eq!(fx.actor().receipt(ID).unwrap(), Some(receipt));
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 1);

    // Case 2: missing owner_provenance on retry of a rolled-back pending
    // terminal write must keep live.pending and the SQLite charge intact
    // (never permanent quarantine), then qualify once provenance returns.
    let mut fx = Fixture::new();
    fx.start();
    fx.report(Peer::Valid).await;
    fx.to(Phase::Empty);
    assert_eq!(fx.step(), None); // Stage Terminal(Qualified) in live.pending.
    fx.actor()
        .journal
        .fault(Phase::Terminal, CommitFault::Before);
    assert_eq!(fx.actor().step(), Err(Error::Storage));
    assert_eq!(fx.record().phase, Phase::Empty);
    assert_eq!(fx.record().receipt(), None);
    assert!(fx.charged());
    fx.assert_no_release();

    fx.fault(Fault::MissingOwnerProvenance);
    for _ in 0..3 {
        assert_eq!(fx.actor().step().unwrap(), None);
        assert!(fx.actor().live.as_ref().unwrap().pending.is_some());
        assert_eq!(fx.record().phase, Phase::Empty);
        assert_eq!(fx.record().receipt(), None);
        assert!(fx.charged());
        fx.assert_no_release();
    }
    fx.clear(Fault::MissingOwnerProvenance);
    let receipt = fx.finish();
    assert_eq!(receipt.disposition(), Disposition::Qualified);
    assert_eq!(fx.actor().receipt(ID).unwrap(), Some(receipt));
    assert!(!fx.charged());
    fx.assert_count(Effect::Release, 1);
    fx.assert_count(Effect::Remove, 1);
}
