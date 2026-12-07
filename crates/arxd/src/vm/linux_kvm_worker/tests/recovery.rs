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
