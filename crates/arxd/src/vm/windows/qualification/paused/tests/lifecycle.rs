use super::*;

#[tokio::test]
async fn exact_recipe_and_qmp_pause_require_custody_and_settle() {
    let mut host = Fake::default();
    let result = Box::pin(host.run()).await;
    assert_eq!(
        result,
        TrialResult {
            paused: Ok(()),
            release: StopDisposition::DirtyRelease,
            snapshot: None,
        }
    );
    assert_eq!(host.live_calls.get(), 9);
    assert_eq!(
        host.steps(),
        [
            Step::ProveContract,
            Step::Claim,
            Step::Create,
            Step::InspectChild,
            Step::Resume,
            Step::VerifyWhpx,
            Step::VerifyOpens,
            Step::Stop,
            Step::Reopen,
            Step::Settle,
        ]
    );
    assert!(host.opened_channels.borrow().is_empty());
    assert_eq!(
        host.completed_phases.get(),
        PausedCompleted {
            suspended_child: true,
            prelaunch: true,
            bundle_inventory: true,
        }
    );
    assert_eq!(host.written.borrow().as_slice(),
        b"{\"execute\":\"qmp_capabilities\",\"id\":1}\r\n{\"execute\":\"query-status\",\"id\":2}\r\n");
    assert!(!host.release.charge_retained);
}

#[tokio::test]
async fn missing_contract_and_claim_refuse_before_create() {
    for (step, reason) in [(Step::ProveContract, DISTRIBUTION), (Step::Claim, DISK)] {
        let mut host = Fake {
            fail: Some((step, reason)),
            ..Fake::default()
        };
        let result = Box::pin(host.run()).await;
        assert_eq!(result.paused, Err(Failure::Refused(reason)));
        let expected = match step {
            Step::ProveContract => vec![Step::ProveContract],
            _ => vec![Step::ProveContract, Step::Claim],
        };
        assert_eq!(host.steps(), expected);
        assert!(!host.release.charge_retained);
    }
}

#[tokio::test]
async fn failed_creation_assignment_or_resume_stops_without_qmp() {
    for step in [Step::Create, Step::InspectChild, Step::Resume] {
        let mut host = Fake {
            fail: Some((step, JOB)),
            ..Fake::default()
        };
        assert_eq!(
            Box::pin(host.run()).await.paused,
            Err(Failure::Refused(JOB))
        );
        assert!(
            host.steps()
                .ends_with(&[Step::Stop, Step::Reopen, Step::Settle])
        );
        assert_eq!(host.steps().contains(&Step::Resume), step == Step::Resume);
        assert!(host.written.borrow().is_empty());
        assert!(!host.release.charge_retained);
    }
}

#[tokio::test]
async fn prelaunch_status_still_requires_inventory_recheck() {
    let mut host = Fake {
        fail: Some((Step::VerifyOpens, OPENS)),
        ..Fake::default()
    };
    let result = Box::pin(host.run()).await;
    assert_eq!(result.paused, Err(Failure::Refused(OPENS)));
    assert_eq!(result.release, StopDisposition::DirtyRelease);
    assert!(
        host.steps()
            .ends_with(&[Step::VerifyOpens, Step::Stop, Step::Reopen, Step::Settle])
    );
}

#[tokio::test]
async fn preflight_capability_cannot_substitute_for_whpx_initialization() {
    let refusal = NativeRefusal::WhpxUnverified;
    let mut host = Fake {
        fail: Some((Step::VerifyWhpx, refusal)),
        ..Fake::default()
    };
    assert_eq!(
        Box::pin(host.run()).await.paused,
        Err(Failure::Refused(refusal))
    );
    assert!(host.steps().ends_with(&[
        Step::Resume,
        Step::VerifyWhpx,
        Step::Stop,
        Step::Reopen,
        Step::Settle
    ]));
    assert!(!host.steps().contains(&Step::VerifyOpens));
    assert_eq!(
        host.completed_phases.get(),
        PausedCompleted {
            suspended_child: true,
            prelaunch: false,
            bundle_inventory: false,
        }
    );
}

#[tokio::test]
async fn cancellation_before_claim_and_after_resume_suppresses_qmp() {
    let mut cancelled = Fake::default();
    cancelled.cancel.cancel();
    assert_eq!(
        Box::pin(cancelled.run()).await.paused,
        Err(Failure::Cancelled)
    );
    assert!(cancelled.steps().is_empty());

    let mut after_resume = Fake {
        qmp: FakeQmp {
            cancel_on_resume: true,
            ..FakeQmp::default()
        },
        ..Fake::default()
    };
    assert_eq!(
        Box::pin(after_resume.run()).await.paused,
        Err(Failure::Cancelled)
    );
    assert!(
        after_resume
            .steps()
            .ends_with(&[Step::Stop, Step::Reopen, Step::Settle])
    );
    assert!(after_resume.written.borrow().is_empty());
}

#[tokio::test(start_paused = true)]
async fn missing_or_late_release_proof_keeps_the_slot_charged() {
    for stop in [
        Stop::ChildAlive,
        Stop::SupervisorLost,
        Stop::WorkerAlive,
        Stop::Late,
    ] {
        let mut host = Fake {
            release: FakeRelease {
                stop,
                ..FakeRelease::default()
            },
            ..Fake::default()
        };
        assert_eq!(
            Box::pin(host.run()).await.release,
            StopDisposition::ChargedQuarantine
        );
        assert!(!host.steps().contains(&Step::Reopen));
        assert!(host.release.charge_retained);
    }
    for (reopen, late_reopen) in [(false, false), (true, true)] {
        let mut host = Fake {
            release: FakeRelease {
                reopen,
                late_reopen,
                ..FakeRelease::default()
            },
            ..Fake::default()
        };
        assert_eq!(
            Box::pin(host.run()).await.release,
            StopDisposition::ChargedQuarantine
        );
        assert!(host.steps().contains(&Step::Reopen));
        assert!(host.release.charge_retained);
    }
}

#[tokio::test(start_paused = true)]
async fn timely_settlement_releases_the_charge_after_live_deadlines() {
    for (lag, expiring, cutoff) in [
        (9, true, 1000),
        (10, true, 1000),
        (251, false, 1000),
        (21, false, 20),
    ] {
        let (release, proof) = tokio::sync::oneshot::channel();
        let mut host = Fake {
            expiring_sample: expiring.then_some(8),
            live_override: Some((9, |sample| sample.idle = false)),
            proof_notification: Some(ProofNotification {
                step: Step::Reopen,
                receiver: RefCell::new(Some(proof)),
            }),
            ..Fake::default()
        };
        // Start exclusive reopen before advancing time. The live deadline
        // can pass while the independent settlement deadline is still open.
        let (result, ()) = tokio::join!(
            biased;
            host.run_for(Duration::from_millis(cutoff)),
            async {
                tokio::time::advance(Duration::from_millis(lag)).await;
                release.send(()).unwrap();
            }
        );
        assert_eq!(result.paused, Ok(()));
        assert_eq!(result.release, StopDisposition::DirtyRelease);
        assert!(
            host.steps()
                .ends_with(&[Step::Stop, Step::Reopen, Step::Settle])
        );
        assert!(!host.release.charge_retained);
        assert_eq!(host.live_calls.get(), 9);
    }
}

#[tokio::test(start_paused = true)]
async fn dropping_pending_trial_stops_and_quarantines_every_charged_phase() {
    for (stall_at, last_before_stop) in [
        (Some(Step::Claim), Step::Claim),
        (Some(Step::Create), Step::Create),
        (Some(Step::InspectChild), Step::InspectChild),
        (Some(Step::Resume), Step::Resume),
        (None, Step::Resume), // No greeting arrives.
        (Some(Step::VerifyOpens), Step::VerifyOpens),
        (Some(Step::VerifyWhpx), Step::VerifyWhpx),
        (Some(Step::Stop), Step::Stop),
        (Some(Step::Reopen), Step::Reopen),
    ] {
        let mut host = Fake {
            stall_at,
            ..Fake::default()
        };
        if stall_at.is_none() {
            host.replies = None;
        }
        let mut trial = Box::pin(host.run());
        let mut ctx = Context::from_waker(std::task::Waker::noop());
        assert!(trial.as_mut().poll(&mut ctx).is_pending(), "{stall_at:?}");
        drop(trial);

        let steps = host.steps();
        let before_settle = steps
            .strip_suffix(&[Step::Settle])
            .expect("quarantine recorded");
        assert_eq!(steps.iter().filter(|&&step| step == Step::Stop).count(), 1);
        if matches!(last_before_stop, Step::Stop | Step::Reopen) {
            assert_eq!(before_settle.last(), Some(&last_before_stop));
        } else {
            assert!(before_settle.ends_with(&[last_before_stop, Step::Stop]));
        }
        assert!(host.release.charge_retained, "{stall_at:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_during_a_pending_claim_or_proof_settles_release() {
    for step in [Step::Claim, Step::VerifyOpens] {
        let mut host = Fake {
            stall_at: Some(step),
            ..Fake::default()
        };
        let cancel = host.cancel.clone();
        let mut trial = Box::pin(host.run());
        let mut ctx = Context::from_waker(std::task::Waker::noop());
        assert!(trial.as_mut().poll(&mut ctx).is_pending());
        cancel.cancel();
        assert_eq!(
            trial.await,
            TrialResult {
                paused: Err(Failure::Cancelled),
                release: StopDisposition::DirtyRelease,
                snapshot: None,
            }
        );
        assert!(
            host.steps()
                .ends_with(&[step, Step::Stop, Step::Reopen, Step::Settle])
        );
        assert!(!host.release.charge_retained);
    }
}
