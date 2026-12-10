use super::*;

#[tokio::test(start_paused = true)]
async fn stalled_peer_is_bounded_and_pressure_is_sampled_while_waiting() {
    let mut stalled = Fake {
        replies: None,
        ..Fake::default()
    };
    assert_eq!(
        Box::pin(stalled.run()).await.paused,
        Err(Failure::Paused(PausedCheck::QmpChannel {
            step: PausedQmpStep::Greeting,
            error: ChannelError::Timeout,
        }))
    );
    assert!(stalled.live_calls.get() > 5);
    assert!(!stalled.release.charge_retained);

    let mut pressured = Fake {
        replies: None,
        live_override: Some((5, |sample| sample.idle = false)),
        ..Fake::default()
    };
    assert_eq!(
        Box::pin(pressured.run()).await.paused,
        Err(Failure::OwnerActive)
    );
    assert!(
        pressured
            .steps()
            .ends_with(&[Step::Stop, Step::Reopen, Step::Settle])
    );
}

#[tokio::test(start_paused = true)]
async fn live_pressure_and_freshness_gate_creation_resume_and_prelaunch() {
    let mut before_claim = Fake {
        live_override: Some((0, |sample| {
            sample.limits.outer_caller_free_bytes = OUTER_FLOOR;
        })),
        ..Fake::default()
    };
    assert_eq!(
        Box::pin(before_claim.run()).await.paused,
        Err(Failure::Refused(DISK))
    );
    assert_eq!(before_claim.steps(), [Step::ProveContract]);

    let mut before_create = Fake {
        live_override: Some((1, |sample| sample.whpx = false)),
        ..Fake::default()
    };
    assert_eq!(
        Box::pin(before_create.run()).await.paused,
        Err(Failure::Refused(NativeRefusal::WhpxUnverified))
    );
    assert!(!before_create.steps().contains(&Step::Create));

    let mut before_resume = Fake {
        live_override: Some((3, |sample| {
            sample.captured -= FRESHNESS + Duration::from_millis(1);
        })),
        ..Fake::default()
    };
    assert_eq!(
        Box::pin(before_resume.run()).await.paused,
        Err(Failure::reserve(
            ReserveStep::PreResume,
            ReserveCheck::SampleStale {
                age_ms: 5001,
                limit_ms: 5000
            },
        ))
    );
    assert!(!before_resume.steps().contains(&Step::Resume));

    let mut after_prelaunch = Fake {
        live_override: Some((6, |sample| sample.available_ram_bytes = RAM_RESERVE)),
        ..Fake::default()
    };
    assert_eq!(
        Box::pin(after_prelaunch.run()).await.paused,
        Err(ram_refusal(ReserveStep::Monitoring, RAM_RESERVE))
    );
    assert!(!after_prelaunch.steps().contains(&Step::VerifyOpens));
    assert!(!after_prelaunch.release.charge_retained);
}

#[tokio::test(start_paused = true)]
async fn owner_activity_during_a_stalled_live_phase_refuses_and_stops() {
    for step in [
        Step::Create,
        Step::InspectChild,
        Step::Resume,
        Step::VerifyOpens,
        Step::VerifyWhpx,
    ] {
        let mut host = Fake {
            stall_at: Some(step),
            owner_active_at: Some(step),
            ..Fake::default()
        };
        let start = Tick::now();
        let result = Box::pin(host.run()).await;
        assert_eq!(result.paused, Err(Failure::OwnerActive), "{step:?}");
        assert_eq!(result.release, StopDisposition::DirtyRelease);
        assert!(Tick::now() - start < BUDGET);
        assert!(
            host.steps()
                .ends_with(&[step, Step::Stop, Step::Reopen, Step::Settle])
        );
    }
}

#[tokio::test(start_paused = true)]
async fn slow_proof_is_cut_off_before_next_stage_and_before_success() {
    for proof in [Step::VerifyOpens, Step::VerifyWhpx] {
        let mut host = Fake {
            slow_at: Some(proof),
            ..Fake::default()
        };
        let started = Tick::now();
        let expected = if proof == Step::VerifyWhpx {
            Failure::Paused(PausedCheck::QmpChannel {
                step: PausedQmpStep::QueryAccelerators,
                error: ChannelError::Timeout,
            })
        } else {
            Failure::Timeout
        };
        assert_eq!(Box::pin(host.run()).await.paused, Err(expected));
        assert!(Tick::now() - started < BUDGET * 2);
        assert!(
            host.steps()
                .ends_with(&[proof, Step::Stop, Step::Reopen, Step::Settle])
        );
    }
}

#[tokio::test]
async fn immediate_proof_completion_cannot_hide_new_owner_activity() {
    for proof in [Step::VerifyOpens, Step::VerifyWhpx] {
        let mut host = Fake {
            owner_active_at: Some(proof),
            ..Fake::default()
        };
        assert_eq!(Box::pin(host.run()).await.paused, Err(Failure::OwnerActive));
        assert!(
            host.steps()
                .ends_with(&[proof, Step::Stop, Step::Reopen, Step::Settle])
        );
    }
}

async fn assert_due_pressure_precedes_proof_release(proof: Step) {
    let mut host = Fake {
        proof_workspace_at: Some(proof),
        ..Fake::default()
    };
    let mut trial = Box::pin(host.run());
    let mut ctx = Context::from_waker(std::task::Waker::noop());
    assert!(trial.as_mut().poll(&mut ctx).is_pending());

    // Both timers mature before the next poll, well inside the cutoff.
    // The proof would restore RAM on its completion poll.
    tokio::time::advance(PRESSURE_INTERVAL + Duration::from_millis(50)).await;
    assert_eq!(
        trial.await,
        TrialResult {
            paused: Err(ram_refusal(ReserveStep::Monitoring, RAM_RESERVE)),
            release: StopDisposition::DirtyRelease,
            snapshot: None,
        }
    );
    assert!(
        host.steps()
            .ends_with(&[proof, Step::Stop, Step::Reopen, Step::Settle])
    );
}

#[tokio::test(start_paused = true)]
async fn due_pressure_precedes_consumer_open_workspace_release() {
    assert_due_pressure_precedes_proof_release(Step::VerifyOpens).await;
}

#[tokio::test(start_paused = true)]
async fn due_pressure_precedes_whpx_workspace_release() {
    assert_due_pressure_precedes_proof_release(Step::VerifyWhpx).await;
}

#[tokio::test(start_paused = true)]
async fn due_pressure_precedes_qmp_greeting_and_capabilities_write() {
    let mut host = Fake {
        greeting_delay: Some(PRESSURE_INTERVAL),
        // The first sample scheduled while awaiting the greeting sees input.
        live_override: Some((5, |sample| sample.idle = false)),
        ..Fake::default()
    };
    let mut trial = Box::pin(host.run());
    let mut ctx = Context::from_waker(std::task::Waker::noop());
    assert!(trial.as_mut().poll(&mut ctx).is_pending());

    tokio::time::advance(PRESSURE_INTERVAL + Duration::from_millis(50)).await;
    assert_eq!(
        trial.await,
        TrialResult {
            paused: Err(Failure::OwnerActive),
            release: StopDisposition::DirtyRelease,
            snapshot: None,
        }
    );
    assert!(host.written.borrow().is_empty());
    assert!(
        host.steps()
            .ends_with(&[Step::Resume, Step::Stop, Step::Reopen, Step::Settle])
    );
}

const INDEPENDENT_READY_AT: Duration = Duration::from_micros(250_100);

async fn assert_independently_ready_proof_refuses(proof: Step) {
    // At the signal the monotonic deadline has passed, but Tokio's rounded
    // timer has not reached its millisecond tick yet.
    tokio::time::advance(Duration::from_micros(500)).await;
    let (signal, receiver) = tokio::sync::oneshot::channel();
    let mut host = Fake {
        proof_notification: Some(ProofNotification {
            step: proof,
            receiver: RefCell::new(Some(receiver)),
        }),
        ..Fake::default()
    };
    let (result, ()) = tokio::join!(biased; host.run(), async {
        tokio::time::advance(INDEPENDENT_READY_AT).await;
        let _ = signal.send(());
    });
    assert_eq!(
        result,
        TrialResult {
            paused: Err(ram_refusal(ReserveStep::Monitoring, RAM_RESERVE)),
            release: StopDisposition::DirtyRelease,
            snapshot: None,
        }
    );
    assert!(
        host.steps()
            .ends_with(&[proof, Step::Stop, Step::Reopen, Step::Settle])
    );
}

#[tokio::test(start_paused = true)]
async fn independently_ready_consumer_open_refuses_before_releasing_ram() {
    Box::pin(assert_independently_ready_proof_refuses(Step::VerifyOpens)).await;
}

#[tokio::test(start_paused = true)]
async fn independently_ready_whpx_refuses_before_releasing_ram() {
    Box::pin(assert_independently_ready_proof_refuses(Step::VerifyWhpx)).await;
}

#[tokio::test(start_paused = true)]
async fn independently_ready_greeting_refuses_without_qmp_writes() {
    use tokio::io::AsyncWriteExt;

    tokio::time::advance(Duration::from_micros(500)).await;
    let (reader, mut peer) = tokio::io::duplex(4096);
    let mut host = Fake {
        reader_override: RefCell::new(Some(Box::new(reader))),
        live_override: Some((5, |sample| sample.idle = false)),
        ..Fake::default()
    };
    let (result, ()) = tokio::join!(biased; host.run(), async {
        tokio::time::advance(INDEPENDENT_READY_AT).await;
        let replies = format!("{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n");
        let _ = peer.write_all(replies.as_bytes()).await;
    });
    assert_activity_refusal_without_qmp_writes(&host, &result);
}

#[tokio::test(start_paused = true)]
async fn due_pressure_between_qmp_read_and_write_in_one_poll_refuses() {
    let replies = format!("{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n");
    let mut host = Fake {
        reader_override: RefCell::new(Some(Box::new(AdvancingGreeting {
            elapsed: Some(INDEPENDENT_READY_AT),
            replies: Cursor::new(replies.into_bytes()),
        }))),
        live_override: Some((5, |sample| sample.idle = false)),
        ..Fake::default()
    };
    let result = Box::pin(host.run()).await;
    assert_activity_refusal_without_qmp_writes(&host, &result);
}

fn assert_activity_refusal_without_qmp_writes(host: &Fake, result: &TrialResult) {
    assert_eq!(
        *result,
        TrialResult {
            paused: Err(Failure::OwnerActive),
            release: StopDisposition::DirtyRelease,
            snapshot: None,
        }
    );
    assert!(host.written.borrow().is_empty());
    assert!(
        host.steps()
            .ends_with(&[Step::Resume, Step::Stop, Step::Reopen, Step::Settle])
    );
}

const EXPIRED_AFTER: Duration = Duration::from_millis(11);

#[tokio::test(start_paused = true)]
async fn expiring_observation_gates_the_first_resume_poll() {
    for (lag, resumed) in [
        (Duration::from_millis(9), true),
        (OBSERVATION_REMAINING, false),
        (EXPIRED_AFTER, false),
    ] {
        let mut host = Fake {
            expiring_sample: Some(3),
            pre_resume_lag: Some(lag),
            ..Fake::default()
        };
        assert_eq!(
            Box::pin(host.run()).await,
            TrialResult {
                paused: Err(Failure::OwnerActive),
                release: StopDisposition::DirtyRelease,
                snapshot: None,
            },
        );
        let steps = host.steps();
        assert_eq!(steps.contains(&Step::Resume), resumed, "{lag:?}");
        assert!(steps.ends_with(&[Step::Stop, Step::Reopen, Step::Settle]));
    }
}

#[tokio::test(start_paused = true)]
async fn expiring_observation_gates_proof_completion_and_pause_acceptance() {
    for (proof, sample_call) in [(Step::VerifyWhpx, 6), (Step::VerifyOpens, 7)] {
        let (signal, receiver) = tokio::sync::oneshot::channel();
        let mut host = Fake {
            expiring_sample: Some(sample_call),
            proof_notification: Some(ProofNotification {
                step: proof,
                receiver: RefCell::new(Some(receiver)),
            }),
            ..Fake::default()
        };
        let (result, ()) = tokio::join!(biased; host.run(), async {
            tokio::time::advance(EXPIRED_AFTER).await;
            let _ = signal.send(());
        });
        // The proof holds simulated RAM until its completion poll. A
        // replacement observation must see that RAM before it is released.
        assert_eq!(
            result,
            TrialResult {
                paused: Err(ram_refusal(ReserveStep::Monitoring, RAM_RESERVE)),
                release: StopDisposition::DirtyRelease,
                snapshot: None,
            },
            "{proof:?}",
        );
        assert!(
            host.steps()
                .ends_with(&[proof, Step::Stop, Step::Reopen, Step::Settle])
        );
    }
}

#[tokio::test(start_paused = true)]
async fn expiring_observation_while_a_proof_returns_ready_requires_resampling() {
    let cancel = Shutdown::default();
    let now = Tick::now();
    let captured = now - FRESHNESS.checked_sub(OBSERVATION_REMAINING).unwrap();
    let gate = LivePoll::new(
        &cancel,
        &|_| Err(Failure::OwnerActive),
        Freshness::new(captured, now, now + BUDGET),
    );
    let result = gate
        .watch(poll_fn(|cx| {
            // Start the poll with valid evidence, then cross expiry before
            // the result is available to the accepting caller.
            let _ = std::pin::pin!(tokio::time::advance(EXPIRED_AFTER)).poll(cx);
            Poll::Ready(Ok(()))
        }))
        .await;
    assert_eq!(result, Err(Failure::OwnerActive));
}

#[tokio::test(start_paused = true)]
async fn expiring_observation_in_the_final_sample_prevents_accepting_pause() {
    let mut host = Fake {
        live_override: Some((8, |sample| sample.captured -= FRESHNESS)),
        ..Fake::default()
    };
    assert_eq!(
        Box::pin(host.run()).await,
        TrialResult {
            paused: Err(Failure::reserve(
                ReserveStep::Monitoring,
                ReserveCheck::SampleStale {
                    age_ms: 5000,
                    limit_ms: 5000
                },
            )),
            release: StopDisposition::DirtyRelease,
            snapshot: None,
        },
    );
    assert!(
        host.steps()
            .ends_with(&[Step::VerifyOpens, Step::Stop, Step::Reopen, Step::Settle])
    );
}

#[tokio::test(start_paused = true)]
async fn expiring_observation_prevents_a_qmp_command_after_readiness() {
    let replies = format!("{GREETING}\n{CAPABILITIES}\n{PRELAUNCH}\n");
    let mut host = Fake {
        reader_override: RefCell::new(Some(Box::new(AdvancingGreeting {
            elapsed: Some(EXPIRED_AFTER),
            replies: Cursor::new(replies.into_bytes()),
        }))),
        expiring_sample: Some(4),
        live_override: Some((5, |sample| sample.idle = false)),
        ..Fake::default()
    };
    let result = Box::pin(host.run()).await;
    assert_activity_refusal_without_qmp_writes(&host, &result);
}

#[tokio::test(start_paused = true)]
async fn a_queued_qmp_write_cannot_outlive_its_observation_or_pressure_deadline() {
    for (expiring_sample, lag) in [
        (Some(4), EXPIRED_AFTER),
        (None, PRESSURE_INTERVAL + Duration::from_millis(1)),
    ] {
        let mut host = Fake {
            expiring_sample,
            queued_write_lag: Some(lag),
            ..Fake::default()
        };
        assert_eq!(
            Box::pin(host.run()).await,
            TrialResult {
                paused: Err(Failure::Paused(PausedCheck::QmpChannel {
                    step: PausedQmpStep::Capabilities,
                    error: ChannelError::Io,
                })),
                release: StopDisposition::DirtyRelease,
                snapshot: None,
            }
        );
        assert!(host.written.borrow().is_empty());
        assert!(
            host.steps()
                .ends_with(&[Step::Resume, Step::Stop, Step::Reopen, Step::Settle])
        );
    }
}

#[test]
fn a_qmp_producer_waiting_for_dispatch_does_not_enqueue_past_cutoff() {
    use std::{sync::mpsc, thread};

    let dispatch = Arc::new(DispatchGate::default());
    let (locked, check_locked) = mpsc::channel();
    let (attempt, check_attempt) = mpsc::channel();
    let bound = Duration::from_secs(5);
    let worker_gate = dispatch.clone();
    let worker = thread::spawn(move || {
        worker_gate.state.send_modify(|_| {
            locked.send(()).unwrap();
            check_attempt.recv_timeout(bound).unwrap();
            thread::sleep(Duration::from_millis(90));
        });
    });
    check_locked.recv_timeout(bound).unwrap();
    let start = Tick::now();
    let cancel = Shutdown::default();
    let live = LivePoll::new(
        &cancel,
        &|_| Ok(Tick::now()),
        Freshness::new(start, start, start + Duration::from_millis(40)),
    );
    let mut writer = LiveWriter {
        stream: LiveIo {
            gate: &live,
            inner: Vec::new(),
        },
        dispatch: &dispatch,
    };
    attempt.send(()).unwrap();
    let outcome = Pin::new(&mut writer).poll_write(
        &mut Context::from_waker(std::task::Waker::noop()),
        b"fixture",
    );
    worker.join().unwrap();
    assert!(
        matches!(outcome, Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::PermissionDenied)
    );
    assert!(writer.stream.inner.is_empty());
    assert_eq!(live.refused.get(), Some(Failure::Timeout));
    assert_eq!(dispatch.current(), Dispatch::Idle);
}

#[tokio::test(start_paused = true)]
async fn dispatch_reports_arm_refusal_and_expiry_without_submitting_bytes() {
    for expected in [
        ReserveCheck::DispatchArmRefused,
        ReserveCheck::DispatchWindowExpired { overdue_ms: 2 },
    ] {
        let start = Tick::now();
        let cancel = Shutdown::default();
        let gate = LivePoll::new(
            &cancel,
            &|_| Ok(Tick::now()),
            Freshness::new(start, start, start + BUDGET),
        );
        let dispatch = DispatchGate::default();
        if expected == ReserveCheck::DispatchArmRefused {
            // The locked worker clock rejects the observation as future.
            *dispatch.test.clock.lock().unwrap() =
                Some((start - Duration::from_millis(1)).into_std());
        } else {
            // A previously armed command cannot use the still fresh sample
            // to extend its shorter write deadline.
            *dispatch.test.clock.lock().unwrap() = Some(start.into_std());
            dispatch
                .arm_until(
                    start.into_std(),
                    Some((start + Duration::from_millis(1)).into_std()),
                )
                .unwrap();
            tokio::time::advance(Duration::from_millis(3)).await;
        }

        let mut writer = LiveWriter {
            stream: LiveIo {
                gate: &gate,
                inner: Vec::new(),
            },
            dispatch: &dispatch,
        };
        let outcome = Pin::new(&mut writer).poll_write(
            &mut Context::from_waker(std::task::Waker::noop()),
            b"fixture",
        );
        assert!(
            matches!(outcome, Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::PermissionDenied)
        );
        assert!(writer.stream.inner.is_empty());
        assert_eq!(
            gate.refused.get(),
            Some(Failure::reserve(ReserveStep::Dispatch, expected))
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_healthy_delayed_greeting_arms_from_fresh_evidence_at_dispatch() {
    let mut host = Fake {
        greeting_delay: Some(PRESSURE_INTERVAL + Duration::from_millis(50)),
        ..Fake::default()
    };
    assert_eq!(Box::pin(host.run()).await.paused, Ok(()));
    assert_eq!(
        host.written.borrow().as_slice(),
        b"{\"execute\":\"qmp_capabilities\",\"id\":1}\r\n{\"execute\":\"query-status\",\"id\":2}\r\n"
    );
}
