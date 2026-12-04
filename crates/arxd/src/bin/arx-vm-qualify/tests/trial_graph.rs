//! Stage ordering, dispatch, cancellation, teardown, and finish.

use super::*;

/// What a tripped `Switch` clock reports.
#[derive(Clone, Copy)]
enum Trip {
    /// Time jumps to this instant.
    Time(Instant2),
    /// Cancellation is requested.
    Cancel,
}

/// Reads `T0` until a collector hook trips it, independent of how many
/// times the driver reads the clock.
struct Switch {
    tripped: Rc<Cell<bool>>,
    trip: Trip,
}

impl Clock for Switch {
    fn now(&self) -> Instant2 {
        match (self.tripped.get(), self.trip) {
            (true, Trip::Time(later)) => later,
            _ => T0,
        }
    }

    fn cancelled(&self) -> bool {
        self.tripped.get() && matches!(self.trip, Trip::Cancel)
    }
}

const OVER_BUDGET: Instant2 = Instant2 {
    utc: T0.utc + MAX_TRIAL_MS / 1000 + 1,
    mono_ms: MAX_TRIAL_MS + 1000,
};

#[test]
fn stage_tables_are_closed_and_class_specific() {
    let shared = &stages(Class::Test)[..15];
    for class in [Class::Test, Class::StaticOrigin, Class::Docker] {
        let sequence = stages(class);
        assert_eq!(&sequence[..15], shared);
        assert_eq!(sequence.last(), Some(&Stage::Cleanup));
        let end = sequence.len() - 1;
        if class == Class::Test {
            assert_eq!(
                &sequence[end - 4..end],
                &[
                    Stage::UbuntuRecipe,
                    Stage::UbuntuInstalledEndpoint,
                    Stage::WindowsRecipe,
                    Stage::WindowsInstalledEndpoint,
                ]
            );
        } else {
            assert_eq!(sequence[end - 1], Stage::InstalledGuestEndpoint);
        }
        for (index, stage) in sequence.iter().enumerate() {
            assert_eq!(position(class, *stage), Some(index), "no duplicate stages");
            assert!(stage.file().required(class));
        }
    }
    for (class, own, foreign) in [
        (
            Class::Test,
            Stage::RestrictedTestNetwork,
            Stage::PublicIpv4Network,
        ),
        (Class::Test, Stage::WindowsRecipe, Stage::StaticWebRecipe),
        (
            Class::StaticOrigin,
            Stage::RestrictedOriginNetwork,
            Stage::RestrictedTestNetwork,
        ),
        (
            Class::StaticOrigin,
            Stage::StaticWebRecipe,
            Stage::DockerRecipe,
        ),
        (
            Class::Docker,
            Stage::PublicIpv4Network,
            Stage::RestrictedOriginNetwork,
        ),
        (Class::Docker, Stage::DockerRecipe, Stage::UbuntuRecipe),
    ] {
        assert!(position(class, own).is_some());
        assert!(position(class, foreign).is_none());
        assert!(!foreign.file().required(class));
    }
    // The first trial is diskless and networkless, paused until consumer opens.
    for stage in [
        Stage::SuspendedChild,
        Stage::QemuPrelaunchPause,
        Stage::HeldBundleInventory,
    ] {
        assert_eq!(stage.confinement(), Some(EffectPlan::CONFINED));
    }
    for stage in [Stage::FirstGuestExecution, Stage::SupervisorLossRelease] {
        let limit = stage.confinement().unwrap();
        assert!(!limit.paused && limit.disks == 0 && !limit.network);
    }
    assert_eq!(Stage::DisposableStore.kind(), StageKind::Store);
    assert!(shared[..6].iter().all(|s| s.kind() == StageKind::Baseline));
    assert!(shared[7..].iter().all(|s| s.kind() == StageKind::Effect));
    assert_eq!(FileKind::Inputs.name(), "inputs.json");
    assert_eq!(
        FileKind::NetworkPublicIpv4.name(),
        "network-public-ipv4.json"
    );
}

#[test]
fn a_projection_and_an_unimplemented_row_do_not_dispatch_again() {
    let mut trial = fixture(Class::Test);
    let mut collectors = Script {
        project: Some(Stage::QemuPrelaunchPause),
        unavailable: Some(Stage::HeldBundleInventory),
        ..Script::default()
    };
    trial.drive(&mut collectors, &Script2::fixed(T0));
    assert!(collectors.calls.contains(&Stage::QemuPrelaunchPause));
    assert!(!collectors.calls.contains(&Stage::HeldBundleInventory));
    assert_eq!(collectors.effects, 1);
    assert_eq!(collectors.cleanups, [1]);
    assert_eq!(trial.blocked_at(), Some(Stage::HeldBundleInventory));
    assert!(trial.records().iter().any(|record| {
        record.stage == Stage::HeldBundleInventory && record.result == StageResult::Unimplemented
    }));
}

#[test]
fn every_non_passing_stage_blocks_later_work_but_cleanup_still_settles() {
    let sequence = stages(Class::Test);
    for (index, stage) in sequence[..sequence.len() - 1].iter().enumerate() {
        for result in [
            StageResult::Failed(Diagnostic::ObservationInvalid),
            StageResult::Inconclusive(Diagnostic::ObservationInvalid),
            StageResult::Unimplemented,
        ] {
            let mut trial = fixture(Class::Test);
            let mut script = Script::failing(*stage, result.clone());
            trial.drive(&mut script, &Script2::fixed(T0));
            assert_eq!(trial.blocked_at(), Some(*stage), "{stage:?} {result:?}");
            assert_eq!(script.calls, sequence[..=index], "no later work");
            let effects = u16::try_from(
                sequence[..=index]
                    .iter()
                    .filter(|s| s.kind() == StageKind::Effect)
                    .count(),
            )
            .unwrap();
            assert_eq!(script.effects, effects);
            assert_eq!(script.cleanups, [effects], "cleanup runs exactly once");
            assert_eq!(trial.records().last().unwrap().stage, Stage::Cleanup);
            let summary = trial.incomplete();
            assert_eq!(summary.blocked_at, Some(*stage));
            assert_eq!(summary.unattempted, sequence[index + 1..sequence.len() - 1]);
            assert!(matches!(
                trial.finish(&Script2::fixed(DONE)),
                Err(RunError::Incomplete)
            ));
        }
    }
}

#[test]
fn a_passed_but_invalid_observation_blocks_before_any_effect() {
    let mut trial = fixture(Class::Test);
    let mut script = Script::failing(
        Stage::ActivityReservesBaseline,
        StageResult::Passed(Observation::Activity {
            console_idle: false,
            active_cpus: 8,
            available_ram_bytes: 32 * GIB,
            owner_ram_reserve_bytes: RAM_RESERVE,
            owner_cpu_reserve: 4,
        }),
    );
    trial.drive(&mut script, &Script2::fixed(T0));
    assert_eq!(trial.blocked_at(), Some(Stage::ActivityReservesBaseline));
    assert_eq!(script.effects, 0);
    assert!(!script.calls.contains(&Stage::DisposableStore));
}

#[test]
fn effects_need_the_store_proof_before_dispatch() {
    // A failing store collector blocks every effect: zero dispatch.
    let mut trial = fixture(Class::Test);
    let mut script = Script::failing(Stage::DisposableStore, StageResult::Unimplemented);
    trial.drive(&mut script, &Script2::fixed(T0));
    assert_eq!(trial.blocked_at(), Some(Stage::DisposableStore));
    assert_eq!(script.effects, 0);
    assert_eq!(script.cleanups, [0]);
}

#[test]
fn confinement_is_checked_before_the_effect_dispatches() {
    for (stage, plan, dispatched_before) in [
        (
            Stage::SuspendedChild,
            EffectPlan {
                paused: false,
                ..EffectPlan::CONFINED
            },
            0,
        ),
        (
            Stage::SuspendedChild,
            EffectPlan {
                disks: 1,
                ..EffectPlan::CONFINED
            },
            0,
        ),
        (
            Stage::SuspendedChild,
            EffectPlan {
                network: true,
                ..EffectPlan::CONFINED
            },
            0,
        ),
        (
            Stage::HeldBundleInventory,
            EffectPlan {
                paused: false,
                ..EffectPlan::CONFINED
            },
            2,
        ),
        (
            Stage::FirstGuestExecution,
            EffectPlan {
                disks: 1,
                paused: false,
                network: false,
            },
            3,
        ),
        (
            Stage::SupervisorLossRelease,
            EffectPlan {
                network: true,
                paused: false,
                disks: 0,
            },
            4,
        ),
    ] {
        let mut trial = fixture(Class::Test);
        let mut script = Script {
            plans: vec![(stage, plan)],
            ..Script::default()
        };
        trial.drive(&mut script, &Script2::fixed(T0));
        assert_eq!(trial.blocked_at(), Some(stage), "{stage:?} {plan:?}");
        assert_eq!(script.effects, dispatched_before, "refused before dispatch");
        assert!(!script.calls.contains(&stage));
        let last_attempt = &trial.records()[trial.records().len() - 2];
        assert_eq!(
            last_attempt.result,
            StageResult::Failed(Diagnostic::EffectUnconfined)
        );
        assert_eq!(script.cleanups, [dispatched_before]);
    }
}

#[test]
fn a_stale_or_missing_live_sample_refuses_dispatch() {
    let later = Instant2 {
        utc: T0.utc + 10,
        mono_ms: 10_000,
    };
    for (live, now) in [
        (None, T0),
        (Some(10_000 - LIVE_FRESHNESS_MS - 1), later),
        (Some(10_001), later),
    ] {
        let mut trial = fixture(Class::Test);
        let mut script = Script {
            live,
            ..Script::default()
        };
        trial.drive(&mut script, &Script2::fixed(now));
        assert_eq!(trial.blocked_at(), Some(Stage::SuspendedChild), "{live:?}");
        assert_eq!(script.effects, 0);
        let attempt = &trial.records()[trial.records().len() - 2];
        assert_eq!(
            attempt.result,
            StageResult::Failed(Diagnostic::StaleLiveSample)
        );
    }
    // The freshness boundary is inclusive.
    let mut trial = fixture(Class::Test);
    let mut script = Script {
        live: Some(10_000 - LIVE_FRESHNESS_MS),
        ..Script::default()
    };
    trial.drive(&mut script, &Script2::fixed(later));
    assert_eq!(trial.blocked_at(), None);
}

#[test]
fn expiry_clock_rollback_and_cancellation_stop_the_graph_and_settle() {
    let expired = Instant2 {
        utc: T0.utc + MAX_VALIDITY,
        mono_ms: MAX_VALIDITY * 1000,
    };
    let backwards = Instant2 {
        utc: T0.utc - 1,
        mono_ms: 1000,
    };
    let jumped = Instant2 {
        utc: T0.utc + 60,
        mono_ms: 0,
    };
    let over_budget = Instant2 {
        utc: T0.utc + MAX_TRIAL_MS / 1000 + 1,
        mono_ms: MAX_TRIAL_MS + 1000,
    };
    for (now, reason) in [
        (expired, Diagnostic::Expired),
        (over_budget, Diagnostic::Expired),
        (backwards, Diagnostic::ClockInconsistent),
        (jumped, Diagnostic::ClockInconsistent),
    ] {
        let mut trial = fixture(Class::Test);
        let mut script = Script::default();
        trial.drive(&mut script, &Script2::fixed(now));
        assert_eq!(trial.records()[0].result, StageResult::Failed(reason));
        assert!(script.calls.is_empty());
        assert_eq!(script.cleanups, [0]);
        let cleanup = trial.records().last().unwrap();
        assert_eq!(cleanup.stage, Stage::Cleanup);
        assert!(matches!(
            cleanup.result,
            StageResult::Passed(Observation::Cleanup { .. })
        ));
    }
    // Expiry in the middle of the run, seen at the dispatch recheck: the
    // effect is refused, earlier effects are counted and still settled.
    let tripped = Rc::new(Cell::new(false));
    let mut trial = fixture(Class::Test);
    let mut script = Script::tripping(Hook::Live(Stage::HeldBundleInventory), &tripped);
    trial.drive(
        &mut script,
        &Switch {
            tripped,
            trip: Trip::Time(expired),
        },
    );
    assert_eq!(trial.blocked_at(), Some(Stage::HeldBundleInventory));
    assert_eq!(script.effects, 2);
    assert_eq!(script.cleanups, [2]);
    assert_eq!(trial.late(), Some(Diagnostic::Expired));
    // Cancellation during a baseline collector latches that stage.
    let tripped = Rc::new(Cell::new(false));
    let mut trial = fixture(Class::Test);
    let mut script = Script::tripping(Hook::Collect(Stage::CustodyJobCapacityBaseline), &tripped);
    trial.drive(
        &mut script,
        &Switch {
            tripped,
            trip: Trip::Cancel,
        },
    );
    assert_eq!(trial.blocked_at(), Some(Stage::CustodyJobCapacityBaseline));
    assert_eq!(
        trial.records()[3].result,
        StageResult::Failed(Diagnostic::Cancelled)
    );
    assert_eq!(script.cleanups, [0]);
    assert_eq!(trial.late(), Some(Diagnostic::Cancelled));
}

#[test]
fn cancellation_after_admission_refuses_the_dispatch() {
    let tripped = Rc::new(Cell::new(false));
    let mut trial = fixture(Class::Test);
    let mut script = Script::tripping(Hook::Live(Stage::QemuPrelaunchPause), &tripped);
    trial.drive(
        &mut script,
        &Switch {
            tripped,
            trip: Trip::Cancel,
        },
    );
    assert_eq!(trial.blocked_at(), Some(Stage::QemuPrelaunchPause));
    assert_eq!(script.effects, 1, "only the suspended child dispatched");
    assert!(!script.calls.contains(&Stage::QemuPrelaunchPause));
    let attempt = &trial.records()[trial.records().len() - 2];
    assert_eq!(attempt.stage, Stage::QemuPrelaunchPause);
    assert_eq!(attempt.result, StageResult::Failed(Diagnostic::Cancelled));
    assert_eq!(script.cleanups, [1], "teardown stays available");
    assert!(matches!(
        trial.finish(&Script2::fixed(DONE)),
        Err(RunError::Incomplete)
    ));
}

#[test]
fn an_effect_completing_past_the_budget_is_latched_and_still_torn_down() {
    let tripped = Rc::new(Cell::new(false));
    let mut trial = fixture(Class::Test);
    let mut script = Script::tripping(Hook::Effect(Stage::HeldBundleInventory), &tripped);
    trial.drive(
        &mut script,
        &Switch {
            tripped,
            trip: Trip::Time(OVER_BUDGET),
        },
    );
    assert_eq!(trial.blocked_at(), Some(Stage::HeldBundleInventory));
    assert_eq!(script.effects, 3);
    let attempt = &trial.records()[trial.records().len() - 2];
    assert_eq!(attempt.stage, Stage::HeldBundleInventory);
    assert_eq!(attempt.result, StageResult::Failed(Diagnostic::Expired));
    assert_eq!(script.cleanups, [3]);
    assert_eq!(trial.late(), Some(Diagnostic::Expired));
    assert!(matches!(
        trial.finish(&Script2::fixed(DONE)),
        Err(RunError::Incomplete)
    ));
}

#[test]
fn crossing_the_budget_during_cleanup_never_seals() {
    let tripped = Rc::new(Cell::new(false));
    let mut trial = fixture(Class::Test);
    let mut script = Script::tripping(Hook::Cleanup, &tripped);
    trial.drive(
        &mut script,
        &Switch {
            tripped,
            trip: Trip::Time(OVER_BUDGET),
        },
    );
    // Every stage passed and teardown released everything, but it ended
    // after the budget: the settlement is latched and cannot complete.
    assert_eq!(script.cleanups, [13]);
    assert_eq!(trial.late(), Some(Diagnostic::Expired));
    assert!(!trial.charge_retained());
    assert!(matches!(
        trial.records().last().unwrap().result,
        StageResult::Passed(Observation::Cleanup { late: true, .. })
    ));
    assert_eq!(trial.blocked_at(), Some(Stage::Cleanup));
    assert_eq!(trial.incomplete().late, Some(Diagnostic::Expired));
    for now in [DONE, OVER_BUDGET] {
        assert!(matches!(
            fixture_after_late_cleanup().finish(&Script2::fixed(now)),
            Err(RunError::Incomplete)
        ));
    }
    assert!(matches!(
        trial.finish(&Script2::fixed(OVER_BUDGET)),
        Err(RunError::Incomplete)
    ));
}

/// A fixed instant and a cancellation source the test controls.
struct Cancellable {
    now: Instant2,
    cancelled: Rc<Cell<bool>>,
}

impl Clock for Cancellable {
    fn now(&self) -> Instant2 {
        self.now
    }

    fn cancelled(&self) -> bool {
        self.cancelled.get()
    }
}

#[test]
fn a_cancellation_after_cleanup_and_before_finish_never_seals() {
    let cancelled = Rc::new(Cell::new(false));
    let mut trial = fixture(Class::Test);
    let mut script = Script::default();
    trial.drive(
        &mut script,
        &Cancellable {
            now: T0,
            cancelled: cancelled.clone(),
        },
    );
    // The graph ran and settled with no cancellation in sight.
    assert_eq!(script.cleanups, [13]);
    assert_eq!((trial.blocked_at(), trial.late()), (None, None));
    // Cancellation arrives after cleanup and before the seal.
    cancelled.set(true);
    assert!(matches!(
        trial.finish(&Cancellable {
            now: DONE,
            cancelled
        }),
        Err(RunError::Incomplete)
    ));
    // Control: the same settled trial seals when nothing cancels.
    let (trial, _) = complete(Class::Test);
    assert!(
        trial
            .finish(&Cancellable {
                now: DONE,
                cancelled: Rc::new(Cell::new(false)),
            })
            .is_ok()
    );
}

#[test]
fn a_complete_trial_rechecks_the_budget_at_the_seal_point() {
    struct SealClock {
        current: Cell<Instant2>,
        at_seal: Instant2,
    }

    impl Clock for SealClock {
        fn now(&self) -> Instant2 {
            self.current.replace(self.at_seal)
        }

        fn cancelled(&self) -> bool {
            false
        }
    }

    let at_ms = |mono_ms| Instant2 {
        utc: T0.utc + mono_ms / 1000,
        mono_ms,
    };
    for seal_ms in [MAX_TRIAL_MS - 1, MAX_TRIAL_MS, MAX_TRIAL_MS + 1] {
        let clock = SealClock {
            current: Cell::new(at_ms(MAX_TRIAL_MS - 1)),
            at_seal: at_ms(seal_ms),
        };
        let result = complete(Class::Test).0.finish(&clock);
        if seal_ms <= MAX_TRIAL_MS {
            assert!(result.is_ok(), "seal point: {seal_ms} ms");
        } else {
            assert!(matches!(result, Err(RunError::Incomplete)));
        }
    }
}

fn fixture_after_late_cleanup() -> Trial<Fixture> {
    let tripped = Rc::new(Cell::new(false));
    let mut trial = fixture(Class::Test);
    let mut script = Script::tripping(Hook::Cleanup, &tripped);
    trial.drive(
        &mut script,
        &Switch {
            tripped,
            trip: Trip::Time(OVER_BUDGET),
        },
    );
    trial
}

#[test]
fn a_seal_needs_a_finish_time_inside_the_budget_and_after_the_last_record() {
    // A complete fixture still refuses a finish time past the budget, even
    // with clocks that agree, or one before its last record.
    assert!(matches!(
        complete(Class::Test).0.finish(&Script2::fixed(OVER_BUDGET)),
        Err(RunError::Incomplete)
    ));
    let mut trial = fixture(Class::Test);
    let mut script = Script {
        t: 1_000,
        ..Script::default()
    };
    trial.drive(&mut script, &Script2::fixed(T0));
    assert_eq!(trial.blocked_at(), None);
    assert!(matches!(
        trial.finish(&Script2::fixed(DONE)),
        Err(RunError::Incomplete)
    ));
}

#[test]
fn an_uncertain_teardown_retains_charge_and_blocks_sealing() {
    let mut trial = fixture(Class::Test);
    let mut script = Script {
        teardown: Teardown::Uncertain,
        ..Script::default()
    };
    trial.drive(&mut script, &Script2::fixed(T0));
    assert!(trial.charge_retained());
    assert_eq!(trial.blocked_at(), Some(Stage::Cleanup));
    let summary = trial.incomplete();
    assert!(summary.charge_retained);
    assert_eq!(summary.dispatched_effects, 13);
    assert!(matches!(
        trial.finish(&Script2::fixed(DONE)),
        Err(RunError::Incomplete)
    ));
}

#[test]
fn order_class_and_timing_are_enforced_at_each_record() {
    let mut trial = fixture(Class::Test);
    let at = |ms| Collected::at(ms, StageResult::Passed(good(Stage::UbuntuRecipe)));
    assert_eq!(
        trial.record_for_test(Stage::UbuntuRecipe, at(1)),
        Err(RunError::OutOfOrder)
    );
    // Once blocked, only cleanup may follow.
    assert_eq!(
        trial.record_for_test(
            Stage::Inputs,
            Collected::at(1, StageResult::Passed(good(Stage::Inputs)))
        ),
        Err(RunError::OutOfOrder)
    );
    // A static-origin stage is out of order in a TEST trial.
    let mut trial = fixture(Class::Test);
    for stage in &stages(Class::Test)[..15] {
        trial
            .record_for_test(*stage, Collected::at(1, StageResult::Passed(good(*stage))))
            .unwrap();
    }
    assert_eq!(
        trial.record_for_test(
            Stage::RestrictedOriginNetwork,
            Collected::at(2, StageResult::Passed(good(Stage::RestrictedOriginNetwork)))
        ),
        Err(RunError::OutOfOrder)
    );
    // Backwards or reversed timing is recorded as inconclusive and blocks.
    let mut trial = fixture(Class::Test);
    let reversed = Collected {
        started_ms: 2,
        finished_ms: 1,
        result: StageResult::Passed(good(Stage::Inputs)),
    };
    assert_eq!(
        trial.record_for_test(Stage::Inputs, reversed),
        Err(RunError::Timing)
    );
    assert_eq!(trial.blocked_at(), Some(Stage::Inputs));
    assert_eq!(
        trial.records()[0].result,
        StageResult::Inconclusive(Diagnostic::ClockInconsistent)
    );
}
