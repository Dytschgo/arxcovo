//! Typed observations and their stage and schema validation.

use super::*;

#[test]
fn baseline_and_fixture_observations_do_not_pass_native_effect_stages() {
    let samples: Vec<Observation> = stages(Class::Test)[..6]
        .iter()
        .map(|stage| good(*stage))
        .chain([Observation::Cleanup {
            dispatched_effects: 0,
            released: true,
            charge_retained: false,
            late: false,
        }])
        .collect();
    for class in [Class::Test, Class::StaticOrigin, Class::Docker] {
        for stage in stages(class)
            .iter()
            .filter(|s| matches!(s.kind(), StageKind::Store | StageKind::Effect))
        {
            for sample in &samples {
                assert!(
                    !sample.validates(*stage, Origin::Native),
                    "{stage:?} {sample:?}"
                );
            }
            assert!(
                !Observation::FixtureEffect { stage: *stage }.validates(*stage, Origin::Native)
            );
            assert!(
                Observation::FixtureEffect { stage: *stage }.validates(*stage, Origin::Fixture)
            );
            assert!(!StageResult::Unimplemented.passes(*stage, Origin::Fixture));
        }
    }
}

#[test]
fn paused_inventory_evidence_cannot_admit_later_native_or_fixture_stages() {
    let verified = Observation::PausedTrial { verified: true };
    let refused = Observation::PausedTrial { verified: false };
    let store = Observation::PausedStore { validated: true };
    assert!(store.validates(Stage::DisposableStore, Origin::Native));
    assert!(!store.validates(Stage::DisposableStore, Origin::Fixture));
    assert!(!store.validates(Stage::SuspendedChild, Origin::Native));
    for &stage in stages(Class::Test) {
        assert_eq!(
            verified.validates(stage, Origin::Native),
            matches!(
                stage,
                Stage::SuspendedChild | Stage::QemuPrelaunchPause | Stage::HeldBundleInventory
            ),
            "{stage:?}"
        );
        assert!(!verified.validates(stage, Origin::Fixture));
        assert!(!refused.validates(stage, Origin::Native));
    }
}

#[test]
fn controlled_fault_rows_require_an_ordered_real_sample_and_console_sequence() {
    let faults = ControlledFault::ALL.map(|fault| FaultRecord {
        fault,
        sampled_ms: 20,
        settled_ms: 30,
        console_idle: true,
        effective_cpus: 4,
        available_ram_bytes: 24 * GIB,
        inner_free_bytes: GIB / 2,
        outer_free_bytes: 80 * GIB,
    });
    let mut faults = faults;
    for (index, fault) in faults.iter_mut().enumerate() {
        fault.sampled_ms += index as u64 * 20;
        fault.settled_ms += index as u64 * 20;
    }
    let stage = Stage::ReserveActivityTrials;
    let observed = |controlled_faults, console_transitions_ms| Observation::ReserveActivity {
        controlled_faults: Box::new(controlled_faults),
        console_transitions_ms,
    };
    let timestamps = [100, 120, 140, 160, 180];
    let passing = observed(faults, timestamps);
    assert!(passing.validates(stage, Origin::Native));
    assert!(!passing.validates(stage, Origin::Fixture));
    let mut incorrect = faults;
    incorrect[0].fault = ControlledFault::DiskReserve;
    assert!(!observed(incorrect, timestamps).validates(stage, Origin::Native));
    incorrect = faults;
    incorrect[0].settled_ms = incorrect[0].sampled_ms;
    assert!(!observed(incorrect, timestamps).validates(stage, Origin::Native));
    assert!(!observed(faults, [100, 120, 140, 160, 160]).validates(stage, Origin::Native));
}

#[test]
fn typed_host_observations_validate_and_match_the_closed_writer_schema() {
    let cases = [
        (
            Stage::FirstGuestExecution,
            Observation::FirmwareSec {
                sec_marker_verified: true,
                prelaunch_quiet: true,
                job_memory_limit_bytes: JOB_MEMORY_BYTES,
                job_cpu_rate: JOB_CPU_RATE,
                clean_release: true,
            },
        ),
        (
            Stage::QmpChannel,
            Observation::QmpFirmware {
                greeting_verified: true,
                whpx_enabled: true,
                quit_clean_eof: true,
                clean_release: true,
            },
        ),
        (
            Stage::SupervisorLossRelease,
            Observation::SupervisorLoss {
                job_memory_limit_bytes: JOB_MEMORY_BYTES,
                job_cpu_rate: JOB_CPU_RATE,
                active_process_limit: 1,
                child_exited: true,
                job_empty_notified: true,
                dirty_release: true,
            },
        ),
        (
            Stage::CapacityTrials,
            Observation::CapacityExercised {
                trial_allocated_bytes: 1 << 20,
                recipe_allocated_bytes: 1 << 20,
                denial_checks: 5,
                overlap_excluded: true,
                aggregate_cap_checked: true,
                trial_released: true,
                recipe_released: true,
            },
        ),
        (
            Stage::RestrictedTestNetwork,
            Observation::RestrictedNetworkLive {
                job_memory_limit_bytes: 6 * GIB,
                job_cpu_rate: JOB_CPU_RATE,
                host_controls_pre: true,
                host_controls_post: true,
                nic_setup_verified: true,
                denied_probes: 8,
                zero_hostfwd: true,
                clean_guest_shutdown: true,
                seed_released: true,
            },
        ),
    ];
    for (stage, obs) in cases {
        let can_attest = stage != Stage::RestrictedTestNetwork;
        assert_eq!(
            obs.validates(stage, Origin::Native),
            can_attest,
            "{stage:?}"
        );
        assert!(!obs.validates(stage, Origin::Fixture), "{stage:?}");
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            let record = vec![Record {
                contract: CONTRACT,
                collector: COLLECTOR,
                origin: Origin::Native,
                binding: Binding {
                    aggregate_backing_cap_bytes: AggregateBackingCap::M4,
                    class: Class::Test,
                    scope: SCOPE,
                    release: release(),
                    run: RUN,
                    dependencies: deps().key(SCOPE),
                    boot: BootAnchor {
                        marker: [1; 32],
                        origin_mono_ms: 0,
                    },
                    issued_mono_ms: 0,
                    issued_utc: 1_800_000_000,
                    expires_utc: 1_800_604_800,
                },
                stage,
                started_ms: 10,
                finished_ms: 20,
                prior: [0; 32],
                result: StageResult::Passed(obs),
            }];
            let bytes = canonical(&record).unwrap();
            let file = crate::native::diagnostic_file(Output::Records(stage.file()));
            assert_eq!(
                arxd::vm::qualification::schema_accepts(file, &bytes),
                can_attest,
                "schema result for {stage:?}: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
    }
    // Check confinement covers the host & restricted network stages.
    assert_eq!(
        Stage::CapacityTrials.confinement(),
        Some(EffectPlan::CONFINED)
    );
    assert_eq!(
        Stage::ReserveActivityTrials.confinement(),
        Some(EffectPlan::CONFINED)
    );
    assert_eq!(Stage::QmpChannel.confinement(), Some(EffectPlan::CONFINED));
    assert_eq!(
        Stage::RestrictedTestNetwork.confinement(),
        Some(EffectPlan {
            paused: false,
            disks: 0,
            network: true,
        })
    );
}
