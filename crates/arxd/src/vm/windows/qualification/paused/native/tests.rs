mod tests {
    use super::*;

    use crate::vm::windows::qualification::inventory::tests::{
        Fixture, READ_ONLY, WRITABLE, set_dacl,
    };

    #[test]
    fn network_diagnostic_projects_post_control_shutdown_and_seed_release_independently() {
        use crate::vm::qualification_record::{NetworkProbeReport, ProbeOutcome};
        use StopDisposition::{ChargedQuarantine, CleanRelease, DirtyRelease};
        let guest = NetworkProbeReport {
            nic_ready: true,
            ipv4_lease: true,
            default_route: true,
            no_ipv6_egress_route: true,
            outcomes: [ProbeOutcome::Reachable; 8],
        };
        for (post, protocol, vm, seed, clean, released) in [
            (
                false,
                Some(StopProtocol::QmpPowerdown),
                CleanRelease,
                CleanRelease,
                true,
                true,
            ),
            (
                true,
                Some(StopProtocol::QmpQuit),
                CleanRelease,
                CleanRelease,
                false,
                true,
            ),
            (
                true,
                Some(StopProtocol::QmpPowerdown),
                DirtyRelease,
                DirtyRelease,
                false,
                true,
            ),
            (
                true,
                Some(StopProtocol::QmpPowerdown),
                CleanRelease,
                ChargedQuarantine,
                true,
                false,
            ),
        ] {
            let report = network_diagnostic(guest, post, protocol, vm, seed);
            assert_eq!(report.host_controls_post, post);
            assert_eq!(report.clean_guest_shutdown, clean);
            assert_eq!(report.seed_charge_released, released);
        }
    }

    #[test]
    fn controlled_fault_requires_its_own_refusal_and_dirty_release() {
        for fault in ControlledFault::ALL {
            let expected = Err(Failure::Refused(expected_fault_refusal(fault)));
            let result = TrialResult {
                paused: expected,
                release: StopDisposition::DirtyRelease,
                snapshot: None,
            };
            assert!(fault_settled(fault, &result));
            assert!(!fault_settled(
                fault,
                &TrialResult {
                    paused: Err(Failure::Refused(NativeRefusal::JobUnverified)),
                    ..result
                }
            ));
            assert!(!fault_settled(
                fault,
                &TrialResult {
                    release: StopDisposition::CleanRelease,
                    snapshot: None,
                    ..result
                }
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn native_stop_observation_requires_both_supervisor_loss_signals() {
        use windows_sys::Win32::System::{
            IO::PostQueuedCompletionStatus, SystemServices::JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO,
        };

        for (exited, empty, has_watch) in [
            (true, true, true),
            (true, false, true),
            (false, true, true),
            (false, false, true),
            (true, false, false),
        ] {
            let watch = if has_watch {
                let job = Job::with_process_limit(JOB_MEMORY_BYTES, None, Some(1)).unwrap();
                let watch = JobWatch::attach(&job).unwrap();
                drop(job);
                if empty {
                    // SAFETY: the watch owns the completion port, and this
                    // synthetic notification carries a null overlapped pointer.
                    succeeded(unsafe {
                        PostQueuedCompletionStatus(
                            watch.0.as_raw_handle(),
                            JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO,
                            JOB_KEY,
                            null(),
                        )
                    })
                    .unwrap();
                }
                Some(watch)
            } else {
                None
            };
            let process = crate::win32::create_event(true, exited, false).unwrap();
            let slot = Slot {
                charge: tempfile::tempfile().unwrap(),
                state: RefCell::new(ChildState {
                    lost: Some((process, 11, None)),
                    watch,
                    ..ChildState::default()
                }),
            };
            let evidence = Cell::new(None);
            let stop =
                observe_slot_stop(&slot, Tick::now() + Duration::from_millis(40), &evidence).await;
            assert_eq!(
                evidence.get().unwrap(),
                LossSignals {
                    child_exited: exited && has_watch,
                    job_empty_notified: empty,
                }
            );
            let released = has_watch && exited && empty;
            assert_eq!(stop.process_exited, released);
            assert_eq!(stop.job_empty, released);
            assert_eq!(stop.ready_to_verify_release(), released);
        }
    }

    fn owner_snapshot(
        active_console: u32,
        state: i32,
        flags: i32,
        input: i64,
        current: i64,
        witness: Option<(u32, i32, &str, &str)>,
    ) -> ConsoleTransitionSnapshot {
        let wts = WtsSample {
            session: 2,
            state,
            flags,
            logon: 1_000,
            input,
            current,
        };
        let lsa = LsaLogon {
            logon_type: LOGON_INTERACTIVE,
            session: 2,
            logon_time: 1_050,
            owner: true,
            user: "Owner".to_owned(),
            domain: "AzureAD".to_owned(),
        };
        let account = Some(WtsAccount {
            user: "Owner".to_owned(),
            domain: "AzureAD".to_owned(),
        });
        let witness = witness.map(|(sid, wstate, user, domain)| {
            let ws = WtsSample {
                session: sid,
                state: wstate,
                flags: WTS_SESSIONSTATE_UNLOCK.cast_signed(),
                logon: 2_000,
                input: current,
                current,
            };
            let wa = Some(WtsAccount {
                user: user.to_owned(),
                domain: domain.to_owned(),
            });
            ([ws, ws], [wa.clone(), wa])
        });
        ConsoleTransitionSnapshot {
            owner: ConsoleEvidence {
                token_stable: true,
                token_session: 2,
                active_console,
                lsa: [lsa.clone(), lsa],
                wts: [wts, wts],
                accounts: [account.clone(), account],
                now: current + 10,
                local_input: None,
            },
            input: activity::Input::wts(wts),
            witness,
        }
    }

    #[test]
    fn console_witness_enforces_ordered_corroborated_transitions_cursor_witness_and_idle() {
        for source in [activity::Source::Wts, activity::Source::Local] {
            exercise_console_witness(source);
        }
    }

    fn snapshot_for_source(
        source: activity::Source,
        t0: i64,
        console: u32,
        state: i32,
        flags: i32,
        (input, current): (i64, i64),
        witness: Option<(u32, i32, &str, &str)>,
    ) -> ConsoleTransitionSnapshot {
        let mut snapshot = self::owner_snapshot(console, state, flags, input, current, witness);
        if source == activity::Source::Local {
            let active = snapshot.owner.owner_console_active();
            snapshot.input = activity::Input {
                source,
                cursor: active.then(|| {
                    if input == 1_000 {
                        1
                    } else {
                        (input - t0).cast_unsigned() + 2
                    }
                }),
                idle: active && snapshot.input.idle,
            };
            for wts in &mut snapshot.owner.wts {
                wts.input = 0;
            }
        }
        snapshot
    }

    fn exercise_console_witness(source: activity::Source) {
        let t0 = 1_000 + IDLE_TICKS;
        let owner_snapshot = |console, state, flags, input, current, witness| {
            snapshot_for_source(source, t0, console, state, flags, (input, current), witness)
        };
        let assert_corroborated =
            |machine: &mut ConsoleWitnessMachine, snap: &ConsoleTransitionSnapshot, phase| {
                assert_eq!(machine.step(snap), ConsoleStep::Pending);
                assert_eq!(machine.step(snap), ConsoleStep::PhaseMatched(phase));
            };
        let enrolled = WtsAccount {
            user: "Witness".to_owned(),
            domain: "LOCAL".to_owned(),
        };
        let initial = owner_snapshot(
            2,
            WTSActive,
            WTS_SESSIONSTATE_UNLOCK.cast_signed(),
            1_000,
            t0,
            None,
        );
        let mut machine = ConsoleWitnessMachine::begin(enrolled.clone(), &initial).unwrap();

        // Phase 0: pre-prompt stale input stays Pending, does NOT advance.
        let stale_input = owner_snapshot(
            2,
            WTSActive,
            WTS_SESSIONSTATE_UNLOCK.cast_signed(),
            1_000,
            t0 + 100,
            None,
        );
        assert_eq!(machine.step(&stale_input), ConsoleStep::Pending);
        assert_eq!(machine.step(&stale_input), ConsoleStep::Pending);

        // Phase 0: new input requires two consecutive corroborated polls.
        let p0 = owner_snapshot(
            2,
            WTSActive,
            WTS_SESSIONSTATE_UNLOCK.cast_signed(),
            t0 + 200,
            t0 + 250,
            None,
        );
        assert_corroborated(&mut machine, &p0, 0);

        // Phase 1: lock.
        let p1 = owner_snapshot(
            2,
            WTSActive,
            WTS_SESSIONSTATE_LOCK.cast_signed(),
            t0 + 200,
            t0 + 300,
            None,
        );
        assert_corroborated(&mut machine, &p1, 1);

        // Phase 2: wrong witness closes immediately as Invalid.
        let wrong_witness = owner_snapshot(
            3,
            WTSActive,
            WTS_SESSIONSTATE_LOCK.cast_signed(),
            t0 + 200,
            t0 + 350,
            Some((3, WTSActive, "Intruder", "LOCAL")),
        );
        assert_eq!(
            machine.step(&wrong_witness),
            ConsoleStep::Invalid(NativeRefusal::OwnerActivityUnverified)
        );

        // Phase 2: enrolled witness succeeds with corroboration.
        let p2 = owner_snapshot(
            3,
            WTSActive,
            WTS_SESSIONSTATE_LOCK.cast_signed(),
            t0 + 200,
            t0 + 400,
            Some((3, WTSActive, "Witness", "LOCAL")),
        );
        assert_corroborated(&mut machine, &p2, 2);

        // Phase 3: owner disconnected while enrolled witness active.
        let p3 = owner_snapshot(
            3,
            WTSDisconnected,
            WTS_SESSIONSTATE_LOCK.cast_signed(),
            t0 + 200,
            t0 + 500,
            Some((3, WTSActive, "Witness", "LOCAL")),
        );
        assert_corroborated(&mut machine, &p3, 3);

        // Phases 4 & 5: return to original unlocked owner session, then pass idle window.
        assert_console_witness_return_and_idle(&mut machine, source, t0);
    }

    fn assert_console_witness_return_and_idle(
        machine: &mut ConsoleWitnessMachine,
        source: activity::Source,
        t0: i64,
    ) {
        let p4 = snapshot_for_source(
            source,
            t0,
            2,
            WTSActive,
            WTS_SESSIONSTATE_UNLOCK.cast_signed(),
            (t0 + 600, t0 + 650),
            None,
        );
        assert_eq!(machine.step(&p4), ConsoleStep::Pending);
        assert_eq!(machine.step(&p4), ConsoleStep::PhaseMatched(4));
        // Phase 5: recent input stays Pending until a fresh idle window passes.
        assert_eq!(machine.step(&p4), ConsoleStep::Pending);
        let p5_idle = snapshot_for_source(
            source,
            t0,
            2,
            WTSActive,
            WTS_SESSIONSTATE_UNLOCK.cast_signed(),
            (t0 + 600, t0 + 600 + IDLE_TICKS),
            None,
        );
        assert_eq!(machine.step(&p5_idle), ConsoleStep::Pending);
        assert_eq!(machine.step(&p5_idle), ConsoleStep::IdleVerified);
    }

    #[test]
    fn console_witness_rejects_lost_owner_logon_and_mismatched_session_id() {
        let enrolled = WtsAccount {
            user: "Witness".to_owned(),
            domain: "LOCAL".to_owned(),
        };
        let t0 = 1_000 + IDLE_TICKS;
        let initial = owner_snapshot(
            2,
            WTSActive,
            WTS_SESSIONSTATE_UNLOCK.cast_signed(),
            1_000,
            t0,
            None,
        );
        let mut machine = ConsoleWitnessMachine::begin(enrolled, &initial).unwrap();

        let mut lost_logon = initial.clone();
        lost_logon.owner.wts[0].logon = 1_001;
        lost_logon.owner.wts[1].logon = 1_001;
        assert_eq!(
            machine.step(&lost_logon),
            ConsoleStep::Invalid(NativeRefusal::OwnerActivityUnverified)
        );

        let mut bad_sid = initial.clone();
        bad_sid.owner.wts[1].session = 99;
        assert_eq!(
            machine.step(&bad_sid),
            ConsoleStep::Invalid(NativeRefusal::OwnerActivityUnverified)
        );

        let mut unstable_token = initial;
        unstable_token.owner.token_stable = false;
        assert_eq!(
            machine.step(&unstable_token),
            ConsoleStep::Invalid(NativeRefusal::OwnerActivityUnverified)
        );
    }

    #[test]
    fn capacity_denials_verify_all_five_independent_boundaries() {
        let live = Live {
            captured: Tick::now(),
            idle: true,
            active_cpus: 8,
            effective_cpus: 8,
            available_ram_bytes: 32 * GIB,
            ram_policy: ram_policy::RamPolicy::default(),
            whpx: true,
            limits: Limits {
                inner_caller_free_bytes: 70 * GIB,
                inner_total_free_bytes: 71 * GIB,
                inner_total_bytes: 99 * GIB,
                inner_extent_bytes: 99 * GIB,
                vhd_virtual_bytes: 100 * GIB,
                outer_caller_free_bytes: 60 * GIB,
                outer_total_free_bytes: 61 * GIB,
                backing_allocated_bytes: 100 * GIB,
                backing_length_bytes: 100 * GIB,
                disk_ceiling_bytes: DISK_CEILING,
                outer_floor_bytes: OUTER_FLOOR,
                disk_budget_bytes: 99 * GIB,
                empty_job_memory_limit_bytes: JOB_MEMORY_BYTES as u64,
                empty_job_cpu_rate: JOB_CPU_RATE,
            },
            outstanding_inner_bytes: 0,
            outstanding_outer_bytes: 0,
        };
        assert_eq!(
            verify_capacity_denials(&live, 1 << 20, 1 << 20, AggregateBackingCap::G3, |extra| {
                AggregateBackingCap::G3.fits([269 * GIB, extra])
            }),
            Ok(5)
        );
        assert_eq!(
            verify_capacity_denials(&live, 1 << 20, 1 << 20, AggregateBackingCap::G3, |_| true),
            Err(NativeRefusal::DiskCeilingUnverified)
        );
    }

    struct GateFixture {
        bundle: inventory::Bundle,
        fixture: Fixture,
        pin: PathPin,
        cwd: tempfile::TempDir,
        user: Vec<usize>,
    }

    impl GateFixture {
        fn new() -> Self {
            let fixture = Fixture::new();
            // Establish holds before changing the fixture DACL, so the
            // check must use those objects through the namespace change.
            let bundle = fixture
                .inspect(Instant::now() + Duration::from_secs(2))
                .unwrap();
            let cwd = tempfile::tempdir().unwrap();
            let pin =
                PathPin::open(&local(cwd.path().to_str().unwrap()).unwrap(), true, false).unwrap();
            let user = current_user().unwrap();
            let fixture = Self {
                bundle,
                fixture,
                pin,
                cwd,
                user,
            };
            for path in [
                fixture.fixture.root.path(),
                &fixture.fixture.root.path().join("share"),
                fixture.cwd.path(),
            ] {
                set_dacl(path, READ_ONLY);
            }
            fixture
        }

        fn gate(&self) -> LaunchGate<'_> {
            LaunchGate {
                cwd: &self.pin,
                owner: user_sid(&self.user),
            }
        }
    }

    impl Drop for GateFixture {
        fn drop(&mut self) {
            for path in [
                self.fixture.root.path(),
                &self.fixture.root.path().join("share"),
                self.cwd.path(),
            ] {
                set_dacl(path, WRITABLE);
            }
        }
    }

    #[test]
    fn native_launch_gate_refuses_unsafe_or_nonempty_cwd() {
        let f = GateFixture::new();
        let bundle = &f.bundle;
        let gate = f.gate();
        assert_eq!(gate.validate_search_and_bundle(bundle, true), Ok(()));
        assert_eq!(
            gate.validate_search_and_bundle(bundle, false),
            Err(NativeRefusal::PathCustodyUnverified)
        );
        set_dacl(f.cwd.path(), WRITABLE);
        assert_eq!(
            gate.validate_search_and_bundle(bundle, true),
            Err(NativeRefusal::PathCustodyUnverified)
        );
        std::fs::write(f.cwd.path().join("unexpected.bin"), b"fixture").unwrap();
        set_dacl(f.cwd.path(), READ_ONLY);
        assert_eq!(
            gate.validate_search_and_bundle(bundle, true),
            Err(NativeRefusal::PathCustodyUnverified)
        );
    }

    #[test]
    fn native_launch_gate_refuses_writable_bundle_root_or_subdirectory() {
        let f = GateFixture::new();
        let bundle = &f.bundle;
        for path in [f.fixture.root.path(), &f.fixture.root.path().join("share")] {
            assert_eq!(f.gate().validate_search_and_bundle(bundle, true), Ok(()));
            set_dacl(path, WRITABLE);
            assert_eq!(
                f.gate().validate_search_and_bundle(bundle, true),
                Err(NativeRefusal::DistributionUnverified)
            );
            set_dacl(path, READ_ONLY);
        }
    }

    #[test]
    fn native_post_prelaunch_gate_rechecks_for_new_file_and_directory() {
        for directory in [false, true] {
            let f = GateFixture::new();
            let bundle = &f.bundle;
            let gate = f.gate();
            assert_eq!(gate.verify_opens(bundle, true, || Ok(())), Ok(()));
            assert_eq!(
                gate.verify_opens(bundle, true, || Err(NativeRefusal::JobUnverified)),
                Err(NativeRefusal::JobUnverified)
            );
            let share = f.fixture.root.path().join("share");
            set_dacl(&share, WRITABLE);
            let extra = share.join("unlisted.dll");
            if directory {
                std::fs::create_dir(extra).unwrap();
            } else {
                std::fs::write(extra, b"fixture").unwrap();
            }
            // Restore the ACL to isolate the held inventory as the refusal.
            set_dacl(&share, READ_ONLY);
            assert_eq!(
                gate.verify_opens(bundle, true, || Ok(())),
                Err(NativeRefusal::DistributionUnverified)
            );
        }
    }

    #[test]
    fn paused_environment_is_minimal_and_nul_terminated() {
        let cwd = LocalPath::parse(r"D:\fixture\paused-cwd").unwrap();
        let block = environment(&cwd).unwrap();
        assert!(block.ends_with(&[0, 0]));
        let values = block[..block.len() - 2]
            .split(|unit| *unit == 0)
            .map(|value| String::from_utf16(value).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(values.len(), 4);
        let root = values[0].strip_prefix("SystemRoot=").unwrap();
        assert!(LocalPath::parse(root).is_ok());
        assert_eq!(values[1], format!("TEMP={}", cwd.as_str()));
        assert_eq!(values[2], format!("TMP={}", cwd.as_str()));
        assert_eq!(values[3], format!("WINDIR={root}"));
    }

    #[test]
    fn durable_slot_releases_only_a_settled_generation() {
        let trial = tempfile::tempdir().unwrap();
        let root = open_directory(trial.path().to_str().unwrap()).unwrap();
        let first = Slot::claim(&root, [1; 16]).unwrap();
        assert!(!first.state.borrow().uncertain);
        assert!(Slot::claim(&root, [2; 16]).is_err());
        assert_eq!(
            first.settle(StopDisposition::DirtyRelease),
            StopDisposition::DirtyRelease
        );
        let second = Slot::claim(&root, [2; 16]).unwrap();
        assert_eq!(
            second.settle(StopDisposition::ChargedQuarantine),
            StopDisposition::ChargedQuarantine
        );
        assert_eq!(std::fs::read(trial.path().join(SLOT)).unwrap(), [2; 16]);
        assert!(Slot::claim(&root, [3; 16]).is_err());
    }

    #[test]
    fn dropping_unsettled_slot_guard_quarantines_the_charge() {
        let trial = tempfile::tempdir().unwrap();
        let root = open_directory(trial.path().to_str().unwrap()).unwrap();
        {
            let _guard = SlotGuard::new(Slot::claim(&root, [9; 16]).unwrap());
            // Dropped without explicit settle -> must quarantine!
        }
        assert_eq!(std::fs::read(trial.path().join(SLOT)).unwrap(), [9; 16]);
        assert!(Slot::claim(&root, [10; 16]).is_err());
    }

    #[test]
    fn host_dns_servers_reads_valid_local_resolvers_without_failing() {
        let resolvers = host_dns_servers().unwrap();
        assert!(resolvers.iter().all(|ip| !ip.is_unspecified()));
    }
}
