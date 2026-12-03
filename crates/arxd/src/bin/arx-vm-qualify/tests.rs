//! Runner tests: the closed graph against injected synthetic collectors, the
//! one verifier against forged and tampered bundles, and the authority fence.

mod authority;
mod bundle_verification;
mod diagnostics;
mod observations;
mod trial_graph;

use crate::frame::*;
use crate::trial::*;
use std::{cell::Cell, rc::Rc};

const T0: Instant2 = Instant2 {
    utc: 1_800_000_000,
    mono_ms: 0,
};
/// A finish instant after every scripted record: scripted collectors stamp
/// one millisecond per call from zero, and no trial makes 1000 calls.
const DONE: Instant2 = Instant2 {
    utc: T0.utc,
    mono_ms: 1_000,
};
const SCOPE: Hash = [1; 32];
const RUN: [u8; 16] = [3; 16];

fn deps() -> Dependencies {
    Dependencies {
        aggregate_backing_cap_bytes: AggregateBackingCap::M4,
        release: release(),
        artifact: Measured::Measured([13; 32]),
        host: Measured::Measured(HostDependency {
            windows_build: 26_100,
            windows_revision: 4_000,
            machine: [14; 16],
        }),
        store: Measured::Measured(StoreDependency {
            trial_volume: 11,
            trial_volume_root: [5; 16],
            trial_volume_guid: [15; 16],
            trial_root: [6; 16],
            outer_volume: 12,
            outer_volume_root: [16; 16],
            outer_volume_guid: [17; 16],
            backing_file: [7; 16],
            vhd_virtual_bytes: 100 * GIB,
            inner_extent_bytes: 99 * GIB,
            test_scope: Some([19; 32]),
        }),
        owner_profile: Measured::Measured([8; 32]),
        distribution: Measured::Measured(DistributionDependency {
            receipt: arxd::vm::public_egress::STOCK_RECEIPT_1113_SHA256,
            manifest: stock_manifest(),
        }),
        install_media: Measured::Measured([9; 32]),
        recipes: Measured::Measured([10; 32]),
        firmware: Measured::Measured([11; 32]),
        guest_protocol: Measured::Measured(1),
        network_topology: Measured::Measured([12; 32]),
        policy: PolicyDependency::CURRENT,
    }
}

fn good(stage: Stage) -> Observation {
    match stage {
        Stage::Inputs => Observation::InputPins {
            held_roots: HELD_ROOTS,
            enrollment_private: true,
            evidence_private: true,
            trial_root_private: true,
            evidence_claimed: true,
        },
        Stage::HostBaseline => Observation::Host {
            windows_build: 26_100,
            windows_revision: 4_000,
        },
        Stage::Distribution => Observation::Distribution {
            receipt: arxd::vm::public_egress::STOCK_RECEIPT_1113_SHA256,
            receipt_bytes: STOCK_RECEIPT_BYTES,
            manifest: stock_manifest(),
            manifest_bytes: STOCK_MANIFEST_BYTES,
            payload_files: STOCK_PAYLOAD_FILES,
            payload_bytes: 300_000_000,
        },
        Stage::CustodyJobCapacityBaseline => Observation::Capacity {
            inner_caller_free_bytes: 80 * GIB,
            inner_total_free_bytes: 81 * GIB,
            inner_total_bytes: 98 * GIB,
            inner_extent_bytes: 99 * GIB,
            vhd_virtual_bytes: 100 * GIB,
            outer_caller_free_bytes: 60 * GIB,
            outer_total_free_bytes: 61 * GIB,
            backing_allocated_bytes: 100 * GIB + 8192,
            backing_length_bytes: 100 * GIB + 8192,
            disk_ceiling_bytes: DISK_CEILING,
            outer_floor_bytes: OUTER_FLOOR,
            disk_budget_bytes: 99 * GIB,
            empty_job_memory_limit_bytes: JOB_MEMORY_BYTES,
            empty_job_cpu_rate: JOB_CPU_RATE,
        },
        Stage::ActivityReservesBaseline => Observation::Activity {
            console_idle: true,
            active_cpus: 8,
            available_ram_bytes: 32 * GIB,
            owner_ram_reserve_bytes: RAM_RESERVE,
            owner_cpu_reserve: 4,
        },
        Stage::WhpxCapability => Observation::Whpx { present: true },
        stage => Observation::FixtureEffect { stage },
    }
}

/// A point inside a collector call where a test trips the clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Hook {
    /// After a stage's collector produced its result.
    Collect(Stage),
    /// While the live sample for an admitted effect is taken.
    Live(Stage),
    /// After an effect returned.
    Effect(Stage),
    /// Inside teardown.
    Cleanup,
}

/// Scripted collectors that record every call the driver makes.
struct Script {
    overrides: Vec<(Stage, StageResult)>,
    plans: Vec<(Stage, EffectPlan)>,
    live: Option<u64>,
    teardown: Teardown,
    calls: Vec<Stage>,
    effects: u16,
    cleanups: Vec<u16>,
    t: u64,
    trip: Option<(Hook, Rc<Cell<bool>>)>,
    planning: Option<Stage>,
    project: Option<Stage>,
    unavailable: Option<Stage>,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            overrides: Vec::new(),
            plans: Vec::new(),
            live: Some(0),
            teardown: Teardown::Released,
            calls: Vec::new(),
            effects: 0,
            cleanups: Vec::new(),
            t: 0,
            trip: None,
            planning: None,
            project: None,
            unavailable: None,
        }
    }
}

impl Script {
    fn failing(stage: Stage, result: StageResult) -> Self {
        Self {
            overrides: vec![(stage, result)],
            ..Self::default()
        }
    }

    fn tripping(hook: Hook, switch: &Rc<Cell<bool>>) -> Self {
        Self {
            trip: Some((hook, switch.clone())),
            ..Self::default()
        }
    }

    fn fire(&self, hook: Hook) {
        if let Some((at, switch)) = &self.trip
            && *at == hook
        {
            switch.set(true);
        }
    }

    fn collect(&mut self, stage: Stage) -> Collected {
        self.calls.push(stage);
        let result = self
            .overrides
            .iter()
            .find(|(s, _)| *s == stage)
            .map(|(_, result)| result.clone())
            .unwrap_or_else(|| StageResult::Passed(good(stage)));
        self.t += 1;
        self.fire(Hook::Collect(stage));
        Collected {
            started_ms: self.t,
            finished_ms: self.t,
            result,
        }
    }
}

impl<S: Source<Store = FixtureStore>> Collectors<S> for Script {
    fn baseline(&mut self, stage: Stage) -> Collected {
        self.collect(stage)
    }

    fn implemented(&self, stage: Stage) -> bool {
        self.unavailable != Some(stage)
    }

    fn previous_effect(&mut self, stage: Stage) -> Option<Collected> {
        (self.project == Some(stage)).then(|| self.collect(stage))
    }

    fn store(&mut self) -> (Collected, Option<FixtureStore>) {
        (self.collect(Stage::DisposableStore), Some(FixtureStore))
    }

    fn plan(&mut self, stage: Stage) -> EffectPlan {
        self.planning = Some(stage);
        self.plans
            .iter()
            .find(|(s, _)| *s == stage)
            .map_or(EffectPlan::CONFINED, |(_, plan)| *plan)
    }

    fn live(&mut self) -> Option<u64> {
        if let Some(stage) = self.planning {
            self.fire(Hook::Live(stage));
        }
        self.live
    }

    fn effect(&mut self, stage: Stage, _plan: EffectPlan, _store: &FixtureStore) -> Collected {
        self.effects += 1;
        let collected = self.collect(stage);
        self.fire(Hook::Effect(stage));
        collected
    }

    fn cleanup(&mut self, dispatched: u16) -> Teardown {
        self.cleanups.push(dispatched);
        self.fire(Hook::Cleanup);
        self.teardown
    }
}

/// A clock that always reads one instant.
struct Script2(Instant2);

impl Script2 {
    fn fixed(now: Instant2) -> Self {
        Self(now)
    }
}

impl Clock for Script2 {
    fn now(&self) -> Instant2 {
        self.0
    }

    fn cancelled(&self) -> bool {
        false
    }
}

fn fixture(class: Class) -> Trial<Fixture> {
    Trial::begin(TrialAuthority::<Fixture>::probe(
        class,
        SCOPE,
        RUN,
        deps(),
        T0,
    ))
}

fn complete(class: Class) -> (Trial<Fixture>, Script) {
    let mut trial = fixture(class);
    let mut script = Script::default();
    trial.drive(&mut script, &Script2::fixed(T0));
    (trial, script)
}

struct Recording {
    writes: Vec<(Output, Vec<u8>)>,
}

impl DiagnosticSink for Recording {
    fn publish(
        &mut self,
        records: &[Record],
        _dependencies: &Dependencies,
        summary: &Incomplete,
    ) -> Result<(), RunError> {
        for (kind, bytes) in group_files(records)? {
            self.writes.push((Output::Records(kind), bytes));
        }
        self.writes.push((Output::Incomplete, canonical(summary)?));
        Ok(())
    }
}

/// A test-only source with native origin and the uninhabited native store,
/// for exercising the publication path without host custody.
struct NativeProbe;

impl Source for NativeProbe {
    const ORIGIN: Origin = Origin::Native;
    type Custody = ();
    type Store = NoNativeStore;
}

fn assert_path_free(bytes: &[u8]) {
    let text = String::from_utf8(bytes.to_vec())
        .unwrap()
        .to_ascii_lowercase();
    for canary in ["s-1-", ":\\\\", ":/", "canary"] {
        assert!(!text.contains(canary), "{canary} in {text}");
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod native_glue {
    use super::*;
    use crate::native::{NativeCollectors, diagnostic_file, project, refused};
    use arxd::vm::qualification::{
        Activity, DiagnosticFile, Distribution, Host, Inputs, Limits, Observation as Timed,
        Preflight, StoreIdentity, Taken,
    };
    use arxd::vm::runtime::NativeRefusal;

    fn timed<T>(started_ms: u64, result: T) -> Timed<T> {
        Timed {
            started_ms,
            finished_ms: started_ms + 1,
            result,
        }
    }

    fn taken<T>(started_ms: u64, result: T) -> Taken<T> {
        Taken::Observed(timed(started_ms, result))
    }

    fn capacity_facts() -> Limits {
        Limits {
            inner_caller_free_bytes: 80 * GIB,
            inner_total_free_bytes: 81 * GIB,
            inner_total_bytes: 98 * GIB,
            inner_extent_bytes: 99 * GIB,
            vhd_virtual_bytes: 100 * GIB,
            outer_caller_free_bytes: 60 * GIB,
            outer_total_free_bytes: 61 * GIB,
            backing_allocated_bytes: 100 * GIB + 8192,
            backing_length_bytes: 100 * GIB + 8192,
            disk_ceiling_bytes: DISK_CEILING,
            outer_floor_bytes: OUTER_FLOOR,
            disk_budget_bytes: 99 * GIB,
            empty_job_memory_limit_bytes: JOB_MEMORY_BYTES,
            empty_job_cpu_rate: JOB_CPU_RATE,
        }
    }

    fn preflight(console_idle: bool, available_ram_bytes: u64, whpx: bool) -> Preflight {
        collect_preflight(console_idle, available_ram_bytes, whpx, || {
            taken(6, capacity_facts())
        })
    }

    fn collect_preflight(
        console_idle: bool,
        available_ram_bytes: u64,
        whpx: bool,
        collect_limits: impl FnOnce() -> Taken<Limits>,
    ) -> Preflight {
        Preflight {
            aggregate_backing_cap_bytes: AggregateBackingCap::M4,
            inputs: timed(
                0,
                Inputs {
                    held_roots: 5,
                    enrollment_private: true,
                    evidence_private: true,
                    trial_root_private: true,
                    evidence_claimed: true,
                },
            ),
            host: taken(
                2,
                Host {
                    windows_build: 26_100,
                    windows_revision: 4_000,
                    machine: [14; 16],
                },
            ),
            distribution: taken(
                4,
                Distribution {
                    receipt: arxd::vm::public_egress::STOCK_RECEIPT_1113_SHA256,
                    receipt_bytes: STOCK_RECEIPT_BYTES,
                    manifest: stock_manifest(),
                    manifest_bytes: STOCK_MANIFEST_BYTES,
                    payload_files: STOCK_PAYLOAD_FILES,
                    payload_bytes: 300_000_000,
                },
            ),
            limits: collect_limits(),
            activity: taken(
                8,
                Activity {
                    console_idle,
                    active_cpus: 8,
                    available_ram_bytes,
                    owner_ram_reserve_bytes: RAM_RESERVE,
                    owner_cpu_reserve: 4,
                },
            ),
            whpx_present: taken(10, whpx),
            owner_profile: None,
            reviewed_release: None,
            test_scope: None,
            store: StoreIdentity {
                trial_volume: 11,
                trial_volume_root: [5; 16],
                trial_volume_guid: [15; 16],
                trial_root: [6; 16],
                outer_volume: 12,
                outer_volume_root: [16; 16],
                outer_volume_guid: [17; 16],
                backing_file: [7; 16],
            },
        }
    }

    fn run(p: &Preflight) -> (Trial<NativeProbe>, Recording) {
        let mut trial = Trial::begin(TrialAuthority::<NativeProbe>::probe(
            Class::Test,
            SCOPE,
            RUN,
            p.dependencies(),
            T0,
        ));
        let mut collectors = NativeCollectors::new(p, std::time::Instant::now());
        trial.drive(&mut collectors, &Script2::fixed(T0));
        let mut sink = Recording { writes: Vec::new() };
        publish_incomplete(&trial, &mut sink).unwrap();
        (trial, sink)
    }

    #[test]
    fn the_native_glue_refuses_stock_before_claiming_a_slot_or_dispatching() {
        let p = preflight(true, 32 * GIB, true);
        let (trial, sink) = run(&p);
        assert_eq!(trial.blocked_at(), Some(Stage::DisposableStore));
        let records = trial.records();
        assert_eq!(records.len(), 8);
        for record in &records[..6] {
            assert!(
                record.result.passes(record.stage, Origin::Native),
                "{:?}",
                record.stage
            );
        }
        assert_eq!(
            records[6].result,
            StageResult::Failed(Diagnostic::DistributionUnverified)
        );
        assert_eq!(records[7].stage, Stage::Cleanup);
        let names: Vec<&str> = sink
            .writes
            .iter()
            .map(|(output, _)| diagnostic_file(*output).name())
            .collect();
        assert_eq!(names.last(), Some(&"incomplete.json"));
        assert!(!names.contains(&"qualification.json"));
        for (_, bytes) in &sink.writes {
            assert_path_free(bytes);
        }
        let summary: Incomplete = decode(&sink.writes.last().unwrap().1).unwrap();
        assert_eq!(
            summary.unmeasured,
            [
                "artifact",
                "owner_profile",
                "install_media",
                "recipes",
                "firmware",
                "guest_protocol",
                "network_topology"
            ]
        );
        assert_eq!(summary.dispatched_effects, 0);
        assert!(matches!(
            trial.finish(&Script2::fixed(DONE)),
            Err(RunError::Incomplete)
        ));
    }

    #[test]
    fn measured_stock_preflight_records_refusal_without_creating_any_job() {
        // Use the same collector that orders the native read and Job probe.
        // Supply raw capacity facts and a counting factory, then let the
        // collector produce the observation that goes through the graph.
        let reads = Cell::new(0);
        let jobs = Cell::new(0);
        let origin = std::time::Instant::now() - std::time::Duration::from_millis(6);
        let p = collect_preflight(true, 32 * GIB, true, || {
            arxd::vm::qualification::stock_capacity(
                origin,
                || {
                    reads.set(reads.get() + 1);
                    Ok((capacity_facts(), ()))
                },
                || Err(NativeRefusal::DistributionUnverified),
                || {
                    jobs.set(jobs.get() + 1);
                    Ok(())
                },
            )
            .0
        });
        let (trial, sink) = run(&p);
        assert_eq!(reads.get(), 1);
        assert_eq!(jobs.get(), 0);
        assert_eq!(trial.incomplete().dispatched_effects, 0);
        assert_eq!(trial.blocked_at(), Some(Stage::CustodyJobCapacityBaseline));
        let (_, bytes) = sink
            .writes
            .iter()
            .find(|(output, _)| *output == Output::Records(FileKind::CustodyJobCapacity))
            .unwrap();
        let records: Vec<Record> = decode(bytes).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].result,
            StageResult::Failed(Diagnostic::DistributionUnverified)
        );
    }

    #[test]
    fn negative_native_observations_become_typed_failures() {
        for (p, stage, reason) in [
            (
                preflight(false, 32 * GIB, true),
                Stage::ActivityReservesBaseline,
                Diagnostic::OwnerActive,
            ),
            (
                preflight(true, RAM_RESERVE - 1, true),
                Stage::ActivityReservesBaseline,
                Diagnostic::ReservesShort,
            ),
            (
                preflight(true, 32 * GIB, false),
                Stage::WhpxCapability,
                Diagnostic::WhpxAbsent,
            ),
        ] {
            let (trial, sink) = run(&p);
            assert_eq!(trial.blocked_at(), Some(stage));
            let attempt = &trial.records()[trial.records().len() - 2];
            assert_eq!(attempt.result, StageResult::Failed(reason));
            assert_eq!(sink.writes.last().unwrap().0, Output::Incomplete);
        }
    }

    #[test]
    fn the_writer_and_sink_share_one_file_contract() {
        for kind in FileKind::ALL {
            assert_eq!(diagnostic_file(Output::Records(kind)).name(), kind.name());
        }
        assert_eq!(
            diagnostic_file(Output::Incomplete),
            DiagnosticFile::Incomplete
        );
        assert_eq!(
            STOCK_MANIFEST_SHA256,
            arxd::vm::qualification::STOCK_MANIFEST_1113_SHA256
        );
        // The writer derives the same release the runner binds.
        assert_eq!(release(), arxd::vm::qualification::release_digest());
    }

    #[test]
    fn refused_post_claim_observations_settle_as_typed_failures() {
        type Refuse = fn(&mut Preflight);
        let cases: [(Refuse, Stage, Diagnostic, &str); 5] = [
            (
                |p| {
                    p.host = Taken::Refused {
                        at_ms: 3,
                        reason: NativeRefusal::UnsupportedPlatform,
                    }
                },
                Stage::HostBaseline,
                Diagnostic::UnsupportedPlatform,
                "host",
            ),
            (
                |p| {
                    p.distribution = Taken::Refused {
                        at_ms: 5,
                        reason: NativeRefusal::DistributionUnverified,
                    }
                },
                Stage::Distribution,
                Diagnostic::DistributionUnverified,
                "distribution",
            ),
            (
                |p| {
                    p.limits = Taken::Refused {
                        at_ms: 7,
                        reason: NativeRefusal::DiskCeilingUnverified,
                    }
                },
                Stage::CustodyJobCapacityBaseline,
                Diagnostic::DiskCeilingUnverified,
                "store",
            ),
            (
                |p| {
                    p.activity = Taken::Refused {
                        at_ms: 9,
                        reason: NativeRefusal::OwnerActivityUnverified,
                    }
                },
                Stage::ActivityReservesBaseline,
                Diagnostic::OwnerActivityUnverified,
                "",
            ),
            (
                |p| {
                    p.whpx_present = Taken::Refused {
                        at_ms: 11,
                        reason: NativeRefusal::WhpxUnverified,
                    }
                },
                Stage::WhpxCapability,
                Diagnostic::WhpxUnverified,
                "",
            ),
        ];
        for (refuse, stage, diagnostic, dependency) in cases {
            let mut p = preflight(true, 32 * GIB, true);
            refuse(&mut p);
            let (trial, sink) = run(&p);
            assert_eq!(trial.blocked_at(), Some(stage), "{stage:?}");
            let attempt = &trial.records()[trial.records().len() - 2];
            assert_eq!(attempt.stage, stage);
            assert_eq!(attempt.result, StageResult::Failed(diagnostic));
            assert_eq!(trial.records().last().unwrap().stage, Stage::Cleanup);
            let (last, bytes) = sink.writes.last().unwrap();
            assert_eq!(*last, Output::Incomplete, "{stage:?}");
            let summary: Incomplete = decode(bytes).unwrap();
            assert_eq!(summary.blocked_at, Some(stage));
            assert!(summary.unwritten.is_empty());
            if !dependency.is_empty() {
                assert!(
                    summary.unmeasured.iter().any(|name| name == dependency),
                    "{stage:?}"
                );
            }
        }
        // Refusals outside the preflight's observations map to one code.
        for reason in [
            NativeRefusal::Disabled,
            NativeRefusal::IdentityUnverified,
            NativeRefusal::InstallerDeadlineExpired,
        ] {
            assert_eq!(refused(reason), Diagnostic::OtherRefusal);
        }
    }

    #[test]
    fn the_native_projection_binds_exact_host_and_store_identities() {
        let p = preflight(true, 32 * GIB, true);
        let projected = p.dependencies();
        // No reviewed artifact pin exists yet: explicitly absent.
        assert_eq!(projected.artifact, Measured::Unmeasured);
        assert_eq!(
            projected.host,
            Measured::Measured(HostDependency {
                windows_build: 26_100,
                windows_revision: 4_000,
                machine: [14; 16],
            })
        );
        assert_eq!(
            projected.store,
            Measured::Measured(StoreDependency {
                trial_volume: 11,
                trial_volume_root: [5; 16],
                trial_volume_guid: [15; 16],
                trial_root: [6; 16],
                outer_volume: 12,
                outer_volume_root: [16; 16],
                outer_volume_guid: [17; 16],
                backing_file: [7; 16],
                vhd_virtual_bytes: 100 * GIB,
                inner_extent_bytes: 99 * GIB,
                test_scope: None,
            })
        );
        // The machine identity binds the key but never reaches a record.
        assert_eq!(
            project(&p, Stage::HostBaseline).result,
            StageResult::Passed(Observation::Host {
                windows_build: 26_100,
                windows_revision: 4_000,
            })
        );
    }

    /// Every diagnostic, by an exhaustive successor chain: a new variant
    /// fails to compile until it is placed here.
    fn all_diagnostics() -> Vec<Diagnostic> {
        use Diagnostic as D;
        let next = |d: D| match d {
            D::OwnerActive => Some(D::ReservesShort),
            D::ReservesShort => Some(D::WhpxAbsent),
            D::WhpxAbsent => Some(D::ObservationInvalid),
            D::ObservationInvalid => Some(D::Expired),
            D::Expired => Some(D::ClockInconsistent),
            D::ClockInconsistent => Some(D::Cancelled),
            D::Cancelled => Some(D::StaleLiveSample),
            D::StaleLiveSample => Some(D::PrerequisiteMissing),
            D::PrerequisiteMissing => Some(D::EffectUnconfined),
            D::EffectUnconfined => Some(D::TeardownUncertain),
            D::TeardownUncertain => Some(D::UnsupportedPlatform),
            D::UnsupportedPlatform => Some(D::DistributionUnverified),
            D::DistributionUnverified => Some(D::PathCustodyUnverified),
            D::PathCustodyUnverified => Some(D::JobUnverified),
            D::JobUnverified => Some(D::WhpxUnverified),
            D::WhpxUnverified => Some(D::DiskCeilingUnverified),
            D::DiskCeilingUnverified => Some(D::OwnerActivityUnverified),
            D::OwnerActivityUnverified => Some(D::ReservesUnverified),
            D::ReservesUnverified => Some(D::OtherRefusal),
            D::OtherRefusal => None,
        };
        std::iter::successors(Some(D::OwnerActive), |d| next(*d)).collect()
    }

    #[test]
    fn every_writer_encoding_passes_the_library_schema() {
        use arxd::vm::qualification::{RECORD_COLLECTOR, RECORD_CONTRACT, schema_accepts};
        assert_eq!((CONTRACT, COLLECTOR), (RECORD_CONTRACT, RECORD_COLLECTOR));
        let binding = Binding {
            aggregate_backing_cap_bytes: AggregateBackingCap::M4,
            class: Class::Test,
            scope: SCOPE,
            release: release(),
            run: RUN,
            dependencies: [4; 32],
            boot: BootAnchor {
                marker: [1; 32],
                origin_mono_ms: 0,
            },
            issued_mono_ms: 0,
            issued_utc: T0.utc,
            expires_utc: T0.utc + MAX_VALIDITY,
        };
        let encode = |stage: Stage, result: StageResult| {
            canonical(&vec![Record {
                contract: CONTRACT,
                collector: COLLECTOR,
                origin: Origin::Native,
                binding,
                stage,
                started_ms: 1,
                finished_ms: MAX_TRIAL_MS,
                prior: [9; 32],
                result,
            }])
            .unwrap()
        };
        let accepts = |kind: FileKind, bytes: &[u8]| {
            schema_accepts(diagnostic_file(Output::Records(kind)), bytes)
        };
        let diagnostics = all_diagnostics();
        assert_eq!(diagnostics.len(), 20);
        for class in [Class::Test, Class::StaticOrigin, Class::Docker] {
            for &stage in stages(class) {
                for &diagnostic in &diagnostics {
                    for result in [
                        StageResult::Failed(diagnostic),
                        StageResult::Inconclusive(diagnostic),
                    ] {
                        assert!(accepts(stage.file(), &encode(stage, result)), "{stage:?}");
                    }
                }
                let bytes = encode(stage, StageResult::Unimplemented);
                for kind in FileKind::ALL {
                    assert_eq!(accepts(kind, &bytes), kind == stage.file(), "{stage:?}");
                }
            }
        }
        let cleanup = |released, late| Observation::Cleanup {
            dispatched_effects: 12,
            released,
            charge_retained: !released,
            late,
        };
        for (stage, observation) in stages(Class::Test)[..6]
            .iter()
            .map(|stage| (*stage, good(*stage)))
            .chain([
                (Stage::Cleanup, cleanup(true, false)),
                (Stage::Cleanup, cleanup(false, true)),
            ])
        {
            let bytes = encode(stage, StageResult::Passed(observation));
            assert!(accepts(stage.file(), &bytes), "{stage:?}");
        }
        // A fixture witness never reaches the native writer.
        let witness = Observation::FixtureEffect {
            stage: Stage::SuspendedChild,
        };
        assert!(!accepts(
            FileKind::CustodyJobCapacity,
            &encode(Stage::SuspendedChild, StageResult::Passed(witness))
        ));
        // A synthetic endpoint smuggled into a writer record is refused.
        let mut smuggled = encode(Stage::Inputs, StageResult::Passed(good(Stage::Inputs)));
        let at = smuggled.len() - 2;
        smuggled.splice(at..at, br#","endpoint":"192.0.2.7:443""#.iter().copied());
        assert!(!accepts(FileKind::Inputs, &smuggled));

        let unmeasured: Vec<String> = Dependencies {
            artifact: Measured::Unmeasured,
            host: Measured::Unmeasured,
            store: Measured::Unmeasured,
            owner_profile: Measured::Unmeasured,
            distribution: Measured::Unmeasured,
            install_media: Measured::Unmeasured,
            recipes: Measured::Unmeasured,
            firmware: Measured::Unmeasured,
            guest_protocol: Measured::Unmeasured,
            network_topology: Measured::Unmeasured,
            ..deps()
        }
        .unmeasured()
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(unmeasured.len(), 10);
        let summary = |late, blocked_at, unwritten: Vec<FileKind>| Incomplete {
            contract: CONTRACT,
            origin: Origin::Native,
            binding,
            blocked_at,
            unattempted: stages(Class::Test)[7..].to_vec(),
            unmeasured: unmeasured.clone(),
            dispatched_effects: 0,
            charge_retained: true,
            late,
            unwritten,
        };
        let incomplete = |value: &Incomplete| {
            schema_accepts(DiagnosticFile::Incomplete, &canonical(value).unwrap())
        };
        assert!(incomplete(&summary(None, None, Vec::new())));
        assert!(incomplete(&summary(
            None,
            Some(Stage::Cleanup),
            FileKind::ALL.to_vec()
        )));
        for &late in &diagnostics {
            assert!(incomplete(&summary(
                Some(late),
                Some(Stage::DisposableStore),
                Vec::new()
            )));
        }
    }
}

fn bounded(raw: &[&str]) -> Vec<std::ffi::OsString> {
    crate::collect_bounded_args(raw.iter().copied().map(std::ffi::OsString::from))
}

#[test]
fn bounded_arg_collection_preserves_five_arguments() {
    struct Probe {
        seen: usize,
    }
    impl Iterator for Probe {
        type Item = std::ffi::OsString;
        fn next(&mut self) -> Option<Self::Item> {
            assert!(
                self.seen < 5,
                "argument collection read past the fifth argument"
            );
            self.seen += 1;
            Some(std::ffi::OsString::from(self.seen.to_string()))
        }
    }

    let args = crate::collect_bounded_args(Probe { seen: 0 });
    assert_eq!(args.len(), 5);
    assert_eq!(args[4].as_os_str(), std::ffi::OsStr::new("5"));
}

#[test]
fn valid_two_three_and_four_argument_commands_parse() {
    let init = bounded(&["--init-g3-store", "root"]);
    assert!(matches!(
        crate::qualify_invocation(&init),
        Some(crate::Invocation::InitG3Store(root)) if root.to_str() == Some("root")
    ));

    let baseline = bounded(&["enrollment", "evidence"]);
    assert!(matches!(
        crate::qualify_invocation(&baseline),
        Some(crate::Invocation::Qualify(
            "enrollment",
            "evidence",
            crate::Mode::Baseline
        ))
    ));

    let paused = bounded(&["--paused-trial", "enrollment", "evidence"]);
    assert!(matches!(
        crate::qualify_invocation(&paused),
        Some(crate::Invocation::Qualify(
            "enrollment",
            "evidence",
            crate::Mode::Paused
        ))
    ));

    let full_test = bounded(&["--full-test", "enrollment", "evidence"]);
    assert!(matches!(
        crate::qualify_invocation(&full_test),
        Some(crate::Invocation::Qualify(
            "enrollment",
            "evidence",
            crate::Mode::Test(None)
        ))
    ));

    let full_docker = bounded(&["--full-docker", "enrollment", "evidence"]);
    assert!(matches!(
        crate::qualify_invocation(&full_docker),
        Some(crate::Invocation::Qualify(
            "enrollment",
            "evidence",
            crate::Mode::Docker(None)
        ))
    ));

    let topology = bounded(&["--measure-topology", "policy", "profile", "output"]);
    assert!(matches!(
        crate::qualify_invocation(&topology),
        Some(crate::Invocation::MeasureTopology(
            "policy", "profile", "output"
        ))
    ));
}

#[test]
fn trailing_arguments_past_each_command_arity_are_refused() {
    for raw in [
        &["--init-g3-store", "root", "extra"][..],
        &["--measure-topology", "policy", "profile", "output", "extra"][..],
        &["--paused-trial", "enrollment", "evidence", "extra"][..],
        &[
            "--paused-trial",
            "enrollment",
            "evidence",
            "extra1",
            "extra2",
        ][..],
        &["--full-test", "enrollment", "evidence", "extra"][..],
        &["--full-docker", "enrollment", "evidence", "extra", "extra2"][..],
        &["enrollment", "evidence", "extra"][..],
    ] {
        let args = bounded(raw);
        assert!(
            crate::qualify_invocation(&args).is_none(),
            "{raw:?} was accepted"
        );
    }

    // Six arguments whose first four are a real topology command. Truncating
    // to four would accept it; retaining the fifth refuses it.
    let overflow = bounded(&[
        "--measure-topology",
        "policy",
        "profile",
        "output",
        "extra",
        "more",
    ]);
    assert_eq!(overflow.len(), 5);
    assert_eq!(overflow[4].as_os_str(), std::ffi::OsStr::new("extra"));
    assert!(crate::qualify_invocation(&overflow).is_none());
}

/// `cargo test --bin` does not set `CARGO_BIN_EXE_*` (that variable exists only
/// for integration tests). Prefer a binary this Cargo invocation already
/// uplifted; otherwise build just this bin into a side target directory.
#[cfg(all(windows, target_arch = "x86_64"))]
fn qualify_binary() -> std::path::PathBuf {
    if let Some(path) = std::env::var_os("CARGO_BIN_EXE_arx-vm-qualify") {
        let path = std::path::PathBuf::from(path);
        if binary_matches_main(&path) {
            return path;
        }
    }
    let uplifted = uplifted_qualify_binary();
    if binary_matches_main(&uplifted) {
        return uplifted;
    }
    build_qualify_binary()
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn uplifted_qualify_binary() -> std::path::PathBuf {
    let mut path = std::env::current_exe().expect("current_exe");
    path.pop();
    if path.file_name().is_some_and(|name| name == "deps") {
        path.pop();
    }
    path.push("arx-vm-qualify.exe");
    path
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn binary_matches_main(binary: &std::path::Path) -> bool {
    let Ok(built) = binary.metadata().and_then(|meta| meta.modified()) else {
        return false;
    };
    let main_rs =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bin/arx-vm-qualify/main.rs");
    main_rs
        .metadata()
        .and_then(|meta| meta.modified())
        .is_ok_and(|edited| built >= edited)
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn build_qualify_binary() -> std::path::PathBuf {
    let release = std::env::current_exe().is_ok_and(|path| {
        path.components()
            .any(|component| component.as_os_str() == "release")
    });
    let side = std::env::temp_dir().join("arx-vm-qualify-spawn");
    let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root");
    let mut command = std::process::Command::new(env!("CARGO"));
    command
        .current_dir(workspace)
        .args([
            "build",
            "-p",
            "arxd",
            "--bin",
            "arx-vm-qualify",
            "--locked",
            "--offline",
        ])
        .env("CARGO_TARGET_DIR", &side)
        .env("TMP", std::env::temp_dir())
        .env("TEMP", std::env::temp_dir())
        .env_remove("CARGO_MAKEFLAGS")
        .env_remove("MAKEFLAGS")
        .env_remove("MFLAGS");
    if release {
        command.arg("--release");
    }
    let output = command
        .output()
        .expect("spawn cargo build for arx-vm-qualify");
    assert!(
        output.status.success(),
        "cargo build --bin arx-vm-qualify failed\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let binary = side
        .join(if release { "release" } else { "debug" })
        .join("arx-vm-qualify.exe");
    assert!(
        binary.is_file(),
        "built binary missing at {}",
        binary.display()
    );
    binary
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn the_binary_refuses_a_fifth_argument() {
    let bin = qualify_binary();
    assert!(
        bin.is_file(),
        "arx-vm-qualify binary not found at {}",
        bin.display()
    );
    for args in [
        ["--measure-topology", "a", "b", "c", "extra"],
        ["--paused-trial", "a", "b", "extra1", "extra2"],
    ] {
        let output = std::process::Command::new(&bin)
            .args(args)
            .output()
            .expect("spawn arx-vm-qualify");
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
        assert!(stderr.contains("ERR_INPUT"), "{args:?} stderr:\n{stderr}");
    }
}
