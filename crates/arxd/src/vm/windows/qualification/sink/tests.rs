#[path = "tests/foreground_tests.rs"]
mod foreground;
const TEST_BOOT: records::BootAnchor = records::BootAnchor {
    marker: [1; 32],
    origin_mono_ms: 100_000_000,
};
use super::*;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;

fn user() -> (Vec<usize>, String) {
    let token = process_token(unsafe { GetCurrentProcess() }, TOKEN_QUERY).unwrap();
    let data = token_data(&token, TokenUser).unwrap();
    let sid = unsafe { (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = null_mut();
    assert_ne!(
        unsafe {
            windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(sid, &raw mut text)
        },
        0
    );
    let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    let string = String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) }).unwrap();
    unsafe { LocalFree(text.cast()) };
    (data, string)
}

fn sid(data: &[usize]) -> PSID {
    unsafe { (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid }
}

/// A fresh directory with an explicit owner and protected DACL.
fn directory(parent: &Path, name: &str, sddl: &str) -> LocalPath {
    let path = parent.join(name);
    let mut descriptor = null_mut();
    let wide_sddl: Vec<u16> = OsStr::new(sddl).encode_wide().chain(Some(0)).collect();
    assert_ne!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1,
                &raw mut descriptor,
                null_mut(),
            )
        },
        0
    );
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("size fits in u32"),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let ok = unsafe { CreateDirectoryW(wide(&path).as_ptr(), &raw const attributes) };
    unsafe { LocalFree(descriptor) };
    assert_ne!(ok, 0, "{}", io::Error::last_os_error());
    LocalPath::parse(path.to_str().unwrap()).unwrap()
}

fn private_dir(parent: &Path, name: &str) -> (Vec<usize>, LocalPath) {
    let (data, text) = user();
    let path = directory(parent, name, &format!("O:{text}D:P(A;OICI;FA;;;{text})"));
    (data, path)
}

fn names(path: &LocalPath) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path.as_str())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_refusal_at_the_last_rename_never_exposes_the_marker() {
    let scratch = tempfile::tempdir().unwrap();
    let (data, path) = private_dir(scratch.path(), "evidence");
    let pin = PathPin::open(&path, true, true).unwrap();
    let sink = EvidenceDir::claim(pin, sid(&data), &[], TEST_BOOT).unwrap();
    let called = Cell::new(false);
    let refused = sink.commit_checked_at_rename(COMPLETE, b"{}", || {
        called.set(true);
        assert!(
            !names(&path).contains(&COMPLETE.to_owned()),
            "marker must never be renamed into place before final_check runs"
        );
        Err(io::ErrorKind::TimedOut.into())
    });
    assert!(called.get());
    assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(names(&path), [CLAIM]);
}

const INPUTS: &str = r#"{"passed":{"kind":"input_pins","held_roots":5,"enrollment_private":true,"evidence_private":true,"trial_root_private":true,"evidence_claimed":true}}"#;

fn raw(text: &str) -> Box<serde_json::value::RawValue> {
    serde_json::value::RawValue::from_string(text.to_owned()).unwrap()
}

/// The summary fields a caller supplies, in schema order.
#[derive(Serialize)]
struct Body {
    blocked_at: Option<&'static str>,
    unattempted: Vec<&'static str>,
    unmeasured: Vec<&'static str>,
    dispatched_effects: u16,
    charge_retained: bool,
    late: Option<&'static str>,
}

fn body() -> Body {
    Body {
        blocked_at: Some("disposable_store"),
        unattempted: vec!["suspended_child"],
        unmeasured: vec!["artifact"],
        dispatched_effects: 0,
        charge_retained: false,
        late: None,
    }
}

type Results = [(&'static str, Box<serde_json::value::RawValue>)];

fn entries(results: &Results) -> Vec<Entry<'_, &'static str, Box<serde_json::value::RawValue>>> {
    results
        .iter()
        .map(|(stage, result)| Entry {
            stage,
            started_ms: 1,
            finished_ms: 2,
            result,
        })
        .collect()
}

/// A claimed private directory whose held handle shares write, as the
/// preflight holds it.
fn claimed(parent: &Path, canaries: &[&str]) -> (LocalPath, EvidenceDir) {
    let (owner, path) = private_dir(parent, "evidence");
    let dir = EvidenceDir::claim(
        PathPin::open(&path, true, true).unwrap(),
        sid(&owner),
        canaries,
        TEST_BOOT,
    )
    .unwrap();
    (path, dir)
}

fn read(path: &LocalPath, name: &str) -> Vec<u8> {
    std::fs::read(format!(r"{}\{name}", path.as_str())).unwrap()
}

/// Publishes one blocked stage row through the held writer of a claimed
/// private directory and returns the bytes of its diagnostic file.
pub(in crate::vm::windows::qualification) fn publish_blocked_row(
    parent: &Path,
    file: DiagnosticFile,
    stage: &'static str,
    wire: &str,
    canaries: &[&str],
) -> Result<Vec<u8>, SinkError> {
    let (path, dir) = claimed(parent, canaries);
    dir.publish(
        &"test",
        &"projection",
        1_800_000_000,
        &entries(&[(stage, raw(wire))]),
        &Body {
            blocked_at: Some(stage),
            ..body()
        },
    )?;
    Ok(read(&path, file.name()))
}

fn value(path: &LocalPath, name: &str) -> serde_json::Value {
    serde_json::from_slice(&read(path, name)).unwrap()
}

#[test]
fn reserve_refusal_v1_writes_bounded_detail_and_reads_legacy_contract_four_rows() {
    use records::{
        Diagnostic, Observation, Origin, ReserveCheck, ReserveFailure, ReserveStep, Stage,
        StageResult,
    };

    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let file = DiagnosticFile::CustodyJobCapacity;
    let detailed = StageResult::ReserveRefusalV1(ReserveFailure {
        step: ReserveStep::PostCreate,
        failure: ReserveCheck::AvailableRam {
            available_bytes: 20_401_094_655,
            required_bytes: 20_401_094_656,
        },
    });
    let detailed_wire = concat!(
        r#"{"reserve_refusal_v1":{"step":"post_create","failure":{"check":"available_ram","#,
        r#""available_bytes":20401094655,"required_bytes":20401094656}}}"#,
    );
    for (index, (wire, result, passes)) in [
        (
            r#"{"failed":"reserves_unverified"}"#,
            StageResult::Failed(Diagnostic::ReservesUnverified),
            false,
        ),
        (
            r#"{"passed":{"kind":"paused_trial","verified":true}}"#,
            StageResult::Passed(Observation::PausedTrial { verified: true }),
            true,
        ),
        (detailed_wire, detailed, false),
    ]
    .into_iter()
    .enumerate()
    {
        let case = root.path().join(index.to_string());
        std::fs::create_dir(&case).unwrap();
        let (path, dir) = claimed(&case, &["reserve-canary", "76543210"]);
        assert_eq!(serde_json::to_string(&result).unwrap(), wire);
        assert_eq!(
            dir.publish(
                &"test",
                &"projection",
                1_800_000_000,
                &entries(&[("suspended_child", raw(wire))]),
                &Body {
                    blocked_at: (!passes).then_some("suspended_child"),
                    ..body()
                },
            ),
            Ok(vec![])
        );
        let bytes = read(&path, file.name());
        let rows: Vec<records::Record> = records::decode(&bytes).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].contract, 4);
        assert_eq!(rows[0].stage, Stage::SuspendedChild);
        assert_eq!(rows[0].result, result);
        assert_eq!(
            rows[0].result.passes(Stage::SuspendedChild, Origin::Native),
            passes
        );

        if index == 2 {
            let row = String::from_utf8(bytes).unwrap();
            for (key, field) in [
                ("path", r#""X:/reserve-canary/vm""#),
                ("pid", "76543210"),
                ("sid", r#""S-1-5-21-987654321""#),
            ] {
                assert!(!row.contains(&format!(r#""{key}":"#)));
                assert!(!row.contains(field));
                let extra = row.replacen(
                    r#""check":"available_ram""#,
                    &format!(r#""check":"available_ram","{key}":{field}"#),
                    1,
                );
                assert!(!super::super::schema::check(file, extra.as_bytes()));
                assert!(records::decode::<Vec<records::Record>>(extra.as_bytes()).is_err());
            }
            let missing = row.replace(r#""available_bytes":20401094655,"#, "");
            assert!(!super::super::schema::check(file, missing.as_bytes()));
            assert!(records::decode::<Vec<records::Record>>(missing.as_bytes()).is_err());
        }
    }
}

#[test]
fn paused_refusal_v1_writes_the_prelaunch_subcheck_and_reads_other_refusal() {
    use crate::vm::qmp::RunStatus;
    use records::{
        Diagnostic, Origin, PausedCheck, PausedChildState, PausedDispatchState, PausedFailure,
        PausedSnapshot, Stage, StageResult,
    };

    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let file = DiagnosticFile::WhpxQmpEndpoint;
    let cases = [
        (
            r#"{"failed":"other_refusal"}"#,
            StageResult::Failed(Diagnostic::OtherRefusal),
        ),
        (
            concat!(
                r#"{"paused_refusal_v1":{"failure":{"check":"qmp_status","measured":"paused","required":"prelaunch"},"#,
                r#""snapshot":{"child":{"state":"exited","status":42},"dispatch":"idle"}}}"#,
            ),
            StageResult::PausedRefusalV1(PausedFailure {
                failure: PausedCheck::QmpStatus {
                    measured: RunStatus::Paused,
                    required: RunStatus::Prelaunch,
                },
                snapshot: Some(PausedSnapshot {
                    child: PausedChildState::Exited { status: Some(42) },
                    dispatch: Some(PausedDispatchState::Idle),
                }),
            }),
        ),
    ];
    for (index, (wire, expected)) in cases.into_iter().enumerate() {
        let case = root.path().join(index.to_string());
        std::fs::create_dir(&case).unwrap();
        let (path, dir) = claimed(&case, &[]);
        assert_eq!(serde_json::to_string(&expected).unwrap(), wire);
        let stage = "qemu_prelaunch_pause";
        assert_eq!(
            dir.publish(
                &"test",
                &"projection",
                1_800_000_000,
                &entries(&[(stage, raw(wire))]),
                &Body {
                    blocked_at: Some(stage),
                    ..body()
                },
            ),
            Ok(vec![])
        );
        let bytes = read(&path, file.name());
        let rows: Vec<records::Record> = records::decode(&bytes).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].contract, 4);
        assert_eq!(rows[0].stage, Stage::QemuPrelaunchPause);
        assert_eq!(rows[0].result, expected);
        assert!(
            !rows[0]
                .result
                .passes(Stage::QemuPrelaunchPause, Origin::Native)
        );

        if index == 1 {
            let row = String::from_utf8(bytes).unwrap();
            let private = row.replace(
                r#""measured":"paused""#,
                r#""measured":"X:/private-qmp-peer""#,
            );
            assert!(!super::super::schema::check(file, private.as_bytes()));
            assert!(records::decode::<Vec<records::Record>>(private.as_bytes()).is_err());
        }
    }
}

#[test]
fn live_network_socket_observations_publish_as_incomplete_only() {
    use records::{
        NetworkProbeReport, Origin, ProbeOutcome, RestrictedNetworkDiagnostic, Stage, StageResult,
    };
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (path, dir) = claimed(root.path(), &[]);
    let report = RestrictedNetworkDiagnostic {
        guest: NetworkProbeReport {
            nic_ready: true,
            ipv4_lease: true,
            default_route: true,
            no_ipv6_egress_route: true,
            outcomes: [ProbeOutcome::SocketError; 8],
        },
        host_controls_post: true,
        clean_guest_shutdown: true,
        seed_charge_released: true,
    };
    let result = StageResult::NetworkDiagnostic(report);
    assert!(!result.passes(Stage::RestrictedTestNetwork, Origin::Native));
    let wire = serde_json::to_string(&result).unwrap();
    let publish = |dir: &EvidenceDir, stage, result: &str| {
        dir.publish(
            &"test",
            &"projection",
            1_800_000_000,
            &entries(&[(stage, raw(result))]),
            &Body {
                blocked_at: Some(stage),
                ..body()
            },
        )
    };
    assert_eq!(publish(&dir, "restricted_test_network", &wire), Ok(vec![]));
    let file = DiagnosticFile::NetworkRestrictedTest;
    let bytes = read(&path, file.name());
    let rows: Vec<records::Record> = records::decode(&bytes).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].stage, Stage::RestrictedTestNetwork);
    assert_eq!(rows[0].result, result);
    assert_eq!(
        names(&path),
        [
            "claim.json",
            "incomplete.json",
            "network-restricted-test.json"
        ]
    );
    let check = |bytes: String| super::super::schema::check(file, bytes.as_bytes());
    let row = String::from_utf8(bytes).unwrap();
    assert!(!check(row.replacen(",\"socket_error\"", "", 1)));
    assert!(!check(row.replacen(
        "\"socket_error\"",
        "\"socket_error\",\"socket_error\"",
        1
    )));
    assert!(!check(row.replacen("\"socket_error\"", "\"denied\"", 1)));
    assert!(!check(row.replacen(
        "\"network_diagnostic\"",
        "\"passed\"",
        1
    )));

    let other = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (other_path, other_dir) = claimed(other.path(), &[]);
    assert_eq!(
        publish(&other_dir, "qmp_channel", &wire),
        Ok(vec![DiagnosticFile::WhpxQmpEndpoint]),
    );
    assert_eq!(names(&other_path), ["claim.json", "incomplete.json"]);
}

fn complete_test_fixture(
    dir: &EvidenceDir,
) -> (records::Dependencies, records::TestRecipes, SealBundle) {
    use records::*;
    let recipes = TestRecipes {
        ubuntu: RecipeIdentity {
            recipe_id: [7; 16],
            recipe_sha256: [7; 32],
        },
        windows: RecipeIdentity {
            recipe_id: crate::vm::template::windows_recipe_id(),
            recipe_sha256: [8; 32],
        },
    };
    let deps = Dependencies {
        aggregate_backing_cap_bytes: dir.aggregate_backing_cap_bytes,
        release: release_for(dir.aggregate_backing_cap_bytes),
        artifact: Measured::Measured([5; 32]),
        host: Measured::Measured(HostDependency {
            windows_build: 26_100,
            windows_revision: 1,
            machine: [1; 16],
        }),
        store: Measured::Measured(StoreDependency {
            trial_volume: 1,
            trial_volume_root: [1; 16],
            trial_volume_guid: [2; 16],
            trial_root: [3; 16],
            outer_volume: 2,
            outer_volume_root: [4; 16],
            outer_volume_guid: [5; 16],
            backing_file: [6; 16],
            vhd_virtual_bytes: GIB,
            inner_extent_bytes: GIB,
            test_scope: Some([6; 32]),
        }),
        owner_profile: Measured::Measured([7; 32]),
        distribution: Measured::Measured(DistributionDependency {
            receipt: crate::vm::public_egress::STOCK_RECEIPT_1113_SHA256,
            manifest: stock_manifest(),
        }),
        install_media: Measured::Measured([8; 32]),
        recipes: Measured::Measured(recipes.key()),
        firmware: Measured::Measured([10; 32]),
        guest_protocol: Measured::Measured(1),
        network_topology: Measured::Measured([11; 32]),
        policy: PolicyDependency::CURRENT,
    };
    let binding = Binding {
        aggregate_backing_cap_bytes: dir.aggregate_backing_cap_bytes,
        class: Class::Test,
        scope: dir.scope(),
        release: release_for(dir.aggregate_backing_cap_bytes),
        run: dir.run(),
        dependencies: deps.key(dir.scope()),
        boot: TEST_BOOT,
        issued_mono_ms: ISSUE.mono_ms,
        issued_utc: ISSUE.utc,
        expires_utc: ISSUE.utc + MAX_VALIDITY,
    };
    let mut prior = [0; 32];
    let chain: Vec<_> = stages(Class::Test)
        .iter()
        .copied()
        .enumerate()
        .map(|(i, stage)| {
            let start = i as u64 * 100;
            let result = StageResult::Passed(match stage {
                Stage::Inputs => Observation::InputPins {
                    held_roots: HELD_ROOTS,
                    enrollment_private: true,
                    evidence_private: true,
                    trial_root_private: true,
                    evidence_claimed: true,
                },
                Stage::HostBaseline => Observation::Host {
                    windows_build: 26_100,
                    windows_revision: 1,
                },
                Stage::Distribution => Observation::Distribution {
                    receipt: crate::vm::public_egress::STOCK_RECEIPT_1113_SHA256,
                    receipt_bytes: STOCK_RECEIPT_BYTES,
                    manifest: stock_manifest(),
                    manifest_bytes: STOCK_MANIFEST_BYTES,
                    payload_files: STOCK_PAYLOAD_FILES,
                    payload_bytes: 1,
                },
                Stage::CustodyJobCapacityBaseline => Observation::Capacity {
                    inner_caller_free_bytes: GIB,
                    inner_total_free_bytes: GIB,
                    inner_total_bytes: GIB,
                    inner_extent_bytes: GIB,
                    vhd_virtual_bytes: GIB,
                    outer_caller_free_bytes: OUTER_FLOOR,
                    outer_total_free_bytes: OUTER_FLOOR,
                    backing_allocated_bytes: GIB,
                    backing_length_bytes: GIB,
                    disk_ceiling_bytes: DISK_CEILING,
                    outer_floor_bytes: OUTER_FLOOR,
                    disk_budget_bytes: GIB,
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
                Stage::DisposableStore => Observation::PausedStore { validated: true },
                Stage::SuspendedChild | Stage::QemuPrelaunchPause | Stage::HeldBundleInventory => {
                    Observation::PausedTrial { verified: true }
                }
                Stage::FirstGuestExecution => Observation::FirmwareSec {
                    sec_marker_verified: true,
                    prelaunch_quiet: true,
                    job_memory_limit_bytes: JOB_MEMORY_BYTES,
                    job_cpu_rate: JOB_CPU_RATE,
                    clean_release: true,
                },
                Stage::SupervisorLossRelease => Observation::SupervisorLoss {
                    job_memory_limit_bytes: JOB_MEMORY_BYTES,
                    job_cpu_rate: JOB_CPU_RATE,
                    active_process_limit: 1,
                    child_exited: true,
                    job_empty_notified: true,
                    dirty_release: true,
                },
                Stage::CapacityTrials => Observation::CapacityExercised {
                    trial_allocated_bytes: 1 << 20,
                    recipe_allocated_bytes: 1 << 20,
                    denial_checks: 5,
                    overlap_excluded: true,
                    aggregate_cap_checked: true,
                    trial_released: true,
                    recipe_released: true,
                },
                Stage::ReserveActivityTrials => Observation::ReserveActivity {
                    controlled_faults: Box::new(std::array::from_fn(|i| FaultRecord {
                        fault: ControlledFault::ALL[i],
                        sampled_ms: start + i as u64 * 2,
                        settled_ms: start + i as u64 * 2 + 1,
                        console_idle: true,
                        effective_cpus: 8,
                        available_ram_bytes: 32 * GIB,
                        inner_free_bytes: GIB,
                        outer_free_bytes: OUTER_FLOOR,
                    })),
                    console_transitions_ms: [10, 11, 12, 13, 14].map(|n| start + n),
                },
                Stage::QmpChannel => Observation::QmpFirmware {
                    greeting_verified: true,
                    whpx_enabled: true,
                    quit_clean_eof: true,
                    clean_release: true,
                },
                Stage::RestrictedTestNetwork => Observation::RestrictedNetworkWitness {
                    ipv4_and_ipv6_setup: true,
                    reachable_gateway_control: true,
                    validated_attempts: 8,
                    witness_receipts: 0,
                    witnesses_settled: true,
                    clean_guest_shutdown: true,
                    seed_charge_released: true,
                },
                Stage::UbuntuRecipe => Observation::UbuntuRecipeVerified {
                    recipe: recipes.ubuntu,
                    offline_installer: true,
                    pinned_seed: true,
                    detached_health: true,
                    pair_unchanged: true,
                    installed_isolation: true,
                },
                Stage::WindowsRecipe => Observation::WindowsRecipeVerified {
                    recipe: recipes.windows,
                    offline_setup_and_boot_next: true,
                    signed_drivers: true,
                    installed_readiness: true,
                    disk_only_finalize: true,
                    registry_generalized: true,
                    state_ini_generalized: true,
                    media_free_health: true,
                    distinct_clone_identities: true,
                    pair_unchanged: true,
                    installed_isolation: true,
                },
                Stage::UbuntuInstalledEndpoint | Stage::WindowsInstalledEndpoint => {
                    let ubuntu = stage == Stage::UbuntuInstalledEndpoint;
                    Observation::TestInstalledEndpoint {
                        recipe: if ubuntu {
                            recipes.ubuntu
                        } else {
                            recipes.windows
                        },
                        boot_identity: [if ubuntu { 1 } else { 2 }; 16],
                        live_job_and_same_peer: true,
                        nonce_bound_script: true,
                        script_contained: true,
                        clean_stop: true,
                    }
                }
                Stage::Cleanup => Observation::Cleanup {
                    dispatched_effects: 12,
                    released: true,
                    charge_retained: false,
                    late: false,
                },
                _ => unreachable!("TEST stage"),
            });
            let row = Record {
                contract: binding.aggregate_backing_cap_bytes.contract(),
                collector: COLLECTOR,
                origin: Origin::Native,
                binding,
                stage,
                started_ms: start,
                finished_ms: start + 16,
                prior,
                result,
            };
            prior = digest(&canonical(&row).unwrap());
            row
        })
        .collect();
    let bundle = produce_bundle(Origin::Native, binding, &chain, NOW.utc).unwrap();
    (deps, recipes, bundle)
}

const ISSUE: Instant2 = Instant2 {
    utc: 1_800_000_000,
    mono_ms: 0,
};
const NOW: Instant2 = Instant2 {
    utc: ISSUE.utc + 3,
    mono_ms: 3000,
};

#[test]
fn complete_native_bundle_round_trips_both_recipes_through_the_held_directory() {
    use records::{FileKind, Record};
    let work = tempfile::tempdir().unwrap();
    let (path, dir) = claimed(work.path(), &[]);
    let (deps, recipes, bundle) = complete_test_fixture(&dir);
    let calls = Cell::new(0);
    dir.publish_complete(
        &bundle,
        ISSUE,
        &crate::service::Shutdown::default(),
        || NOW,
        || {
            let next = calls.get() + 1;
            calls.set(next);
            assert!(!names(&path).contains(&COMPLETE.to_owned()));
            if next == 3 {
                for (kind, bytes) in &bundle.files {
                    assert_eq!(read(&path, &kind.name()), *bytes);
                    let path = path.join(&kind.name()).unwrap();
                    assert!(
                        std::fs::OpenOptions::new()
                            .write(true)
                            .open(path.as_str())
                            .is_err()
                    );
                }
            }
            Ok(PublishSample {
                dependencies: &deps,
                live_captured_ms: NOW.mono_ms,
                settled: true,
            })
        },
    )
    .unwrap();
    assert!(deps.complete());
    assert_eq!(calls.get(), 3);
    let marker = read(&path, COMPLETE);
    assert_eq!(marker, bundle.seal);
    assert!(!names(&path).contains(&DiagnosticFile::Incomplete.name().to_owned()));
    let expected = [
        FileKind::Inputs,
        FileKind::HostBaseline,
        FileKind::Distribution,
        FileKind::CustodyJobCapacity,
        FileKind::ActivityReserves,
        FileKind::WhpxQmpEndpoint,
        FileKind::NetworkRestrictedTest,
        FileKind::RecipeUbuntu,
        FileKind::RecipeWindows,
        FileKind::Cleanup,
    ];
    let evidence = records::read_native(
        marker.as_slice(),
        marker.len() as u64,
        |kind| Ok(std::io::Cursor::new(read(&path, &kind.name()))),
        &Selection {
            seal_sha256: records::digest(&marker),
            scope: dir.scope(),
        },
        &Fresh {
            now: TEST_BOOT.on_boot(NOW).unwrap(),
            boot_marker: TEST_BOOT.marker,
            dependencies: &deps,
        },
    )
    .unwrap();
    assert_eq!(evidence.recipes, recipes);
    assert_eq!(evidence.seal.binding.dependencies, deps.key(dir.scope()));
    assert_eq!(evidence.seal.binding.issued_utc, ISSUE.utc);
    assert_eq!(evidence.seal.finished_utc, NOW.utc);
    assert_eq!(
        evidence
            .seal
            .manifest
            .iter()
            .map(|row| row.file)
            .collect::<Vec<_>>(),
        expected
    );
    let mut actual_rows: Vec<Record> = evidence
        .seal
        .manifest
        .iter()
        .flat_map(|row| records::decode::<Vec<Record>>(&read(&path, &row.file.name())).unwrap())
        .collect();
    actual_rows.sort_by_key(|row| row.started_ms);
    assert_eq!(
        actual_rows.iter().map(|row| row.stage).collect::<Vec<_>>(),
        records::stages(records::Class::Test)
    );
    assert_eq!(
        dir.publish(&"test", &deps, ISSUE.utc, &entries(&[]), &body())
            .unwrap_err(),
        SinkError::Closed
    );
}

#[test]
fn native_marker_rename_refuses_cancelled_stale_expired_drifted_and_unsettled_runs() {
    for failure in [
        "cancelled",
        "stale",
        "expired",
        "utc rollback",
        "drift",
        "unsettled",
    ] {
        let work = tempfile::tempdir().unwrap();
        let (path, dir) = claimed(work.path(), &[]);
        let (deps, _, bundle) = complete_test_fixture(&dir);
        let mut changed = deps.clone();
        changed.firmware = records::Measured::Measured([39; 32]);
        let cancel = crate::service::Shutdown::default();
        let calls = Cell::new(0);
        let clock = Cell::new(NOW);
        let result = dir.publish_complete(
            &bundle,
            ISSUE,
            &cancel,
            || clock.get(),
            || {
                let next = calls.get() + 1;
                calls.set(next);
                let at_rename = next == 3;
                if at_rename {
                    assert!(names(&path).contains(&temporary_name(COMPLETE)));
                    assert!(!names(&path).contains(&COMPLETE.to_owned()));
                    match failure {
                        "cancelled" => cancel.cancel(),
                        "expired" => clock.set(Instant2 {
                            utc: ISSUE.utc + records::MAX_TRIAL_MS / 1000 + 1,
                            mono_ms: records::MAX_TRIAL_MS + 1000,
                        }),
                        "utc rollback" => clock.set(Instant2 {
                            utc: ISSUE.utc - 1,
                            mono_ms: NOW.mono_ms,
                        }),
                        "stale" => clock.set(Instant2 {
                            utc: NOW.utc + 6,
                            mono_ms: NOW.mono_ms + 6000,
                        }),
                        _ => {}
                    }
                }
                Ok(PublishSample {
                    dependencies: if at_rename && failure == "drift" {
                        &changed
                    } else {
                        &deps
                    },
                    live_captured_ms: if failure == "stale" {
                        NOW.mono_ms
                    } else {
                        clock.get().mono_ms
                    },
                    settled: !(at_rename && failure == "unsettled"),
                })
            },
        );
        assert_eq!(calls.get(), 3, "{failure}");
        assert_eq!(result, Err(SinkError::Io), "{failure}");
        assert!(!names(&path).contains(&COMPLETE.to_owned()), "{failure}");
        assert!(
            !names(&path).contains(&temporary_name(COMPLETE)),
            "{failure}"
        );
        assert_eq!(
            dir.publish(&"test", &deps, ISSUE.utc, &entries(&[]), &body())
                .unwrap_err(),
            SinkError::Closed
        );
    }
}

#[test]
fn publication_derives_the_binding_and_chain_inside_the_boundary() {
    use serde_json::json;
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (path, dir) = claimed(root.path(), &[r"D:\Private\Canary-Root"]);
    // A concurrent runner on the same directory loses the claim.
    let (owner, _) = user();
    assert_eq!(
        EvidenceDir::claim(
            PathPin::open(&path, true, false).unwrap(),
            sid(&owner),
            &[],
            TEST_BOOT
        )
        .err(),
        Some(NativeRefusal::PathCustodyUnverified)
    );
    let results = [
        ("inputs", raw(INPUTS)),
        ("host_baseline", raw(r#"{"failed":"unsupported_platform"}"#)),
        ("disposable_store", raw(r#""unimplemented""#)),
        ("cleanup", raw(r#"{"inconclusive":"teardown_uncertain"}"#)),
    ];
    let dependencies = ("projection", 7u32);
    let unwritten = dir
        .publish(
            &"test",
            &dependencies,
            1_800_000_000,
            &entries(&results),
            &body(),
        )
        .unwrap();
    assert!(unwritten.is_empty());
    assert_eq!(
        names(&path),
        [
            "claim.json",
            "cleanup.json",
            "custody-job-capacity.json",
            "host-baseline.json",
            "incomplete.json",
            "inputs.json"
        ]
    );
    let inputs = &value(&path, "inputs.json")[0];
    let binding = &inputs["binding"];
    let keyed: [u8; 32] =
        Sha256::digest(serde_json::to_vec(&(&dir.scope(), &dependencies)).unwrap()).into();
    assert_eq!(binding["class"], json!("test"));
    assert_eq!(binding["scope"], json!(dir.scope()));
    assert_eq!(binding["run"], json!(dir.run()));
    assert_eq!(binding["release"], json!(super::super::schema::release()));
    assert_eq!(binding["dependencies"], json!(keyed));
    assert_eq!(
        binding["expires_utc"],
        json!(1_800_000_000u64 + VALIDITY_SECS)
    );
    // The chain follows the caller's order across files.
    let mut prior = [0u8; 32];
    for name in [
        "inputs.json",
        "host-baseline.json",
        "custody-job-capacity.json",
        "cleanup.json",
    ] {
        assert_eq!(value(&path, name)[0]["prior"], json!(prior), "{name}");
        let file = read(&path, name);
        prior = Sha256::digest(&file[1..file.len() - 1]).into();
    }
    let summary = value(&path, "incomplete.json");
    assert_eq!(&summary["binding"], binding);
    assert_eq!(summary["unwritten"], json!([]));
    // Published once: the sink is closed.
    assert_eq!(
        dir.publish(&"test", &dependencies, 0, &entries(&results), &body()),
        Err(SinkError::Closed)
    );
}

#[test]
fn a_caller_cannot_place_chosen_bytes_in_an_opaque_field() {
    use serde_json::json;
    let distribution = |receipt: [u8; 32]| {
        raw(&format!(
            r#"{{"passed":{{"kind":"distribution","receipt":{},"receipt_bytes":7438,"manifest":{},"manifest_bytes":11915,"payload_files":136,"payload_bytes":1}}}}"#,
            serde_json::to_string(&receipt).unwrap(),
            serde_json::to_string(&super::super::schema::stock_manifest()).unwrap()
        ))
    };
    for (receipt, published) in [
        ([7u8; 32], false),
        (crate::vm::public_egress::STOCK_RECEIPT_1113_SHA256, true),
    ] {
        let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
        let (path, dir) = claimed(root.path(), &[]);
        let results = [("distribution", distribution(receipt))];
        let unwritten = dir
            .publish(&"test", &(), 0, &entries(&results), &body())
            .unwrap();
        assert_eq!(unwritten.is_empty(), published, "{receipt:?}");
        assert_eq!(
            names(&path).contains(&"distribution.json".to_owned()),
            published
        );
        // The binding is the writer's own; no parameter supplies it.
        let summary = value(&path, "incomplete.json");
        assert_eq!(summary["binding"]["scope"], json!(dir.scope()));
        assert_eq!(summary["binding"]["run"], json!(dir.run()));
    }
}

#[test]
fn an_interrupted_commit_leaves_no_final_entry_and_still_settles() {
    use serde_json::json;
    for (name, step) in [
        ("inputs.json", Step::Write),
        ("host-baseline.json", Step::Flush),
    ] {
        let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
        let (path, dir) = claimed(root.path(), &[]);
        let results = [
            ("inputs", raw(INPUTS)),
            ("host_baseline", raw(r#""unimplemented""#)),
        ];
        FAULT.with(|fault| fault.set(Some((name, step))));
        let published = dir.publish(&"test", &(), 0, &entries(&results), &body());
        FAULT.with(|fault| fault.set(None));
        let unwritten: Vec<&str> = published.unwrap().iter().map(|file| file.name()).collect();
        assert_eq!(unwritten, [name]);
        let listed = names(&path);
        assert!(
            !listed
                .iter()
                .any(|entry| entry == name || entry.ends_with(".partial")),
            "{listed:?}"
        );
        assert_eq!(value(&path, "incomplete.json")["unwritten"], json!([name]));
    }

    // An interrupted claim leaves the directory empty, so a retry claims it.
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (owner, path) = private_dir(root.path(), "evidence");
    FAULT.with(|fault| fault.set(Some(("claim.json", Step::Write))));
    let refused = EvidenceDir::claim(
        PathPin::open(&path, true, true).unwrap(),
        sid(&owner),
        &[],
        TEST_BOOT,
    )
    .err();
    FAULT.with(|fault| fault.set(None));
    assert_eq!(refused, Some(NativeRefusal::PathCustodyUnverified));
    assert!(names(&path).is_empty());
    assert!(
        EvidenceDir::claim(
            PathPin::open(&path, true, true).unwrap(),
            sid(&owner),
            &[],
            TEST_BOOT
        )
        .is_ok()
    );
    assert_eq!(names(&path), ["claim.json"]);

    // A summary that cannot be committed is an error and leaves no entry.
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (path, dir) = claimed(root.path(), &[]);
    let results = [("inputs", raw(INPUTS))];
    FAULT.with(|fault| fault.set(Some(("incomplete.json", Step::Flush))));
    let published = dir.publish(&"test", &(), 0, &entries(&results), &body());
    FAULT.with(|fault| fault.set(None));
    assert_eq!(published, Err(SinkError::Io));
    assert_eq!(names(&path), ["claim.json", "inputs.json"]);
}

#[test]
fn written_records_pass_the_closed_schema_and_the_private_value_scan() {
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (path, dir) = claimed(root.path(), &[]);
    let results = [
        ("inputs", raw(INPUTS)),
        // A synthetic endpoint in an unknown field of a caller's result.
        (
            "host_baseline",
            raw(r#"{"failed":"other_refusal","endpoint":"192.0.2.7:443"}"#),
        ),
    ];
    let unwritten = dir
        .publish(&"test", &(), 0, &entries(&results), &body())
        .unwrap();
    assert_eq!(unwritten, [DiagnosticFile::HostBaseline]);
    assert_eq!(
        names(&path),
        ["claim.json", "incomplete.json", "inputs.json"]
    );

    // The schema admits no free-form string, so this canary can only
    // match a closed spelling; it proves the byte scan still runs.
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (path, dir) = claimed(root.path(), &["native"]);
    assert_eq!(
        dir.publish(&"test", &(), 0, &entries(&results[..1]), &body()),
        Err(SinkError::Private)
    );
    assert_eq!(names(&path), ["claim.json"]);
}

#[test]
fn emptiness_is_read_from_the_held_directory_not_its_name() {
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (owner, named) = private_dir(root.path(), "named");
    let (_, held) = private_dir(root.path(), "held");
    std::fs::write(format!(r"{}\stale.json", held.as_str()), b"{}").unwrap();
    // A split: the pin's name is the empty directory, its held object is not.
    let mut pin = PathPin::open(&named, true, true).unwrap();
    pin.leaf = PathPin::open(&held, true, true).unwrap().leaf;
    assert_eq!(
        EvidenceDir::claim(pin, sid(&owner), &[], TEST_BOOT).err(),
        Some(NativeRefusal::PathCustodyUnverified)
    );
    assert_eq!(names(&held), ["stale.json"]);
    assert!(names(&named).is_empty());
}

/// Set by the parent test for the child process it spawns.
const CHILD: &str = "ARX_SINK_INTERRUPTED_CLAIM";

/// Runs only as a child process: claim the named directory and end the
/// process after the claim bytes are written, before the rename.
#[test]
#[ignore = "child process of an_interrupted_child_claim_leaves_debris_a_retry_clears"]
fn interrupted_claim_child() {
    let Some(path) = std::env::var_os(CHILD) else {
        return;
    };
    let path = LocalPath::parse(path.to_str().unwrap()).unwrap();
    let (owner, _) = user();
    EXIT.with(|exit| exit.set(Some((CLAIM, Step::Write))));
    let _ = EvidenceDir::claim(
        PathPin::open(&path, true, true).unwrap(),
        sid(&owner),
        &[],
        TEST_BOOT,
    );
    unreachable!("the claim ends the process before its rename");
}

#[test]
fn an_interrupted_child_claim_leaves_debris_a_retry_clears() {
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (owner, path) = private_dir(root.path(), "evidence");
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "vm::windows::qualification::sink::tests::interrupted_claim_child",
            "--exact",
            "--ignored",
            "--test-threads=1",
        ])
        .env(CHILD, path.as_str())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    // Exit code 3 comes only from the hook inside the claim's commit.
    assert_eq!(status.code(), Some(3));
    assert_eq!(names(&path), [".claim.json.partial"]);
    // The retry recognizes its own debris, deletes it through the held
    // handle, and claims the same directory.
    let dir = EvidenceDir::claim(
        PathPin::open(&path, true, true).unwrap(),
        sid(&owner),
        &[],
        TEST_BOOT,
    )
    .unwrap();
    assert_eq!(names(&path), ["claim.json"]);
    drop(dir);
}

#[test]
fn only_the_sinks_own_debris_is_removed_before_a_claim() {
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (owner, _) = user();
    let put = |dir: &LocalPath, name: &str| {
        std::fs::write(format!(r"{}\{name}", dir.as_str()), b"x").unwrap();
    };
    let claim = |dir: &LocalPath| {
        EvidenceDir::claim(
            PathPin::open(dir, true, true).unwrap(),
            sid(&owner),
            &[],
            TEST_BOOT,
        )
        .map(|_| ())
    };
    let refused = Err(NativeRefusal::PathCustodyUnverified);

    // Record and summary temporaries alone are debris.
    let (_, debris) = private_dir(root.path(), "debris");
    put(&debris, ".inputs.json.partial");
    put(&debris, ".incomplete.json.partial");
    assert_eq!(claim(&debris), Ok(()));
    assert_eq!(names(&debris), ["claim.json"]);

    // A foreign entry beside debris refuses, and nothing is removed.
    let (_, foreign) = private_dir(root.path(), "foreign");
    put(&foreign, ".claim.json.partial");
    put(&foreign, "notes.txt");
    assert_eq!(claim(&foreign), refused);
    assert_eq!(names(&foreign), [".claim.json.partial", "notes.txt"]);

    // A look-alike outside the fixed names is not debris.
    let (_, lookalike) = private_dir(root.path(), "lookalike");
    put(&lookalike, ".notes.json.partial");
    assert_eq!(claim(&lookalike), refused);
    assert_eq!(names(&lookalike), [".notes.json.partial"]);

    // A directory with a temporary name is not debris.
    let (_, nested) = private_dir(root.path(), "nested");
    std::fs::create_dir(format!(r"{}\.claim.json.partial", nested.as_str())).unwrap();
    assert_eq!(claim(&nested), refused);
    assert_eq!(names(&nested), [".claim.json.partial"]);

    // Once a claim exists the directory is consumed: debris beside it
    // still refuses, and the claim and debris both stay.
    let (_, consumed) = private_dir(root.path(), "consumed");
    put(&consumed, "claim.json");
    put(&consumed, ".incomplete.json.partial");
    assert_eq!(claim(&consumed), refused);
    assert_eq!(names(&consumed), [".incomplete.json.partial", "claim.json"]);
}

/// Set by the race test for its claimant-B child process.
const RACE_CHILD: &str = "ARX_SINK_RACE_CLAIMANT";

/// Runs only as a child process: claimant B claims the named directory,
/// publishes one record, and ends the process while writing its summary
/// temporary, before the rename. Filesystem work only.
#[test]
#[ignore = "child process of a_stale_debris_list_never_deletes_a_file_beside_a_valid_claim"]
fn race_claimant_child() {
    let Some(path) = std::env::var_os(RACE_CHILD) else {
        return;
    };
    let path = LocalPath::parse(path.to_str().unwrap()).unwrap();
    let (owner, _) = user();
    let dir = EvidenceDir::claim(
        PathPin::open(&path, true, true).unwrap(),
        sid(&owner),
        &[],
        TEST_BOOT,
    )
    .unwrap();
    EXIT.with(|exit| exit.set(Some(("incomplete.json", Step::Write))));
    let results = [("inputs", raw(INPUTS))];
    let _ = dir.publish(&"test", &(), 0, &entries(&results), &body());
    unreachable!("claimant B ends during its summary write");
}

#[test]
fn a_stale_debris_list_never_deletes_a_file_beside_a_valid_claim() {
    use std::{cell::RefCell, rc::Rc};
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (owner, path) = private_dir(root.path(), "evidence");
    // Pre-claim debris from an earlier interrupted run.
    std::fs::write(
        format!(r"{}\.incomplete.json.partial", path.as_str()),
        b"old debris",
    )
    .unwrap();
    let target = path.as_str().to_owned();
    let after_b = Rc::new(RefCell::new(Vec::<String>::new()));
    let b_temporary = Rc::new(RefCell::new(Vec::<u8>::new()));
    let (seen, seen_bytes) = (after_b.clone(), b_temporary.clone());
    // Claimant A pauses after listing the debris; claimant B then claims
    // the directory and ends inside its summary commit.
    AFTER_LISTING.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "vm::windows::qualification::sink::tests::race_claimant_child",
                    "--exact",
                    "--ignored",
                    "--test-threads=1",
                ])
                .env(RACE_CHILD, &target)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(3), "B ends inside its summary commit");
            let directory = LocalPath::parse(&target).unwrap();
            *seen.borrow_mut() = names(&directory);
            *seen_bytes.borrow_mut() = read(&directory, ".incomplete.json.partial");
        }));
    });
    let claimed_by_a = EvidenceDir::claim(
        PathPin::open(&path, true, true).unwrap(),
        sid(&owner),
        &[],
        TEST_BOOT,
    )
    .err();
    // B's run: its claim, its record and its summary temporary.
    assert_eq!(
        *after_b.borrow(),
        [".incomplete.json.partial", "claim.json", "inputs.json"]
    );
    assert!(b_temporary.borrow().starts_with(br#"{"contract""#));
    // A resumes with its stale list, finds B's claim under the held
    // directory, deletes nothing and refuses.
    assert_eq!(claimed_by_a, Some(NativeRefusal::PathCustodyUnverified));
    assert_eq!(
        names(&path),
        [".incomplete.json.partial", "claim.json", "inputs.json"]
    );
    assert_eq!(
        read(&path, ".incomplete.json.partial"),
        *b_temporary.borrow()
    );
}

#[test]
fn a_live_temporary_entry_is_never_deleted() {
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (_, path) = private_dir(root.path(), "evidence");
    let pin = PathPin::open(&path, true, true).unwrap();
    let live = create_hidden(&pin.leaf, ".incomplete.json.partial").unwrap();
    let other = PathPin::open(&path, true, true).unwrap();
    assert!(clear_debris(&other.leaf).is_err());
    assert_eq!(names(&path), [".incomplete.json.partial"]);
    drop(live);
}

#[test]
fn the_descriptor_decision_checks_owner_and_every_grant() {
    use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, GetSecurityDescriptorOwner};
    let (data, me) = user();
    let decide = |sddl: &str| {
        let mut descriptor = null_mut();
        let wide_sddl: Vec<u16> = OsStr::new(sddl).encode_wide().chain(Some(0)).collect();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide_sddl.as_ptr(),
                    1,
                    &raw mut descriptor,
                    null_mut(),
                )
            },
            0,
            "{sddl}"
        );
        let (mut owner, mut defaulted, mut present, mut dacl) = (null_mut(), 0, 0, null_mut());
        unsafe {
            assert_ne!(
                GetSecurityDescriptorOwner(descriptor, &raw mut owner, &raw mut defaulted),
                0
            );
            assert_ne!(
                GetSecurityDescriptorDacl(
                    descriptor,
                    &raw mut present,
                    &raw mut dacl,
                    &raw mut defaulted
                ),
                0
            );
        }
        let decision = unsafe { private_descriptor(owner, dacl, sid(&data)) };
        unsafe { LocalFree(descriptor) };
        decision
    };
    for (name, sddl, private) in [
        ("owner only", format!("O:{me}D:P(A;OICI;FA;;;{me})"), true),
        (
            "owner, SYSTEM and Administrators",
            format!("O:{me}D:P(A;;FA;;;{me})(A;;FA;;;SY)(A;;FA;;;BA)"),
            true,
        ),
        (
            "deny entries grant nothing",
            format!("O:{me}D:P(D;;FA;;;WD)(A;;FA;;;{me})"),
            true,
        ),
        (
            "another owner",
            format!("O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;{me})"),
            false,
        ),
        (
            "Administrators as owner",
            format!("O:BAD:P(A;;FA;;;{me})"),
            false,
        ),
        (
            "world readable",
            format!("O:{me}D:P(A;;FA;;;{me})(A;;FR;;;WD)"),
            false,
        ),
        (
            "authenticated users",
            format!("O:{me}D:P(A;;FA;;;{me})(A;;FR;;;AU)"),
            false,
        ),
        ("null DACL", format!("O:{me}D:NO_ACCESS_CONTROL"), false),
    ] {
        assert_eq!(decide(&sddl), private, "{name}");
    }
}

#[test]
fn claim_refuses_nonprivate_nonempty_and_wrong_owner_directories() {
    let root = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (owner, text) = user();
    let shared = directory(
        root.path(),
        "shared",
        &format!("O:{text}D:P(A;OICI;FA;;;{text})(A;OICI;FR;;;WD)"),
    );
    let (_, full) = private_dir(root.path(), "full");
    std::fs::write(format!(r"{}\stale.json", full.as_str()), b"{}").unwrap();
    for path in [&shared, &full] {
        assert_eq!(
            EvidenceDir::claim(
                PathPin::open(path, true, false).unwrap(),
                sid(&owner),
                &[],
                TEST_BOOT
            )
            .err(),
            Some(NativeRefusal::PathCustodyUnverified),
            "{}",
            path.as_str()
        );
    }
    // Ownership is compared against the expected owner, not just the DACL.
    let (_, private) = private_dir(root.path(), "private");
    let other = LocalSid::parse("S-1-5-21-1-2-3-1001").unwrap();
    assert_eq!(
        EvidenceDir::claim(
            PathPin::open(&private, true, false).unwrap(),
            other.0,
            &[],
            TEST_BOOT
        )
        .err(),
        Some(NativeRefusal::PathCustodyUnverified)
    );
    assert!(names(&private).is_empty());
    assert!(names(&shared).is_empty());
}
