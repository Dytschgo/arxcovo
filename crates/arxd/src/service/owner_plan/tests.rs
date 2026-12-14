use super::super::owner_query::{Artifact, Query, State};
use super::*;
use crate::service::config::tests::{FakeResolver, fixture, parse};
#[derive(Default)]
struct RecordingOsManager {
    calls: Vec<Operation>,
    fail_at: Option<usize>,
}
impl OsManager for RecordingOsManager {
    fn apply(&mut self, op: &Operation) -> Result<(), Error> {
        if self.fail_at == Some(self.calls.len()) {
            return Err(Error::Manager);
        }
        self.calls.push(op.clone());
        Ok(())
    }
}
/// Scripted manager MODEL only: no native execution or boot evidence.
struct Model {
    os: Platform,
    artifact: Artifact,
    query: Query,
    boot: bool,
    retained: Vec<u8>,
    unit: PathBuf,
    /// Linux `arx-lookup.service`: `None` absent, else whether active.
    lookup: Option<bool>,
    account: bool,
}
impl OsManager for Model {
    fn apply(&mut self, op: &Operation) -> Result<(), Error> {
        match op {
            Operation::Expect(e) => self.query.expect(*e, self.artifact, self.os)?,
            Operation::Constant { path, when, .. }
                if (*when == ConstantGate::Always || self.artifact == Artifact::Absent)
                    && *path == self.unit =>
            {
                self.artifact = Artifact::Identical;
            }
            Operation::Constant { path, .. } if path == Path::new(LOOKUP_UNIT_PATH) => {
                self.lookup.get_or_insert(false);
            }
            Operation::ExpectLookupInstalled if self.lookup.is_none() => {
                return Err(Error::NotInstalled);
            }
            Operation::StopLookup => {
                if let Some(active) = &mut self.lookup {
                    *active = false;
                }
            }
            Operation::RemoveConstant { path, .. } if path == Path::new(LOOKUP_UNIT_PATH) => {
                assert_eq!(self.lookup, Some(false), "a running lookup was removed");
                self.lookup = None;
            }
            Operation::Command { program, .. } if *program == "/usr/bin/systemd-sysusers" => {
                self.account = true;
            }
            Operation::Command { args, when, .. } if self.query.gate(*when, self.artifact)? => {
                match args[0] {
                    "enable" => self.boot = true,
                    "disable" => self.boot = false,
                    "start" | "bootstrap" => {
                        // `Wants=` starts the lookup with the service.
                        if self.os == Platform::Linux {
                            assert!(self.account, "started before the lookup account");
                            *self.lookup.as_mut().expect("no lookup unit") = true;
                        }
                        self.query = Query::Ours(if self.os == Platform::Linux {
                            State::Running
                        } else {
                            State::Loaded
                        });
                    }
                    "stop" | "bootout" => {
                        self.query = if self.os == Platform::Linux {
                            Query::Ours(State::Stopped)
                        } else {
                            Query::Absent
                        }
                    }
                    "daemon-reload" => {
                        self.query = if self.artifact == Artifact::Absent {
                            Query::Absent
                        } else {
                            Query::Ours(State::Stopped)
                        }
                    }
                    _ => return Err(Error::Manager),
                }
            }
            Operation::RemoveConstant { path, .. } if *path == self.unit => {
                self.artifact = Artifact::Absent;
            }
            _ => {}
        }
        Ok(())
    }
}
#[test]
fn lifecycle_reinstall_boot_model() {
    for os in [Platform::Linux, Platform::Macos] {
        let l = Layout::for_test(os);
        let c = OwnerContext {
            admin: true,
            running_binary: l.binary(),
        };
        let mut m = Model {
            os,
            artifact: Artifact::Absent,
            query: Query::Absent,
            boot: true,
            retained: b"retained database".to_vec(),
            unit: l.artifact().into(),
            lookup: None,
            account: false,
        };
        for (action, boot) in [
            (Action::Install, false),
            (Action::Start, true),
            (Action::Start, true),
            (Action::Stop, false),
            (Action::Stop, false),
            (Action::Install, false),
            (Action::Uninstall, false),
            (Action::Install, false),
            (Action::Start, true),
            (Action::Uninstall, false),
        ] {
            owner_plan(&l, &c, action).unwrap().execute(&mut m).unwrap();
            assert_eq!(m.boot, boot);
            assert_eq!(m.retained, b"retained database");
            if action == Action::Uninstall {
                assert_eq!(m.lookup, None);
            }
        }
        // The static account outlives uninstall; macOS has none.
        assert_eq!(m.account, os == Platform::Linux);
        owner_plan(&l, &c, Action::Install)
            .unwrap()
            .execute(&mut m)
            .unwrap();
        owner_plan(&l, &c, Action::Start)
            .unwrap()
            .execute(&mut m)
            .unwrap();
        assert_eq!(
            owner_plan(&l, &c, Action::Install).unwrap().execute(&mut m),
            Err(Error::Active)
        );
        assert!(m.boot);
    }
}
fn expected_install(l: &Layout, linux: bool, expected: &mut Vec<Operation>) {
    expected.push(Operation::Expect(Expect::Installable));
    if linux {
        expected.push(Operation::ExpectLookup);
        expected.push(Operation::VerifyRelease);
    }
    for path in l.private_dirs() {
        expected.push(Operation::EnsureDirectory {
            path: path.clone(),
            policy: Policy::PrivateDirectory,
        });
    }
    expected.push(Operation::ProvisionState);
    if linux {
        expected.push(Operation::Constant {
            path: LOOKUP_SYSUSERS_PATH.into(),
            bytes: LOOKUP_SYSUSERS,
            when: ConstantGate::Always,
        });
        expected.push(Operation::Command {
            program: "/usr/bin/systemd-sysusers",
            args: vec!["/etc/sysusers.d/arx-lookup.conf"],
            when: Gate::Always,
        });
        expected.push(Operation::Constant {
            path: "/etc/systemd/system/arx-lookup.service".into(),
            bytes: LOOKUP_UNIT,
            when: ConstantGate::Always,
        });
        expected.push(Operation::Constant {
            path: DROPIN_PATH.into(),
            bytes: DROPIN,
            when: ConstantGate::UnitAbsent,
        });
        expected.push(Operation::Constant {
            path: l.artifact().into(),
            bytes: UNIT,
            when: ConstantGate::Always,
        });
        expected.push(reload());
        expected.push(unix_command(l, "disable", Gate::Always));
    } else {
        expected.push(unix_command(l, "disable", Gate::Always));
        expected.push(Operation::Constant {
            path: l.artifact().into(),
            bytes: PLIST,
            when: ConstantGate::Always,
        });
    }
    expected.push(Operation::Expect(Expect::Unloaded));
}
fn expected_stop(l: &Layout, linux: bool, uninstall: bool, expected: &mut Vec<Operation>) {
    expected.push(Operation::Expect(if uninstall {
        Expect::NotForeign
    } else {
        Expect::Installed
    }));
    if linux {
        expected.push(Operation::ExpectLookup);
    }
    expected.extend([
        unix_command(
            l,
            "disable",
            if uninstall && linux {
                Gate::ArtifactPresent
            } else {
                Gate::Always
            },
        ),
        unix_command(
            l,
            if linux { "stop" } else { "bootout" },
            if uninstall || !linux {
                Gate::Loaded
            } else {
                Gate::Always
            },
        ),
        Operation::Expect(Expect::Unloaded),
    ]);
    if linux {
        expected.push(Operation::PostStopSettled);
    }
    if uninstall {
        if linux {
            expected.push(Operation::StopLookup);
        }
        expected.push(Operation::RemoveConstant {
            path: l.artifact().into(),
            expected: if linux { UNIT } else { PLIST },
        });
        if linux {
            expected.push(Operation::RemoveConstant {
                path: DROPIN_PATH.into(),
                expected: DROPIN,
            });
            expected.push(Operation::RemoveConstant {
                path: LOOKUP_UNIT_PATH.into(),
                expected: LOOKUP_UNIT,
            });
            expected.push(Operation::RemoveConstant {
                path: LOOKUP_SYSUSERS_PATH.into(),
                expected: LOOKUP_SYSUSERS,
            });
            expected.push(reload());
            expected.push(Operation::RetirePostStop);
        }
    }
}
fn expected_unix_ops(l: &Layout, linux: bool, action: Action) -> Vec<Operation> {
    let mut expected = Vec::new();
    match action {
        Action::Install => expected_install(l, linux, &mut expected),
        Action::Start if linux => {
            expected.extend([
                Operation::VerifyRelease,
                Operation::StartPreflight,
                Operation::Expect(Expect::Installed),
                Operation::ExpectLookupInstalled,
                unix_command(l, "start", Gate::Always),
                unix_command(l, "enable", Gate::Always),
            ]);
        }
        Action::Start => {
            expected.extend([
                Operation::StartPreflight,
                Operation::Expect(Expect::Installed),
                unix_command(l, "enable", Gate::Always),
                unix_command(l, "bootstrap", Gate::NotLoaded),
            ]);
        }
        Action::Stop | Action::Uninstall => {
            expected_stop(l, linux, action == Action::Uninstall, &mut expected);
        }
        Action::Status => unreachable!(),
    }
    expected
}
#[test]
fn unix_exact_typed_plans() {
    for os in [Platform::Linux, Platform::Macos] {
        let l = Layout::for_test(os);
        let c = OwnerContext {
            admin: true,
            running_binary: l.binary(),
        };
        let linux = os == Platform::Linux;
        for action in [
            Action::Install,
            Action::Start,
            Action::Stop,
            Action::Uninstall,
        ] {
            let p = owner_plan(&l, &c, action).unwrap();
            let tail = &p.operations()[guards(&l).len()..];
            let expected = expected_unix_ops(&l, linux, action);
            assert!(tail == expected);
            assert!(!p.operations().iter().any(|op| matches!(
                op,
                Operation::EnsureDirectory {
                    policy: Policy::EndpointDirectory,
                    ..
                }
            )));
            assert!(p.operations().iter().any(|op| matches!(
                op,
                Operation::Verify {
                    policy: Policy::EndpointDirectory,
                    required: false,
                    ..
                }
            )));
        }
        assert!(matches!(
            owner_plan(&l, &c, Action::Status),
            Err(Error::Manager)
        ));
    }
}
#[test]
fn post_stop_proof_precedes_every_removal_only_on_linux_stop_paths() {
    for os in [Platform::Windows, Platform::Linux, Platform::Macos] {
        let l = Layout::for_test(os);
        let c = OwnerContext {
            admin: true,
            running_binary: l.binary(),
        };
        for action in [
            Action::Install,
            Action::Start,
            Action::Stop,
            Action::Status,
            Action::Uninstall,
        ] {
            let Ok(plan) = owner_plan(&l, &c, action) else {
                assert!(os != Platform::Windows && action == Action::Status);
                continue;
            };
            let ops = plan.operations();
            let proofs: Vec<_> = ops
                .iter()
                .enumerate()
                .filter(|(_, op)| **op == Operation::PostStopSettled)
                .map(|(i, _)| i)
                .collect();
            let retirements = ops
                .iter()
                .filter(|op| **op == Operation::RetirePostStop)
                .count();
            let stop = matches!(action, Action::Stop | Action::Uninstall);
            if os != Platform::Linux || !stop {
                assert!(proofs.is_empty());
                assert_eq!(retirements, 0);
                continue;
            }
            assert_eq!(proofs.len(), 1);
            let proof = proofs[0];
            assert!(ops[proof - 1] == Operation::Expect(Expect::Unloaded));
            assert!(ops[..proof].iter().all(|op| !matches!(
                op,
                Operation::RemoveConstant { .. } | Operation::AtomicConfig { .. }
            ) && *op != reload()));
            if action == Action::Uninstall {
                assert!(
                    ops[proof + 1..]
                        .iter()
                        .any(|op| matches!(op, Operation::RemoveConstant { .. }))
                );
                // Retirement is the last step, after every removal and
                // the reload that unloads the removed unit.
                assert_eq!(retirements, 1);
                assert!(ops[ops.len() - 1] == Operation::RetirePostStop);
                assert!(ops[ops.len() - 2] == reload());
            } else {
                assert_eq!(proof, ops.len() - 1);
                assert_eq!(retirements, 0);
            }
        }
    }
}
#[test]
fn install_never_starts_and_failure_stops() {
    for os in [Platform::Windows, Platform::Linux, Platform::Macos] {
        let l = Layout::for_test(os);
        let c = OwnerContext {
            admin: true,
            running_binary: l.binary(),
        };
        let p = owner_plan(&l, &c, Action::Install).unwrap();
        assert!(!p.operations().iter().any(|o|matches!(o,Operation::Scm {action:Scm::Start,..}) || matches!(o,Operation::Command {args,..} if args.contains(&"start") || args.contains(&"bootstrap"))));
        let mut m = RecordingOsManager {
            fail_at: Some(1),
            ..Default::default()
        };
        assert_eq!(p.execute(&mut m), Err(Error::Manager));
        assert_eq!(m.calls.len(), 1);
        let mut m = RecordingOsManager::default();
        p.execute(&mut m).unwrap();
        assert_eq!(m.calls.len(), p.operations.len());
        assert!(
            owner_plan(
                &l,
                &OwnerContext {
                    admin: false,
                    running_binary: l.binary()
                },
                Action::Install
            )
            .is_err()
        );
        assert!(
            owner_plan(
                &l,
                &OwnerContext {
                    admin: true,
                    running_binary: Path::new("injected")
                },
                Action::Install
            )
            .is_err()
        );
    }
}
#[test]
fn fixed_vectors_and_uninstall_preserves_user_objects() {
    for os in [Platform::Windows, Platform::Linux, Platform::Macos] {
        let l = Layout::for_test(os);
        let c = OwnerContext {
            admin: true,
            running_binary: l.binary(),
        };
        for (action, scm) in [
            (Action::Start, Scm::Start),
            (Action::Stop, Scm::Stop),
            (Action::Status, Scm::Status),
        ] {
            if os == Platform::Windows {
                let p = owner_plan(&l, &c, action).unwrap();
                assert!(p.operations.last() == Some(&manager(&l, scm)));
            }
        }
        let p = owner_plan(&l, &c, Action::Uninstall).unwrap();
        assert!(p.operations.iter().all(|o| match o {
            Operation::RemoveConstant { path, .. } => path != l.config() && path != l.state(),
            Operation::AtomicConfig { .. }
            | Operation::EnsureDirectory { .. }
            | Operation::BatchRight { .. } => false,
            _ => true,
        }));
    }
    let l = Layout::for_test(Platform::Linux);
    assert!(
        manager(&l, Scm::Start)
            == Operation::Command {
                program: "/usr/bin/systemctl",
                args: vec!["start", "arxd.service"],
                when: Gate::Always
            }
    );
    let reg = registration(&Layout::for_test(Platform::Windows));
    assert_eq!(reg.args, ["service", "run"]);
    assert_eq!(reg.account, "LocalSystem");
    assert!(reg.restart_non_crash);
}
#[test]
fn configure_serializes_and_does_not_overwrite_without_expected_bytes() {
    let layout = Layout::for_test(Platform::Linux);
    let ctx = OwnerContext {
        admin: true,
        running_binary: layout.binary(),
    };
    let config = parse(fixture(), &FakeResolver::default()).unwrap();
    let plan =
        configure_plan(&layout, &ctx, &config, None, None, &FakeResolver::default()).unwrap();
    let atomic = plan
        .operations
        .iter()
        .find(|o| matches!(o, Operation::AtomicConfig { .. }))
        .unwrap();
    if let Operation::AtomicConfig {
        bytes, expected, ..
    } = atomic
    {
        assert!(expected.is_none());
        assert!(ServiceConfig::parse(bytes, &layout, &FakeResolver::default()).is_ok());
    }
    assert!(plan.operations.last() == Some(&reload()));
    let mut raw = fixture();
    raw["rights"] = "admin".into();
    let admin = FakeResolver {
        admin: true,
        ..Default::default()
    };
    let admin_config = parse(raw, &admin).unwrap();
    let admin_plan = configure_plan(&layout, &ctx, &admin_config, None, None, &admin).unwrap();
    assert!(admin_plan.operations.iter().any(|o|matches!(o,Operation::RemoveConstant {path,expected} if path==Path::new(DROPIN_PATH) && *expected==DROPIN)));
    let mut mgr = RecordingOsManager {
        fail_at: Some(0),
        ..Default::default()
    };
    assert!(plan.execute(&mut mgr).is_err());
    assert!(mgr.calls.is_empty());
    assert!(
        configure_plan(
            &layout,
            &ctx,
            &config,
            None,
            None,
            &FakeResolver {
                changed: true,
                ..Default::default()
            }
        )
        .is_err()
    );
}

/// In-memory OS semantics, not evidence of native ACL/atomicity correctness.
#[derive(Default)]
struct ModelManager {
    files: std::collections::BTreeMap<PathBuf, Vec<u8>>,
    unsafe_path: Option<PathBuf>,
    calls: usize,
}
impl OsManager for ModelManager {
    fn apply(&mut self, op: &Operation) -> Result<(), Error> {
        self.calls += 1;
        match op {
            Operation::Verify { path, .. } if self.unsafe_path.as_ref() == Some(path) => {
                Err(Error::Permissions)
            }
            Operation::Constant { path, bytes, .. } => {
                if self.files.get(path).is_some_and(|old| old != bytes) {
                    return Err(Error::Permissions);
                }
                self.files.insert(path.clone(), bytes.to_vec());
                Ok(())
            }
            Operation::AtomicConfig {
                path,
                bytes,
                expected,
            } => {
                if self.files.get(path) != expected.as_ref() {
                    return Err(Error::Permissions);
                }
                self.files.insert(path.clone(), bytes.clone());
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
#[test]
fn squatted_layout_and_wrong_owner_refuse_before_mutations() {
    let l = Layout::for_test(Platform::Linux);
    let c = OwnerContext {
        admin: true,
        running_binary: l.binary(),
    };
    for path in [l.private_dirs()[0].as_path(), l.state(), l.config()] {
        let mut m = ModelManager {
            unsafe_path: Some(path.into()),
            ..Default::default()
        };
        assert_eq!(
            owner_plan(&l, &c, Action::Install).unwrap().execute(&mut m),
            Err(Error::Permissions)
        );
        assert!(m.files.is_empty());
    }
    let mut m = ModelManager::default();
    m.files
        .insert(l.artifact().into(), b"foreign unit".to_vec());
    assert_eq!(
        owner_plan(&l, &c, Action::Install).unwrap().execute(&mut m),
        Err(Error::Permissions)
    );
    assert_eq!(m.files[l.artifact()], b"foreign unit");
}
#[test]
fn atomic_plan_refuses_existing_and_concurrent_config_changes() {
    let l = Layout::for_test(Platform::Linux);
    let c = OwnerContext {
        admin: true,
        running_binary: l.binary(),
    };
    let config = parse(fixture(), &FakeResolver::default()).unwrap();
    let p = configure_plan(&l, &c, &config, None, None, &FakeResolver::default()).unwrap();
    let mut m = ModelManager::default();
    p.execute(&mut m).unwrap();
    let old = m.files[l.config()].clone();
    assert_eq!(p.execute(&mut m), Err(Error::Permissions));
    assert_eq!(m.files[l.config()], old);
    let update = configure_plan(
        &l,
        &c,
        &config,
        Some(&config),
        None,
        &FakeResolver::default(),
    )
    .unwrap();
    update.execute(&mut m).unwrap();
    m.files
        .insert(l.config().into(), b"concurrent edit".to_vec());
    assert_eq!(update.execute(&mut m), Err(Error::Permissions));
    assert_eq!(m.files[l.config()], b"concurrent edit");
    assert_eq!(
        p.execute(&mut MissingNativeAdapter),
        Err(Error::NativeAdapterMissing)
    );
}
#[test]
fn embedded_artifacts_have_fixed_program_arguments() {
    let unit = std::str::from_utf8(UNIT).unwrap();
    let entries: Vec<_> = unit.lines().filter_map(|l| l.split_once('=')).collect();
    assert_eq!(
        entries
            .iter()
            .filter(|(k, _)| *k == "ExecStart")
            .map(|(_, v)| *v)
            .collect::<Vec<_>>(),
        ["/usr/local/libexec/arxcovo/arxd service run --unit-abi=d2-2"]
    );
    assert_eq!(
        entries
            .iter()
            .filter(|(k, _)| *k == "ExecStopPost")
            .map(|(_, v)| *v)
            .collect::<Vec<_>>(),
        ["/usr/local/libexec/arxcovo/arxd service stop-cleanup --unit-abi=d2-2"]
    );
    let dropin = std::str::from_utf8(DROPIN).unwrap();
    assert!(dropin.lines().any(|l| l == "NoNewPrivileges=yes"));
    let plist = std::str::from_utf8(PLIST).unwrap();
    let args = plist
        .split("<key>ProgramArguments</key>")
        .nth(1)
        .unwrap()
        .split("</array>")
        .next()
        .unwrap();
    let strings: Vec<_> = args
        .split("<string>")
        .skip(1)
        .map(|s| s.split("</string>").next().unwrap())
        .collect();
    assert_eq!(
        strings,
        [
            "/Library/Application Support/Arxcovo/libexec/arxd",
            "service",
            "run"
        ]
    );
    for text in [unit, dropin, plist] {
        for forbidden in ["$", "%", "/bin/sh", "cmd.exe", "powershell", "UserName"] {
            assert!(!text.contains(forbidden));
        }
    }
}

#[test]
fn linux_owner_profile_plans_install_through_uninstall_and_refuses_a_switch() {
    use crate::service::config::owner_linux::LinuxOwnerRequest;
    use crate::service::preflight::ExecutionUnavailable;
    let linux = Layout::for_test(Platform::Linux);
    let context = OwnerContext {
        admin: true,
        running_binary: linux.binary(),
    };
    let resolver = FakeResolver::default();
    let owner_config = |login: &str| {
        let environment = [("PATH".into(), "/usr/bin".into())];
        let agents = [("test".into(), "a".repeat(64))];
        ServiceConfig::from_linux_owner_request(
            &LinuxOwnerRequest {
                owner_account: login,
                client_account: login,
                workspace: "/var/lib/arxcovo-work",
                environment: &environment,
                agents: &agents,
            },
            &linux,
            &resolver,
        )
        .unwrap()
    };
    let owner = owner_config("owner");
    let other = owner_config("other-owner");
    assert_eq!(
        owner.execution_preflight(&linux, &resolver),
        Err(ExecutionUnavailable::OwnerSessionAbsent)
    );
    let dedicated = parse(fixture(), &FakeResolver::default()).unwrap();
    assert_eq!(
        configure_plan(&linux, &context, &owner, Some(&dedicated), None, &resolver).err(),
        Some(Error::Identity)
    );
    assert_eq!(
        configure_plan(&linux, &context, &dedicated, Some(&owner), None, &resolver).err(),
        Some(Error::Identity)
    );
    assert_eq!(
        configure_plan(&linux, &context, &other, Some(&owner), None, &resolver).err(),
        Some(Error::Identity)
    );
    let plan = configure_plan(&linux, &context, &owner, None, None, &resolver).unwrap();
    assert!(plan.operations().iter().any(|op| matches!(
        op,
        Operation::AtomicConfig { bytes, .. }
            if serde_json::from_slice::<serde_json::Value>(bytes).unwrap()["owner"]["identity"] == "1000"
                && serde_json::from_slice::<serde_json::Value>(bytes).unwrap().get("build_account").is_none()
    )));
    assert!(plan.operations().iter().any(|op| matches!(
        op,
        Operation::Constant { path, bytes, .. }
            if path == Path::new(DROPIN_PATH) && bytes == &DROPIN
    )));
    assert!(uninstall_plan(&linux, &context, &owner, &resolver).is_ok());
    for action in [
        Action::Install,
        Action::Start,
        Action::Stop,
        Action::Uninstall,
    ] {
        let plan = owner_plan(&linux, &context, action).unwrap();
        if action == Action::Start {
            assert!(
                plan.operations()
                    .iter()
                    .any(|op| matches!(op, Operation::StartPreflight))
            );
        }
    }
    assert_eq!(
        owner_plan(&linux, &context, Action::Status).err(),
        Some(Error::Manager)
    );
}
fn index(ops: &[Operation], op: &Operation) -> usize {
    let found: Vec<_> = ops
        .iter()
        .enumerate()
        .filter(|(_, o)| *o == op)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(found.len(), 1);
    found[0]
}
#[test]
fn linux_start_starts_before_it_enables_and_a_failed_start_never_enables() {
    for os in [Platform::Linux, Platform::Macos] {
        let l = Layout::for_test(os);
        let c = OwnerContext {
            admin: true,
            running_binary: l.binary(),
        };
        let p = owner_plan(&l, &c, Action::Start).unwrap();
        let ops = p.operations();
        let enable = index(ops, &unix_command(&l, "enable", Gate::Always));
        if os == Platform::Macos {
            // launchd keeps its enable-then-bootstrap order.
            let bootstrap = index(ops, &unix_command(&l, "bootstrap", Gate::NotLoaded));
            assert_eq!((enable, bootstrap), (ops.len() - 2, ops.len() - 1));
            continue;
        }
        let start = index(ops, &unix_command(&l, "start", Gate::Always));
        assert_eq!((start, enable), (ops.len() - 2, ops.len() - 1));
        let mut m = RecordingOsManager {
            fail_at: Some(start),
            ..Default::default()
        };
        assert_eq!(p.execute(&mut m), Err(Error::Manager));
        assert_eq!(m.calls.len(), start);
        assert!(
            !m.calls
                .iter()
                .any(|op| matches!(op, Operation::Command { args, .. } if args[0] == "enable"))
        );
    }
}
#[test]
fn the_release_is_verified_before_any_linux_install_or_start_effect() {
    for os in [Platform::Windows, Platform::Linux, Platform::Macos] {
        let l = Layout::for_test(os);
        let c = OwnerContext {
            admin: true,
            running_binary: l.binary(),
        };
        for action in [
            Action::Install,
            Action::Start,
            Action::Stop,
            Action::Uninstall,
        ] {
            let p = owner_plan(&l, &c, action).unwrap();
            let ops = p.operations();
            let verified: Vec<_> = ops
                .iter()
                .enumerate()
                .filter(|(_, op)| **op == Operation::VerifyRelease)
                .map(|(i, _)| i)
                .collect();
            if os != Platform::Linux || !matches!(action, Action::Install | Action::Start) {
                assert!(verified.is_empty());
                continue;
            }
            assert_eq!(verified.len(), 1);
            // Only read-only guards and the manager queries come first.
            assert!(ops[..verified[0]].iter().all(|op| matches!(
                op,
                Operation::Verify { .. }
                    | Operation::Expect(Expect::Installable)
                    | Operation::ExpectLookup
            )));
            let mut m = RecordingOsManager {
                fail_at: Some(verified[0]),
                ..Default::default()
            };
            assert_eq!(p.execute(&mut m), Err(Error::Manager));
            assert_eq!(m.calls.len(), verified[0]);
        }
    }
}
#[test]
fn linux_install_creates_the_lookup_before_its_unit_and_uninstall_retires_it_last() {
    let l = Layout::for_test(Platform::Linux);
    let c = OwnerContext {
        admin: true,
        running_binary: l.binary(),
    };
    let install = owner_plan(&l, &c, Action::Install).unwrap();
    let ops = install.operations();
    let sysusers_file = index(
        ops,
        &Operation::Constant {
            path: LOOKUP_SYSUSERS_PATH.into(),
            bytes: LOOKUP_SYSUSERS,
            when: ConstantGate::Always,
        },
    );
    let account = index(ops, &sysusers());
    let lookup = index(
        ops,
        &Operation::Constant {
            path: LOOKUP_UNIT_PATH.into(),
            bytes: LOOKUP_UNIT,
            when: ConstantGate::Always,
        },
    );
    let unit = index(
        ops,
        &Operation::Constant {
            path: l.artifact().into(),
            bytes: UNIT,
            when: ConstantGate::Always,
        },
    );
    let reloaded = index(ops, &reload());
    assert!(sysusers_file < account && account < lookup && lookup < unit && unit < reloaded);
    // The lookup unit is the pinned `manager_production` unit, and the
    // account policy names the static identity only.
    assert_eq!(
        std::str::from_utf8(LOOKUP_SYSUSERS)
            .unwrap()
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect::<Vec<_>>()
            .len(),
        1
    );
    let uninstall = owner_plan(&l, &c, Action::Uninstall).unwrap();
    let ops = uninstall.operations();
    let proof = index(ops, &Operation::PostStopSettled);
    let stop = index(ops, &Operation::StopLookup);
    let removed = |path: &str, expected: &'static [u8]| {
        index(
            ops,
            &Operation::RemoveConstant {
                path: path.into(),
                expected,
            },
        )
    };
    let lookup = removed(LOOKUP_UNIT_PATH, LOOKUP_UNIT);
    let account = removed(LOOKUP_SYSUSERS_PATH, LOOKUP_SYSUSERS);
    let reloaded = index(ops, &reload());
    let retired = index(ops, &Operation::RetirePostStop);
    assert!(proof < stop && stop < lookup && lookup < account && account < reloaded);
    assert_eq!((reloaded, retired), (ops.len() - 2, ops.len() - 1));
    // No sysusers run or account removal on uninstall.
    assert!(!ops.iter().any(
        |op| matches!(op, Operation::Command { program, .. } if *program != "/usr/bin/systemctl")
    ));
}
