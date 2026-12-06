use super::*;
use crate::exec::hierarchy::fake::{Dir, Fake};
use crate::{
    exec::{CapturedOutput, ObservedIdentity, Outcome, RunResult, TreeBoundary},
    service::{
        config::{Account, AccountKind, owner_linux::LinuxOwnerRequest},
        layout::Error,
    },
};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::Arc,
};

const WORKSPACE: &str = "/synthetic-owner-workspace";
const OWNER: u32 = 1901;
const GROUP: u32 = 2902;
const CLIENT: u32 = 1903;
const MARKER: &str = "ARX-PRIVATE-OWNER";
const RIGHTS: &str = r#"{"rights":{"no_new_privs":true,"sudo":"absent"}}"#;

#[derive(Clone, Copy)]
enum Login {
    Valid,
    Missing,
    Root,
    UidChanged,
    GidChanged,
}

struct LocalAccounts {
    login: Cell<Login>,
    lookups: Cell<u32>,
    configure_workspace_calls: Cell<u32>,
}

impl Resolver for LocalAccounts {
    fn account(&self, name: &str) -> Result<Account, Error> {
        if !matches!(name, "client" | "1903") {
            return Err(Error::AccountMissing);
        }
        Ok(Account {
            identity: CLIENT.to_string(),
            gid: Some(CLIENT),
            kind: AccountKind::User,
            administrative: false,
        })
    }
    fn linux_owner_account(&self, login: &str) -> Result<Account, Error> {
        assert_eq!(login, "owner");
        let count = self.lookups.get();
        assert!(count < 64);
        self.lookups.set(count + 1);
        let (uid, gid) = match self.login.get() {
            Login::Valid => (OWNER, GROUP),
            Login::Root => (0, 0),
            Login::Missing => return Err(Error::AccountMissing),
            Login::UidChanged => (OWNER + 1, GROUP),
            Login::GidChanged => (OWNER, GROUP + 1),
        };
        Ok(Account {
            identity: uid.to_string(),
            gid: Some(gid),
            kind: AccountKind::User,
            administrative: true,
        })
    }
    fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
        self.configure_workspace_calls
            .set(self.configure_workspace_calls.get() + 1);
        Ok(true)
    }
}

#[derive(Default)]
struct ManualClock(Cell<Duration>);

impl Clock for ManualClock {
    fn now(&self) -> Duration {
        self.0.get()
    }
    fn sleep(&self, duration: Duration) {
        assert!(self.0.get() < Duration::from_secs(5));
        self.0.set(self.0.get() + duration);
    }
}

#[derive(Clone)]
struct Invocation {
    phase: LinuxOwnerPhase,
    spec: RunSpec,
}

struct Fixture {
    fs: Fake,
    clock: ManualClock,
    resolver: LocalAccounts,
    mounts_ok: Cell<bool>,
    effective_gid: Cell<u32>,
    swap_unit_before_setup: Cell<bool>,
    swap_runs_after_admission_stamp: Cell<bool>,
    replaced: Cell<Option<Dir>>,
    effects: Cell<u32>,
    layout: Cell<Option<Stamp>>,
    workspace: Cell<Stamp>,
    residue: Cell<bool>,
    residue_after_work: Cell<bool>,
    calls: RefCell<Vec<Invocation>>,
    work_result: RefCell<Option<Result<RunResult, LinuxOwnerRunFailure>>>,
    probe_result: RefCell<Option<RunResult>>,
    probe_failure: Cell<Option<RunError>>,
    residue_after_probe: Cell<bool>,
    stop_probe: Cell<bool>,
    installed: Option<Installed>,
}

impl Fixture {
    fn new() -> Rc<Self> {
        Rc::new(Self {
            fs: Fake::new(),
            clock: ManualClock::default(),
            resolver: LocalAccounts {
                login: Cell::new(Login::Valid),
                lookups: Cell::new(0),
                configure_workspace_calls: Cell::new(0),
            },
            mounts_ok: Cell::new(true),
            effective_gid: Cell::new(0),
            swap_unit_before_setup: Cell::new(false),
            swap_runs_after_admission_stamp: Cell::new(false),
            replaced: Cell::new(None),
            effects: Cell::new(0),
            layout: Cell::new(Some((1, 2, 0, 0, 0o40700))),
            workspace: Cell::new((1, 10, OWNER, GROUP, 0o40700)),
            residue: Cell::new(false),
            residue_after_work: Cell::new(false),
            calls: RefCell::new(Vec::new()),
            work_result: RefCell::new(None),
            probe_result: RefCell::new(None),
            probe_failure: Cell::new(None),
            residue_after_probe: Cell::new(false),
            stop_probe: Cell::new(false),
            installed: None,
        })
    }
    fn configuration(&self, layout: &Layout) -> ServiceConfig {
        ServiceConfig::from_linux_owner_request(
            &LinuxOwnerRequest {
                owner_account: "owner",
                client_account: "client",
                workspace: WORKSPACE,
                environment: &[("PATH".into(), "/synthetic-owner-bin".into())],
                agents: &[("synthetic-agent".into(), "a".repeat(64))],
            },
            layout,
            &self.resolver,
        )
        .unwrap()
    }
    fn open(
        self: &Rc<Self>,
        shutdown: &Cancellation,
    ) -> Result<Backend<FixtureHost<Rc<Self>>>, Unavailable> {
        let layout = Layout::for_test(Platform::Linux);
        let config = self.configuration(&layout);
        start_with(FixtureHost(self.clone()), layout, config, shutdown)
    }
}

struct FixtureHost<T>(T);

impl<T: std::ops::Deref<Target = Fixture>> Host for FixtureHost<T> {
    type Fs = Fake;
    type Resolver = LocalAccounts;
    type Clock = ManualClock;
    type Layout = ();
    type Workspace = Stamp;
    type Runner = exec::OwnerConfig;

    fn fs(&self) -> &Fake {
        &self.0.fs
    }
    fn resolver(&self) -> &LocalAccounts {
        &self.0.resolver
    }
    fn clock(&self) -> &ManualClock {
        &self.0.clock
    }
    fn effective_gid(&self) -> u32 {
        self.0.effective_gid.get()
    }
    fn read_only(&self, dir: &Dir) -> FsResult<bool> {
        if self.0.mounts_ok.get() {
            Ok(dir.0 == 0)
        } else {
            Err(FsError::Io)
        }
    }
    fn layout(&self, layout: &Layout) -> Result<Held<(), Vec<Stamp>>, Unavailable> {
        assert_eq!(layout.platform(), Platform::Linux);
        Ok(Held {
            handle: (),
            facts: vec![self.0.layout.get().ok_or(PREFLIGHT)?, (1, 4, 0, 0, 0o40700)],
        })
    }
    fn workspace(&self, path: &Path, uid: u32) -> Result<Held<Stamp, Stamp>, Unavailable> {
        assert_eq!(path, Path::new(WORKSPACE));
        assert_eq!(uid, OWNER);
        let facts = self.0.workspace.get();
        Ok(Held {
            handle: facts,
            facts,
        })
    }
    fn cgroup_stamp(&self, dir: &Dir) -> FsResult<(u64, u64)> {
        if dir.0 == 3 && self.0.swap_runs_after_admission_stamp.replace(false) {
            self.0.replaced.set(Some(self.0.fs.owner_swap_runs()));
        }
        Ok((3, dir.0 as u64))
    }
    fn runner(&self, config: exec::OwnerConfig) -> Result<Self::Runner, Unavailable> {
        assert_eq!(self.0.fs.owner_mutations(), (0, false));
        assert_eq!((config.uid, config.gid), (OWNER, GROUP));
        assert_ne!(config.uid, CLIENT);
        assert_eq!(
            config.cgroup_parent.as_deref(),
            Some(Path::new("/sys/fs/cgroup/arxd.service/runs"))
        );
        assert_eq!(config.workspace, Path::new(WORKSPACE));
        assert_eq!(
            config.protected_directories,
            Layout::for_test(Platform::Linux).private_dirs()
        );
        assert_eq!(
            config.environment.get("PATH").map(String::as_str),
            Some("/synthetic-owner-bin")
        );
        assert!(!config.admin);
        if self.0.swap_unit_before_setup.get() {
            self.0.replaced.set(Some(self.0.fs.owner_swap_unit()));
        }
        Ok(config)
    }
    fn residue(&self, _: &Self::Runner) -> bool {
        self.0.residue.get()
    }
    fn invoke(
        &self,
        runner: &Self::Runner,
        target: Target<'_, Stamp, Dir>,
        invocation: LinuxOwnerInvocation<'_>,
        spec: &RunSpec,
        cancel: &Cancellation,
        shutdown: &Cancellation,
    ) -> Result<RunResult, LinuxOwnerRunFailure> {
        let (mutations, killed) = self.0.fs.owner_mutations();
        assert!(mutations >= 4 && killed);
        assert_eq!(spec.executable, Layout::for_test(Platform::Linux).binary());
        assert_eq!(*target.workspace, (1, 10, OWNER, GROUP, 0o40700));
        assert_eq!(target.runs.0, 3, "invocation uses the verified object");
        assert_eq!((runner.uid, runner.gid), (OWNER, GROUP));
        let mut calls = self.0.calls.borrow_mut();
        assert!(calls.len() < 16);
        calls.push(Invocation {
            phase: invocation.phase,
            spec: spec.clone(),
        });
        if invocation.phase == LinuxOwnerPhase::Qualification {
            assert!(invocation.environment.is_empty());
            assert_eq!(calls.len(), 1);
            assert_eq!(spec.arguments, ["tool-probe"]);
            assert!(spec.cwd.as_os_str().is_empty());
            if self.0.stop_probe.get() {
                shutdown.cancel();
            }
            if self.0.residue_after_probe.get() {
                self.0.residue.set(true);
            }
            if let Some(phase) = self.0.probe_failure.take() {
                return Err(LinuxOwnerRunFailure {
                    phase,
                    observed: LinuxOwnerObservation::default(),
                });
            }
            return Ok(self
                .0
                .probe_result
                .borrow_mut()
                .take()
                .unwrap_or_else(|| probe(None)));
        }
        assert_eq!(invocation.environment, &runner.environment);
        if let Some(installed) = &self.0.installed {
            return installed.invoke(&self.0, *target.runs, spec, cancel, shutdown);
        }
        self.0.effects.set(self.0.effects.get() + 1);
        self.0.residue.set(self.0.residue_after_work.get());
        self.0
            .work_result
            .borrow_mut()
            .take()
            .unwrap_or_else(|| Ok(finished()))
    }
}

fn finished() -> RunResult {
    let captures = |stream: &str| CapturedOutput {
        head: format!("{MARKER}-{stream}-head").into_bytes(),
        tail: format!("{MARKER}-{stream}-tail").into_bytes(),
        dropped_bytes: 735,
    };
    RunResult {
        outcome: Outcome::Exited,
        exit_code: Some(0),
        identity: ObservedIdentity {
            uid: OWNER,
            gid: GROUP,
            daemon_was_root: true,
        },
        tree_boundary: TreeBoundary::LinuxCgroupV2,
        tree_cleanup_confirmed: true,
        stdout: captures("stdout"),
        stderr: captures("stderr"),
    }
}

fn probe(version: Option<&str>) -> RunResult {
    let mut probe = finished();
    let mut rows = Vec::new();
    for tool in crate::development::TOOLS {
        let v = version.filter(|_| *tool == "cargo");
        rows.push(json!({"name":tool,"found":v.is_some(),"version":v}).to_string());
    }
    rows.push(RIGHTS.to_owned());
    probe.stdout = CapturedOutput {
        head: rows.join("\n").into_bytes(),
        tail: Vec::new(),
        dropped_bytes: 0,
    };
    probe
}

fn request() -> Request {
    serde_json::from_value(json!({"tool":"cargo","cwd":"nested/source","args":["--version",""]}))
        .unwrap()
}

fn terminal(reply: Reply) -> Terminal {
    match reply {
        Reply::Finished(terminal) => terminal,
        _ => panic!("expected structured terminal evidence"),
    }
}

fn refused(reply: &Reply, expected: Unavailable) {
    assert!(matches!(reply, Reply::Refused(reason) if *reason == expected));
}

fn assert_withheld(output: &Value) {
    for stream in ["stdout", "stderr"] {
        assert_eq!(
            output[stream],
            json!({"head":"","tail":"","dropped_bytes":null})
        );
    }
}

#[test]
fn linux_owner_mechanism_start_and_use_a_single_pinned_domain() {
    let fixture = Fixture::new();
    let stop = Cancellation::default();
    let cancel = Cancellation::default();
    let backend = fixture.open(&stop).unwrap();
    assert_eq!(backend.readiness(), Ok(()));
    assert_eq!(backend.preflight(), Ok(()));
    assert!(backend.confirm_cleanup());
    fixture.work_result.replace(Some(Ok(probe(Some(MARKER)))));
    let rows = terminal(backend.run(None, &cancel, &stop))
        .into_tools()
        .unwrap();
    assert_eq!(
        rows.iter()
            .find(|r| r.name == "cargo")
            .unwrap()
            .version
            .as_deref(),
        Some(MARKER)
    );
    let mut nonzero = finished();
    nonzero.exit_code = Some(17);
    fixture.work_result.replace(Some(Ok(nonzero)));
    let result = terminal(backend.run(Some(&request()), &cancel, &stop));
    assert_eq!(result.evidence.exit_code, Some(17));
    let body = result.command_output(4096);
    for stream in ["stdout", "stderr"] {
        assert_eq!(body[stream]["head"], format!("{MARKER}-{stream}-head"));
        assert_eq!(body[stream]["tail"], format!("{MARKER}-{stream}-tail"));
        assert_eq!(body[stream]["dropped_bytes"], 735);
    }
    let calls = fixture.calls.borrow();
    assert_eq!(calls.len(), 3);
    assert!(calls[0].phase == LinuxOwnerPhase::Qualification);
    assert!(calls[1].phase == LinuxOwnerPhase::Workload);
    assert_eq!(calls[1].spec.arguments, ["tool-probe"]);
    assert!(calls[2].phase == LinuxOwnerPhase::Workload);
    assert_eq!(calls[2].spec.cwd, Path::new("nested/source"));
    assert_eq!(
        calls[2].spec.arguments,
        ["exec-child", "tool", "cargo", "", "--version", ""]
    );
    assert!(backend.confirm_cleanup());
    assert_eq!(fixture.resolver.configure_workspace_calls.get(), 1);
    // A fresh instance must qualify again. This policy refuses any runs it
    // did not create, including those from a previous process.
    assert_eq!(fixture.open(&stop).err(), Some(MECHANISM));
    assert_eq!(calls.len(), 3);
}

#[test]
fn linux_owner_mechanism_startup_refusals_skip_writes_or_probe_as_applicable() {
    for edge in [
        "root",
        "effective-gid",
        "status",
        "procfs",
        "membership",
        "existing",
        "mount",
        "layout",
        "layout-mode",
        "workspace",
        "compete",
        "setup-failure",
        "setup-stop",
        "already-stopping",
        "probe-stop",
        "probe-rights",
        "probe-cleanup",
        "probe-discovery",
    ] {
        let fixture = Fixture::new();
        let stop = Cancellation::default();
        match edge {
            "mount" => fixture.mounts_ok.set(false),
            "effective-gid" => fixture.effective_gid.set(1904),
            "layout" => fixture.layout.set(None),
            "layout-mode" => fixture.layout.set(Some((1, 2, 0, 0, 0o40755))),
            "workspace" => fixture.workspace.set((1, 10, OWNER, GROUP, 0o40777)),
            "already-stopping" => stop.cancel(),
            "probe-stop" => fixture.stop_probe.set(true),
            "probe-rights" => {
                fixture.probe_result.replace(Some(finished()));
            }
            "probe-cleanup" => {
                let mut result = probe(None);
                result.tree_cleanup_confirmed = false;
                fixture.probe_result.replace(Some(result));
            }
            "probe-discovery" => {
                fixture.probe_result.replace(Some(probe(Some(MARKER))));
            }
            other => fixture.fs.owner_change(other, &stop),
        }
        let expected = match edge {
            "layout" | "layout-mode" | "workspace" => PREFLIGHT,
            "setup-stop" | "already-stopping" | "probe-stop" => Unavailable::Stopping,
            "probe-rights" | "probe-discovery" => Unavailable::RightsMismatch,
            "probe-cleanup" => Unavailable::Quarantined,
            _ => MECHANISM,
        };
        assert_eq!(fixture.open(&stop).err(), Some(expected), "{edge}");
        let (mutations, killed) = fixture.fs.owner_mutations();
        if edge.starts_with("probe-") {
            assert_eq!(fixture.calls.borrow().len(), 1, "{edge}");
        } else {
            assert!(fixture.calls.borrow().is_empty(), "{edge}");
        }
        if !edge.starts_with("probe-") && !edge.starts_with("setup-") && edge != "compete" {
            assert_eq!(mutations, 0, "{edge}");
        }
        if matches!(edge, "compete" | "setup-stop") {
            assert!(!killed, "{edge}");
        }
    }
}

#[test]
fn linux_owner_qualification_failure_prioritizes_cleanup_residue() {
    use RunError::{AfterSpawn, SpawnFailed};
    use Unavailable::{Quarantined, Stopping};

    let containment = RunError::NotStarted(NotStarted::Containment);
    let shutdown = RunError::NotStarted(NotStarted::Shutdown);
    let cancelled = RunError::NotStarted(NotStarted::Cancelled);
    for (phase, residue, stopping, expected) in [
        (containment, false, false, MECHANISM),
        (containment, true, false, Quarantined),
        (containment, false, true, MECHANISM),
        (containment, true, true, Quarantined),
        (shutdown, false, true, Stopping),
        (shutdown, true, true, Quarantined),
        (cancelled, false, false, MECHANISM),
        (cancelled, true, false, Quarantined),
        (SpawnFailed, false, false, Quarantined),
        (AfterSpawn, false, false, Quarantined),
    ] {
        let fixture = Fixture::new();
        let stop = Cancellation::default();
        fixture.probe_failure.set(Some(phase));
        fixture.residue_after_probe.set(residue);
        fixture.stop_probe.set(stopping);

        assert_eq!(
            fixture.open(&stop).err(),
            Some(expected),
            "{phase:?}, residue={residue}, stopping={stopping}"
        );
        assert_eq!(fixture.calls.borrow().len(), 1);
        assert!(fixture.calls.borrow()[0].phase == LinuxOwnerPhase::Qualification);
        assert_eq!(fixture.effects.get(), 0);
        assert_eq!(stop.is_cancelled(), stopping);
    }
}

#[test]
fn linux_owner_mechanism_pin_changes_refuse_workload_and_stay_latched() {
    for edge in [
        "login",
        "uid",
        "gid",
        "workspace-inode",
        "workspace-mode",
        "layout",
        "mount",
        "replace-runs",
        "root",
        "effective-gid",
        "membership",
    ] {
        let fixture = Fixture::new();
        let stop = Cancellation::default();
        let cancel = Cancellation::default();
        let backend = fixture.open(&stop).unwrap();
        let before = fixture.resolver.lookups.get();
        match edge {
            "login" => fixture.resolver.login.set(Login::Missing),
            "uid" => fixture.resolver.login.set(Login::UidChanged),
            "gid" => fixture.resolver.login.set(Login::GidChanged),
            "workspace-inode" => fixture.workspace.set((1, 11, OWNER, GROUP, 0o40700)),
            "workspace-mode" => fixture.workspace.set((1, 10, OWNER, GROUP, 0o40750)),
            "layout" => fixture.layout.set(Some((1, 3, 0, 0, 0o40700))),
            "mount" => fixture.mounts_ok.set(false),
            "effective-gid" => fixture.effective_gid.set(1904),
            other => fixture.fs.owner_change(other, &stop),
        }
        let expected = match edge {
            "login" => Unavailable::AccountMissing,
            "uid" | "gid" => Unavailable::AccountIdentityChanged,
            "workspace-inode" | "workspace-mode" | "layout" => PREFLIGHT,
            _ => Unavailable::Quarantined,
        };
        refused(&backend.run(Some(&request()), &cancel, &stop), expected);
        assert_eq!(fixture.resolver.lookups.get(), before + 1);
        fixture.resolver.login.set(Login::Valid);
        assert_eq!(backend.preflight(), Err(expected));
        assert_eq!(backend.readiness(), Err(expected));
        refused(&backend.run(None, &cancel, &stop), expected);
        assert_eq!(fixture.resolver.lookups.get(), before + 1);
        assert_eq!(fixture.calls.borrow().len(), 1, "{edge}");
    }
}

fn faulted_result(
    fixture: &Fixture,
    edge: &str,
    discovery: bool,
) -> Result<RunResult, LinuxOwnerRunFailure> {
    let mut result = if discovery {
        probe(Some(MARKER))
    } else {
        finished()
    };
    match edge {
        "false-cleanup" => {
            result.outcome = Outcome::Cancelled;
            result.exit_code = None;
            result.tree_cleanup_confirmed = false;
        }
        "missing-cleanup" => {
            result.outcome = Outcome::TimedOut;
            result.exit_code = None;
        }
        "identity" => {
            result.identity.uid = OWNER + 1;
        }
        "boundary" => result.tree_boundary = TreeBoundary::MacProcessGroupBestEffort,
        "supervisor" => result.identity.daemon_was_root = false,
        "missing-exit" => result.exit_code = None,
        "residue" => fixture.residue_after_work.set(true),
        "rights" => result.stdout.head.extend_from_slice(b"\nforged"),
        _ => unreachable!(),
    }
    if edge == "missing-cleanup" {
        Err(LinuxOwnerRunFailure {
            phase: RunError::AfterSpawn,
            observed: LinuxOwnerObservation {
                identity: Some(result.identity),
                outcome: Some(result.outcome),
                exit_code: result.exit_code,
                boundary: Some(result.tree_boundary),
                cleanup: None,
            },
        })
    } else {
        Ok(result)
    }
}

#[test]
fn linux_owner_mechanism_withholds_both_streams_and_discovery_on_first_bad_terminal() {
    for edge in [
        "false-cleanup",
        "missing-cleanup",
        "identity",
        "boundary",
        "supervisor",
        "residue",
        "missing-exit",
        "rights",
    ] {
        for discovery in [false, true] {
            if edge == "rights" && !discovery {
                continue;
            }
            let fixture = Fixture::new();
            let stop = Cancellation::default();
            let cancel = Cancellation::default();
            let backend = fixture.open(&stop).unwrap();
            fixture
                .work_result
                .replace(Some(faulted_result(&fixture, edge, discovery)));
            let request = (!discovery).then(request);
            let terminal = terminal(backend.run(request.as_ref(), &cancel, &stop));
            let receipt = serde_json::to_value(&terminal.evidence).unwrap();
            let reason = match edge {
                "false-cleanup" | "missing-cleanup" | "boundary" | "residue" => {
                    "cleanup_unconfirmed"
                }
                "identity" => "identity_mismatch",
                _ => "execution_failed",
            };
            assert_eq!(receipt["reason"], reason, "{edge}");
            assert_eq!(receipt["identity_matches_pin"], edge != "identity");
            assert_eq!(
                receipt["observed_uid"],
                if edge == "identity" {
                    Value::Null
                } else {
                    json!(OWNER)
                }
            );
            assert_eq!(
                receipt["cleanup_confirmed"],
                match edge {
                    "false-cleanup" | "residue" => json!(false),
                    "missing-cleanup" => Value::Null,
                    _ => json!(true),
                }
            );
            assert_eq!(
                receipt["stop_reason"],
                match edge {
                    "false-cleanup" => "cancelled",
                    "missing-cleanup" => "timeout",
                    _ => "exited",
                }
            );
            assert_eq!(
                receipt["tree_boundary"],
                if edge == "boundary" {
                    "process_group"
                } else {
                    "linux_cgroup"
                }
            );
            assert!(!receipt.to_string().contains(MARKER));
            if discovery {
                assert!(terminal.into_tools().is_none(), "{edge}");
            } else {
                assert_withheld(&terminal.command_output(4096));
            }
            let reason = if edge == "rights" {
                Unavailable::RightsMismatch
            } else {
                Unavailable::Quarantined
            };
            assert_eq!(backend.preflight(), Err(reason));
            assert_eq!(backend.readiness(), Err(reason));
            refused(&backend.run(Some(&self::request()), &cancel, &stop), reason);
            assert_eq!(fixture.calls.borrow().len(), 2, "{edge}");
            assert_eq!(backend.confirm_cleanup(), edge == "rights");
        }
    }
}

#[test]
fn linux_owner_mechanism_proven_stops_keep_their_evidence_and_drain() {
    let fixture = Fixture::new();
    let stop = Cancellation::default();
    let cancel = Cancellation::default();
    let backend = fixture.open(&stop).unwrap();
    cancel.cancel();
    assert!(matches!(
        backend.run(Some(&request()), &cancel, &stop),
        Reply::CancelledBeforeSpawn
    ));
    assert_eq!(fixture.calls.borrow().len(), 1);
    let cancel = Cancellation::default();
    for (outcome, reason) in [
        (Outcome::TimedOut, crate::store::StopReason::Timeout),
        (Outcome::Cancelled, crate::store::StopReason::Cancelled),
        (Outcome::Shutdown, crate::store::StopReason::Shutdown),
    ] {
        let mut result = finished();
        result.outcome = outcome;
        result.exit_code = None;
        fixture.work_result.replace(Some(Ok(result)));
        let terminal = terminal(backend.run(Some(&request()), &cancel, &stop));
        assert_eq!(terminal.evidence.stop_reason, Some(reason));
        assert_eq!(terminal.evidence.cleanup_confirmed, Some(true));
        assert_eq!(
            terminal.command_output(4096)["stdout"]["dropped_bytes"],
            735
        );
        assert!(backend.confirm_cleanup());
    }
    assert_eq!(backend.readiness(), Err(Unavailable::Stopping));
    refused(&backend.run(None, &cancel, &stop), Unavailable::Stopping);
    assert_eq!(fixture.calls.borrow().len(), 4);
}

#[test]
fn linux_owner_mechanism_preserves_partial_native_observations_on_pipe_failure() {
    let fixture = Fixture::new();
    let stop = Cancellation::default();
    let cancel = Cancellation::default();
    let backend = fixture.open(&stop).unwrap();
    fixture.work_result.replace(Some(Err(LinuxOwnerRunFailure {
        phase: RunError::AfterSpawn,
        observed: LinuxOwnerObservation {
            identity: Some(ObservedIdentity {
                uid: OWNER,
                gid: GROUP + 1,
                daemon_was_root: true,
            }),
            outcome: Some(Outcome::Cancelled),
            exit_code: Some(13),
            boundary: Some(TreeBoundary::LinuxCgroupV2),
            cleanup: Some(false),
        },
    })));
    let result = terminal(backend.run(Some(&request()), &cancel, &stop));
    let receipt = serde_json::to_value(&result.evidence).unwrap();
    assert_eq!(receipt["identity_matches_pin"], false);
    assert_eq!(receipt["observed_uid"], OWNER);
    assert_eq!(receipt["observed_gid"], Value::Null);
    assert_eq!(receipt["stop_reason"], "cancelled");
    assert_eq!(receipt["exit_code"], 13);
    assert_eq!(receipt["cleanup_confirmed"], false);
    assert_withheld(&result.command_output(4096));
    refused(&backend.run(None, &cancel, &stop), Unavailable::Quarantined);
    assert_eq!(fixture.calls.borrow().len(), 2);
}

#[test]
fn linux_owner_mechanism_rechecks_bound_credential_before_hierarchy_writes() {
    let fixture = Fixture::new();
    let layout = Layout::for_test(Platform::Linux);
    let config = fixture.configuration(&layout);
    fixture.resolver.login.set(Login::GidChanged);
    let result = start_with(
        FixtureHost(fixture.clone()),
        layout,
        config,
        &Cancellation::default(),
    );
    assert_eq!(result.err(), Some(Unavailable::AccountIdentityChanged));
    assert!(fixture.calls.borrow().is_empty());
    assert_eq!(fixture.fs.owner_mutations(), (0, false));
}

#[test]
fn linux_owner_mechanism_setup_uses_the_original_unit_after_the_path_is_replaced() {
    let fixture = Fixture::new();
    fixture.swap_unit_before_setup.set(true);
    assert_eq!(
        fixture.open(&Cancellation::default()).err(),
        Some(Unavailable::Quarantined)
    );
    let replacement = fixture.replaced.get().unwrap();
    assert!(
        fixture.fs.owner_touched(Dir(1)),
        "setup used the held original"
    );
    assert!(!fixture.fs.owner_touched(replacement));
    assert!(fixture.calls.borrow().is_empty(), "qualification never ran");
    assert_eq!(fixture.effects.get(), 0);
}

#[test]
fn linux_owner_mechanism_detects_runs_replacement_between_admission_and_invocation() {
    let fixture = Fixture::new();
    let shutdown = Cancellation::default();
    let backend = fixture.open(&shutdown).unwrap();
    let setup_mutations = fixture.fs.owner_mutations();
    fixture.swap_runs_after_admission_stamp.set(true);
    refused(
        &backend.run(Some(&request()), &Cancellation::default(), &shutdown),
        Unavailable::Quarantined,
    );
    let replacement = fixture.replaced.get().unwrap();
    assert!(!fixture.fs.owner_touched(replacement));
    assert_eq!(fixture.fs.owner_mutations(), setup_mutations);
    assert_eq!(
        fixture.calls.borrow().len(),
        1,
        "only the startup probe ran"
    );
    assert_eq!(fixture.effects.get(), 0);
    assert_eq!(backend.preflight(), Err(Unavailable::Quarantined));
}

/// Installed listener fixture using the real pinned admission domain with an
/// in-memory kernel and an observable workload.
#[derive(Clone)]
pub(in crate::service) struct Installed {
    pub scenario: Scenario,
    pub entered: Arc<tokio::sync::Notify>,
    pub invocations: Arc<std::sync::atomic::AtomicUsize>,
}

#[derive(Clone, Copy)]
pub(in crate::service) enum Scenario {
    Ready,
    Root,
    ClientMismatch,
    Elevated,
    Workspace,
    CancelBeforeSpawn,
    Cancel { cleanup: bool },
    CleanupUnconfirmed,
}

impl Installed {
    pub fn new(scenario: Scenario) -> Self {
        Self {
            scenario,
            entered: Arc::default(),
            invocations: Arc::default(),
        }
    }

    pub fn configuration(&self, layout: &Layout) -> ServiceConfig {
        use sha2::{Digest, Sha256};
        ServiceConfig::from_linux_owner_request(
            &LinuxOwnerRequest {
                owner_account: "owner",
                client_account: if matches!(self.scenario, Scenario::ClientMismatch) {
                    "client"
                } else {
                    "owner"
                },
                workspace: WORKSPACE,
                environment: &[("PATH".into(), "/synthetic-owner-bin".into())],
                agents: &[
                    (
                        "test".into(),
                        hex::encode(Sha256::digest("a".repeat(64).as_bytes())),
                    ),
                    (
                        "other".into(),
                        hex::encode(Sha256::digest("b".repeat(64).as_bytes())),
                    ),
                ],
            },
            layout,
            &Fixture::new().resolver,
        )
        .unwrap()
    }

    pub fn qualify(
        &self,
        layout: &Layout,
        config: &ServiceConfig,
        stop: &Cancellation,
    ) -> Result<crate::service::linux_owner_execution::Qualified, Unavailable> {
        let mut fixture = Rc::try_unwrap(Fixture::new()).ok().unwrap();
        match self.scenario {
            Scenario::Root => fixture.resolver.login.set(Login::Root),
            Scenario::Elevated => {
                let mut result = probe(None);
                result.stdout.head = String::from_utf8(result.stdout.head)
                    .unwrap()
                    .replace(r#""no_new_privs":true"#, r#""no_new_privs":false"#)
                    .into_bytes();
                fixture.probe_result.replace(Some(result));
            }
            Scenario::Workspace => fixture.workspace.set((1, 10, OWNER, GROUP, 0o40777)),
            Scenario::ClientMismatch => {
                panic!("a different client must not qualify an owner backend")
            }
            _ => {}
        }
        fixture.installed = Some(self.clone());
        start_with(
            FixtureHost(Box::new(fixture)),
            layout.clone(),
            config.clone(),
            stop,
        )
        .map(Into::into)
    }

    fn invoke(
        &self,
        fixture: &Fixture,
        runs: Dir,
        spec: &RunSpec,
        cancel: &Cancellation,
        shutdown: &Cancellation,
    ) -> Result<RunResult, LinuxOwnerRunFailure> {
        use std::sync::atomic::Ordering;
        if matches!(self.scenario, Scenario::CancelBeforeSpawn) {
            self.wait_for_cancellation(cancel, shutdown);
            return Err(LinuxOwnerRunFailure {
                phase: RunError::NotStarted(NotStarted::Cancelled),
                observed: LinuxOwnerObservation::default(),
            });
        }
        self.invocations.fetch_add(1, Ordering::AcqRel);
        if spec.arguments == ["tool-probe"] {
            return Ok(probe(Some("cargo 1.95.0")));
        }
        assert_eq!(&spec.arguments[..4], ["exec-child", "tool", "cargo", ""]);
        let mut result = finished();
        if let Scenario::Cancel { cleanup } = self.scenario {
            let name = b"arx-17-1";
            let run = fixture.fs.owner_tree(runs, name);
            self.wait_for_cancellation(cancel, shutdown);
            let fs = &fixture.fs;
            let events = || fs.read(&run, "cgroup.events", 4096).unwrap();
            assert!(events().starts_with(b"populated 1"));
            if cleanup {
                fs.write(&run, "cgroup.kill", b"1").unwrap();
                // The kernel model clears its descendant processes after
                // two populated observations of a recursive kill.
                assert!((0..3).any(|_| events().starts_with(b"populated 0")));
                fs.rmdir(&run, b"descendant").unwrap();
                fs.rmdir(&runs, name).unwrap();
            }
            result.outcome = Outcome::Cancelled;
            result.exit_code = None;
            result.tree_cleanup_confirmed = cleanup;
        } else if matches!(self.scenario, Scenario::CleanupUnconfirmed) {
            fixture.fs.owner_tree(runs, b"arx-17-1");
            result.tree_cleanup_confirmed = false;
        }
        Ok(result)
    }

    fn wait_for_cancellation(&self, cancel: &Cancellation, shutdown: &Cancellation) {
        self.entered.notify_one();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !cancel.is_cancelled() && !shutdown.is_cancelled() {
            assert!(
                std::time::Instant::now() < deadline,
                "the request did not cancel"
            );
            std::thread::park_timeout(Duration::from_millis(1));
        }
        assert!(cancel.is_cancelled() && !shutdown.is_cancelled());
    }
}
