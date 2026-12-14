//! Scripted owner plans around the ADR 0101 post-stop proof and the receipt
//! retirement at the uninstall boundary (ADR 0014 install → uninstall).
use super::*;
use crate::service::{
    owner_plan::{Action, OwnerContext, owner_plan},
    post_stop_receipt::{Activation, COMMITTING, RECEIPT, RECEIPT_MAX},
};

/// The other generation of an upgrade or rollback.
const INCOMING: [u8; 32] = [0x4e; 32];
/// The activation being stopped.
const INVOCATION: [u8; 16] = [0x2c; 16];
/// An older activation of the same generation.
const OLDER: [u8; 16] = [0x11; 16];

fn record(invocation: [u8; 16], generation: [u8; 32]) -> Activation {
    Activation {
        boot: [0x1b; 16],
        invocation,
        generation,
    }
}
fn stopped(succeeded: bool, invocation: Option<[u8; 16]>) -> Unit {
    Unit {
        query: Query::Ours(owner_query::State::Stopped),
        succeeded,
        invocation,
    }
}
fn running(invocation: Option<[u8; 16]>) -> Unit {
    Unit {
        query: Query::Ours(owner_query::State::Running),
        succeeded: true,
        invocation,
    }
}
fn failed(succeeded: bool, invocation: Option<[u8; 16]>) -> Unit {
    Unit {
        query: Query::Ours(owner_query::State::Failed),
        succeeded,
        invocation,
    }
}
/// The private state root and the runtime directory.
fn layout(m: &Manager) {
    for path in [m.layout.state(), m.layout.endpoint().parent().unwrap()] {
        let mut current = std::path::PathBuf::from("/");
        for part in parts(path).unwrap() {
            current.push(part);
            let mode = if current == m.layout.state() {
                0o700
            } else {
                0o755
            };
            m.fs.directory(&current, mode).unwrap();
        }
    }
}
/// The installed binary and unit of the outgoing generation.
fn installed(m: &Manager) {
    let mut current = std::path::PathBuf::from("/");
    for part in parts(m.layout.binary().parent().unwrap()).unwrap() {
        current.push(part);
        m.fs.directory(&current, 0o755).unwrap();
    }
    m.fs.constant(m.layout.binary(), b"fixture binary", false)
        .unwrap();
    m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
}
fn state_path(dir: &tempfile::TempDir, m: &Manager) -> std::path::PathBuf {
    dir.path().join(m.layout.state().strip_prefix("/").unwrap())
}
fn put(m: &Manager, leaf: &str, bytes: &[u8]) {
    let (p, n) = m.fs.parent(&m.layout.state().join(leaf)).unwrap().unwrap();
    m.fs.create(&p, &n, bytes, 0o600).unwrap();
}
fn receipt(m: &Manager) -> Option<Vec<u8>> {
    m.fs.receipt(m.layout.state()).unwrap()
}
fn leftover(m: &Manager, leaf: &str) {
    let runtime = m.layout.endpoint().parent().unwrap().join(leaf);
    if leaf.starts_with(".arxd-") {
        m.fs.directory(&runtime, 0o700).unwrap();
    } else {
        let (p, n) = m.fs.parent(&runtime).unwrap().unwrap();
        m.fs.create(&p, &n, b"", 0o600).unwrap();
    }
}
/// A fresh manager script for the next owner command of `generation`.
fn script(m: &mut Manager, generation: [u8; 32], queries: Vec<Unit>, commands: usize) {
    m.runner = Runner::Script {
        queries: queries.into(),
        results: (0..commands).map(|_| Ok(())).collect(),
        calls: vec![],
        generation,
        flush_fails: false,
        release: Ok(()),
        lookups: std::collections::VecDeque::new(),
    };
}
/// Make every later state-root flush of the scripted owner fail or pass.
fn fail_flush(m: &mut Manager, fails: bool) {
    let Runner::Script { flush_fails, .. } = &mut m.runner else {
        panic!("scripted owner only");
    };
    *flush_fails = fails;
}
fn plan(m: &Manager, action: Action) -> Vec<Operation> {
    owner_plan(
        &m.layout,
        &OwnerContext {
            admin: true,
            running_binary: m.layout.binary(),
        },
        action,
    )
    .unwrap()
    .operations()
    .to_vec()
}
/// A refusal before any removal: the unit stays, nothing reloaded, and the
/// manager query was the last vector.
fn refused_before_removal(m: &Manager, label: &str) {
    assert_eq!(
        m.fs.artifact(m.layout.artifact(), UNIT).unwrap(),
        Artifact::Identical,
        "{label}"
    );
    let observed = calls(m);
    assert_eq!(
        observed.last().unwrap(),
        &vec!["query".to_owned()],
        "{label}"
    );
    assert!(!observed.iter().any(|v| v[0] == "daemon-reload"), "{label}");
}
/// One scripted `PostStopSettled` check over the given evidence; the proof
/// always asks the manager exactly once.
fn case(label: &str, unit: Unit, bytes: Option<&[u8]>, residue: Option<&str>) -> Result<(), Error> {
    let (_dir, mut m) = manager_units(Platform::Linux, vec![unit], vec![]);
    layout(&m);
    if let Some(bytes) = bytes {
        put(&m, RECEIPT, bytes);
    }
    if let Some(leaf) = residue {
        leftover(&m, leaf);
    }
    let result = m.execute(&[Operation::PostStopSettled]);
    assert_eq!(calls(&m), vec![vec!["query"]], "{label}");
    result
}
#[test]
fn scripted_post_stop_proof_accepts_completed_or_never_activated_units() {
    let done = record(INVOCATION, OUTGOING).done();
    let prior_boot = Activation {
        boot: [0x6a; 16],
        ..record(INVOCATION, OUTGOING)
    }
    .done();
    let d = Some(done.as_slice());
    let clean = stopped(true, None);
    let loaded = stopped(true, Some(INVOCATION));
    let absent = settled_unit(Query::Absent);
    for (label, unit, bytes) in [
        ("completed", clean, d),
        ("same invocation still loaded", loaded, d),
        (
            "completed in an earlier boot",
            clean,
            Some(prior_boot.as_slice()),
        ),
        ("never activated", clean, None),
        ("never loaded", absent, None),
    ] {
        assert_eq!(case(label, unit, bytes, None), Ok(()), "{label}");
    }
    // An absent state root and runtime directory hold no evidence.
    let (_dir, mut m) = manager_units(Platform::Linux, vec![clean], vec![]);
    m.execute(&[Operation::PostStopSettled]).unwrap();
    // macOS never runs the Linux proof or retirement.
    for op in [Operation::PostStopSettled, Operation::RetirePostStop] {
        let (_dir, mut m) = manager_units(Platform::Macos, vec![], vec![]);
        assert_eq!(m.execute(&[op]), Err(Error::Layout));
        assert!(calls(&m).is_empty());
    }
}
#[test]
fn scripted_post_stop_proof_requires_the_outgoing_completed_receipt() {
    type Case<'a> = (&'a str, Unit, Option<&'a [u8]>, Option<&'a str>);
    let done = record(INVOCATION, OUTGOING).done();
    let open = record(INVOCATION, OUTGOING).open();
    let incoming = record(INVOCATION, INCOMING).done();
    let d = Some(done.as_slice());
    let clean = stopped(true, None);
    let residue = format!(".arxd-{}", hex::encode(INVOCATION));
    let dir = Some(residue.as_str());
    let sock = Some("arxd.sock");
    let cases: [Case<'_>; 14] = [
        ("failed", failed(false, Some(INVOCATION)), d, None),
        ("failed after reset result", failed(true, None), d, None),
        ("unsuccessful result", stopped(false, None), d, None),
        (
            "newer manager invocation",
            stopped(true, Some([0x5f; 16])),
            d,
            None,
        ),
        (
            "activated without receipt",
            stopped(true, Some(INVOCATION)),
            None,
            None,
        ),
        (
            "interrupted before done",
            clean,
            Some(open.as_slice()),
            None,
        ),
        (
            "incoming generation",
            clean,
            Some(incoming.as_slice()),
            None,
        ),
        ("malformed", clean, Some(b"v1\n".as_slice()), None),
        ("activation residue", clean, d, dir),
        ("public socket residue", clean, d, sock),
        ("never activated with residue", clean, None, sock),
        ("unknown manager", settled_unit(Query::Unknown), d, None),
        ("foreign manager", settled_unit(Query::Foreign), d, None),
        (
            "unsuccessful with invocation",
            stopped(false, Some(INVOCATION)),
            d,
            None,
        ),
    ];
    for (label, unit, bytes, residue) in cases {
        assert!(case(label, unit, bytes, residue).is_err(), "{label}");
    }
}
#[test]
fn scripted_post_stop_proof_refuses_unsafe_receipt_objects() {
    let done = record(INVOCATION, OUTGOING).done();
    for label in [
        "symlink",
        "hardlink",
        "mode",
        "oversize",
        "directory",
        "owner",
    ] {
        let (dir, mut m) = manager_units(Platform::Linux, vec![stopped(true, None)], vec![]);
        layout(&m);
        let state = state_path(&dir, &m);
        let path = state.join(RECEIPT);
        match label {
            "symlink" => {
                put(&m, "target", &done);
                symlink("target", &path).unwrap();
            }
            "hardlink" => {
                put(&m, RECEIPT, &done);
                std::fs::hard_link(&path, state.join("alias")).unwrap();
            }
            "mode" => {
                put(&m, RECEIPT, &done);
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
            }
            "oversize" => put(&m, RECEIPT, &vec![b'x'; RECEIPT_MAX + 1]),
            "directory" => std::fs::create_dir(&path).unwrap(),
            _ => {
                put(&m, RECEIPT, &done);
                let file = File::open(&path).unwrap();
                let group = another_member_group();
                assert!(crate::unix_ffi::fchown(file.as_fd(), m.fs.uid, group).is_ok());
            }
        }
        assert!(m.execute(&[Operation::PostStopSettled]).is_err(), "{label}");
    }
    // A state root that is not private refuses.
    let (dir, mut m) = manager_units(Platform::Linux, vec![stopped(true, None)], vec![]);
    layout(&m);
    put(&m, RECEIPT, &done);
    let state = state_path(&dir, &m);
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        m.execute(&[Operation::PostStopSettled]),
        Err(Error::Permissions)
    );
}
/// ADR 0101 required negative case on the whole outgoing-binary plans: a
/// reset or reloaded unit reports `inactive`/`success` with no invocation,
/// but the post-stop never completed. Stop and uninstall refuse before any
/// removal; a clean re-run of the same generation then completes them.
#[test]
fn scripted_reset_unit_without_completion_refuses_before_uninstall_removal() {
    let open = record(INVOCATION, OUTGOING).open();
    let done = record(INVOCATION, OUTGOING).done();
    let reset = stopped(true, None);
    for action in [Action::Stop, Action::Uninstall] {
        let (dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
        installed(&m);
        layout(&m);
        put(&m, RECEIPT, &open);
        let ops = plan(&m, action);
        script(&mut m, OUTGOING, vec![reset; 5], 3);
        assert_eq!(m.execute(&ops), Err(Error::Manager));
        refused_before_removal(&m, "reset");
        assert_eq!(receipt(&m), Some(open.clone()));
        // Recovery: the same generation's clean start and stop completed it.
        std::fs::remove_file(state_path(&dir, &m).join(RECEIPT)).unwrap();
        put(&m, RECEIPT, &done);
        script(&mut m, OUTGOING, vec![reset; 5], 3);
        m.execute(&ops).unwrap();
        let uninstall = action == Action::Uninstall;
        assert_eq!(
            m.fs.artifact(m.layout.artifact(), UNIT).unwrap(),
            if uninstall {
                Artifact::Absent
            } else {
                Artifact::Identical
            }
        );
        // Only the uninstall retires the proven receipt.
        assert_eq!(receipt(&m), (!uninstall).then(|| done.clone()));
    }
}
/// ADR 0101 step 2 across manager state loss: an activation the plan
/// observed stays the one the proof covers, even when systemd later resets
/// the unit to `inactive`/`success` with an empty `InvocationID`.
#[test]
fn scripted_observed_activation_survives_a_later_reset() {
    let current = record(INVOCATION, OUTGOING).done();
    let older = record(OLDER, OUTGOING).done();
    let reset = stopped(true, None);
    let seen = stopped(true, Some(INVOCATION));
    for action in [Action::Stop, Action::Uninstall] {
        let uninstall = action == Action::Uninstall;
        // Stop observes the unit at Installed, Unloaded and the proof;
        // uninstall also at its disable and stop gates.
        let before: Vec<Unit> = if uninstall {
            vec![running(Some(INVOCATION)); 3]
        } else {
            vec![running(Some(INVOCATION))]
        };
        // The activation is visible through the unloaded check, or only at
        // the first observation before systemd collects the unit.
        let through_unloaded = [before.clone(), vec![seen, reset]].concat();
        let first_only = [
            vec![running(Some(INVOCATION))],
            vec![reset; before.len() + 1],
        ]
        .concat();
        for (shape, queries) in [
            ("through unloaded", through_unloaded),
            ("first only", first_only),
        ] {
            for (label, bytes, passes) in [
                ("no receipt", None, false),
                ("older activation's done", Some(&older), false),
                ("matching done", Some(&current), true),
            ] {
                let label = format!("{action:?} {shape} {label}");
                let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
                installed(&m);
                layout(&m);
                if let Some(bytes) = bytes {
                    put(&m, RECEIPT, bytes);
                }
                let ops = plan(&m, action);
                script(&mut m, OUTGOING, queries.clone(), 3);
                let result = m.execute(&ops);
                if passes {
                    assert_eq!(result, Ok(()), "{label}");
                    assert_eq!(
                        m.fs.artifact(m.layout.artifact(), UNIT).unwrap(),
                        if uninstall {
                            Artifact::Absent
                        } else {
                            Artifact::Identical
                        },
                        "{label}"
                    );
                    assert_eq!(receipt(&m), (!uninstall).then(|| current.clone()));
                } else {
                    assert_eq!(result, Err(Error::Manager), "{label}");
                    refused_before_removal(&m, &label);
                    assert_eq!(receipt(&m), bytes.cloned(), "{label}");
                }
            }
        }
    }
}
/// A failed or unsuccessful result observed anywhere in a stop or uninstall
/// plan refuses at that observation, before any further vector, even when
/// later observations would be clean. Plans without the proof keep their
/// expectations (a failed unit can still be started).
#[test]
fn scripted_failed_result_anywhere_in_the_plan_refuses_at_once() {
    let done = record(INVOCATION, OUTGOING).done();
    let clean = stopped(true, None);
    for action in [Action::Stop, Action::Uninstall] {
        let observations = if action == Action::Uninstall { 5 } else { 3 };
        for bad in [
            failed(false, Some(INVOCATION)),
            stopped(false, None),
            failed(true, None),
            running(Some(INVOCATION)).with(false),
        ] {
            for at in 0..observations {
                let label = format!("{action:?} at {at}");
                let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
                installed(&m);
                layout(&m);
                put(&m, RECEIPT, &done);
                let mut queries = vec![clean; observations];
                queries[at] = bad;
                let ops = plan(&m, action);
                script(&mut m, OUTGOING, queries, 3);
                assert_eq!(m.execute(&ops), Err(Error::Manager), "{label}");
                refused_before_removal(&m, &label);
                let observed = calls(&m);
                assert_eq!(
                    observed.iter().filter(|v| v[0] == "query").count(),
                    at + 1,
                    "{label}"
                );
                if at == 0 {
                    // Refused before disable and stop.
                    assert_eq!(observed.len(), 1, "{label}");
                }
                assert_eq!(receipt(&m), Some(done.clone()), "{label}");
            }
        }
    }
    let (_dir, mut m) = manager_units(
        Platform::Linux,
        vec![failed(false, Some(INVOCATION))],
        vec![],
    );
    installed(&m);
    m.execute(&[Operation::Expect(owner_query::Expect::Installed)])
        .unwrap();
}
/// Two distinct non-empty `InvocationID`s within one stop or uninstall plan
/// are ambiguous: the plan refuses at the second one, before any removal,
/// whichever activation the receipt names.
#[test]
fn scripted_two_manager_invocations_in_one_plan_refuse() {
    for action in [Action::Stop, Action::Uninstall] {
        let observations = if action == Action::Uninstall { 5 } else { 3 };
        for named in [INVOCATION, OLDER] {
            for at in 1..observations {
                let label = format!("{action:?} second id at {at} receipt {:02x}", named[0]);
                let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
                installed(&m);
                layout(&m);
                let done = record(named, OUTGOING).done();
                put(&m, RECEIPT, &done);
                let mut queries = vec![stopped(true, Some(INVOCATION)); observations];
                queries[at] = stopped(true, Some(OLDER));
                let ops = plan(&m, action);
                script(&mut m, OUTGOING, queries, 3);
                assert_eq!(m.execute(&ops), Err(Error::Manager), "{label}");
                refused_before_removal(&m, &label);
                assert_eq!(
                    calls(&m).iter().filter(|v| v[0] == "query").count(),
                    at + 1,
                    "{label}"
                );
                assert_eq!(receipt(&m), Some(done), "{label}");
            }
        }
    }
}
/// A failed `arx-lookup.service` proves no shutdown: systemd enters
/// `failed` with `Result=timeout` while processes remain after the final
/// SIGKILL, and a failed unit removed and reloaded stays pinned in PID 1.
/// Uninstall refuses whether PID 1 reports it failed before the lookup stop
/// or only after it, with no removal, no reload and no receipt retirement.
#[test]
fn scripted_failed_lookup_refuses_uninstall_before_removal_reload_or_retirement() {
    let parse = |active: &str, result: &str| {
        owner_query::systemd_lookup_unit(
            true,
            format!(
                "LoadState=loaded\nActiveState={active}\nResult={result}\nInvocationID=\nFragmentPath={LOOKUP_UNIT_PATH}\nDropInPaths=\n"
            )
            .as_bytes(),
        )
    };
    let failures = [
        ("failed, timeout", parse("failed", "timeout")),
        ("inactive, exit-code", parse("inactive", "exit-code")),
    ];
    let active = settled_unit(Query::Ours(owner_query::State::Running));
    for (name, lookup) in failures {
        assert_eq!(
            lookup.query,
            Query::Ours(owner_query::State::Failed),
            "{name}"
        );
        // (when, PID 1's lookup in turn, commands, lookup stopped)
        for (when, units, commands, stopped_lookup) in [
            ("initially", vec![lookup, lookup], 2, false),
            ("after stop", vec![active, active, lookup], 3, true),
        ] {
            let label = format!("{name} {when}");
            let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
            installed(&m);
            layout(&m);
            m.fs.directory(Path::new(LOOKUP_SYSUSERS_PATH).parent().unwrap(), 0o755)
                .unwrap();
            for (path, bytes) in [
                (DROPIN_PATH, DROPIN),
                (LOOKUP_UNIT_PATH, LOOKUP_UNIT),
                (LOOKUP_SYSUSERS_PATH, LOOKUP_SYSUSERS),
            ] {
                m.fs.constant(Path::new(path), bytes, false).unwrap();
            }
            let done = record(INVOCATION, OUTGOING).done();
            put(&m, RECEIPT, &done);
            let ops = plan(&m, Action::Uninstall);
            script(
                &mut m,
                OUTGOING,
                vec![stopped(true, Some(INVOCATION)); 5],
                commands,
            );
            lookups(&mut m, units);
            assert_eq!(m.execute(&ops), Err(Error::Manager), "{label}");
            // The post-stop proof passed; the lookup check was the last vector.
            let observed = calls(&m);
            assert_eq!(
                observed.last().unwrap(),
                &vec!["lookup-query".to_owned()],
                "{label}"
            );
            assert_eq!(
                observed
                    .iter()
                    .any(|v| v == &["stop", "arx-lookup.service"]),
                stopped_lookup,
                "{label}"
            );
            assert!(!observed.iter().any(|v| v[0] == "daemon-reload"), "{label}");
            for (path, bytes) in [
                (m.layout.artifact(), UNIT),
                (Path::new(DROPIN_PATH), DROPIN),
                (Path::new(LOOKUP_UNIT_PATH), LOOKUP_UNIT),
                (Path::new(LOOKUP_SYSUSERS_PATH), LOOKUP_SYSUSERS),
            ] {
                assert_eq!(
                    m.fs.artifact(path, bytes).unwrap(),
                    Artifact::Identical,
                    "{label} {}",
                    path.display()
                );
            }
            assert_eq!(receipt(&m), Some(done), "{label}");
        }
    }
}
trait WithResult {
    fn with(self, succeeded: bool) -> Self;
}
impl WithResult for Unit {
    fn with(self, succeeded: bool) -> Self {
        Self { succeeded, ..self }
    }
}
/// Where an outgoing uninstall stops before it returns.
#[derive(Clone, Copy, Debug)]
enum Cut {
    /// It completes.
    Never,
    /// After the reload, before the retiring unlink.
    BeforeRetirement,
    /// After the unlink, before the directory flush returned.
    AfterUnlink,
    /// The directory flush after the unlink failed.
    FailedFlush,
}
/// ADR 0101 upgrade and rollback with ADR 0014 install → uninstall in both
/// directions: the outgoing generation stops and uninstalls, the incoming
/// generation installs and is uninstalled again before its first start.
/// The outgoing generation check stays: an unretired receipt of the other
/// generation refuses, and only the outgoing binary's own retry retires it.
#[test]
fn scripted_rollback_before_the_first_start_of_the_next_generation() {
    for (outgoing, incoming) in [(OUTGOING, INCOMING), (INCOMING, OUTGOING)] {
        for cut in [
            Cut::Never,
            Cut::BeforeRetirement,
            Cut::AfterUnlink,
            Cut::FailedFlush,
        ] {
            let label = format!("{:02x} -> {:02x} {cut:?}", outgoing[0], incoming[0]);
            let (dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
            installed(&m);
            layout(&m);
            // The outgoing generation ran and its post-stop completed.
            let done = record(INVOCATION, outgoing).done();
            put(&m, RECEIPT, &done);
            let seen = stopped(true, Some(INVOCATION));
            // 1–2. Stop with the outgoing binary and prove its post-stop.
            let ops = plan(&m, Action::Stop);
            script(
                &mut m,
                outgoing,
                vec![running(Some(INVOCATION)), seen, seen],
                2,
            );
            m.execute(&ops).unwrap();
            assert_eq!(receipt(&m), Some(done.clone()), "{label}");
            // 3. Uninstall with the outgoing binary.
            let uninstall = plan(&m, Action::Uninstall);
            assert!(uninstall.last() == Some(&Operation::RetirePostStop));
            script(&mut m, outgoing, vec![seen; 5], 3);
            match cut {
                Cut::Never => m.execute(&uninstall).unwrap(),
                Cut::BeforeRetirement | Cut::AfterUnlink | Cut::FailedFlush => {
                    if matches!(cut, Cut::FailedFlush) {
                        fail_flush(&mut m, true);
                        assert_eq!(m.execute(&uninstall), Err(Error::Permissions), "{label}");
                        assert_eq!(receipt(&m), None, "{label}");
                    } else {
                        m.execute(&uninstall[..uninstall.len() - 1]).unwrap();
                    }
                    if matches!(cut, Cut::AfterUnlink) {
                        std::fs::remove_file(state_path(&dir, &m).join(RECEIPT)).unwrap();
                    }
                    if matches!(cut, Cut::AfterUnlink | Cut::FailedFlush) {
                        // Visible absence is not durable retirement: the
                        // retry flushes the held state root and refuses
                        // while that flush fails.
                        script(&mut m, outgoing, vec![settled_unit(Query::Absent); 5], 1);
                        fail_flush(&mut m, true);
                        assert_eq!(m.execute(&uninstall), Err(Error::Permissions), "{label}");
                        assert_eq!(receipt(&m), None, "{label}");
                    } else {
                        // The incoming binary never vouches for it.
                        script(&mut m, incoming, vec![settled_unit(Query::Absent)], 0);
                        assert_eq!(
                            m.execute(&[Operation::PostStopSettled]),
                            Err(Error::Manager),
                            "{label}"
                        );
                        assert_eq!(receipt(&m), Some(done.clone()), "{label}");
                    }
                    // The outgoing binary's retry finishes the uninstall.
                    script(&mut m, outgoing, vec![settled_unit(Query::Absent); 5], 1);
                    m.execute(&uninstall).unwrap();
                }
            }
            assert_eq!(
                m.fs.artifact(m.layout.artifact(), UNIT).unwrap(),
                Artifact::Absent,
                "{label}"
            );
            assert_eq!(receipt(&m), None, "{label}");
            // 4–5. The incoming generation verifies its release first, then
            // installs the lookup account and unit with its own; install
            // never starts.
            let absent = settled_unit(Query::Absent);
            let ops = plan(&m, Action::Install);
            script(
                &mut m,
                incoming,
                vec![absent, absent, stopped(true, None)],
                3,
            );
            m.execute(&ops).unwrap();
            let verbs: Vec<_> = calls(&m).into_iter().map(|v| v[0].clone()).collect();
            assert_eq!(
                verbs,
                [
                    "query",
                    "lookup-query",
                    "verify-release",
                    LOOKUP_SYSUSERS_PATH,
                    "query",
                    "daemon-reload",
                    "disable",
                    "query"
                ],
                "{label}"
            );
            for (path, bytes) in [
                (m.layout.artifact(), UNIT),
                (Path::new(DROPIN_PATH), DROPIN),
                (Path::new(LOOKUP_UNIT_PATH), LOOKUP_UNIT),
                (Path::new(LOOKUP_SYSUSERS_PATH), LOOKUP_SYSUSERS),
            ] {
                assert_eq!(
                    m.fs.artifact(path, bytes).unwrap(),
                    Artifact::Identical,
                    "{label}"
                );
            }
            // Rollback before the incoming generation's first start: it is
            // now the outgoing binary, stops its lookup and uninstalls a
            // never-activated unit with every file it installed.
            let ops = plan(&m, Action::Uninstall);
            script(&mut m, incoming, vec![stopped(true, None); 5], 4);
            // PID 1 still runs the lookup its `Wants=` started; it settles
            // only after the fixed stop.
            let Runner::Script { lookups, .. } = &mut m.runner else {
                panic!("scripted owner only");
            };
            let ours = |state| settled_unit(Query::Ours(state));
            *lookups = [
                ours(owner_query::State::Running),
                ours(owner_query::State::Running),
                ours(owner_query::State::Stopped),
            ]
            .into();
            m.execute(&ops).unwrap();
            assert!(
                calls(&m)
                    .iter()
                    .any(|v| v == &["stop", "arx-lookup.service"]),
                "{label}"
            );
            for (path, bytes) in [
                (m.layout.artifact(), UNIT),
                (Path::new(DROPIN_PATH), DROPIN),
                (Path::new(LOOKUP_UNIT_PATH), LOOKUP_UNIT),
                (Path::new(LOOKUP_SYSUSERS_PATH), LOOKUP_SYSUSERS),
            ] {
                assert_eq!(
                    m.fs.artifact(path, bytes).unwrap(),
                    Artifact::Absent,
                    "{label}"
                );
            }
            assert_eq!(receipt(&m), None, "{label}");
            assert!(calls(&m).iter().any(|v| v[0] == "daemon-reload"), "{label}");
        }
    }
}
/// Retirement removes only the receipt this plan proved.
#[test]
fn scripted_retirement_requires_the_proven_receipt() {
    let done = record(INVOCATION, OUTGOING).done();
    let other = record(OLDER, OUTGOING).done();
    // Without a proof in this plan nothing is retired.
    let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
    layout(&m);
    put(&m, RECEIPT, &done);
    assert_eq!(m.execute(&[Operation::RetirePostStop]), Err(Error::Manager));
    assert_eq!(receipt(&m), Some(done.clone()));
    let (dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
    layout(&m);
    let state = state_path(&dir, &m);
    let proof = |m: &Manager| m.fs.proof(m.layout.state()).unwrap().0;
    let retire = |m: &Manager, proof: Proof| {
        m.fs.retire_receipt(m.layout.state(), proof, |d| m.runner.flush(d))
    };
    // A receipt replaced after the proof is kept.
    put(&m, RECEIPT, &done);
    let proven = proof(&m);
    std::fs::remove_file(state.join(RECEIPT)).unwrap();
    put(&m, RECEIPT, &other);
    assert_eq!(retire(&m, proven), Err(Error::Manager));
    assert_eq!(receipt(&m), Some(other.clone()));
    // So is the same bytes in a different file.
    let proven = proof(&m);
    put(&m, "alias", &other);
    std::fs::rename(state.join("alias"), state.join(RECEIPT)).unwrap();
    assert_eq!(retire(&m, proven), Err(Error::Manager));
    assert_eq!(receipt(&m), Some(other.clone()));
    // A receipt that appeared after a proof of its absence is kept too.
    std::fs::remove_file(state.join(RECEIPT)).unwrap();
    let absent = proof(&m);
    assert!(matches!(absent, Proof::EmptyDir { .. }));
    put(&m, RECEIPT, &other);
    assert_eq!(retire(&m, absent), Err(Error::Manager));
    assert_eq!(receipt(&m), Some(other.clone()));
    // Any commit guard at retirement keeps the proven receipt.
    let proven = proof(&m);
    put(&m, COMMITTING, b"");
    assert_eq!(retire(&m, proven), Err(Error::Manager));
    assert_eq!(receipt(&m), Some(other.clone()));
    std::fs::remove_file(state.join(COMMITTING)).unwrap();
    // The proven receipt is unlinked and the held root flushed, and fails
    // with that flush.
    fail_flush(&mut m, true);
    assert_eq!(retire(&m, proof(&m)), Err(Error::Permissions));
    assert_eq!(receipt(&m), None);
    put(&m, RECEIPT, &other);
    fail_flush(&mut m, false);
    retire(&m, proof(&m)).unwrap();
    assert_eq!(receipt(&m), None);
    // A proven receipt that vanished is not a retirement.
    put(&m, RECEIPT, &other);
    let proven = proof(&m);
    std::fs::remove_file(state.join(RECEIPT)).unwrap();
    assert_eq!(retire(&m, proven), Err(Error::Manager));
    // Proven absence flushes the held root and fails with its flush.
    retire(&m, proof(&m)).unwrap();
    fail_flush(&mut m, true);
    assert_eq!(retire(&m, proof(&m)), Err(Error::Permissions));
    // A root that never existed holds nothing to flush; one that appeared
    // after that proof refuses.
    std::fs::remove_dir_all(&state).unwrap();
    let never = proof(&m);
    assert!(matches!(never, Proof::NoStateDir));
    retire(&m, never).unwrap();
    let never = proof(&m);
    fail_flush(&mut m, false);
    layout(&m);
    assert_eq!(retire(&m, never), Err(Error::Manager));
    // A proven receipt whose root vanished refuses.
    put(&m, RECEIPT, &other);
    let proven = proof(&m);
    std::fs::remove_dir_all(&state).unwrap();
    assert_eq!(retire(&m, proven), Err(Error::Manager));
}
/// Astra R3, in both generation orders: an outgoing uninstall retry whose
/// proof held an existing state root without a receipt flushes exactly that
/// root before success. The state root renamed aside before the retirement,
/// or replaced there by an empty private directory, refuses even when no
/// flush would fail; an intact root succeeds or fails with its flush, and a
/// fresh retry over the restored root finishes.
#[test]
fn scripted_absent_receipt_retry_retires_only_in_the_held_state_root() {
    for (outgoing, incoming) in [(OUTGOING, INCOMING), (INCOMING, OUTGOING)] {
        for cut in [Cut::AfterUnlink, Cut::FailedFlush] {
            for change in ["intact failing", "intact", "renamed aside", "replaced"] {
                let label = format!(
                    "{:02x} -> {:02x} {cut:?} {change}",
                    outgoing[0], incoming[0]
                );
                let (dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
                installed(&m);
                layout(&m);
                put(&m, RECEIPT, &record(INVOCATION, outgoing).done());
                let uninstall = plan(&m, Action::Uninstall);
                let (retire, before) = uninstall.split_last().unwrap();
                assert!(retire == &Operation::RetirePostStop, "{label}");
                let seen = stopped(true, Some(INVOCATION));
                script(&mut m, outgoing, vec![seen; 5], 3);
                // 1. The retiring unlink is interrupted or its flush fails.
                if matches!(cut, Cut::FailedFlush) {
                    fail_flush(&mut m, true);
                    assert_eq!(m.execute(&uninstall), Err(Error::Permissions), "{label}");
                } else {
                    m.execute(before).unwrap();
                    let state = state_path(&dir, &m);
                    std::fs::remove_file(state.join(RECEIPT)).unwrap();
                }
                assert_eq!(receipt(&m), None, "{label}");
                // 2. The retry with a reset manager proves receipt absence in
                // the existing state root, through the reload.
                script(&mut m, outgoing, vec![settled_unit(Query::Absent); 5], 1);
                m.evidence = Evidence {
                    tracking: true,
                    ..Evidence::default()
                };
                for op in before {
                    m.apply(op).unwrap();
                }
                assert!(
                    matches!(m.evidence.proof, Some(Proof::EmptyDir { .. })),
                    "{label}"
                );
                // 3. The state root changes before the retirement.
                let state = state_path(&dir, &m);
                let aside = state.with_file_name("aside");
                let expected = match change {
                    "intact failing" => {
                        fail_flush(&mut m, true);
                        Err(Error::Permissions)
                    }
                    "intact" => {
                        fail_flush(&mut m, false);
                        Ok(())
                    }
                    "renamed aside" => {
                        std::fs::rename(&state, &aside).unwrap();
                        fail_flush(&mut m, true);
                        Err(Error::Manager)
                    }
                    _ => {
                        std::fs::rename(&state, &aside).unwrap();
                        // A safe private root without a receipt, but another one.
                        m.fs.directory(m.layout.state(), 0o700).unwrap();
                        assert_eq!(receipt(&m), None, "{label}");
                        fail_flush(&mut m, false);
                        Err(Error::Manager)
                    }
                };
                assert_eq!(m.apply(retire), expected, "{label}");
                if expected.is_err() {
                    // A fresh retry over the restored root finishes.
                    if aside.exists() {
                        if state.exists() {
                            std::fs::remove_dir(&state).unwrap();
                        }
                        std::fs::rename(&aside, &state).unwrap();
                    }
                    script(&mut m, outgoing, vec![settled_unit(Query::Absent); 5], 1);
                    fail_flush(&mut m, false);
                    m.execute(&uninstall).unwrap();
                }
                assert_eq!(receipt(&m), None, "{label}");
                assert_eq!(
                    m.fs.artifact(m.layout.artifact(), UNIT).unwrap(),
                    Artifact::Absent,
                    "{label}"
                );
            }
        }
    }
}
/// A whole outgoing uninstall whose state root never existed retires
/// nothing and needs no flush; a state root that appears between its proof
/// and its retirement refuses, and a fresh retry then flushes that root.
#[test]
fn scripted_never_created_state_root_retires_without_a_flush() {
    for generation in [OUTGOING, INCOMING] {
        let label = format!("{:02x}", generation[0]);
        let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
        installed(&m);
        let uninstall = plan(&m, Action::Uninstall);
        script(&mut m, generation, vec![stopped(true, None); 5], 3);
        fail_flush(&mut m, true);
        assert_eq!(m.execute(&uninstall), Ok(()), "{label}");
        assert_eq!(
            m.fs.artifact(m.layout.artifact(), UNIT).unwrap(),
            Artifact::Absent,
            "{label}"
        );
        // Mid-plan appearance.
        let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
        installed(&m);
        let uninstall = plan(&m, Action::Uninstall);
        let (retire, before) = uninstall.split_last().unwrap();
        script(&mut m, generation, vec![stopped(true, None); 5], 3);
        m.evidence = Evidence {
            tracking: true,
            ..Evidence::default()
        };
        for op in before {
            m.apply(op).unwrap();
        }
        assert!(
            matches!(m.evidence.proof, Some(Proof::NoStateDir)),
            "{label}"
        );
        layout(&m);
        assert_eq!(m.apply(retire), Err(Error::Manager), "{label}");
        // The retry proves absence in that root and fails with its flush.
        script(&mut m, generation, vec![settled_unit(Query::Absent); 5], 1);
        fail_flush(&mut m, true);
        assert_eq!(m.execute(&uninstall), Err(Error::Permissions), "{label}");
        script(&mut m, generation, vec![settled_unit(Query::Absent); 5], 1);
        m.execute(&uninstall).unwrap();
    }
}
/// ADR 0101 step 2 in both generation orders: a receipt this plan proved
/// that vanishes, alone or with its state root, between the proof and the
/// retirement refuses; a fresh plan that proves the absence then finishes.
#[test]
fn scripted_proven_receipt_vanishing_mid_plan_refuses_retirement() {
    for generation in [OUTGOING, INCOMING] {
        for vanished in ["receipt", "state root"] {
            let label = format!("{:02x} {vanished}", generation[0]);
            let (dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
            installed(&m);
            layout(&m);
            put(&m, RECEIPT, &record(INVOCATION, generation).done());
            let uninstall = plan(&m, Action::Uninstall);
            let (retire, before) = uninstall.split_last().unwrap();
            assert!(retire == &Operation::RetirePostStop, "{label}");
            script(
                &mut m,
                generation,
                vec![stopped(true, Some(INVOCATION)); 5],
                3,
            );
            // One plan, applied step by step so the receipt can vanish
            // between its proof and its retirement.
            m.evidence = Evidence {
                tracking: true,
                ..Evidence::default()
            };
            for op in before {
                m.apply(op).unwrap();
            }
            let state = state_path(&dir, &m);
            if vanished == "receipt" {
                std::fs::remove_file(state.join(RECEIPT)).unwrap();
            } else {
                std::fs::remove_dir_all(&state).unwrap();
            }
            assert_eq!(m.apply(retire), Err(Error::Manager), "{label}");
            script(&mut m, generation, vec![settled_unit(Query::Absent); 5], 1);
            m.execute(&uninstall).unwrap();
            assert_eq!(receipt(&m), None, "{label}");
        }
    }
}
/// ADR 0101: a failed or interrupted completion publication never passes
/// the outgoing owner's stop or uninstall proof of a reset unit, even when
/// the open receipt's restoration fails too or never runs and the visible
/// receipt stays `done`. The plan refuses before any removal, and a clean
/// retry of the same post-stop, or a clean start and stop, passes it.
#[cfg(target_os = "linux")]
#[test]
fn scripted_failed_completion_publication_never_passes_the_reset_proof() {
    use crate::service::post_stop_receipt::{
        faults::ALL,
        linux::{complete_in, complete_with, open_in},
    };
    let reset = stopped(true, None);
    for (label, fault, visible_done, guarded) in ALL {
        for action in [Action::Stop, Action::Uninstall] {
            for restart in [false, true] {
                let label = format!("{label} {action:?} restart {restart}");
                let (dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
                installed(&m);
                layout(&m);
                let state = File::open(state_path(&dir, &m)).unwrap();
                let own = record(INVOCATION, OUTGOING);
                open_in(&state, &own).unwrap();
                assert!(complete_with(&state, &own, Some(fault)).is_err(), "{label}");
                let visible = if visible_done { own.done() } else { own.open() };
                assert_eq!(receipt(&m), Some(visible.clone()), "{label}");
                assert_eq!(
                    state_path(&dir, &m).join(COMMITTING).exists(),
                    guarded,
                    "{label}"
                );
                let ops = plan(&m, action);
                if guarded || !visible_done {
                    script(&mut m, OUTGOING, vec![reset; 5], 3);
                    assert_eq!(m.execute(&ops), Err(Error::Manager), "{label}");
                    refused_before_removal(&m, &label);
                    assert_eq!(receipt(&m), Some(visible), "{label}");
                }
                let next = if restart {
                    record(OLDER, OUTGOING)
                } else {
                    own
                };
                if restart {
                    open_in(&state, &next).unwrap();
                }
                complete_in(&state, &next).unwrap();
                script(&mut m, OUTGOING, vec![reset; 5], 3);
                m.execute(&ops).unwrap();
                let uninstall = action == Action::Uninstall;
                assert_eq!(receipt(&m), (!uninstall).then(|| next.done()), "{label}");
            }
        }
    }
}
/// Any object at the commit guard name refuses the proof before any removal,
/// even beside the matching `done` receipt.
#[test]
fn scripted_post_stop_proof_refuses_any_commit_guard() {
    let done = record(INVOCATION, OUTGOING).done();
    for label in ["regular", "symlink", "dangling", "directory", "empty"] {
        for action in [Action::Stop, Action::Uninstall] {
            let label = format!("{label} {action:?}");
            let (dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
            installed(&m);
            layout(&m);
            put(&m, RECEIPT, &done);
            let path = state_path(&dir, &m).join(COMMITTING);
            if label.starts_with("regular") {
                put(&m, COMMITTING, &done);
            } else if label.starts_with("symlink") {
                symlink(RECEIPT, &path).unwrap();
            } else if label.starts_with("dangling") {
                symlink("missing", &path).unwrap();
            } else if label.starts_with("directory") {
                std::fs::create_dir(&path).unwrap();
            } else {
                put(&m, COMMITTING, b"");
            }
            let ops = plan(&m, action);
            script(&mut m, OUTGOING, vec![stopped(true, None); 5], 3);
            assert_eq!(m.execute(&ops), Err(Error::Manager), "{label}");
            refused_before_removal(&m, &label);
            assert_eq!(receipt(&m), Some(done.clone()), "{label}");
            // Without the guard the same plan passes.
            if path.is_dir() {
                std::fs::remove_dir(&path).unwrap();
            } else {
                std::fs::remove_file(&path).unwrap();
            }
            script(&mut m, OUTGOING, vec![stopped(true, None); 5], 3);
            m.execute(&ops).unwrap();
        }
    }
}
