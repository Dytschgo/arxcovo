use super::*;
use crate::cluster::{
    enrollment::{Command, FoundMembers, NodeId},
    join_receipt::{Origin, tests::fixture},
    startup_plan::tests::{Layout, guards},
};
use std::cell::Cell;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
#[cfg(target_os = "linux")]
mod process_history;

thread_local! {
    static SCHEMA_PROBE: std::cell::RefCell<Option<Arc<AtomicUsize>>> = const { std::cell::RefCell::new(None) };
    static MUTABLE_OPENS: Cell<usize> = const { Cell::new(0) };
    static PROBE_CONNECTIONS: Cell<usize> = const { Cell::new(0) };
    static INTEGRITY_CALLS: Cell<usize> = const { Cell::new(0) };
}
pub(super) fn mark_mutable_open() {
    MUTABLE_OPENS.with(|n| n.set(n.get() + 1));
}
pub(super) fn mark_integrity() {
    INTEGRITY_CALLS.with(|n| n.set(n.get() + 1));
}
// Test-only harmless CHECK evaluation counter, deliberately INNOCUOUS so
// trusted_schema=OFF alone cannot masquerade as schema-before-traversal.
fn register_schema_probe(db: &Connection, count: Arc<AtomicUsize>) {
    unsafe extern "C" fn evaluate(
        context: *mut rusqlite::ffi::sqlite3_context,
        _: i32,
        _: *mut *mut rusqlite::ffi::sqlite3_value,
    ) {
        let count = unsafe { &*rusqlite::ffi::sqlite3_user_data(context).cast::<AtomicUsize>() };
        count.fetch_add(1, Ordering::SeqCst);
        unsafe {
            rusqlite::ffi::sqlite3_result_int(context, 1);
        }
    }
    unsafe extern "C" fn release(data: *mut std::ffi::c_void) {
        drop(unsafe { Arc::from_raw(data.cast::<AtomicUsize>()) });
    }
    let code = unsafe {
        rusqlite::ffi::sqlite3_create_function_v2(
            db.handle(),
            c"arx_schema_probe".as_ptr(),
            1,
            rusqlite::ffi::SQLITE_UTF8 | rusqlite::ffi::SQLITE_INNOCUOUS,
            Arc::into_raw(count).cast_mut().cast(),
            Some(evaluate),
            None,
            None,
            Some(release),
        )
    };
    assert_eq!(code, rusqlite::ffi::SQLITE_OK);
}
pub(super) fn observe_schema_expression(db: &Connection) {
    SCHEMA_PROBE.with(|slot| {
        if let Some(count) = slot.borrow().as_ref() {
            PROBE_CONNECTIONS.with(|n| n.set(n.get() + 1));
            register_schema_probe(db, count.clone());
        }
    });
}
struct ResetProbe;
impl Drop for ResetProbe {
    fn drop(&mut self) {
        SCHEMA_PROBE.with(|slot| *slot.borrow_mut() = None);
    }
}
thread_local! {
    static CREATION_FAULT: std::cell::RefCell<Option<(&'static str, bool)>> = const { std::cell::RefCell::new(None) };
    static EFFECT: std::cell::RefCell<Vec<(String, Vec<u8>)>> = const { std::cell::RefCell::new(Vec::new()) };
}
struct CreationFault;
impl CreationFault {
    fn new(stage: &'static str, panic: bool) -> Self {
        CREATION_FAULT.with(|s| {
            assert!(s.borrow_mut().replace((stage, panic)).is_none());
        });
        Self
    }
}
impl Drop for CreationFault {
    fn drop(&mut self) {
        CREATION_FAULT.with(|s| *s.borrow_mut() = None);
    }
}
fn state_bytes(owner: &Owner) -> Vec<(String, Vec<u8>)> {
    let mut rows = std::fs::read_dir(&owner.plan.state)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().into_string().unwrap(),
                if e.metadata().unwrap().len() == 0 {
                    Vec::new()
                } else {
                    std::fs::read(e.path()).unwrap()
                },
            )
        })
        .collect::<Vec<_>>();
    rows.sort();
    rows
}
pub(super) fn after_creation_result(result: Result<()>) {
    assert!(
        !(result.is_err() && CREATION_FAULT.with(|s| s.borrow().is_some_and(|(_, panic)| panic))),
        "ordinary unwind after recorded first refusal"
    );
}
pub(super) fn creation_phase(stage: &str, owner: &Owner) -> Result<()> {
    use crate::cluster::startup_plan::tests::objects;
    eprintln!("{stage}: {:?}", objects(&owner.plan.state));
    if stage == "before-capture" {
        assert_eq!(owner.recheck(), Err(Refusal::Layout));
    }
    let fault = CREATION_FAULT.with(|s| *s.borrow());
    if let Some((target, panic)) = fault
        && target == stage
    {
        EFFECT.with(|s| *s.borrow_mut() = state_bytes(owner));
        assert!(!(panic && stage == "captured"), "ordinary creation unwind");
        return Err(Refusal::Clock);
    }
    Ok(())
}
fn intent(mode: Mode) -> StartIntent {
    StartIntent {
        mode,
        cluster: [1; 16],
        node: NodeId::new(1).unwrap(),
        peer: "127.0.0.1:7001".parse().unwrap(),
        enrollment: "127.0.0.1:7002".parse().unwrap(),
    }
}
#[test]
fn handoff_genuine_fresh_capture_drop_inspection() {
    let l = Layout::new();
    let prepared = prepare(l.plan("create-founder"), None, Some([1; 16]), false).unwrap();
    creation_phase("owner-only", &prepared.owner).unwrap();
    let original = crate::cluster::startup_plan::tests::guards(&prepared.owner);
    probe_outer(&prepared.owner.plan.state, true);
    let retained = match prepared.handoff(intent(Mode::CreateFounder)) {
        Ok(r) => r,
        Err((r, _owner)) => panic!("genuine positive failed: {r:?}"),
    };
    assert!(
        matches!(retained.observation, Observation::UntouchedGenesis { cluster } if cluster == [1;16])
    );
    assert_eq!(
        &crate::cluster::startup_plan::tests::guards(&retained.owner)[..original.len()],
        original.as_slice()
    );
    probe_outer(&retained.owner.plan.state, true);
    let inputs = retained.checked_inputs().unwrap();
    assert_eq!(inputs.init.cluster, [1; 16]);
    assert_eq!(inputs.init.first_free.get(), 2);
    assert_eq!(inputs.dir, retained.owner.plan.state);
    assert_eq!(inputs.node.get(), 1);
    assert_eq!(inputs.peer, intent(Mode::CreateFounder).peer);
    assert_eq!(inputs.enrollment, intent(Mode::CreateFounder).enrollment);
    let dir = retained.owner.plan.state.clone();
    drop(retained);
    probe_outer(&dir, false);
}
fn probe_outer(dir: &Path, held: bool) {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join("cluster-owner.lock"))
        .unwrap();
    assert_eq!(file.try_lock().is_err(), held);
}
#[test]
fn handoff_existing_owner_moves_and_intent_refusals() {
    for recovery in [false, true] {
        let l = Layout::new();
        initialized(&l);
        let expected = if recovery {
            let e = identity(&l);
            found(&l, &e, 0); // store command only; no ConsensusNode/Engine
            Some(e)
        } else {
            None
        };
        let mode = if recovery {
            Mode::RecoverFounder
        } else {
            Mode::CreateFounder
        };
        let plan_mode = if recovery {
            "recover-founder"
        } else {
            "create-founder"
        };
        let mut prepared =
            prepare(l.plan(plan_mode), expected.as_ref(), Some([1; 16]), false).unwrap();
        let original = crate::cluster::startup_plan::tests::guards(&prepared.owner);
        let bytes = l.snapshot();
        for case in 0..5 {
            let mut bad = intent(mode);
            let refusal = match case {
                0 => {
                    bad.mode = Mode::RecoverJoiner;
                    Refusal::Plan
                }
                1 => {
                    bad.peer.set_port(7003);
                    Refusal::Plan
                }
                2 => {
                    bad.enrollment.set_port(7003);
                    Refusal::Plan
                }
                3 => {
                    bad.cluster = [2; 16];
                    Refusal::Identity
                }
                _ => {
                    bad.node = NodeId::new(2).unwrap();
                    Refusal::Identity
                }
            };
            let (r, returned) = prepared.handoff(bad).err().unwrap();
            assert_eq!(r, refusal);
            assert!(matches!(returned.creation, Creation::Ready));
            assert_eq!(l.snapshot(), bytes);
            assert_eq!(
                crate::cluster::startup_plan::tests::guards(&returned.owner),
                original
            );
            probe_outer(&returned.owner.plan.state, true);
            prepared = returned;
        }
        let retained = prepared.handoff(intent(mode)).ok().unwrap();
        assert_eq!(l.snapshot(), bytes);
        assert_eq!(
            crate::cluster::startup_plan::tests::guards(&retained.owner),
            original
        );
        retained.checked_inputs().unwrap();
        probe_outer(&retained.owner.plan.state, true);
        let dir = retained.owner.plan.state.clone();
        drop(retained);
        probe_outer(&dir, false);
    }
}
#[test]
fn handoff_missing_cluster_join_and_fresh_refusals() {
    for case in 0..7 {
        let l = Layout::new();
        let join = case == 1;
        let mode = if join {
            Mode::Join
        } else {
            Mode::CreateFounder
        };
        let prepared = prepare(
            l.plan(if join { "join" } else { "create-founder" }),
            None,
            if case == 0 { None } else { Some([1; 16]) },
            false,
        )
        .unwrap();
        let bytes = l.snapshot();
        let mut bad = intent(mode);
        let refusal = match case {
            0 | 1 => Refusal::Provenance,
            2 => {
                bad.cluster = [2; 16];
                Refusal::Identity
            }
            3 => {
                bad.node = NodeId::new(2).unwrap();
                Refusal::Identity
            }
            4 => {
                bad.mode = Mode::RecoverFounder;
                Refusal::Plan
            }
            5 => {
                bad.peer.set_port(7003);
                Refusal::Plan
            }
            _ => {
                bad.enrollment.set_port(7003);
                Refusal::Plan
            }
        };
        let (r, prepared) = prepared.handoff(bad).err().unwrap();
        assert_eq!(r, refusal);
        assert_eq!(l.snapshot(), bytes);
        assert!(matches!(prepared.creation, Creation::Ready));
        probe_outer(&prepared.owner.plan.state, true);
        if case >= 2 {
            let retained = prepared.handoff(intent(mode)).ok().unwrap();
            retained.checked_inputs().unwrap();
        }
    }
}
#[test]
fn handoff_real_stage_failure_sticky_and_unwind() {
    use crate::cluster::startup_plan::tests::{CaptureFault, baseline};
    for stage in [
        "first-open",
        "before-capture",
        "staged",
        "captured",
        "dropped",
        "inspected",
        "unwind",
        "refusal-unwind",
    ] {
        let l = Layout::new();
        let prepared = prepare(l.plan("create-founder"), None, Some([1; 16]), false).unwrap();
        let original = baseline(&prepared.owner);
        let fault = CreationFault::new(
            match stage {
                "unwind" => "captured",
                "refusal-unwind" => "first-open",
                _ => stage,
            },
            matches!(stage, "unwind" | "refusal-unwind"),
        );
        let staged = (stage == "staged").then(CaptureFault::new);
        let (r, mut prepared) = prepared.handoff(intent(Mode::CreateFounder)).err().unwrap();
        assert_eq!(
            r,
            if stage == "unwind" {
                Refusal::Store
            } else {
                Refusal::Clock
            }
        );
        assert!(matches!(prepared.creation, Creation::Failed(first) if first == r));
        if stage == "staged" {
            assert_eq!(baseline(&prepared.owner), original);
            assert_eq!(
                state_bytes(&prepared.owner),
                crate::cluster::startup_plan::tests::capture_effect()
            );
        } else {
            EFFECT.with(|s| assert_eq!(state_bytes(&prepared.owner), *s.borrow()));
        }
        probe_outer(&prepared.owner.plan.state, true);
        drop(staged);
        drop(fault);
        // Explicit fixture restoration only: make a valid-looking genesis
        // layout after partial first-open; production never repairs anything.
        if matches!(stage, "first-open" | "refusal-unwind") {
            drop(StateStore::open(&prepared.owner.plan.state, init()).unwrap());
        }
        // Existing-only independent OS locks are available after RAII store
        // drop; this observes lock availability, not SQLite close success.
        let mut locks = Vec::new();
        for stem in ["cluster-log", "cluster-state"] {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(prepared.owner.plan.state.join(format!("{stem}.lock")))
                .unwrap();
            f.try_lock().unwrap();
            locks.push(f);
        }
        let inspected = inspect_state(&prepared.owner.plan.state, [1; 16]).unwrap();
        let inspected_log = inspect_log(&prepared.owner.plan.state, [1; 16]).unwrap();
        assert!(inspected.applied.is_none() && inspected.membership.is_none());
        assert!(
            inspected_log.purged.is_none()
                && inspected_log.last.is_none()
                && !inspected_log.has_vote
        );
        assert_eq!(
            snapshot_state(&inspected.snapshot).unwrap(),
            crate::cluster::enrollment::EnrollmentState::new([1; 16], NodeId::new(2).unwrap())
        );
        let restored = state_bytes(&prepared.owner);
        for _ in 0..2 {
            let mut bad = intent(Mode::Join);
            bad.cluster = [9; 16];
            let (again, returned) = prepared.handoff(bad).err().unwrap();
            assert_eq!(again, r); // sticky before intent/filesystem access
            assert_eq!(state_bytes(&returned.owner), restored);
            probe_outer(&returned.owner.plan.state, true);
            prepared = returned;
        }
    }
}
fn owned_stores(owner: &Owner) -> (VoteLogStore, StateStore) {
    (
        VoteLogStore::open(&owner.plan.state, [1; 16]).unwrap(),
        StateStore::open(&owner.plan.state, init()).unwrap(),
    )
}
fn fixture_remove(path: &Path) -> bool {
    match std::fs::remove_file(path) {
        Ok(()) => true,
        Err(e) => {
            #[cfg(windows)]
            {
                assert!(matches!(e.raw_os_error(), Some(5 | 32 | 33)), "{e}");
                eprintln!(
                    "Windows prevention ONLY; mutation branch UNQUALIFIED: {}: {e}",
                    path.display()
                );
                false
            }
            #[cfg(not(windows))]
            panic!("required mutation failed: {e}")
        }
    }
}
#[test]
fn handoff_capture_all_journal_masks_and_transitions() {
    use crate::cluster::startup_plan::tests::{baseline, guards};
    for (transition_bit, transition_stem) in ["cluster-log", "cluster-state"].iter().enumerate() {
        for mask in 0..4 {
            let l = Layout::new();
            let mut prepared =
                prepare(l.plan("create-founder"), None, Some([1; 16]), false).unwrap();
            let original = guards(&prepared.owner);
            let (log, sm) = owned_stores(&prepared.owner);
            assert_eq!(prepared.owner.recheck(), Err(Refusal::Layout));
            let mut qualified = true;
            for (bit, stem) in ["cluster-log", "cluster-state"].iter().enumerate() {
                if mask & (1 << bit) == 0 {
                    qualified &= fixture_remove(
                        &prepared
                            .owner
                            .plan
                            .state
                            .join(format!("{stem}.sqlite3-journal")),
                    );
                }
            }
            if !qualified {
                continue;
            }
            prepared.owner.capture_created_stores().unwrap();
            assert_eq!(
                &guards(&prepared.owner)[..original.len()],
                original.as_slice()
            );
            let fixed = baseline(&prepared.owner);
            let captured = crate::cluster::startup_plan::tests::objects(&prepared.owner.plan.state);
            drop(log);
            drop(sm);
            prepared.owner.recheck().unwrap();
            {
                let (state, log) = inspect_pair(&mut prepared.owner, [1; 16]).unwrap();
                assert!(state.applied.is_none() && state.membership.is_none());
                assert!(log.purged.is_none() && log.last.is_none() && !log.has_vote);
                validate_preflight(state.applied, &log).unwrap();
            }
            assert_eq!(
                crate::cluster::startup_plan::tests::objects(&prepared.owner.plan.state),
                captured
            );
            prepared.owner.recheck().unwrap();
            assert_eq!(
                prepared.owner.capture_created_stores(),
                Err(Refusal::Provenance)
            );
            assert_eq!(baseline(&prepared.owner), fixed);
            // Test each actual post-capture transition in an isolated mask fixture.
            let journal = prepared
                .owner
                .plan
                .state
                .join(format!("{transition_stem}.sqlite3-journal"));
            if mask & (1 << transition_bit) == 0 {
                l.write(&format!("state/{transition_stem}.sqlite3-journal"), b"");
                assert_eq!(prepared.owner.recheck(), Err(Refusal::Layout));
            } else {
                std::fs::write(&journal, b"grew").unwrap();
                assert_eq!(prepared.owner.recheck(), Err(Refusal::Store));
                std::fs::write(&journal, b"").unwrap(); // explicit test restoration
                prepared.owner.recheck().unwrap();
                if fixture_remove(&journal) {
                    assert_eq!(prepared.owner.recheck(), Err(Refusal::Layout));
                }
            }
        }
    }
}
#[test]
fn handoff_capture_negatives_preserve_baseline() {
    use crate::cluster::startup_plan::tests::{baseline, guards};
    for case in [
        "nonzero",
        "wal",
        "shm",
        "missing-db",
        "missing-lock",
        "unknown",
        "hardlink",
        "symlink",
        "directory",
    ] {
        let l = Layout::new();
        let mut prepared = prepare(l.plan("create-founder"), None, Some([1; 16]), false).unwrap();
        let original = guards(&prepared.owner);
        let base = baseline(&prepared.owner);
        let (log, sm) = owned_stores(&prepared.owner);
        let dir = prepared.owner.plan.state.clone();
        let mutate = match case {
            "nonzero" => {
                l.write("state/cluster-state.sqlite3-journal", b"x");
                true
            }
            "wal" => {
                l.write("state/cluster-state.sqlite3-wal", b"");
                true
            }
            "shm" => {
                l.write("state/cluster-log.sqlite3-shm", b"");
                true
            }
            "unknown" => {
                l.write("state/unexpected", b"");
                true
            }
            "missing-db" => fixture_remove(&dir.join("cluster-state.sqlite3")),
            "missing-lock" => fixture_remove(&dir.join("cluster-log.lock")),
            "hardlink" | "symlink" | "directory" => {
                let target = dir.join("cluster-state.sqlite3-journal");
                if fixture_remove(&target) {
                    match case {
                        "hardlink" => {
                            std::fs::hard_link(dir.join("cluster-log.sqlite3"), &target).unwrap();
                        }
                        "symlink" => {
                            #[cfg(unix)]
                            std::os::unix::fs::symlink(dir.join("cluster-log.sqlite3"), &target)
                                .unwrap();
                            #[cfg(windows)]
                            {
                                // No owner privilege request; Windows link creation is unqualified.
                                eprintln!("symlink mutation UNRUN on Windows (no admin action)");
                                continue;
                            }
                        }
                        _ => std::fs::create_dir(&target).unwrap(),
                    }
                    true
                } else {
                    false
                }
            }
            _ => unreachable!(),
        };
        if !mutate {
            continue;
        }
        assert!(prepared.owner.capture_created_stores().is_err(), "{case}");
        assert_eq!(baseline(&prepared.owner), base, "{case}");
        assert_eq!(guards(&prepared.owner), original, "{case}");
        probe_outer(&dir, true);
        drop(log);
        drop(sm);
    }
}
#[test]
fn handoff_retained_journal_replacement_and_unknown_refuse() {
    for case in ["replacement", "unknown", "wal", "shm"] {
        let l = Layout::new();
        let prepared = prepare(l.plan("create-founder"), None, Some([1; 16]), false).unwrap();
        let retained = prepared.handoff(intent(Mode::CreateFounder)).ok().unwrap();
        retained.checked_inputs().unwrap();
        let dir = &retained.owner.plan.state;
        if case == "replacement" {
            let journal = dir.join("cluster-log.sqlite3-journal");
            let backup = l.root.path().join("saved-journal");
            match std::fs::rename(&journal, backup) {
                Ok(()) => {
                    l.write("state/cluster-log.sqlite3-journal", b"");
                }
                Err(e) => {
                    #[cfg(windows)]
                    {
                        assert!(matches!(e.raw_os_error(), Some(5 | 32 | 33)), "{e}");
                        eprintln!(
                            "Windows replacement prevented ONLY; replacement refusal UNQUALIFIED"
                        );
                        continue;
                    }
                    #[cfg(not(windows))]
                    panic!("replacement must happen: {e}");
                }
            }
        } else {
            l.write(
                match case {
                    "wal" => "state/cluster-state.sqlite3-wal",
                    "shm" => "state/cluster-state.sqlite3-shm",
                    _ => "state/unknown",
                },
                b"",
            );
        }
        assert_eq!(retained.recheck(), Err(Refusal::Layout));
        assert!(matches!(retained.checked_inputs(), Err(Refusal::Layout)));
        probe_outer(dir, true);
    }
}
fn init() -> Init {
    Init {
        cluster: [1; 16],
        first_free: NodeId::new(2).unwrap(),
    }
}
fn initialized(l: &Layout) {
    l.write("state/cluster-owner.lock", b"");
    drop(StateStore::open(&l.root.path().join("state"), init()).unwrap());
    drop(VoteLogStore::open(&l.root.path().join("state"), [1; 16]).unwrap());
}
fn identity(l: &Layout) -> ExpectedIdentity {
    let (bytes, root, expected) = fixture(
        1,
        Origin::Found {
            term: 1,
            leader: 1,
            index: 0,
        },
    );
    l.write("credentials/identity.json", &bytes);
    l.write("credentials/ca.der", &root);
    l.write("credentials/sealed-key", b"opaque-synthetic-seal");
    expected
}
fn found(l: &Layout, e: &ExpectedIdentity, time: u64) {
    let mut sm = StateStore::open(&l.root.path().join("state"), init()).unwrap();
    let entry = Entry::Enrollment(Command::Found {
        cluster: [1; 16],
        members: FoundMembers::new([(e.node, e.key)]).unwrap(),
        proposed_at_ms: time,
    });
    let p = e.origin.position();
    sm.apply(p, &entry).unwrap();
    drop(sm);
    let mut log = VoteLogStore::open(&l.root.path().join("state"), [1; 16]).unwrap();
    log.append(&[(p, entry)]).unwrap();
}
#[test]
fn bound_recovery_reentry_refuses_without_filesystem_access() {
    use crate::cluster::bound_open::{BoundAttempt, BoundFailure};

    let l = Layout::new();
    initialized(&l);
    let expected = identity(&l);
    found(&l, &expected, 1);
    let plan = l.plan("recover-founder");
    let intent = StartIntent {
        mode: plan.mode,
        cluster: expected.cluster,
        node: expected.node,
        peer: plan.peer.parse().unwrap(),
        enrollment: plan.enrollment.parse().unwrap(),
    };
    let mut owner = Owner::acquire(plan).unwrap();
    let (stores, observation) = prepare_bound(&mut owner, &intent, Some(&expected));
    assert!(matches!(observation, Some(Observation::Recovered { .. })));
    let (accesses, opens) = stores.io_counts();
    assert!(accesses > 0);
    assert_eq!(opens, 4);
    assert_eq!(owner.bound_attempt, BoundAttempt::Complete);

    let (mut retry, observation) = prepare_bound(&mut owner, &intent, Some(&expected));
    assert!(observation.is_none());
    assert!(matches!(retry.take_pair(), Err(BoundFailure::Unavailable)));
    assert_eq!(retry.io_counts(), (0, 0));
    assert_eq!(owner.bound_attempt, BoundAttempt::Complete);
}
fn seed_joiner_redeem_fixture(l: &Layout) -> (ExpectedIdentity, LogPos, Vec<u8>) {
    use crate::cluster::enrollment::{JoinCode, KeyDigest};
    use crate::cluster::membership::Membership;
    initialized(l);
    let founder = KeyDigest::of_spki(b"synthetic-founder").unwrap();
    let (record, root, expected) = fixture(
        2,
        Origin::Redeem {
            term: 1,
            leader: 1,
            index: 3,
            anchors: vec![(1, *founder.as_bytes())],
        },
    );
    l.write("credentials/identity.json", &record);
    l.write("credentials/ca.der", &root);
    l.write("credentials/sealed-key", b"opaque");
    let dir = l.root.path().join("state");
    let mut sm = StateStore::open(&dir, init()).unwrap();
    let m = Membership::new(
        vec![[1].into_iter().collect()],
        [(1, "127.0.0.1:7001".into())].into_iter().collect(),
    )
    .unwrap();
    let p = |index| LogPos {
        term: 1,
        leader: 1,
        index,
    };
    let mut entries = vec![
        (
            p(0),
            Entry::Enrollment(Command::Found {
                cluster: [1; 16],
                members: FoundMembers::new([(NodeId::new(1).unwrap(), founder)]).unwrap(),
                proposed_at_ms: 10,
            }),
        ),
        (
            p(1),
            Entry::Membership(MembershipBlob::new(m.encode().unwrap()).unwrap()),
        ),
    ];
    for (pos, entry) in &entries {
        sm.apply(*pos, entry).unwrap();
    }
    let anchor = sm.state().voter_anchor(&m).unwrap();
    let code = JoinCode::generate([1; 16], expected.ca, anchor, |b: &mut [u8]| {
        b.fill(8);
        Ok::<_, ()>(())
    })
    .unwrap();
    entries.push((
        p(2),
        Entry::Enrollment(Command::Mint {
            cluster: [1; 16],
            actor: [4; 16],
            request: [5; 16],
            code: code.code_id(),
            verifier: code.verifier(),
            proposed_at_ms: 11,
        }),
    ));
    entries.push((
        p(3),
        Entry::Enrollment(Command::redeem(
            [1; 16],
            [6; 16],
            code.code_id(),
            &code.proof(),
            expected.key,
            anchor,
            12,
        )),
    ));
    for (pos, entry) in &entries[2..] {
        sm.apply(*pos, entry).unwrap();
    }
    assert_eq!(sm.state().next_node_id().get(), 3);
    drop(sm);
    let mut log = VoteLogStore::open(&dir, [1; 16]).unwrap();
    log.append(&entries).unwrap();
    drop(log);
    (expected, p(1), m.encode().unwrap())
}

#[test]
fn joiner_recovery_uses_redeem_and_excludes_own_anchor() {
    let l = Layout::new();
    let (expected, membership_pos, membership_bytes) = seed_joiner_redeem_fixture(&l);
    let dir = l.root.path().join("state");
    let before = l.snapshot();
    let prepared = prepare(l.plan("recover-joiner"), Some(&expected), None, false).unwrap();
    match &prepared.observation {
        Observation::Recovered {
            floor: 12,
            membership: Some((position, blob)),
            ..
        } => {
            assert_eq!(*position, membership_pos);
            assert_eq!(blob.bytes(), membership_bytes);
        }
        _ => panic!("exact recovered membership required"),
    }
    let original = crate::cluster::startup_plan::tests::guards(&prepared.owner);
    probe_outer(&dir, true);
    let mut join_intent = intent(Mode::RecoverJoiner);
    join_intent.node = expected.node;
    let retained = prepared.handoff(join_intent).ok().unwrap();
    retained.checked_inputs().unwrap();
    assert_eq!(
        crate::cluster::startup_plan::tests::guards(&retained.owner),
        original
    );
    assert_eq!(l.snapshot(), before);
    probe_outer(&dir, true);
    drop(retained);
    probe_outer(&dir, false);
    assert_eq!(l.snapshot(), before);
    assert!(matches!(
        prepare(l.plan("recover-founder"), Some(&expected), None, false),
        Err(Refusal::Identity)
    ));
    assert_eq!(l.snapshot(), before);
    assert!(matches!(
        prepare(l.plan("recover-joiner"), Some(&expected), None, true),
        Err(Refusal::Provenance)
    ));
}
#[test]
fn recovery_accepts_wall_behind_floor_within_skew() {
    let l = Layout::new();
    initialized(&l);
    let expected = identity(&l);
    let wall = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let floor = wall + crate::cluster::enrollment::SKEW_MS;
    found(&l, &expected, floor);
    let prepared = prepare(l.plan("recover-founder"), Some(&expected), None, false).unwrap();
    if let Observation::Recovered {
        floor: f, sample, ..
    } = prepared.observation
    {
        assert_eq!(f, floor);
        assert!(sample + 30000 >= floor);
    } else {
        panic!("recovery required");
    }
}
#[test]
fn fresh_and_verified_untouched_genesis() {
    let l = Layout::new();
    let p = prepare(l.plan("create-founder"), None, None, false).unwrap();
    assert!(matches!(p.observation, Observation::Fresh));
    drop(p);
    let l = Layout::new();
    initialized(&l);
    let before = l.snapshot();
    let p = prepare(l.plan("join"), None, Some([1; 16]), false).unwrap();
    assert!(matches!(p.observation, Observation::UntouchedGenesis {cluster} if cluster==[1;16]));
    drop(p);
    assert_eq!(l.snapshot(), before);
    let l = Layout::new();
    l.write("state/cluster-owner.lock", b"");
    drop(
        StateStore::open(
            &l.root.path().join("state"),
            Init {
                first_free: NodeId::new(3).unwrap(),
                ..init()
            },
        )
        .unwrap(),
    );
    drop(VoteLogStore::open(&l.root.path().join("state"), [1; 16]).unwrap());
    let before = l.snapshot();
    assert!(matches!(
        prepare(l.plan("join"), None, Some([1; 16]), false),
        Err(Refusal::Provenance)
    ));
    assert_eq!(l.snapshot(), before);
}
#[test]
fn actual_floor_current_binding_reopen_and_owner_drop() {
    let l = Layout::new();
    initialized(&l);
    let expected = identity(&l);
    found(&l, &expected, 123_456);
    let before = l.snapshot();
    for _ in 0..2 {
        let p = prepare(l.plan("recover-founder"), Some(&expected), None, false).unwrap();
        match &p.observation {
            Observation::Recovered {
                floor,
                sample,
                applied,
                membership,
                clock,
            } => {
                assert_eq!(*floor, 123_456);
                assert!(*sample >= *floor);
                assert_eq!(*applied, Some(expected.origin.position()));
                assert!(membership.is_none());
                assert!(clock.sample_ms().is_ok());
            }
            _ => panic!("expected recovered"),
        }
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(l.root.path().join("state/cluster-owner.lock"))
            .unwrap();
        assert!(f.try_lock().is_err());
        drop(p);
        assert!(f.try_lock().is_ok());
        drop(f);
    }
    assert_eq!(l.snapshot(), before);
    assert!(matches!(
        prepare(l.plan("recover-founder"), Some(&expected), None, true),
        Err(Refusal::Provenance)
    ));
    assert_eq!(l.snapshot(), before);
}
#[test]
fn inspection_preserves_ownership_and_layout_refusals() {
    for stem in ["cluster-state", "cluster-log"] {
        let l = Layout::new();
        initialized(&l);
        let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(owner.plan.state.join(format!("{stem}.lock")))
            .unwrap();
        lock.try_lock().unwrap();
        let before = l.snapshot();
        PROBE_CONNECTIONS.with(|n| n.set(0));
        assert!(matches!(
            inspect_pair(&mut owner, [1; 16]),
            Err(Refusal::Ownership)
        ));
        assert_eq!(PROBE_CONNECTIONS.with(Cell::get), 0);
        assert_eq!(l.snapshot(), before);
    }
    let l = Layout::new();
    initialized(&l);
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    l.write("state/cluster-log.sqlite3-wal", b"");
    let before = l.snapshot();
    PROBE_CONNECTIONS.with(|n| n.set(0));
    assert!(matches!(
        inspect_pair(&mut owner, [1; 16]),
        Err(Refusal::Layout)
    ));
    assert_eq!(PROBE_CONNECTIONS.with(Cell::get), 0);
    assert_eq!(l.snapshot(), before);
}
#[test]
fn bound_inspection_accepts_original_zero_sidecars_without_changes() {
    for stem in ["cluster-state", "cluster-log"] {
        for suffix in ["-wal", "-journal"] {
            let l = Layout::new();
            initialized(&l);
            let expected = identity(&l);
            found(&l, &expected, 123_456);
            l.write(&format!("state/{stem}.sqlite3{suffix}"), b"");
            let before = l.snapshot();
            let mut owner = Owner::acquire(l.plan("recover-founder")).unwrap();
            let original = guards(&owner);
            MUTABLE_OPENS.with(|n| n.set(0));
            let (state, log) = inspect_pair(&mut owner, [1; 16]).unwrap();
            assert_eq!(state.applied, Some(expected.origin.position()));
            assert!(state.membership.is_none());
            assert_eq!(
                snapshot_state(&state.snapshot).unwrap().committed_ms(),
                123_456
            );
            validate_preflight(state.applied, &log).unwrap();
            assert_eq!(MUTABLE_OPENS.with(Cell::get), 0);
            assert_eq!(guards(&owner), original);
            assert_eq!(l.snapshot(), before);
            probe_outer(&owner.plan.state, true);
            assert_eq!(
                owner.bound_attempt,
                crate::cluster::bound_open::BoundAttempt::Complete
            );
            drop(owner);
            assert_eq!(l.snapshot(), before);
        }
    }
}
#[test]
fn zero_wal_prepare_legacy_readback_characterization() {
    for stem in ["cluster-state", "cluster-log"] {
        let l = Layout::new();
        initialized(&l);
        let expected = identity(&l);
        found(&l, &expected, 123_456);
        l.write(&format!("state/{stem}.sqlite3-wal"), b"");
        let before = l.snapshot();
        let result = prepare(l.plan("recover-founder"), Some(&expected), None, false);
        // Preserve the legacy mutable-readback observation separately from
        // the read-only inspection assertion above. Both outcomes are recorded.
        println!(
            "zero WAL {stem}: prepare={:?}; bytes_unchanged={}",
            result.as_ref().err(),
            l.snapshot() == before
        );
        let after = l.snapshot();
        let removed: Vec<_> = before
            .iter()
            .filter(|(n, _)| !after.iter().any(|(m, _)| m == n))
            .map(|(n, b)| (n, b.len()))
            .collect();
        let added: Vec<_> = after
            .iter()
            .filter(|(n, _)| !before.iter().any(|(m, _)| m == n))
            .map(|(n, b)| (n, b.len()))
            .collect();
        let changed: Vec<_> = before
            .iter()
            .filter_map(|(n, b)| {
                after
                    .iter()
                    .find(|(m, _)| m == n)
                    .and_then(|(_, c)| (b != c).then_some((n, b.len(), c.len())))
            })
            .collect();
        println!("removed={removed:?}; added={added:?}; changed={changed:?}");
        if let Ok(prepared) = result {
            assert!(matches!(
                prepared.observation,
                Observation::Recovered { floor: 123_456, .. }
            ));
        }
    }
}
fn corrupt_log_pair_variant(l: &Layout, log: &Path, variant: &str) -> bool {
    match variant {
        "no-log-lock" => std::fs::remove_file(log.with_extension("lock")).unwrap(),
        "truncated-log" => l.write("state/cluster-log.sqlite3", b"SQLite format 3\0"),
        "sqlite-zero-log" => {
            std::fs::remove_file(log).unwrap();
            l.write("state/cluster-log.sqlite3", b"");
            Connection::open(log)
                .unwrap()
                .execute_batch("CREATE TABLE unrelated(x); PRAGMA user_version=0;")
                .unwrap();
        }
        "empty-schema-log" => {
            std::fs::remove_file(log).unwrap();
            l.write("state/cluster-log.sqlite3", b"");
            Connection::open(log)
                .unwrap()
                .execute_batch("VACUUM;")
                .unwrap();
        }
        "partial-schema-log" => Connection::open(log)
            .unwrap()
            .execute_batch("DROP TABLE meta;")
            .unwrap(),
        "metadata-type" => {
            Connection::open(log)
                .unwrap()
                .execute("UPDATE meta SET blob='text'", [])
                .unwrap();
        }
        "zero-log" => l.write("state/cluster-log.sqlite3", b""),
        "unsupported-log" => {
            Connection::open(log)
                .unwrap()
                .execute_batch("PRAGMA user_version=3;")
                .unwrap();
        }
        "extra-schema-log" => {
            Connection::open(log)
                .unwrap()
                .execute_batch("CREATE TABLE extra(x);")
                .unwrap();
        }
        "wal-log" => l.write("state/cluster-log.sqlite3-wal", b"pending"),
        "journal-log" => l.write("state/cluster-log.sqlite3-journal", b"pending"),
        "shm-log" => l.write("state/cluster-log.sqlite3-shm", b""),
        "one-sided" => std::fs::remove_file(log).unwrap(),
        "row-type" => {
            Connection::open(log)
                .unwrap()
                .execute("UPDATE log SET body='text'", [])
                .unwrap();
        }
        "metadata" => {
            Connection::open(log)
                .unwrap()
                .execute("UPDATE meta SET blob=zeroblob(40)", [])
                .unwrap();
        }
        "row" => {
            Connection::open(log)
                .unwrap()
                .execute("UPDATE log SET body=zeroblob(40)", [])
                .unwrap();
        }
        _ => return false,
    }
    true
}

fn corrupt_state_pair_variant(l: &Layout, state: &Path, variant: &str) {
    match variant {
        "no-state-db" => std::fs::remove_file(state).unwrap(),
        "truncated-state" => l.write("state/cluster-state.sqlite3", b"SQLite format 3\0"),
        "zero" => l.write("state/cluster-state.sqlite3", b""),
        "sqlite-zero" => {
            std::fs::remove_file(state).unwrap();
            let db = Connection::open(state).unwrap();
            db.execute_batch("CREATE TABLE unrelated(x); PRAGMA user_version=0;")
                .unwrap();
        }
        "empty-schema" => {
            std::fs::remove_file(state).unwrap();
            Connection::open(state)
                .unwrap()
                .execute_batch("VACUUM;")
                .unwrap();
        }
        "partial-schema" => Connection::open(state)
            .unwrap()
            .execute_batch("DROP TABLE sm;")
            .unwrap(),
        "extra-schema" => Connection::open(state)
            .unwrap()
            .execute_batch("CREATE TABLE extra(x);")
            .unwrap(),
        "image-type" => {
            Connection::open(state)
                .unwrap()
                .execute("UPDATE sm SET snapshot='text'", [])
                .unwrap();
        }
        "unsupported" => Connection::open(state)
            .unwrap()
            .execute_batch("PRAGMA user_version=9")
            .unwrap(),
        "image" => {
            Connection::open(state)
                .unwrap()
                .execute("UPDATE sm SET snapshot=zeroblob(40)", [])
                .unwrap();
        }
        "wal" => l.write("state/cluster-state.sqlite3-wal", b"pending"),
        "journal" => l.write("state/cluster-state.sqlite3-journal", b"pending"),
        "shm" => l.write("state/cluster-state.sqlite3-shm", b""),
        "no-owner" => {
            std::fs::remove_file(l.root.path().join("state/cluster-owner.lock")).unwrap();
        }
        _ => std::fs::remove_file(l.root.path().join("state/cluster-state.lock")).unwrap(),
    }
}

#[test]
fn existing_invalid_pairs_refuse_unchanged() {
    for variant in [
        "zero",
        "sqlite-zero",
        "empty-schema",
        "partial-schema",
        "extra-schema",
        "image-type",
        "row-type",
        "one-sided",
        "unsupported",
        "image",
        "metadata",
        "row",
        "wal",
        "journal",
        "shm",
        "no-owner",
        "no-state-lock",
        "no-log-lock",
        "no-state-db",
        "truncated-state",
        "truncated-log",
        "sqlite-zero-log",
        "empty-schema-log",
        "partial-schema-log",
        "metadata-type",
        "zero-log",
        "unsupported-log",
        "extra-schema-log",
        "wal-log",
        "journal-log",
        "shm-log",
    ] {
        let l = Layout::new();
        initialized(&l);
        let expected = identity(&l);
        found(&l, &expected, 1);
        let state = l.root.path().join("state/cluster-state.sqlite3");
        let log = l.root.path().join("state/cluster-log.sqlite3");
        if !corrupt_log_pair_variant(&l, &log, variant) {
            corrupt_state_pair_variant(&l, &state, variant);
        }
        let before = l.snapshot();
        assert!(
            prepare(l.plan("recover-founder"), Some(&expected), None, false).is_err(),
            "{variant}"
        );
        assert_eq!(l.snapshot(), before, "{variant}");
    }
}
#[test]
fn current_store_log_conformance_and_independent_corruption() {
    let l = Layout::new();
    initialized(&l);
    let expected = identity(&l);
    found(&l, &expected, 17);
    let dir = l.root.path().join("state");
    assert_eq!(
        inspect_log(&dir, [1; 16]).unwrap().rows,
        vec![expected.origin.position()]
    );
    let db = Connection::open(dir.join("cluster-log.sqlite3")).unwrap();
    let original: Vec<u8> = db
        .query_row("SELECT blob FROM meta", [], |r| r.get(0))
        .unwrap();
    for offset in [0, 8, 26] {
        let mut bad = original.clone();
        bad[offset] ^= 1;
        let n = bad.len() - 32;
        let h = Sha256::digest(&bad[..n]);
        bad[n..].copy_from_slice(&h);
        db.execute("UPDATE meta SET blob=?1", [bad]).unwrap();
        assert!(inspect_log(&dir, [1; 16]).is_err());
    }
    db.execute("UPDATE meta SET blob=?1", [original]).unwrap();
    assert!(inspect_log(&dir, [1; 16]).is_ok());
    db.execute("UPDATE log SET idx=2", []).unwrap();
    assert!(inspect_log(&dir, [1; 16]).is_err());
}
#[test]
fn missing_artifact_wrong_binding_and_behind_floor_unchanged() {
    for variant in ["missing", "binding", "floor"] {
        let l = Layout::new();
        initialized(&l);
        let mut expected = identity(&l);
        let wall = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        found(
            &l,
            &expected,
            if variant == "floor" { wall + 60000 } else { 1 },
        );
        if variant == "missing" {
            std::fs::remove_file(l.root.path().join("credentials/sealed-key")).unwrap();
        }
        if variant == "binding" {
            expected.key = crate::cluster::enrollment::KeyDigest::of_spki(b"foreign").unwrap();
        }
        let before = l.snapshot();
        assert!(prepare(l.plan("recover-founder"), Some(&expected), None, false).is_err());
        assert_eq!(l.snapshot(), before);
    }
}
#[test]
fn unsupported_schema_refuses_without_evaluating_check() {
    for stem in ["cluster-state", "cluster-log"] {
        let l = Layout::new();
        initialized(&l);
        let expected = identity(&l);
        found(&l, &expected, 17);
        let count = Arc::new(AtomicUsize::new(0));
        let db = Connection::open(l.root.path().join(format!("state/{stem}.sqlite3"))).unwrap();
        register_schema_probe(&db, count.clone());
        db.execute_batch(
            "CREATE TABLE extra(x CHECK(arx_schema_probe(x))); INSERT INTO extra VALUES(1);",
        )
        .unwrap();
        count.store(0, Ordering::SeqCst);
        let checked: String = db
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
            .unwrap();
        assert_eq!(checked, "ok");
        assert!(
            count.load(Ordering::SeqCst) > 0,
            "fixture CHECK must be observable"
        );
        drop(db);
        count.store(0, Ordering::SeqCst);
        let before = l.snapshot();
        SCHEMA_PROBE.with(|slot| *slot.borrow_mut() = Some(count.clone()));
        let _reset = ResetProbe;
        let mut owner = Owner::acquire(l.plan("recover-founder")).unwrap();
        PROBE_CONNECTIONS.with(|n| n.set(0));
        INTEGRITY_CALLS.with(|n| n.set(0));
        let result = inspect_pair(&mut owner, [1; 16]);
        assert!(matches!(result, Err(Refusal::Store)));
        assert_eq!(
            PROBE_CONNECTIONS.with(Cell::get),
            if stem == "cluster-state" { 1 } else { 2 },
            "must reach read-only SQLite inspection"
        );
        assert_eq!(
            INTEGRITY_CALLS.with(Cell::get),
            0,
            "unsupported schema reached integrity traversal"
        );
        assert_eq!(l.snapshot(), before);
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "unsupported CHECK executed before schema rejection"
        );
    }
}
#[test]
fn oversized_applied_index_refuses_before_mutable_open() {
    let l = Layout::new();
    initialized(&l);
    let expected = identity(&l);
    found(&l, &expected, 17);
    let db = Connection::open(l.root.path().join("state/cluster-state.sqlite3")).unwrap();
    let mut blob: Vec<u8> = db
        .query_row("SELECT snapshot FROM sm", [], |r| r.get(0))
        .unwrap();
    assert_eq!(blob[10], 1);
    blob[27..35].copy_from_slice(&(i64::MAX as u64 + 1).to_be_bytes());
    let n = blob.len() - 32;
    let hash = Sha256::digest(&blob[..n]);
    blob[n..].copy_from_slice(&hash);
    assert_eq!(
        StateStore::inspect_snapshot(&blob, [1; 16])
            .unwrap()
            .0
            .unwrap()
            .index,
        i64::MAX as u64 + 1
    );
    db.execute("UPDATE sm SET snapshot=?1", [blob]).unwrap();
    drop(db);
    let before = l.snapshot();
    MUTABLE_OPENS.with(|n| n.set(0));
    assert!(matches!(
        prepare(l.plan("recover-founder"), Some(&expected), None, false),
        Err(Refusal::Store)
    ));
    assert_eq!(l.snapshot(), before);
    assert_eq!(
        MUTABLE_OPENS.with(Cell::get),
        0,
        "invalid applied index reached mutable store opener"
    );
}
type PhaseHook = Box<dyn FnMut(&'static str, &Owner)>;
thread_local! {
    static PHASE: std::cell::RefCell<Option<PhaseHook>> = const { std::cell::RefCell::new(None) };
    static SCANNED: Cell<usize> = const { Cell::new(0) };
}
pub(super) fn phase(stage: &'static str, owner: &Owner) {
    PHASE.with(|h| {
        if let Some(h) = h.borrow_mut().as_mut() {
            h(stage, owner);
        }
    });
}
pub(super) fn scan_row() {
    SCANNED.with(|n| n.set(n.get() + 1));
}
struct ResetPhase;
impl Drop for ResetPhase {
    fn drop(&mut self) {
        PHASE.with(|h| *h.borrow_mut() = None);
    }
}
fn pos(index: u64) -> LogPos {
    LogPos {
        term: 1,
        leader: 1,
        index,
    }
}
// Independent fixture encoder, separate from either validator's encoding.
fn checksummed(mut payload: Vec<u8>) -> Vec<u8> {
    payload.extend(Sha256::digest(&payload));
    payload
}
fn blank_row(index: u64) -> Vec<u8> {
    let mut b = b"ARXLE2\0\0".to_vec();
    for n in [1u64, 1, index] {
        b.extend(n.to_be_bytes());
    }
    b.push(0);
    checksummed(b)
}
fn assert_log_readback(l: &Layout, vote: Option<crate::cluster::log_store::StoredVote>) {
    let dir = l.root.path().join("state");
    let before = l.snapshot();
    let inspected = inspect_log(&dir, [1; 16]).unwrap();
    let mut log = VoteLogStore::open(&dir, [1; 16]).unwrap();
    assert_eq!(log.vote().unwrap(), vote);
    assert_eq!(inspected.has_vote, vote.is_some());
    let state = log.log_state().unwrap();
    assert_eq!(inspected.purged, state.purged);
    assert_eq!(inspected.last, state.last);
    let rows = log.entries(0, i64::MAX as u64 + 1, MAX_LIVE).unwrap();
    assert_eq!(
        inspected.rows,
        rows.iter().map(|(p, _)| *p).collect::<Vec<_>>()
    );
    let sm = StateStore::open(&dir, init()).unwrap();
    assert_eq!(
        validate_preflight(sm.applied(), &inspected).is_ok(),
        preflight(&mut log, &sm).is_ok()
    );
    drop(sm);
    drop(log);
    assert_eq!(l.snapshot(), before);
}
#[test]
fn validator_current_vote_tail_purge_and_preflight_conformance() {
    use crate::cluster::log_store::StoredVote;
    let l = Layout::new();
    initialized(&l);
    let expected = identity(&l);
    found(&l, &expected, 17);
    let dir = l.root.path().join("state");
    let vote = StoredVote {
        term: 7,
        node: 9,
        committed: true,
    };
    {
        let mut log = VoteLogStore::open(&dir, [1; 16]).unwrap();
        log.save_vote(vote).unwrap();
        log.append(&[(pos(1), Entry::Blank), (pos(2), Entry::Blank)])
            .unwrap();
    }
    assert_log_readback(&l, Some(vote));
    // Syntactically valid purge beyond applied: both preflights must refuse.
    {
        let mut log = VoteLogStore::open(&dir, [1; 16]).unwrap();
        log.purge(pos(1)).unwrap();
    }
    assert_log_readback(&l, Some(vote));
    assert!(validate_preflight(Some(pos(0)), &inspect_log(&dir, [1; 16]).unwrap()).is_err());
    {
        let mut sm = StateStore::open(&dir, init()).unwrap();
        sm.apply(pos(1), &Entry::Blank).unwrap();
        sm.apply(pos(2), &Entry::Blank).unwrap();
    }
    {
        let mut log = VoteLogStore::open(&dir, [1; 16]).unwrap();
        log.purge(pos(2)).unwrap();
    }
    assert_log_readback(&l, Some(vote));
    assert!(inspect_log(&dir, [1; 16]).unwrap().rows.is_empty());
    assert!(validate_preflight(Some(pos(2)), &inspect_log(&dir, [1; 16]).unwrap()).is_ok());
}
#[test]
fn validator_512_boundary_and_513_overflow_sentinel() {
    let l = Layout::new();
    initialized(&l);
    let dir = l.root.path().join("state");
    {
        let mut log = VoteLogStore::open(&dir, [1; 16]).unwrap();
        for start in (0..512).step_by(64) {
            let entries = (start..start + 64)
                .map(|i| (pos(i), Entry::Blank))
                .collect::<Vec<_>>();
            log.append(&entries).unwrap();
        }
        let before = l.snapshot();
        assert!(matches!(
            log.append(&[(pos(512), Entry::Blank)]),
            Err(StoreError::Full)
        ));
        assert_eq!(l.snapshot(), before);
        assert_eq!(log.live().unwrap(), 512);
    }
    assert_log_readback(&l, None);
    // Keep valid 512-row metadata: the additional independently encoded row
    // must hit the sentinel before tail-equality validation.
    let db = Connection::open(dir.join("cluster-log.sqlite3")).unwrap();
    db.execute("INSERT INTO log VALUES(512,?1)", [blank_row(512)])
        .unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM log", [], |r| r.get::<_, u64>(0))
            .unwrap(),
        513
    );
    drop(db);
    let before = l.snapshot();
    SCANNED.with(|n| n.set(0));
    assert!(matches!(inspect_log(&dir, [1; 16]), Err(Refusal::Store)));
    assert_eq!(SCANNED.with(Cell::get), 513, "sentinel must be reached");
    assert_eq!(l.snapshot(), before);
    assert!(matches!(
        VoteLogStore::open(&dir, [1; 16]),
        Err(StoreError::Corrupt)
    ));
    assert_eq!(l.snapshot(), before);
}
fn corrupt_checksummed_log(dir: &Path, variant: &str) {
    let db = Connection::open(dir.join("cluster-log.sqlite3")).unwrap();
    if variant == "negative" || variant == "extra-meta" {
        // Preserve exact schema; inject CHECK violations. Raw validator
        // call below bypasses quick_check and proves its own refusal.
        db.execute_batch("PRAGMA ignore_check_constraints=ON")
            .unwrap();
    }
    match variant {
        "negative" => {
            db.execute("INSERT INTO log VALUES(-1,?1)", [blank_row(0)])
                .unwrap();
        }
        "extra-row" => {
            db.execute("INSERT INTO log VALUES(1,?1)", [blank_row(1)])
                .unwrap();
        }
        "extra-meta" => {
            db.execute("INSERT INTO meta SELECT 2,blob FROM meta", [])
                .unwrap();
        }
        _ => {
            let meta = variant.starts_with("meta") || variant == "vote-flag";
            let mut b: Vec<u8> = db
                .query_row(
                    if meta {
                        "SELECT blob FROM meta"
                    } else {
                        "SELECT body FROM log"
                    },
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            b.truncate(b.len() - 32);
            match variant {
                "row-magic" => b[0] ^= 1,
                "row-tag" => b[32] = 255,
                "vote-flag" => b[26] = 2,
                _ => b.push(0),
            }
            let b = checksummed(b);
            assert!(
                reader(&b, if meta { 256 } else { 4163 }).is_ok(),
                "valid checksum: {variant}"
            );
            db.execute(
                if meta {
                    "UPDATE meta SET blob=?1"
                } else {
                    "UPDATE log SET body=?1"
                },
                [b],
            )
            .unwrap();
        }
    }
}

#[test]
fn validator_independent_checksummed_grammar_and_extra_rows_refuse_unchanged() {
    for variant in [
        "row-magic",
        "row-tag",
        "row-trailing",
        "meta-trailing",
        "vote-flag",
        "negative",
        "extra-row",
        "extra-meta",
    ] {
        let l = Layout::new();
        initialized(&l);
        let expected = identity(&l);
        found(&l, &expected, 17);
        let dir = l.root.path().join("state");
        corrupt_checksummed_log(&dir, variant);
        let before = l.snapshot();
        let db = Connection::open_with_flags(
            dir.join("cluster-log.sqlite3"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        assert!(
            matches!(
                inspect_log_connection(&db, [1; 16]),
                Err(StoreError::Corrupt)
            ),
            "{variant}"
        );
        drop(db);
        assert!(
            matches!(
                prepare(l.plan("recover-founder"), Some(&expected), None, false),
                Err(Refusal::Store)
            ),
            "{variant}"
        );
        assert_eq!(l.snapshot(), before, "{variant}: prepare refusal");
        assert!(
            matches!(VoteLogStore::open(&dir, [1; 16]), Err(StoreError::Corrupt)),
            "{variant}"
        );
        assert_eq!(l.snapshot(), before, "{variant}: current opener refusal");
        eprintln!(
            "case={variant} checksum-valid/raw-validator=Corrupt/prepare=Store/current-store=Corrupt unchanged"
        );
    }
}

fn assert_interstage_replacement_outcome(
    stage: &str,
    replaced: bool,
    result: &Result<Prepared>,
    visits: &[&str],
    count: &AtomicUsize,
) {
    #[cfg(unix)]
    assert!(
        replaced,
        "Unix replacement required to qualify identity oracle"
    );
    if replaced {
        assert!(
            matches!(result, Err(Refusal::Layout)),
            "{stage}: identity refusal required"
        );
        // Bound acquisition rechecks original guards before SQLite opens:
        // a before-inspection replacement refuses at that same stage.
        let prefix: &[&str] = match stage {
            "before-inspection" => &["before-inspection"],
            "before-open" => &["before-inspection", "before-open"],
            _ => &["before-inspection", "before-open", "before-publication"],
        };
        assert_eq!(visits, prefix, "{stage}");
        eprintln!("stage={stage} actual-replacement=true result=Layout after-hook=after-call");
    } else {
        assert!(
            result.is_ok(),
            "{stage}: denied mutation preserves valid preparation"
        );
        assert_eq!(
            visits,
            &["before-inspection", "before-open", "before-publication"]
        );
        eprintln!(
            "stage={stage} actual-replacement=false result=Ok OS-prevention-only after-hook=after-call"
        );
    }
    // The enabled schema witness precedes application PRAGMAs; the
    // healthy/later-stage counts qualify the early zero-query oracle.
    let inspected = usize::from(!replaced || stage != "before-inspection");
    assert_eq!(PROBE_CONNECTIONS.with(Cell::get), inspected * 2, "{stage}");
    assert_eq!(INTEGRITY_CALLS.with(Cell::get), inspected * 2, "{stage}");
    assert_eq!(SCANNED.with(Cell::get), inspected, "{stage}");
    assert_eq!(
        MUTABLE_OPENS.with(Cell::get),
        usize::from(!replaced || stage == "before-publication"),
        "{stage}"
    );
    assert_eq!(count.load(Ordering::SeqCst), 0, "{stage}: CHECK evaluated");
}

#[test]
fn retained_identity_interstage_replacement_observations() {
    use std::{cell::RefCell, rc::Rc};
    for stage in ["before-inspection", "before-open", "before-publication"] {
        let l = Rc::new(Layout::new());
        initialized(&l);
        let expected = identity(&l);
        found(&l, &expected, 17);
        let before = l.snapshot();
        let observation = Rc::new(RefCell::new(None));
        let visits = Rc::new(RefCell::new(Vec::new()));
        let hook_l = l.clone();
        let hook_observation = observation.clone();
        let hook_visits = visits.clone();
        PHASE.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |actual, owner| {
                hook_visits.borrow_mut().push(actual);
                if actual != stage {
                    return;
                }
                let path = owner.plan.state.join("cluster-log.sqlite3");
                let bytes = std::fs::read(&path).unwrap();
                // Outside state: unexpected directory entries cannot explain refusal.
                let old = hook_l.root.path().join("displaced.sqlite3");
                let rename = std::fs::rename(&path, &old);
                let replaced = rename.is_ok();
                if replaced {
                    hook_l.write("state/cluster-log.sqlite3", &bytes);
                    assert_eq!(std::fs::read(&old).unwrap(), bytes);
                } else {
                    eprintln!(
                        "stage={stage} OS-denied rename: {:?}",
                        rename.unwrap_err().raw_os_error()
                    );
                }
                let snapshot = hook_l.snapshot();
                assert_eq!(snapshot, before, "identical entries and bytes after hook");
                probe_outer(&owner.plan.state, true);
                *hook_observation.borrow_mut() = Some((replaced, snapshot));
            }));
        });
        let reset = ResetPhase;
        let count = Arc::new(AtomicUsize::new(0));
        SCHEMA_PROBE.with(|slot| *slot.borrow_mut() = Some(count.clone()));
        let _reset_probe = ResetProbe;
        PROBE_CONNECTIONS.with(|n| n.set(0));
        INTEGRITY_CALLS.with(|n| n.set(0));
        SCANNED.with(|n| n.set(0));
        MUTABLE_OPENS.with(|n| n.set(0));
        let result = prepare(l.plan("recover-founder"), Some(&expected), None, false);
        drop(reset);
        let (replaced, after_hook) = observation
            .borrow_mut()
            .take()
            .expect("requested stage reached");
        assert_eq!(
            l.snapshot(),
            after_hook,
            "{stage}: call changed files after hook"
        );
        assert_interstage_replacement_outcome(stage, replaced, &result, &visits.borrow(), &count);
        drop(result);
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(l.root.path().join("state/cluster-owner.lock"))
            .unwrap();
        f.try_lock().unwrap();
    }
}
