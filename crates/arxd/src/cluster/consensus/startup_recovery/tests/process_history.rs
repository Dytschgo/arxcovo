use super::*;
use crate::cluster::restart_history::{TestFault, tests as fixture};

fn run(base: &Path, founder: bool, require_route: bool, expected_opens: usize) {
    let plan = fixture::plan(
        base,
        if founder {
            Mode::CreateFounder
        } else {
            Mode::Join
        },
    )
    .with_history_intent(if founder {
        Mode::RecoverFounder
    } else {
        Mode::RecoverJoiner
    });
    let owner = Owner::acquire(plan).unwrap();
    let result = recover_process(
        owner,
        fixture::slot(base),
        &base.join("wrap"),
        &base.join("custody"),
        require_route,
    );
    assert_eq!(result.sqlite_opens(), expected_opens);
    let external = OpenOptions::new()
        .read(true)
        .write(true)
        .open(base.join("state/cluster-owner.lock"))
        .unwrap();
    assert!(
        external.try_lock().is_err(),
        "outer lock remains owned by the terminal result"
    );
    if expected_opens == 4 {
        let Ok(ready) = result.into_ready() else {
            panic!("original pair must qualify")
        };
        let evidence = ready.history.verified().unwrap();
        assert_eq!(evidence.expected.origin.position(), fixture::E);
        assert!(ready.clock.sample_ms().unwrap() >= 100);
        assert_eq!(ready.stores.io_counts().1, 4);
    } else {
        assert!(result.into_ready().is_err());
    }
}

const POSITIVE: &str = "cluster::consensus::startup_recovery::tests::process_history::process_history_exact_pair_reopens_in_other_process";
#[test]
fn process_history_exact_pair_reopens_in_other_process() {
    if let Some((parent, case)) = fixture::probe() {
        return run(&parent, case == "founder", false, 4);
    }
    for founder in [true, false] {
        let mut f = fixture::Fixture::new(founder, true, None);
        let route = f.owner.plan.peer.clone();
        f.seed(fixture::E, fixture::E, founder.then_some(route.as_str()));
        if !founder {
            f.strict(fixture::E);
        }
        let layout = f.release();
        fixture::subprocess(
            POSITIVE,
            layout.root.path(),
            if founder { "founder" } else { "learner" },
        );
    }
}

fn prepared_fixture(founder: bool, history: bool) -> crate::cluster::startup_plan::tests::Layout {
    let mut install = fixture::Fixture::new(founder, history, None);
    let address = install.owner.plan.peer.clone();
    install.seed(fixture::E, fixture::E, founder.then_some(address.as_str()));
    if !founder && history {
        install.strict(fixture::E);
    }
    install.release()
}

fn start_fixture(base: &Path, mode: Mode) -> ProcessRecovery {
    recover_process(
        Owner::acquire(fixture::plan(base, mode)).unwrap(),
        fixture::slot(base),
        &base.join("wrap"),
        &base.join("custody"),
        false,
    )
}

fn assert_lock_retained(base: &Path, name: &str) {
    let check = OpenOptions::new()
        .read(true)
        .write(true)
        .open(base.join(name))
        .unwrap();
    assert!(
        check.try_lock().is_err(),
        "original installation lock was released"
    );
}

#[test]
fn authenticated_custody_moves_original_learner_with_its_lock() {
    let layout = prepared_fixture(false, true);
    let base = layout.root.path();
    let Ok(ready) = start_fixture(base, Mode::RecoverJoiner).into_ready() else {
        panic!("original learner recovery refused");
    };
    assert_eq!(format!("{:?}", &ready.history), "RecoveredHistory");
    assert!(ready.history.founder().is_none());
    let (custody, evidence) = ready.history.into_learner().unwrap();
    assert_eq!(evidence.expected.origin.position(), fixture::E);
    assert!(custody.member().is_ok());
    assert_lock_retained(base, "state/cluster-owner.lock");
    assert_lock_retained(base, "custody/custody-lock");
}

#[test]
fn original_founder_signer_requires_matching_authenticated_installation() {
    use crate::cluster::pki::custody::Error;
    let first = prepared_fixture(true, true);
    let other = prepared_fixture(true, true);
    let base = first.root.path();
    let Ok(ready) = start_fixture(base, Mode::RecoverFounder).into_ready() else {
        panic!("original founder recovery refused");
    };
    let Ok(other) = start_fixture(other.root.path(), Mode::RecoverFounder).into_ready() else {
        panic!("second founder recovery refused");
    };
    let signer = ready.history.founder().unwrap();
    assert!(matches!(
        signer.load_recovered_ca(&other.history, &other.owner),
        Err(Error::Ownership)
    ));
    assert!(matches!(
        signer.load_recovered_ca(&ready.history, &other.owner),
        Err(Error::Ownership)
    ));
    let root = ready.owner.read("ca.der", 4096).unwrap();
    let reopened = signer
        .load_recovered_ca(&ready.history, &ready.owner)
        .unwrap();
    assert_eq!(reopened.cert_der(), root);
    let Err(history) = ready.history.into_learner() else {
        panic!("founder custody was downgraded to learner");
    };
    assert_eq!(format!("{history:?}"), "RecoveredHistory");
    assert_lock_retained(base, "state/cluster-owner.lock");
    assert_lock_retained(base, "custody/custody-lock");
}

#[test]
fn unauthenticated_history_issues_no_custody_capability() {
    for founder in [true, false] {
        let layout = prepared_fixture(founder, false);
        let base = layout.root.path();
        let mode = if founder {
            Mode::RecoverFounder
        } else {
            Mode::RecoverJoiner
        };
        let Err(failure) = start_fixture(base, mode).into_ready() else {
            panic!("missing history yielded custody authority");
        };
        assert_lock_retained(base, "state/cluster-owner.lock");
        assert_lock_retained(base, "custody/custody-lock");
        drop(failure);
    }
}

const BOUNDARY: &str = "cluster::consensus::startup_recovery::tests::process_history::process_history_temporary_and_final_boundaries";
#[test]
fn process_history_temporary_and_final_boundaries() {
    if let Some((parent, case)) = fixture::probe() {
        return run(&parent, true, true, if case == "final" { 4 } else { 0 });
    }
    for (case, fault, file) in [
        ("temporary", TestFault::FileSync, "history/.issuance.tmp"),
        ("final", TestFault::DirectorySync, "history/issuance"),
    ] {
        let mut f = fixture::Fixture::new(true, true, Some(fault));
        let route = f.owner.plan.peer.clone();
        f.seed(fixture::E, fixture::E, Some(&route));
        let layout = f.release();
        assert!(layout.root.path().join(file).is_file());
        fixture::subprocess(BOUNDARY, layout.root.path(), case);
        assert!(layout.root.path().join(file).is_file());
    }
}

#[test]
fn process_history_receipt_only_and_partial_objects_open_no_stores() {
    let e = fixture::E;
    let mut receipt = fixture::Fixture::new(false, false, None);
    receipt.seed(e, e, None);
    let receipt = receipt.release();
    run(receipt.root.path(), false, false, 0);

    for entry in [".voter.tmp", "unknown", ".strict.tmp"] {
        let mut f = fixture::Fixture::new(false, true, None);
        f.seed(e, e, None);
        f.strict(e);
        let layout = f.release();
        let name = format!("history/{entry}");
        layout.write(&name, b"partial");
        run(layout.root.path(), false, false, 0);
        assert!(layout.root.path().join(name).is_file());
    }
    let mut orphan = fixture::Fixture::new(false, true, None);
    orphan.seed(e, e, None);
    orphan.strict(e);
    let orphan = orphan.release();
    fixture::private_dir(orphan.root.path(), "voter-custody");
    run(orphan.root.path(), false, false, 0);
}

#[test]
fn process_history_refuses_pre_e_conflicting_position_and_missing_route_readonly() {
    let e = fixture::E;
    let later = LogPos {
        index: e.index + 1,
        term: e.term + 2,
        ..e
    };
    for (applied, row, strict, route_required) in [
        (
            LogPos {
                index: e.index - 1,
                ..e
            },
            e,
            e,
            false,
        ),
        (
            LogPos {
                term: e.term + 1,
                ..e
            },
            LogPos {
                term: e.term + 1,
                ..e
            },
            e,
            false,
        ),
        (
            LogPos {
                leader: e.leader + 1,
                ..e
            },
            LogPos {
                leader: e.leader + 1,
                ..e
            },
            e,
            false,
        ),
        (
            later,
            LogPos {
                leader: e.leader + 1,
                ..e
            },
            e,
            false,
        ),
        (e, e, later, false),
        (e, e, e, true),
    ] {
        let mut f = fixture::Fixture::new(false, true, None);
        f.seed(applied, row, None);
        f.strict(strict);
        let layout = f.release();
        let before = layout.snapshot();
        run(layout.root.path(), false, route_required, 2);
        assert_eq!(layout.snapshot(), before);
    }
}

#[test]
fn process_history_reopens_after_same_term_leader_succession() {
    use crate::cluster::membership::Membership;
    let e = fixture::E;
    let promoted = LogPos {
        index: e.index + 1,
        ..e
    };
    let mut f = fixture::Fixture::new(false, true, None);
    let local = f.expected.node.get();
    let successor = LogPos {
        leader: local,
        index: promoted.index + 1,
        ..e
    };
    f.seed(e, e, None);
    let members = Membership::new(
        vec![[e.leader, local].into()],
        [
            (e.leader, "127.0.0.1:7991".into()),
            (local, f.owner.plan.peer.clone()),
        ]
        .into(),
    )
    .unwrap();
    let entries = [
        (
            promoted,
            Entry::Membership(MembershipBlob::new(members.encode().unwrap()).unwrap()),
        ),
        (successor, Entry::Blank),
    ];
    let state = f.state.as_mut().unwrap();
    for (position, entry) in &entries {
        state.apply(*position, entry).unwrap();
    }
    assert_eq!(state.applied(), Some(successor));
    f.log.as_mut().unwrap().append(&entries).unwrap();
    f.strict(successor);
    let layout = f.release();
    run(layout.root.path(), false, true, 4);
}

#[test]
fn process_history_validated_snapshot_above_e_and_hot_sidecar_refusal() {
    let e = fixture::E;
    let later = LogPos {
        index: e.index + 1,
        term: e.term + 1,
        ..e
    };
    let mut f = fixture::Fixture::new(false, true, None);
    let peer = f.owner.plan.peer.clone();
    f.seed(later, e, Some(&peer));
    f.strict(e);
    f.log.as_mut().unwrap().purge(later).unwrap();
    let layout = f.release();
    run(layout.root.path(), false, true, 4);
    layout.write("state/cluster-log.sqlite3-journal", b"nonzero");
    assert!(matches!(
        Owner::acquire(fixture::plan(layout.root.path(), Mode::RecoverJoiner)),
        Err(Refusal::Store)
    ));
    assert_eq!(
        std::fs::read(layout.root.path().join("state/cluster-log.sqlite3-journal")).unwrap(),
        b"nonzero"
    );
}
