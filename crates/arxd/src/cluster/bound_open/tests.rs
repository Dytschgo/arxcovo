mod failure_witness;

use self::failure_witness::real_failure;
use super::*;
use std::{cell::Cell, fs};
thread_local! { static FAULT: std::cell::RefCell<Option<(&'static str, bool)>> = const {std::cell::RefCell::new(None)}; }
fn probe(dir: &Path, stem: &str, held: bool) {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join(format!("{stem}.lock")))
        .unwrap();
    assert_eq!(file.try_lock().is_err(), held, "{stem}");
}
pub(super) fn boundary(
    name: &'static str,
    stores: &mut BoundStores<'_>,
) -> Result<(), BoundFailure> {
    if let Some((point, panic)) = FAULT.with(|f| *f.borrow())
        && point == name
    {
        REACHED.with(|r| r.borrow_mut().push(name));
        probe(&stores.owner.plan.state, "cluster-owner", true);
        probe(&stores.owner.plan.state, "cluster-state", true);
        if name == "second" || name == "preflight" {
            probe(&stores.owner.plan.state, "cluster-log", true);
        }
        assert!(!panic, "ordinary injected unwind");
        return Err(BoundFailure::Init(StoreError::Sql));
    }
    Ok(())
}
thread_local! {
    static SQL: Cell<usize> = const { Cell::new(0) };
    static REACHED: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) };
}
pub(in crate::cluster) fn application_sql() {
    SQL.with(|n| n.set(n.get() + 1));
}
pub(in crate::cluster) fn configure(db: &Connection, stem: &str) {
    application_sql();
    if FAULT.with(|f| *f.borrow())
        == Some((
            if stem == "cluster-state" {
                "state-pragma"
            } else {
                "log-pragma"
            },
            false,
        ))
    {
        // The real configure_db PRAGMA batch must refuse synchronous changes
        // in this transaction. Do not manufacture its return value.
        db.execute_batch("BEGIN")
            .expect("PRAGMA failure fixture must begin its transaction");
    }
}
pub(in crate::cluster) fn initialization(
    db: &Connection,
    dir: &Path,
    stem: &str,
) -> Result<(), StoreError> {
    let state = stem == "cluster-state";
    let phase = if state { "state-init" } else { "log-init" };
    if let Some((point, panic)) = FAULT.with(|f| *f.borrow()) {
        if point == phase || (state && point == "borrowed-init") {
            REACHED.with(|r| r.borrow_mut().push(point));
            probe(dir, "cluster-owner", true);
            probe(dir, "cluster-state", true);
            if !state {
                probe(dir, "cluster-log", true);
            }
            assert!(!panic, "borrowed initialization unwind");
            db.execute_batch("SELECT * FROM arxcovo_missing_injected_table")?;
        }
        if point == if state { "state-schema" } else { "log-schema" } {
            // Real initializer CREATE TABLE now fails on this same connection.
            db.execute_batch("PRAGMA query_only=ON")
                .expect("schema failure fixture must enable query_only");
        }
    }
    Ok(())
}
pub(in crate::cluster) fn staging(owner: &Owner) {
    if FAULT.with(|f| *f.borrow()) == Some(("staging", false)) {
        probe(&owner.plan.state, "cluster-state", true);
        probe(&owner.plan.state, "cluster-log", true);
        fs::write(
            owner.plan.state.join("unexpected-install-entry"),
            b"fixture",
        )
        .unwrap();
    }
}
pub(super) fn sqlite_open_path(path: &Path) -> PathBuf {
    let fault = FAULT.with(|f| *f.borrow()).map(|(point, _)| point);
    let log = path.file_name().unwrap() == "cluster-log.sqlite3";
    let fault = match fault {
        Some("log-mismatch") if log => Some("pair-mismatch"),
        Some("state-mismatch") if !log => Some("pair-mismatch"),
        Some("log-open") if log => Some("sqlite-open"),
        other => other,
    };
    match fault {
        Some("pair-mismatch") => {
            let other = path.with_file_name("different.sqlite3");
            #[cfg(windows)]
            {
                fs::copy(path, &other).unwrap();
                other
            }
            #[cfg(unix)]
            {
                fs::rename(path, &other).unwrap();
                fs::copy(&other, path).unwrap();
                path.to_owned()
            }
        }
        Some("sqlite-open") => path.with_file_name("absent-sqlite-open.sqlite3"),
        Some("mismatch") => {
            #[cfg(windows)]
            {
                // Windows denies renaming the retained original. Open a real
                // different private file instead, preserving the original guard.
                let other = path.with_file_name("different.sqlite3");
                fs::write(&other, b"").unwrap();
                other
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::rename(path, path.with_file_name("retained-original.sqlite3")).unwrap();
                fs::write(path, b"").unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
                path.to_owned()
            }
        }
        _ => path.to_owned(),
    }
}
thread_local! { static PAIR_MUTATION: std::cell::RefCell<Option<PathBuf>> = const {std::cell::RefCell::new(None)}; }
pub(super) fn pair_final() {
    PAIR_MUTATION.with(|p| {
        if let Some(path) = p.borrow().as_ref() {
            fs::OpenOptions::new()
                .write(true)
                .open(path)
                .unwrap()
                .set_len(1)
                .unwrap();
        }
    });
}
#[test]
fn inspection_pair_gate_positive_and_failure_lifetimes() {
    for fault in [
        "healthy",
        "state-mismatch",
        "log-mismatch",
        "log-open",
        "second-panic",
    ] {
        let l = seeded();
        let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
        let before = l.snapshot();
        SQL.with(|n| n.set(0));
        FAULT.with(|f| {
            *f.borrow_mut() = match fault {
                "healthy" => None,
                "second-panic" => Some(("second", true)),
                other => Some((other, false)),
            }
        });
        let mut stores = BoundStores::acquire(&mut owner, BoundIntent::Inspect(init().cluster));
        FAULT.with(|f| *f.borrow_mut() = None);
        assert_eq!(SQL.with(Cell::get), 0);
        if fault == "healthy" {
            assert_eq!(stores.status(), Ok(()));
            assert_eq!(stores.opens.len(), 2);
            stores
                .inspect(|state, sf, log, lf| {
                    for (db, file, stem) in [(state, sf, "cluster-state"), (log, lf, "cluster-log")]
                    {
                        assert!(db.is_readonly("main").unwrap());
                        assert_eq!(
                            guard_id(file).unwrap(),
                            guard_id(&File::open(stores_path(&l, stem)).unwrap()).unwrap()
                        );
                        application_sql();
                        assert_eq!(
                            db.pragma_query_value::<u32, _>(None, "user_version", |r| r.get(0))?,
                            2
                        );
                    }
                    Ok(())
                })
                .unwrap();
            assert_eq!(SQL.with(Cell::get), 2);
        } else {
            let expected = match fault {
                "log-open" => BoundFailure::Open(StoreError::Sql),
                "second-panic" => BoundFailure::Unwind,
                _ => BoundFailure::Identity,
            };
            assert_eq!(stores.status(), Err(expected));
            if fault != "state-mismatch" {
                assert!(stores.inspection_state.is_some());
            }
            if fault.ends_with("mismatch") {
                let db = stores.pending.db.as_mut().unwrap();
                assert_ne!(
                    actual_id(db).unwrap(),
                    guard_id(stores.pending.guard.as_ref().unwrap()).unwrap()
                );
            }
            assert_eq!(
                stores.inspect::<()>(|_, _, _, _| panic!("rejected pair queried")),
                Err(expected)
            );
        }
        probe(&stores.owner.plan.state, "cluster-state", true);
        if fault != "state-mismatch" {
            probe(&stores.owner.plan.state, "cluster-log", true);
        }
        let failure = stores.first_failure();
        drop(stores);
        probe(&owner.plan.state, "cluster-state", false);
        probe(&owner.plan.state, "cluster-log", false);
        probe(&owner.plan.state, "cluster-owner", true);
        let again = BoundStores::acquire(&mut owner, BoundIntent::Inspect(init().cluster));
        assert_eq!(
            again.status(),
            Err(failure.unwrap_or(BoundFailure::Unavailable))
        );
        assert_eq!(again.accesses, 0);
        drop(again);
        if !fault.ends_with("mismatch") {
            assert_eq!(l.snapshot(), before);
        }
    }
}
#[test]
fn inspection_callback_unwind_retains_complete_pair_and_first_failure() {
    let l = seeded();
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    let mut stores = BoundStores::acquire(&mut owner, BoundIntent::Inspect(init().cluster));
    assert_eq!(stores.status(), Ok(()));
    assert_eq!(
        stores.inspect::<()>(|_, _, _, _| panic!("ordinary callback unwind")),
        Err(BoundFailure::Unwind)
    );
    probe(&stores.owner.plan.state, "cluster-state", true);
    probe(&stores.owner.plan.state, "cluster-log", true);
    drop(stores);
    probe(&owner.plan.state, "cluster-state", false);
    probe(&owner.plan.state, "cluster-log", false);
    let again = BoundStores::acquire(&mut owner, BoundIntent::Inspect(init().cluster));
    assert_eq!(again.status(), Err(BoundFailure::Unwind));
    assert_eq!(again.accesses, 0);
}
#[test]
fn inspection_rejects_new_sidecars_without_repair() {
    for stem in ["cluster-state", "cluster-log"] {
        for suffix in ["-wal", "-journal"] {
            let l = seeded();
            let path = stores_path(&l, stem).with_file_name(format!("{stem}.sqlite3{suffix}"));
            if path.exists() {
                fs::remove_file(&path).unwrap();
            }
            assert!(!path.exists());
            let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
            create_private_new(&path);
            let before = l.snapshot();
            SQL.with(|n| n.set(0));
            let stores = BoundStores::acquire(&mut owner, BoundIntent::Inspect(init().cluster));
            assert_eq!(
                stores.status(),
                Err(BoundFailure::Inspection(
                    super::super::startup_plan::Refusal::Layout
                ))
            );
            assert_eq!(SQL.with(Cell::get), 0);
            drop(stores);
            assert_eq!(l.snapshot(), before);
        }
    }
}
#[test]
fn inspection_exact_optional_masks_and_callback_layout_refusal() {
    for mask in 0..16 {
        let l = seeded();
        for (i, name) in [
            "cluster-state.sqlite3-wal",
            "cluster-state.sqlite3-journal",
            "cluster-log.sqlite3-wal",
            "cluster-log.sqlite3-journal",
        ]
        .iter()
        .enumerate()
        {
            let path = l.root.path().join("state").join(name);
            if path.exists() {
                fs::remove_file(&path).unwrap();
            }
            if mask & (1 << i) != 0 {
                l.write(&format!("state/{name}"), b"");
            }
        }
        let before = l.snapshot();
        let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
        let mut stores = BoundStores::acquire(&mut owner, BoundIntent::Inspect(init().cluster));
        assert_eq!(stores.status(), Ok(()), "mask {mask}");
        stores.inspect(|_, _, _, _| Ok(())).unwrap();
        drop(stores);
        assert_eq!(l.snapshot(), before, "mask {mask}");
    }
    let l = seeded();
    let path = stores_path(&l, "cluster-log").with_file_name("cluster-log.sqlite3-wal");
    assert!(!path.exists());
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    let mut stores = BoundStores::acquire(&mut owner, BoundIntent::Inspect(init().cluster));
    assert_eq!(stores.status(), Ok(()));
    assert_eq!(
        stores.inspect(|_, _, _, _| {
            create_private_new(&path);
            Ok(())
        }),
        Err(BoundFailure::Inspection(
            super::super::startup_plan::Refusal::Layout
        ))
    );
    let before = l.snapshot();
    drop(stores);
    assert_eq!(l.snapshot(), before);
}
fn create_private_new(path: &Path) {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).unwrap();
}
fn stores_path(l: &super::super::startup_plan::tests::Layout, stem: &str) -> PathBuf {
    l.root.path().join(format!("state/{stem}.sqlite3"))
}
fn assert_sidecar_policy_case(stem: &str, suffix: &str, change: &str) {
    let l = seeded();
    let path = stores_path(&l, stem).with_file_name(format!("{stem}.sqlite3{suffix}"));
    l.write(&format!("state/{stem}.sqlite3{suffix}"), b"");
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    let before = l.snapshot();
    if change == "grow" {
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(1)
            .unwrap();
    }
    if change == "remove" || change == "replace" {
        #[cfg(windows)]
        {
            let original = l.snapshot();
            fs::remove_file(&path).unwrap_err();
            if change == "replace" {
                let replacement = path.with_extension("replacement");
                l.write(&format!("state/{stem}.replacement"), b"");
                fs::rename(&replacement, &path).unwrap_err();
                fs::remove_file(&replacement).unwrap();
            }
            assert_eq!(l.snapshot(), original);
            assert_eq!(owner.inspect_validate(), Ok(()));
            return;
        }
        #[cfg(unix)]
        {
            if change == "replace" {
                let replacement = path.with_extension("replacement");
                l.write(&format!("state/{stem}.replacement"), b"");
                fs::rename(&replacement, &path).unwrap();
            } else {
                fs::remove_file(&path).unwrap();
            }
            assert!(owner.inspect_validate().is_err());
            return;
        }
    }
    SQL.with(|n| n.set(0));
    PAIR_MUTATION.with(|p| {
        *p.borrow_mut() = (change == "pair-grow").then_some(path.clone());
    });
    let mut stores = BoundStores::acquire(&mut owner, BoundIntent::Inspect(init().cluster));
    FAULT.with(|f| *f.borrow_mut() = None);
    PAIR_MUTATION.with(|p| *p.borrow_mut() = None);
    assert_eq!(SQL.with(Cell::get), 0);
    if change == "grow" || change == "pair-grow" {
        assert_eq!(
            stores.status(),
            Err(BoundFailure::Inspection(
                super::super::startup_plan::Refusal::Store
            ))
        );
    } else {
        assert_eq!(stores.status(), Ok(()));
        let result = stores.inspect(|s, _, l, _| {
            assert!(s.is_readonly("main").unwrap() && l.is_readonly("main").unwrap());
            if change == "callback-grow" {
                fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_len(1)
                    .unwrap();
            }
            Ok(())
        });
        assert_eq!(
            result,
            if change == "callback-grow" {
                Err(BoundFailure::Inspection(
                    super::super::startup_plan::Refusal::Store,
                ))
            } else {
                Ok(())
            }
        );
    }
    drop(stores);
    if change == "none" {
        assert_eq!(l.snapshot(), before);
    }
}
#[test]
fn inspection_sidecar_policy_original_zero_and_exact_layout() {
    for stem in ["cluster-state", "cluster-log"] {
        for suffix in ["-wal", "-journal"] {
            for change in [
                "none",
                "grow",
                "remove",
                "replace",
                "pair-grow",
                "callback-grow",
            ] {
                assert_sidecar_policy_case(stem, suffix, change);
            }
        }
        for suffix in ["-wal", "-journal", "-shm"] {
            let l = seeded();
            l.write(
                &format!("state/{stem}.sqlite3{suffix}"),
                if suffix == "-shm" { b"" } else { b"pending" },
            );
            let before = l.snapshot();
            assert!(matches!(
                Owner::acquire(l.plan("create-founder")),
                Err(super::super::startup_plan::Refusal::Store)
            ));
            assert_eq!(l.snapshot(), before);
        }
    }
}
fn init() -> Init {
    Init {
        cluster: [7; 16],
        first_free: std::num::NonZeroU64::new(1).unwrap(),
    }
}
fn layout() -> super::super::startup_plan::tests::Layout {
    super::super::startup_plan::tests::Layout::new()
}
#[test]
fn retained_fresh_same_connections_and_spent_complete() {
    let l = layout();
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    for name in [
        "cluster-state.lock",
        "cluster-log.lock",
        "cluster-state.sqlite3",
        "cluster-log.sqlite3",
    ] {
        assert!(!owner.plan.state.join(name).exists());
    }
    let stores = BoundStores::acquire(&mut owner, BoundIntent::Fresh(init()));
    assert_eq!(stores.status(), Ok(()));
    assert_eq!(stores.opens.len(), 2);
    assert_eq!(
        stores.state.as_ref().unwrap().bound_pointer(),
        stores.opens[0]
    );
    assert_eq!(
        stores.log.as_ref().unwrap().bound_pointer(),
        stores.opens[1]
    );
    let state = stores.state.as_ref().unwrap().snapshot();
    probe(&stores.owner.plan.state, "cluster-state", true);
    probe(&stores.owner.plan.state, "cluster-log", true);
    drop(stores);
    probe(&owner.plan.state, "cluster-state", false);
    probe(&owner.plan.state, "cluster-log", false);
    let again = BoundStores::acquire(&mut owner, BoundIntent::Fresh(init()));
    assert_eq!(again.first_failure(), Some(BoundFailure::Unavailable));
    assert_eq!(again.accesses, 0);
    drop(again);
    drop(owner);
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    let stores = BoundStores::acquire(&mut owner, BoundIntent::UntouchedGenesis(init()));
    assert_eq!(stores.status(), Ok(()));
    assert_eq!(stores.state.as_ref().unwrap().snapshot(), state);
}
#[test]
fn retained_errors_and_unwinds_keep_locks_and_original_first_failure() {
    for point in [
        "state-init",
        "borrowed-init",
        "second",
        "log-init",
        "preflight",
    ] {
        for unwind in [false, true] {
            let l = layout();
            let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
            REACHED.with(|r| r.borrow_mut().clear());
            FAULT.with(|f| *f.borrow_mut() = Some((point, unwind)));
            let stores = BoundStores::acquire(&mut owner, BoundIntent::Fresh(init()));
            FAULT.with(|f| *f.borrow_mut() = None);
            let first = if unwind {
                BoundFailure::Unwind
            } else {
                BoundFailure::Init(StoreError::Sql)
            };
            assert_eq!(stores.first_failure(), Some(first), "{point}");
            REACHED.with(|r| assert_eq!(*r.borrow(), vec![point]));
            probe(&stores.owner.plan.state, "cluster-owner", true);
            probe(&stores.owner.plan.state, "cluster-state", true);
            if matches!(point, "second" | "log-init" | "preflight") {
                probe(&stores.owner.plan.state, "cluster-log", true);
            }
            drop(stores);
            probe(&owner.plan.state, "cluster-state", false);
            if matches!(point, "second" | "log-init" | "preflight") {
                probe(&owner.plan.state, "cluster-log", false);
            }
            // Restore a valid-looking pair on disk without replacing the original Owner.
            drop(StateStore::open(&owner.plan.state, init()).unwrap());
            drop(VoteLogStore::open(&owner.plan.state, init().cluster).unwrap());
            let bytes = l.snapshot();
            let again = BoundStores::acquire(&mut owner, BoundIntent::Fresh(init()));
            assert_eq!(again.first_failure(), Some(first));
            assert_eq!(again.accesses, 0);
            assert!(again.opens.is_empty());
            drop(again);
            assert_eq!(l.snapshot(), bytes);
        }
    }
}
#[test]
fn retained_unexpected_begun_and_pure_intent_refuse_without_access() {
    let l = layout();
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    let s = BoundStores::acquire(&mut owner, BoundIntent::Recovery(init().cluster));
    assert_eq!(s.status(), Err(BoundFailure::Intent));
    assert_eq!(s.accesses, 0);
    drop(s);
    assert_eq!(owner.bound_attempt, BoundAttempt::Ready);
    owner.bound_attempt = BoundAttempt::Begun;
    let s = BoundStores::acquire(&mut owner, BoundIntent::Fresh(init()));
    assert_eq!(s.status(), Err(BoundFailure::Unavailable));
    assert_eq!(s.accesses, 0);
}
#[test]
fn retained_readonly_inspection_preserves_bytes_and_query_failure() {
    let l = layout();
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    assert_eq!(
        BoundStores::acquire(&mut owner, BoundIntent::Fresh(init())).status(),
        Ok(())
    );
    drop(owner);
    let before = l.snapshot();
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    let mut stores = BoundStores::acquire(&mut owner, BoundIntent::Inspect(init().cluster));
    assert_eq!(stores.status(), Ok(()));
    assert_eq!(
        stores.inspect(|db, _, _, _| Ok(db.pragma_query_value::<u32, _>(
            None,
            "user_version",
            |r| r.get(0)
        )?)),
        Ok(2)
    );
    assert_eq!(
        stores.inspect(|db, _, _, _| {
            db.execute_batch("CREATE TABLE forbidden(x)")?;
            Ok(())
        }),
        Err(BoundFailure::Init(StoreError::Sql))
    );
    assert_eq!(
        stores.inspect(|_, _, _, _| panic!("must not access")),
        Err::<(), _>(BoundFailure::Init(StoreError::Sql))
    );
    drop(stores);
    assert_eq!(before, l.snapshot());
}

#[test]
fn retained_actual_sqlite_open_failure_keeps_guard_and_lock() {
    let l = layout();
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    assert_eq!(
        real_failure(
            &mut owner,
            "sqlite-open",
            BoundIntent::Fresh(init()),
            BoundFailure::Open(StoreError::Sql),
            false
        ),
        0
    );
}
#[test]
fn retained_actual_configure_and_schema_failures_keep_owned_connections() {
    for point in ["state-pragma", "log-pragma", "state-schema", "log-schema"] {
        let l = layout();
        let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
        assert!(
            real_failure(
                &mut owner,
                point,
                BoundIntent::Fresh(init()),
                BoundFailure::Init(StoreError::Sql),
                point.starts_with("log")
            ) > 0
        );
    }
}
#[test]
fn retained_actual_install_refusal_keeps_both_stores_and_original_baseline() {
    let l = layout();
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    let baseline = super::super::startup_plan::tests::baseline(&owner);
    real_failure(
        &mut owner,
        "staging",
        BoundIntent::Fresh(init()),
        BoundFailure::Layout,
        true,
    );
    assert_eq!(
        super::super::startup_plan::tests::baseline(&owner),
        baseline
    );
}
#[test]
fn retained_constructor_mismatch_refuses_before_any_application_sql() {
    let l = layout();
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    assert_eq!(
        real_failure(
            &mut owner,
            "mismatch",
            BoundIntent::Fresh(init()),
            BoundFailure::Identity,
            false
        ),
        0
    );
    drop(owner);
    // Also exercise the read-only constructor before any trusted version query.
    let l = seeded();
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    assert_eq!(
        real_failure(
            &mut owner,
            "mismatch",
            BoundIntent::Inspect(init().cluster),
            BoundFailure::Identity,
            false
        ),
        0
    );
}

#[test]
fn operational_failures_and_unwind_retain_actual_slots_without_retry() {
    for (point, panic) in [
        ("sqlite-open", false),
        ("state-pragma", false),
        ("state-schema", false),
        ("log-init", false),
        ("log-init", true),
    ] {
        let l = layout();
        let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
        FAULT.with(|f| *f.borrow_mut() = Some((point, panic)));
        let (mut slots, observed) = BoundStores::operational(
            &mut owner,
            BoundIntent::Fresh(init()),
            |_| Ok(()),
            |(), _, _| Ok(()),
        );
        FAULT.with(|f| *f.borrow_mut() = None);
        assert!(observed.is_none());
        assert!(slots.take_pair().is_err());
        probe(&owner.plan.state, "cluster-state", true);
        if point.starts_with("log") {
            probe(&owner.plan.state, "cluster-log", true);
        }
        let first = slots.failure;
        let (mut retry, _) = BoundStores::operational(
            &mut owner,
            BoundIntent::Fresh(init()),
            |_| -> Result<(), BoundFailure> { panic!("must not retry") },
            |(), _, _| Ok(()),
        );
        assert_eq!(retry.failure, first);
        assert!(retry.take_pair().is_err());
        drop(retry);
        drop(slots);
        probe(&owner.plan.state, "cluster-state", false);
    }
}
fn seeded() -> super::super::startup_plan::tests::Layout {
    let l = layout();
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    assert_eq!(
        BoundStores::acquire(&mut owner, BoundIntent::Fresh(init())).status(),
        Ok(())
    );
    l
}
fn recovery(l: &super::super::startup_plan::tests::Layout) -> Owner {
    // Layout-only synthetic public fixtures; no credential parser or live startup.
    for name in ["identity.json", "ca.der", "receipt"] {
        l.write(&format!("credentials/{name}"), b"public-layout-fixture");
    }
    Owner::acquire(l.plan("recover-founder")).unwrap()
}
#[test]
fn retained_existing_pairs_recovery_and_same_connection_readback() {
    let l = seeded();
    let dir = l.root.path().join("state");
    let position = super::super::state_store::LogPos {
        term: 1,
        leader: 1,
        index: 0,
    };
    let entry = super::super::state_store::Entry::Blank;
    {
        let mut state = StateStore::open(&dir, init()).unwrap();
        state.apply(position, &entry).unwrap();
        let mut log = VoteLogStore::open(&dir, init().cluster).unwrap();
        log.append(&[(position, entry)]).unwrap();
    }
    let mut owner = recovery(&l);
    let mut stores = BoundStores::acquire(&mut owner, BoundIntent::Recovery(init().cluster));
    assert_eq!(stores.status(), Ok(()));
    assert_eq!(
        stores.state.as_ref().unwrap().bound_pointer(),
        stores.opens[0]
    );
    assert_eq!(
        stores.log.as_ref().unwrap().bound_pointer(),
        stores.opens[1]
    );
    stores
        .validate_pair(|state, log| {
            assert_eq!(state.applied(), Some(position));
            assert_eq!(log.entries(0, 1, 1)?.len(), 1);
            Ok(())
        })
        .unwrap();
}
#[test]
fn retained_nonfresh_version_zero_refused_preserving_bytes_and_layout() {
    for recover in [false, true] {
        for stem in ["cluster-state", "cluster-log"] {
            let l = seeded();
            let path = l.root.path().join(format!("state/{stem}.sqlite3"));
            let db = open(&path);
            db.pragma_update(None, "user_version", 0).unwrap();
            drop(db);
            let mut owner = if recover {
                recovery(&l)
            } else {
                Owner::acquire(l.plan("create-founder")).unwrap()
            };
            let before = l.snapshot();
            let objects = super::super::startup_plan::tests::objects(&owner.plan.state);
            let intent = if recover {
                BoundIntent::Recovery(init().cluster)
            } else {
                BoundIntent::UntouchedGenesis(init())
            };
            let stores = BoundStores::acquire(&mut owner, intent);
            assert_eq!(
                stores.status(),
                Err(BoundFailure::Init(StoreError::Unsupported)),
                "{recover} {stem}"
            );
            drop(stores);
            assert_eq!(l.snapshot(), before);
            assert_eq!(
                super::super::startup_plan::tests::objects(&owner.plan.state),
                objects
            );
        }
    }
}
#[test]
fn retained_genesis_requires_entire_enrollment_image() {
    let l = seeded();
    let mut other = init();
    other.first_free = std::num::NonZeroU64::new(2).unwrap();
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    let before = l.snapshot();
    let stores = BoundStores::acquire(&mut owner, BoundIntent::UntouchedGenesis(other));
    assert_eq!(stores.status(), Err(BoundFailure::Layout));
    drop(stores);
    assert_eq!(l.snapshot(), before);
}
#[test]
fn retained_recovery_incompatible_purged_metadata_refused() {
    let l = seeded();
    let dir = l.root.path().join("state");
    let mut log = VoteLogStore::open(&dir, init().cluster).unwrap();
    log.purge(super::super::state_store::LogPos {
        term: 1,
        leader: 1,
        index: 1,
    })
    .unwrap();
    drop(log);
    let mut owner = recovery(&l);
    let before = l.snapshot();
    let stores = BoundStores::acquire(&mut owner, BoundIntent::Recovery(init().cluster));
    assert_eq!(
        stores.status(),
        Err(BoundFailure::Init(StoreError::Corrupt))
    );
    probe(&stores.owner.plan.state, "cluster-state", true);
    probe(&stores.owner.plan.state, "cluster-log", true);
    drop(stores);
    probe(&owner.plan.state, "cluster-state", false);
    probe(&owner.plan.state, "cluster-log", false);
    assert_eq!(l.snapshot(), before);
}
#[test]
fn fresh_creation_rejects_existing_leaf_and_unsafe_names() {
    let l = layout();
    let owner = Owner::acquire(l.plan("create-founder")).unwrap();
    for name in [
        "../escape",
        "cluster-state.sqlite3/child",
        "cluster-state.sqlite3:stream",
        "unknown",
    ] {
        assert!(owner.bound_create(name).is_err(), "{name}");
    }
    let path = owner.plan.state.join("cluster-state.lock");
    fs::write(&path, b"sentinel").unwrap();
    assert!(owner.bound_create("cluster-state.lock").is_err());
    assert_eq!(fs::read(path).unwrap(), b"sentinel");
}
#[test]
fn fresh_creation_rejects_reparse_leaf_and_parent() {
    let l = layout();
    let mut owner = Owner::acquire(l.plan("create-founder")).unwrap();
    let target = l.root.path().join("workspace");
    let link = owner.plan.state.join("cluster-state.lock");
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "junction fixture prerequisite unavailable"
        );
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(owner.bound_create("cluster-state.lock").is_err());
    owner.plan.state = link;
    assert!(owner.bound_create("cluster-log.lock").is_err());
    assert!(!target.join("cluster-log.lock").exists());
}
fn fixture() -> (tempfile::TempDir, std::path::PathBuf, File) {
    let dir = crate::service::application::tests::private_temp();
    let p = dir.path().join("proof.sqlite3");
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&p)
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }
    (dir, p, f)
}
fn open(p: &Path) -> Connection {
    Connection::open_with_flags(p, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap()
}
#[test]
fn abi_format_refusals_are_not_identity_acceptance() {
    let a = initial();
    assert!(decode(0, &a, 1).is_err());
    let mut valid = initial();
    valid.status = 0;
    valid.vfs_kind = 1;
    valid.nlink_lo = 1;
    valid.mode = 0o100_600;
    assert_eq!(decode(0, &valid, 1), Ok(ObjectId(0, 0)));
    for index in 0..14 {
        let mut b = valid;
        match index {
            0 => b.magic = 0,
            1 => b.abi_version = 2,
            2 => b.struct_bytes = 79,
            3 => b.status = 1,
            4 => b.status = 2,
            5 => b.status = 3,
            6 => b.status = u32::MAX,
            7 => b.os_errno = 1,
            8 => b.vfs_kind = 3,
            9 => b.flags = 1,
            10 => b.reserved[5] = 1,
            11 => b.nlink_lo = 2,
            12 => b.mode = 0o040_700,
            _ => b.mode = 0o100_644,
        }
        assert!(decode(0, &b, 1).is_err(), "field {index}");
    }
    assert!(decode(ffi::SQLITE_NOTFOUND, &valid, 1).is_err());
    assert!(decode(0, &valid, 0).is_err());
    assert_eq!(words(u32::MAX, 0x8000_0000), 0x8000_0000_ffff_ffff);
}
fn connection_address(db: &Connection) -> usize {
    // SAFETY: Only compare the address while the connection is alive.
    // No pointer escapes and no SQLite state is accessed through it.
    unsafe { db.handle() }.addr()
}

#[test]
fn stable_actual_connection_identity() {
    let (_d, p, f) = fixture();
    let mut db = open(&p);
    let address = connection_address(&db);
    let id = verify(&mut db, &f, &p).unwrap();
    assert_eq!(id, guard_id(&f).unwrap());
    assert_eq!(verify(&mut db, &f, &p).unwrap(), id);
    assert_eq!(connection_address(&db), address);
}
#[test]
fn original_guard_vs_other_actual_sqlite_file_refuses() {
    let (_a, p, f) = fixture();
    let (_b, q, g) = fixture();
    assert_ne!(guard_id(&f).unwrap(), guard_id(&g).unwrap());
    let mut db = open(&q);
    assert!(verify(&mut db, &f, &p).is_err());
    assert!(verify(&mut db, &g, &q).is_ok());
}
#[test]
fn real_hardlink_refuses() {
    let (d, p, f) = fixture();
    let mut db = open(&p);
    assert!(verify(&mut db, &f, &p).is_ok());
    fs::hard_link(&p, d.path().join("alias")).unwrap();
    assert!(verify(&mut db, &f, &p).is_err());
}
#[test]
fn real_directory_type_refuses() {
    let (d, _, _) = fixture();
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let directory = options.open(d.path()).unwrap();
    assert!(guard_id(&directory).is_err());
}
#[test]
fn read_only_actual_connection_identity() {
    let (_d, p, f) = fixture();
    let mut db =
        Connection::open_with_flags(&p, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let address = connection_address(&db);
    assert_eq!(verify(&mut db, &f, &p).unwrap(), guard_id(&f).unwrap());
    assert_eq!(connection_address(&db), address);
    assert_eq!(fs::read(&p).unwrap(), b"");
}
#[test]
fn memory_vfs_and_unknown_opcode_refuse() {
    let mut memory = Connection::open_in_memory().unwrap();
    assert!(qualify(&mut memory).is_err());
    let (_d, p, _) = fixture();
    let db = open(&p);
    let mut a = initial();
    let rc = unsafe {
        ffi::sqlite3_file_control(
            db.handle(),
            c"main".as_ptr(),
            0x4152_5832,
            std::ptr::from_mut(&mut a).cast(),
        )
    };
    assert_eq!(rc, ffi::SQLITE_NOTFOUND);
    assert_eq!(a.status, u32::MAX);
}
#[cfg(unix)]
#[test]
fn actual_unix_swap_and_privacy_refuse() {
    use std::os::unix::fs::PermissionsExt;
    let (d, p, f) = fixture();
    fs::rename(&p, d.path().join("original")).unwrap();
    fs::write(&p, b"").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let mut db = open(&p);
    assert!(verify(&mut db, &f, &p).is_err());
    let current = File::open(&p).unwrap();
    assert!(verify(&mut db, &current, &p).is_ok());
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(verify(&mut db, &current, &p).is_err());
}
#[cfg(unix)]
#[test]
fn actual_unix_abi_header_and_unsupported_alias_refuse() {
    let (_d, p, _) = fixture();
    let db = open(&p);
    let mut a = initial();
    a.magic = 0;
    let rc = unsafe {
        ffi::sqlite3_file_control(
            db.handle(),
            c"main".as_ptr(),
            ffi::ARX_FCNTL_IDENTITY_V1,
            std::ptr::from_mut(&mut a).cast(),
        )
    };
    assert_eq!(rc, ffi::SQLITE_MISMATCH);
    assert_eq!(a.status, u32::MAX);
    let mut alias = Connection::open_with_flags_and_vfs(
        &p,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        "unix-none",
    )
    .unwrap();
    assert!(qualify(&mut alias).is_err());
}
#[cfg(windows)]
#[test]
fn windows_swap_denial_is_prevention_only() {
    let (d, p, f) = fixture();
    let mut db = open(&p);
    let error = fs::rename(&p, d.path().join("moved")).unwrap_err();
    assert_eq!(
        error.raw_os_error(),
        Some(i32::try_from(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION).unwrap()),
        "{error:?}"
    );
    assert!(verify(&mut db, &f, &p).is_ok());
}
#[cfg(windows)]
#[test]
fn windows_actual_alias_vfs_refuses() {
    let (_d, p, _) = fixture();
    let mut alias = Connection::open_with_flags_and_vfs(
        &p,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        "win32-longpath",
    )
    .unwrap();
    assert!(qualify(&mut alias).is_err());
}
#[cfg(windows)]
#[test]
fn windows_real_privacy_change_refuses() {
    use std::{os::windows::ffi::OsStrExt, ptr};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{Authorization::*, *},
    };
    let (_d, p, f) = fixture();
    let mut db = open(&p);
    assert!(verify(&mut db, &f, &p).is_ok());
    // Change only this disposable file to an Everyone grant; no admin needed.
    let text: Vec<u16> = "D:P(A;;FA;;;WD)".encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut sd = ptr::null_mut();
        assert_ne!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                1,
                &raw mut sd,
                ptr::null_mut()
            ),
            0
        );
        let (mut present, mut defaulted) = (0, 0);
        let mut acl = ptr::null_mut();
        assert_ne!(
            GetSecurityDescriptorDacl(sd, &raw mut present, &raw mut acl, &raw mut defaulted),
            0
        );
        let wide: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
        let status = SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl,
            ptr::null_mut(),
        );
        LocalFree(sd);
        assert_eq!(status, 0);
    }
    assert!(crate::security::private(&p).is_err());
    assert!(verify(&mut db, &f, &p).is_err());
}
