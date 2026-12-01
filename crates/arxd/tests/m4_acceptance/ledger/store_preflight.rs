use super::*;

#[test]
fn startup_preflight_refuses_occupied_or_foreign_inventory() {
    let temporary = tempfile::tempdir().unwrap();
    let state = temporary.path();
    let recipes = [("ubuntu", "unused"), ("windows", "unused")];
    assert_eq!(Ledger::preflight(state, recipes), Ok(()));

    let orphan = state.join("untracked");
    std::fs::write(&orphan, b"fixture").unwrap();
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("fresh_state"))
    );

    let database = Connection::open(state.join("activity.sqlite3")).unwrap();
    database
        .execute_batch(
            "CREATE TABLE vm_instances (id INTEGER);
         CREATE TABLE vm_static_instances (id INTEGER, persistent INTEGER, staging INTEGER);
         CREATE TABLE vm_restore_points (id INTEGER, charge INTEGER);
         CREATE TABLE vm_snapshot_work (id INTEGER, persistent INTEGER, staging INTEGER);
         CREATE TABLE vm_build_intents (state TEXT, staging_bytes INTEGER);
         CREATE TABLE vm_operations (status INTEGER);
         CREATE TABLE vm_disk_claims (id INTEGER, persistent INTEGER, staging INTEGER);
         CREATE TABLE vm_templates (id BLOB, bytes INTEGER);
         CREATE TABLE vm_generations (id BLOB);
         CREATE TABLE vm_artifacts (id BLOB);
         CREATE TABLE vm_native_generations (generation BLOB, state TEXT, disposal TEXT);
         CREATE TABLE vm_native_slots (generation BLOB, state TEXT, disposal TEXT);",
        )
        .unwrap();
    database
        .pragma_update(None, "user_version", built_vm_schema_version().unwrap())
        .unwrap();
    drop(database);

    let sidecar = state.join("activity.sqlite3-journal");
    std::fs::write(&sidecar, b"fixture").unwrap();
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("unsettled_startup_ledger"))
    );
    std::fs::remove_file(sidecar).unwrap();

    // The same foreign file must also fail with an existing, idle ledger.
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("unattributed_media"))
    );
    std::fs::remove_file(&orphan).unwrap();
    let dir = state.join("aa".repeat(16));
    std::fs::create_dir(&dir).unwrap();
    let orphan = dir.join("untracked");
    std::fs::write(&orphan, b"fixture").unwrap();
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("unattributed_media"))
    );
    std::fs::remove_file(&orphan).unwrap();
    // Empty 32-hex directories are never waived by a wildcard.
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("unattributed_media"))
    );
    std::fs::remove_dir(&dir).unwrap();
    assert_eq!(Ledger::preflight(state, recipes), Ok(()));

    let database = Connection::open(state.join("activity.sqlite3")).unwrap();
    database
        .execute("INSERT INTO vm_instances VALUES (1)", [])
        .unwrap();
    drop(database);
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("ledger_not_isolated"))
    );
}

#[test]
fn ledger_accepts_the_store_version_written_by_the_built_crate() {
    use arxd::vm::{Clock, ClockReading, VmController, VmPolicy};

    struct StoreClock;

    impl Clock for StoreClock {
        fn now(&self) -> ClockReading {
            ClockReading {
                utc_ms: 1_800_000_000_000,
                monotonic: std::time::Instant::now(),
            }
        }
    }

    let temporary = private_fixture::private_dir();
    let state = temporary.path();
    let recipes = [("ubuntu", "unused"), ("windows", "unused")];
    let controller = VmController::open(state, VmPolicy::default(), StoreClock).unwrap();

    // Check the reader against a real freshly migrated store. Read the
    // version from that store rather than stamping it with the parser.
    let path = state.join("activity.sqlite3");
    let database = Connection::open(&path).unwrap();
    let version: u32 = database
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(built_vm_schema_version(), Ok(version));
    drop(database);
    assert!(Ledger::open(state).is_ok());
    drop(controller);
    assert_eq!(Ledger::preflight(state, recipes), Ok(()));

    for name in ["vault.sqlite3", "vault.lock", "vault.sqlite3-journal"] {
        std::fs::write(state.join(name), b"vault fixture").unwrap();
    }
    assert_eq!(Ledger::preflight(state, recipes), Ok(()));
    for name in [
        "vault.sqlite3-backup",
        "vault.sqlite3-wal",
        "vault.sqlite3-shm",
    ] {
        let unknown = state.join(name);
        std::fs::write(&unknown, b"foreign fixture").unwrap();
        assert_eq!(
            Ledger::preflight(state, recipes),
            Err(Failure::Check("unattributed_media"))
        );
        std::fs::remove_file(unknown).unwrap();
    }
    let vault_lock = state.join("vault.lock");
    std::fs::remove_file(&vault_lock).unwrap();
    std::fs::create_dir(&vault_lock).unwrap();
    assert!(Ledger::preflight(state, recipes).is_err());
    std::fs::remove_dir(vault_lock).unwrap();

    for unsupported in [0, version - 1, version + 1] {
        let database = Connection::open(&path).unwrap();
        database
            .pragma_update(None, "user_version", unsupported)
            .unwrap();
        drop(database);
        let original = std::fs::read(&path).unwrap();
        assert!(matches!(
            Ledger::open(state),
            Err(Failure::Check("ledger_version"))
        ));
        assert_eq!(
            Ledger::preflight(state, recipes),
            Err(Failure::Check("ledger_version"))
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
}
