#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn g3_initializer_runs_current_migrations_and_refuses_a_second_run() -> Result<()> {
    let dir = private_temp();
    let database = dir.path().join("activity.sqlite3");
    fs::File::create_new(&database)?;
    fs::File::create_new(dir.path().join("activity.lock"))?;
    VmStore::initialize_g3(dir.path())?;
    let before = fs::read(&database)?;
    assert!(VmStore::initialize_g3(dir.path()).is_err());
    assert_eq!(before, fs::read(&database)?);
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    // Inspect the initialized bytes directly. A hosted elevated token may
    // create fixture files owned by Administrators.
    let db = Connection::open_with_flags(
        &database,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?,
        VM_SCHEMA_VERSION
    );
    let mode = db.pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))?;
    assert_eq!(mode, "delete");
    static_vm::host_id(&db)?;
    Ok(())
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn live_identity_read_refuses_while_transaction_is_held() -> Result<()> {
    use std::{os::windows::io::AsRawHandle, sync::mpsc, time::Duration};
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    let database = windows_file_identity(store.database_hold.as_raw_handle())?;
    let lock = windows_file_identity(store.lock_hold.as_raw_handle())?;
    store.read_host_for_identity(database, lock)?;
    std::thread::scope(|scope| {
        let guard = store.db.lock().unwrap();
        let (tx, rx) = mpsc::channel();
        let store = &store;
        scope.spawn(move || {
            let _ = tx.send(store.read_host_for_identity(database, lock).is_err());
        });
        let refused = rx.recv_timeout(Duration::from_secs(2));
        drop(guard);
        assert_eq!(refused, Ok(true));
    });
    Ok(())
}

pub(crate) fn backup_owner_fixture()
-> Result<(tempfile::TempDir, VmStore, crate::vm::compose::Target, Id)> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    let target = crate::vm::compose::Target {
        vm: [0x51; 16],
        project: "calm-life".into(),
    };
    let generation = store.transact(|db| {
        let slots = static_fixture(db, target.vm, "backup-owner")?;
        commit_static(db, target.vm, slots, 2)?;
        let generation = slots.disk.generation;
        let release = [0x52u8; 16];
        db.execute(
            "INSERT INTO vm_compose_projects(vm,project) VALUES(?1,?2)",
            params![target.vm, target.project],
        )?;
        db.execute(
            "INSERT INTO vm_compose_releases(vm,project,id,digest,manifest)
                 VALUES(?1,?2,?3,?4,X'7B7D')",
            params![target.vm, target.project, release, "a".repeat(64)],
        )?;
        db.execute(
            "UPDATE vm_compose_projects SET desired='started',last_revision=1,
                 committed=1,committed_release=?3,rendered_revision=1,rendered_release=?3,
                 settled_generation=?4 WHERE vm=?1 AND project=?2",
            params![target.vm, target.project, release, generation],
        )?;
        db.execute(
            "INSERT INTO vm_compose_volumes(vm,project,slot,uid,gid) VALUES(?1,?2,'data',10001,10001)",
            params![target.vm, target.project],
        )?;
        compose::enroll_backup_target(db, target.vm, &target.project, "data", "app.sqlite3", 65_536)?;
        compose::register_boot(db, target.vm, generation, 1)?;
        Ok(generation)
    })?;
    #[cfg(windows)]
    for file in [
        dir.path(),
        &dir.path().join("activity.lock"),
        &dir.path().join("activity.sqlite3"),
    ] {
        crate::dashboard::tests::set_owner_private(file);
    }
    Ok((dir, store, target, generation))
}

/// Holds `lock` on a second connection to the VM store, then releases it
/// after a short delay on another thread.
fn hold_then_release(dir: &Path, lock: &str) -> Result<std::thread::JoinHandle<Result<()>>> {
    let other = Connection::open(dir.join("activity.sqlite3"))?;
    other.busy_timeout(Duration::ZERO)?;
    other.execute_batch(lock)?;
    // A deferred transaction holds its shared lock only after a read.
    other.query_row("SELECT count(*) FROM sqlite_schema", [], |row| {
        row.get::<_, i64>(0)
    })?;
    Ok(std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        other.execute_batch("COMMIT")?;
        Ok(())
    }))
}

#[test]
fn owner_store_sets_the_shared_busy_timeout() -> Result<()> {
    let (dir, controller, _, _) = backup_owner_fixture()?;
    drop(controller);
    for write in [false, true] {
        let owner = VmStore::open_for_backup_owner(dir.path(), write)?;
        let timeout: i64 = owner.read_backup_owner(|db| {
            Ok(db.pragma_query_value(None, "busy_timeout", |row| row.get(0))?)
        })?;
        assert_eq!(timeout, 250);
    }
    Ok(())
}

#[test]
fn owner_store_read_waits_for_a_brief_write_lock() -> Result<()> {
    let (dir, controller, _, _) = backup_owner_fixture()?;
    drop(controller);
    let release = hold_then_release(dir.path(), "BEGIN EXCLUSIVE")?;
    // Opening reads the schema version, so it must wait for the writer.
    let owner = VmStore::open_for_backup_owner(dir.path(), false)?;
    let rows = owner.read_backup_owner(|db| compose::owner_backups(db, None))?;
    assert!(rows.is_empty());
    release.join().unwrap()
}

#[test]
fn owner_store_write_waits_for_a_brief_dashboard_read() -> Result<()> {
    let (dir, controller, _, _) = backup_owner_fixture()?;
    drop(controller);
    let owner = VmStore::open_for_backup_owner(dir.path(), true)?;
    let release = hold_then_release(dir.path(), "BEGIN")?;
    // Committing a change needs the exclusive lock the reader blocks.
    owner.transact(|tx| {
        tx.execute_batch("CREATE TABLE contention_probe(x); DROP TABLE contention_probe;")?;
        Ok(())
    })?;
    release.join().unwrap()
}

#[test]
fn future_vm_version_leaves_state_unchanged() {
    let dir = private_temp();
    let db = v5_fixture(dir.path());
    db.pragma_update(None, "user_version", VM_SCHEMA_VERSION + 1)
        .unwrap();
    drop(db);
    let path = dir.path().join("activity.sqlite3");
    let before = fs::read(&path).unwrap();
    let error = VmStore::open(dir.path(), NOW).err().unwrap();
    assert_eq!(error.to_string(), "unsupported VM state version");
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn general_and_service_profiles_keep_activity_schema() {
    for open in [
        super::super::Activity::open,
        super::super::Activity::open_service_fixture,
    ] {
        let dir = private_temp();
        drop(open(dir.path()).unwrap());
        let path = dir.path().join("activity.sqlite3");
        let before = fs::read(&path).unwrap();
        assert!(VmStore::open(dir.path(), NOW).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        drop(open(dir.path()).unwrap());
        let db = open_sqlite(&path).unwrap();
        assert_eq!(count(&db, "PRAGMA user_version", []).unwrap(), 6);
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM sqlite_schema WHERE name GLOB 'vm_*'",
                []
            )
            .unwrap(),
            0
        );
    }
}

#[test]
fn substituted_sqlite_main_refuses_before_reconciliation() {
    let original = private_temp();
    let replacement = private_temp();
    let paths = [&original, &replacement].map(|dir| {
        drop(v5_fixture(dir.path()));
        let path = dir.path().join("activity.sqlite3");
        let before = fs::read(&path).unwrap();
        (path, before)
    });

    let other_path = replacement.path().join("activity.sqlite3");
    let parked = original.path().join("parked.sqlite3");
    let result = VmStore::open_inner(original.path(), NOW, |path| {
        #[cfg(unix)]
        {
            // Put both names back before returning, so a before/after
            // pathname-only check would accept the substituted connection.
            fs::rename(path, &parked)?;
            fs::rename(&other_path, path)?;
            let opened = open_sqlite(path)?;
            fs::rename(path, &other_path)?;
            fs::rename(&parked, path)?;
            Ok(opened)
        }
        #[cfg(windows)]
        {
            // The retained guard denies rename here. Present a connection
            // to the other database to exercise the independent handle check.
            let error = fs::rename(path, &parked).unwrap_err();
            assert_eq!(
                error.raw_os_error(),
                Some(
                    i32::try_from(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION).unwrap()
                )
            );
            open_sqlite(&other_path)
        }
    });
    let Err(error) = result else {
        panic!("SQLite opened an unexpected main database");
    };
    assert_eq!(
        error.to_string(),
        "SQLite VM main database identity changed"
    );
    for (path, before) in paths {
        assert_eq!(fs::read(&path).unwrap(), before);
        let raw = open_sqlite(&path).unwrap();
        assert_eq!(count(&raw, "PRAGMA user_version", []).unwrap(), 5);
        assert_eq!(
            count(
                &raw,
                "SELECT status FROM vm_operations WHERE activity_id=11",
                []
            )
            .unwrap(),
            0
        );
    }
}

/// Child half of the POSIX lock probe. A lock owned by this process never
/// conflicts with itself, so a separate process must ask for the conflict.
#[cfg(unix)]
#[test]
fn fcntl_probe_child() {
    use rustix::{
        fs::{FlockOperation, fcntl_lock},
        io::Errno,
    };
    let (Some(path), Some(out)) = (
        std::env::var_os("ARX_FCNTL_PROBE"),
        std::env::var_os("ARX_FCNTL_PROBE_OUT"),
    ) else {
        return;
    };
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let state = match fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => "free",
        Err(Errno::AGAIN | Errno::ACCESS) => "held",
        Err(error) => panic!("unexpected fcntl probe error: {error}"),
    };
    fs::write(out, state).unwrap();
}

/// Report whether another process can take a whole-file POSIX write lock.
#[cfg(unix)]
fn fcntl_probe(path: &Path, out: &Path) -> String {
    let _ = fs::remove_file(out);
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::vm::tests::fcntl_probe_child",
            "--test-threads=1",
        ])
        .env("ARX_FCNTL_PROBE", path)
        .env("ARX_FCNTL_PROBE_OUT", out)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "fcntl probe child failed: {status}");
    // A missing file means the filter matched no probe, never a pass.
    fs::read_to_string(out).unwrap()
}

#[cfg(unix)]
#[test]
fn custody_verification_keeps_the_process_fcntl_lock() -> Result<()> {
    use rustix::fs::{FlockOperation, fcntl_lock};
    let dir = private_temp();
    let probe_dir = tempfile::tempdir()?;
    let out = probe_dir.path().join("probe");
    let (_db, custody) = open_custody_sqlite(dir.path(), "release")?;
    let path = dir.path().join("release.sqlite3");
    let writer = fs::OpenOptions::new().read(true).write(true).open(&path)?;
    fcntl_lock(&writer, FlockOperation::NonBlockingLockExclusive)?;
    assert_eq!(fcntl_probe(&path, &out), "held");

    custody.verify(dir.path(), "release")?;
    assert_eq!(fcntl_probe(&path, &out), "held");

    // The probe sees a dropped lock: opening and closing any second
    // descriptor for the inode releases every lock this process holds.
    drop(fs::File::open(&path)?);
    assert_eq!(fcntl_probe(&path, &out), "free");
    Ok(())
}

#[cfg(unix)]
#[test]
fn vm_store_custody_check_inside_a_transaction_keeps_sqlite_locks() -> Result<()> {
    let dir = private_temp();
    let probe_dir = tempfile::tempdir()?;
    let out = probe_dir.path().join("probe");
    let path = dir.path().join("activity.sqlite3");
    let store = VmStore::open(dir.path(), NOW)?;
    assert_eq!(fcntl_probe(&path, &out), "free");
    store.transact(|_| {
        // BEGIN IMMEDIATE holds SQLite's RESERVED lock on the main database file.
        assert_eq!(fcntl_probe(&path, &out), "held");
        store.verify_custody(dir.path())?;
        assert_eq!(fcntl_probe(&path, &out), "held");
        Ok(())
    })?;
    assert_eq!(fcntl_probe(&path, &out), "free");
    Ok(())
}

#[test]
fn custody_verification_refuses_a_hard_link() -> Result<()> {
    let dir = private_temp();
    let (_db, custody) = open_custody_sqlite(dir.path(), "release")?;
    custody.verify(dir.path(), "release")?;
    let path = dir.path().join("release.sqlite3");
    let linked = fs::hard_link(&path, dir.path().join("release-link.sqlite3")).is_ok();
    // Windows may refuse the link while custody is held; Unix must allow it.
    assert!(linked || cfg!(windows));
    if linked {
        assert!(custody.verify(dir.path(), "release").is_err());
    }
    Ok(())
}

#[test]
fn custody_verification_refuses_a_replaced_file() -> Result<()> {
    let dir = private_temp();
    let (_db, custody) = open_custody_sqlite(dir.path(), "release")?;
    let path = dir.path().join("release.sqlite3");
    let renamed = fs::rename(&path, dir.path().join("release-aside.sqlite3")).is_ok();
    // Windows custody handles deny replacement outright.
    assert!(renamed || cfg!(windows));
    if !renamed {
        return Ok(());
    }
    drop(open_custody_sqlite(dir.path(), "fresh")?);
    fs::rename(dir.path().join("fresh.sqlite3"), &path)?;
    assert!(custody.verify(dir.path(), "release").is_err());
    Ok(())
}

#[test]
fn custody_verification_refuses_a_symlink_to_the_held_file() -> Result<()> {
    let dir = private_temp();
    let (_db, custody) = open_custody_sqlite(dir.path(), "release")?;
    for name in ["lock", "sqlite3"] {
        let target = dir.path().join(format!("release.{name}"));
        let link = dir.path().join(format!("alias.{name}"));
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link)?;
        // Unprivileged Windows accounts cannot create symbolic links.
        #[cfg(windows)]
        if std::os::windows::fs::symlink_file(&target, &link).is_err() {
            return Ok(());
        }
    }
    // The link resolves to the held inode, so only an unfollowed check refuses it.
    assert!(custody.verify(dir.path(), "alias").is_err());
    custody.verify(dir.path(), "release")?;
    Ok(())
}
