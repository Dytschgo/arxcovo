use super::*;
use anyhow::Context;
use std::ffi::OsString;

#[path = "drive_tests.rs"]
mod drive_tests;

#[test]
fn backup_retirement_cli_checks_arguments_before_opening_state() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let state = fixture.path().join("missing-state");
    let backup_root = fixture.path().join("missing-backups");
    let root = backup_root.to_str().context("fixture path is not UTF-8")?;
    let id = hex::encode([0x21; 16]);
    let cases: &[(&str, &[&str], i32)] = &[
        ("--state-dir", &["--list"], 1),
        (
            "--state-dir",
            &["--backup-root", root, "--backup-id", &id],
            1,
        ),
        ("--state", &["--list"], 2),
        ("--state-dir", &["--delete"], 2),
        ("--state-dir", &["--list", "extra"], 2),
        ("--state-dir", &["--root", root, "--backup-id", &id], 2),
        ("--state-dir", &["--backup-root", root, "--id", &id], 2),
        (
            "--state-dir",
            &["--backup-root", root, "--backup-id", "21"],
            2,
        ),
        ("--state-dir", &["--backup-root", root, "--backup-id"], 2),
        ("--state-dir", &[], 2),
    ];
    for &(flag, tail, code) in cases {
        let mut args = vec![OsString::from(flag), state.as_os_str().to_owned()];
        args.extend(tail.iter().map(OsString::from));
        assert_eq!(backup_retire_cli(&args), code, "{flag} {tail:?}");
        assert!(fs::read_dir(fixture.path())?.next().is_none());
    }
    Ok(())
}

#[test]
fn custody_only_initialization_creates_missing_namespace_directories() -> Result<()> {
    let state = tempfile::tempdir()?;
    for (missing, present) in [("staging", "settled"), ("settled", "staging")] {
        let root = crate::mcp::vm::tests::backup_fixture_root();
        let missing = root.path().join(missing);
        let sentinel = root.path().join(present).join("existing");
        fs::remove_dir(&missing)?;
        fs::write(&sentinel, b"existing namespace")?;

        let error = ManagedBackupDir::open(root.path(), state.path(), None, false)
            .err()
            .expect("owner maintenance must require an existing namespace");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::NotFound)
        );
        assert!(!missing.exists());
        assert_eq!(fs::read(&sentinel)?, b"existing namespace");

        // The initializing route creates the directory. The subsequent owner
        // check can still refuse it on hosts where the default owner is a group.
        let initialized = ManagedBackupDir::new(root.path(), state.path(), None);
        #[cfg(windows)]
        if let Err(error) = initialized {
            assert_eq!(error.to_string(), "owner mismatch");
        }
        #[cfg(unix)]
        initialized?;
        assert!(fs::symlink_metadata(&missing)?.is_dir());
        assert_eq!(fs::read(&sentinel)?, b"existing namespace");
    }
    Ok(())
}

#[test]
fn custody_rejects_overlap_with_both_protected_roots_before_initializing() -> Result<()> {
    let root = crate::mcp::vm::tests::backup_fixture_root();
    let separate = tempfile::tempdir()?;
    let staging = root.path().join("staging");
    let settled = root.path().join("settled");
    fs::remove_dir(&staging)?;
    fs::remove_dir(&settled)?;
    let nested = root.path().join("nested");
    fs::create_dir(&nested)?;

    for protected in [root.path(), &nested, root.path().parent().unwrap()] {
        for (state, secret) in [(protected, None), (separate.path(), Some(protected))] {
            let error = ManagedBackupDir::new(root.path(), state, secret)
                .err()
                .expect("overlap must be refused");
            assert_eq!(
                error.to_string(),
                "Compose backup root overlaps protected directory"
            );
            assert!(!staging.exists() && !settled.exists());
        }
    }
    Ok(())
}

#[cfg(any(unix, all(windows, target_arch = "x86_64")))]
#[test]
fn custody_refuses_linked_namespaces_and_leaves_the_targets_untouched() -> Result<()> {
    let root = crate::mcp::vm::tests::backup_fixture_root();
    let target = crate::mcp::vm::tests::backup_fixture_root();
    let state = tempfile::tempdir()?;
    let linked = root.path().join("staging");
    let target = target.path().join("staging");
    fs::remove_dir(&linked)?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &linked)?;
    #[cfg(windows)]
    {
        let link = linked
            .to_str()
            .context("fixture path is not UTF-8")?
            .replace('/', "\\");
        let target = target
            .to_str()
            .context("fixture path is not UTF-8")?
            .replace('/', "\\");
        crate::vm::windows::fixture_junction(
            &link,
            target.strip_prefix(r"\\?\").unwrap_or(&target),
        );
    }
    let sentinel = target.join("keep");
    fs::write(&sentinel, b"outside the backup root")?;
    assert!(directory_handle(&linked).is_err());

    let error = ManagedBackupDir::new(root.path(), state.path(), None)
        .err()
        .expect("a linked namespace must be refused");
    assert_eq!(
        error.to_string(),
        "Compose backup subdir is not a real directory"
    );

    // Model an observed path that no longer agrees with the held directory.
    // Keep the leaf in the real staging directory to detect premature cleanup.
    let live = crate::mcp::vm::tests::backup_fixture_root();
    let mut managed = ManagedBackupDir::new(live.path(), state.path(), None)?;
    let operation = [0x30; 16];
    let mut writer = managed.begin_staging(operation)?;
    writer.write_chunk(b"attributed staging bytes")?;
    let witness = writer.witness();
    drop(writer);
    let staging = managed.staging_path(operation)?;
    managed.settled_dir = linked;
    let error = managed
        .cleanup_partial_staging(operation, [0x31; 16], Some(witness))
        .expect_err("cleanup must check both namespace paths before removing leaves");
    assert_eq!(error.to_string(), "reparse point or symlink refused");
    assert_eq!(fs::read(&staging)?, b"attributed staging bytes");
    assert_eq!(fs::read(&sentinel)?, b"outside the backup root");
    assert_eq!(fs::read_dir(&target)?.count(), 1);
    Ok(())
}

#[test]
fn custody_cleanup_requires_a_witness_from_the_current_namespace() -> Result<()> {
    let root = crate::mcp::vm::tests::backup_fixture_root();
    let other = crate::mcp::vm::tests::backup_fixture_root();
    let state = tempfile::tempdir()?;
    let managed = ManagedBackupDir::new(root.path(), state.path(), None)?;
    let other = ManagedBackupDir::new(other.path(), state.path(), None)?;
    let operation = [0x40; 16];
    let backup = [0x41; 16];
    let contents = b"keep existing backup bytes";
    let mut writer = managed.begin_staging(operation)?;
    writer.write_chunk(contents)?;
    let witness = writer.witness();
    drop(writer);
    let staging = managed.staging_path(operation)?;
    let settled = managed.settled_path(backup)?;
    fs::hard_link(&staging, &settled)?;
    let foreign = HostFileWitness {
        directory_id: other.namespace.id,
        ..witness
    };
    assert_ne!(witness.directory_id, foreign.directory_id);

    for evidence in [None, Some(foreign)] {
        assert!(!managed.cleanup_partial_staging(operation, backup, evidence)?);
        assert_eq!(fs::read(&staging)?, contents);
        assert_eq!(fs::read(&settled)?, contents);
    }
    Ok(())
}

#[test]
fn custody_reconciliation_retains_charge_until_both_leaves_are_gone() -> Result<()> {
    use crate::store::vm::{backup_owner_fixture, disk_bytes};

    const NOW: i64 = 1_800_000_000_000;

    let (state, db, target, generation) = backup_owner_fixture()?;
    let root = crate::mcp::vm::tests::backup_fixture_root();
    let managed = Arc::new(ManagedBackupDir::new(root.path(), state.path(), None)?);
    let charge = || db.transact(|tx| disk_bytes(tx)?.context("fixture charge unavailable"));
    let before = charge()?;
    let intent = db
        .transact(|tx| {
            store::admit_backup(
                tx,
                "alice",
                &target,
                crate::vm::RequestId {
                    key: [3; 16],
                    issued_at_ms: NOW,
                },
                generation,
                1,
                NOW,
                |_, _| Ok(Ok(())),
            )
        })?
        .expect("first backup must be admitted");
    let writer = managed.begin_staging(intent.id)?;
    let witness = writer.witness();
    drop(writer);
    db.transact(|tx| {
        store::record_backup_staging_identity(
            tx,
            intent.backup_id,
            witness.identity.volume,
            witness.directory_id,
            witness.identity.file,
        )?;
        store::settle_backup_failed(tx, &intent, "fixture_interruption", true, false, NOW)
    })?;

    let staging = managed.staging_path(intent.id)?;
    let settled = managed.settled_path(intent.backup_id)?;
    let saved = staging.with_extension("original");
    fs::hard_link(&staging, &saved)?;
    fs::write(&settled, b"foreign identity")?;
    let retained = charge()?;
    assert!(retained > before);
    let host = BackupHost::default();
    assert_eq!(host.set_custody(&db, managed.clone())?, 0);
    assert_eq!(charge()?, retained);
    assert!(!staging.exists());
    assert_eq!(fs::read(&settled)?, b"foreign identity");

    fs::remove_file(&settled)?;
    fs::rename(&saved, &settled)?;
    assert_eq!(host.reconcile_partials(&db)?, 1);
    assert_eq!(charge()?, before);
    assert!(!settled.exists());
    assert_eq!(host.reconcile_partials(&db)?, 0);
    Ok(())
}

#[cfg(windows)]
#[test]
fn custody_cleanup_distinguishes_a_held_leaf_from_an_absent_leaf() -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;

    let root = crate::mcp::vm::tests::backup_fixture_root();
    let state = tempfile::tempdir()?;
    let managed = ManagedBackupDir::new(root.path(), state.path(), None)?;
    let _second_staging_handle = directory_handle(&managed.staging_dir)?;
    let operation = [0x51; 16];
    let mut writer = managed.begin_staging(operation)?;
    writer.write_chunk(b"held backup leaf")?;
    let witness = writer.witness();
    drop(writer);
    let path = managed.staging_path(operation)?;
    let held = OpenOptions::new().read(true).share_mode(0).open(&path)?;
    let directory = &managed.namespace.staging;
    assert!(!remove_verified(directory, &path, witness, || panic!(
        "held leaf verified"
    ))?);
    drop(held);
    assert_eq!(fs::read(&path)?, b"held backup leaf");
    assert!(remove_verified(directory, &path, witness, || {})?);
    assert!(remove_verified(directory, &path, witness, || panic!(
        "absent leaf verified"
    ))?);
    assert!(!path.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn custody_cleanup_preserves_a_foreign_leaf_in_the_interrupted_cleanup_slot() -> Result<()> {
    let root = crate::mcp::vm::tests::backup_fixture_root();
    let state = tempfile::tempdir()?;
    let managed = ManagedBackupDir::new(root.path(), state.path(), None)?;
    let operation = [0x61; 16];
    let mut writer = managed.begin_staging(operation)?;
    writer.write_chunk(b"attributed backup leaf")?;
    let witness = writer.witness();
    drop(writer);
    let path = managed.staging_path(operation)?;
    let slot = managed
        .staging_dir
        .join(format!(".cleanup-{}.part", hex::encode(operation)));
    fs::create_dir(&slot)?;
    let isolated = slot.join("leaf");
    fs::write(&isolated, b"foreign backup leaf")?;
    let directory = &managed.namespace.staging;
    assert!(!remove_verified(directory, &path, witness, || panic!(
        "foreign leaf verified"
    ))?);
    assert_eq!(fs::read(&isolated)?, b"foreign backup leaf");
    assert_eq!(fs::read(&path)?, b"attributed backup leaf");

    fs::rename(&path, &isolated)?;
    assert!(remove_verified(directory, &path, witness, || panic!(
        "source path was empty"
    ))?);
    assert!(!path.exists());
    assert!(!slot.exists());
    Ok(())
}

fn make_valid_portable_sqlite(dir: &Path) -> (Vec<u8>, [u8; 32]) {
    let vol = dir.join("vol");
    let stage = dir.join("stage");
    fs::create_dir_all(&vol).unwrap();
    fs::create_dir_all(&stage).unwrap();
    let db = vol.join("app.sqlite3");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);
             INSERT INTO kv VALUES ('a', 'wal_value');",
    )
    .unwrap();
    let out = stage.join("out.sqlite3");
    let meta = arx_guest::compose_backup::backup_sqlite_online(
        &vol,
        "app.sqlite3",
        &out,
        MAX_BACKUP_BYTES,
        std::time::Instant::now() + Duration::from_secs(15),
    )
    .unwrap();
    drop(conn);
    let bytes = fs::read(&out).unwrap();
    assert_eq!(&bytes[18..20], &[1, 1]);
    let mut sha = [0u8; 32];
    hex::decode_to_slice(&meta.digest, &mut sha).unwrap();
    (bytes, sha)
}

#[test]
fn attributed_cleanup_preserves_concurrent_replacement() {
    let root = crate::mcp::vm::tests::backup_fixture_root();
    let state = tempfile::tempdir().unwrap();
    let managed = ManagedBackupDir::new(root.path(), state.path(), None).unwrap();
    let op = [19; 16];
    let writer = managed.begin_staging(op).unwrap();
    let witness = writer.witness();
    drop(writer);
    let leaf = managed.staging_path(op).unwrap();
    let saved = leaf.with_extension("saved");
    let removed = remove_verified(&managed.namespace.staging, &leaf, witness, || {
        let rename = fs::rename(&leaf, &saved);
        #[cfg(windows)]
        assert!(rename.is_err(), "delete handle must exclude rename");
        #[cfg(unix)]
        assert!(rename.is_ok());
        if rename.is_ok() {
            fs::write(&leaf, b"replacement").unwrap();
        }
    })
    .unwrap();
    #[cfg(windows)]
    assert!(removed && !leaf.exists());
    #[cfg(unix)]
    {
        assert!(!removed);
        assert_eq!(fs::read(leaf).unwrap(), b"replacement");
    }
}

#[test]
fn managed_backup_dir_enforces_size_exclusive_leaf_held_handle_and_restore_disjointness() {
    let state_root = tempfile::tempdir().unwrap();
    let backup_root = crate::mcp::vm::tests::backup_fixture_root();
    let src_dir = tempfile::tempdir().unwrap();
    let restore_dir = tempfile::tempdir().unwrap();

    let (bytes, sha) = make_valid_portable_sqlite(src_dir.path());
    let mut managed = ManagedBackupDir::new(backup_root.path(), state_root.path(), None).unwrap();

    // 1. Mismatched expected_size fails finish_and_publish even when the
    // written bytes are a valid portable SQLite file whose digest matches
    // expected_sha256 (kills size-check bypasses independently of quick_check).
    let op_short = [0x11; 16];
    let b_short = [0x12; 16];
    let mut w_short = managed.begin_staging(op_short).unwrap();
    let short_witness = w_short.witness();
    w_short.write_chunk(&bytes).unwrap();
    let err = w_short
        .finish_and_publish(b_short, bytes.len() as u64 + 4096, sha)
        .err()
        .expect("size mismatch must fail");
    assert_eq!(err, PublishError::PrePublish);
    assert!(
        managed
            .cleanup_partial_staging(op_short, b_short, Some(short_witness))
            .unwrap()
    );
    assert!(!managed.staging_path(op_short).unwrap().exists());
    assert!(!managed.settled_path(b_short).unwrap().exists());

    // 2. Pre-existing settled leaf refuses publish with PostPublishUncertain,
    // preserves the foreign file, and attributed cleanup refuses to delete
    // the foreign-identity settled leaf.
    let op_occ = [0x21; 16];
    let b_occ = [0x22; 16];
    let foreign_settled = managed.settled_path(b_occ).unwrap();
    fs::write(&foreign_settled, b"foreign-settled-bytes").unwrap();
    let mut w_occ = managed.begin_staging(op_occ).unwrap();
    let occ_witness = w_occ.witness();
    w_occ.write_chunk(&bytes).unwrap();
    let occ_err = w_occ
        .finish_and_publish(b_occ, bytes.len() as u64, sha)
        .err()
        .expect("occupied settled leaf must fail");
    assert_eq!(occ_err, PublishError::PostPublishUncertain);
    assert_eq!(
        fs::read(&foreign_settled).unwrap(),
        b"foreign-settled-bytes"
    );
    // Reconciler removes the attributed staging leaf, refuses to delete the
    // foreign settled leaf (identity mismatch), and returns false (stays charged).
    assert!(
        !managed
            .cleanup_partial_staging(op_occ, b_occ, Some(occ_witness))
            .unwrap()
    );
    assert_eq!(
        fs::read(&foreign_settled).unwrap(),
        b"foreign-settled-bytes"
    );

    // 3. Normal publish holds the file open through commit, verifies identity
    // equality, and removes the staging leaf only when finish_committed runs.
    let op_ok = [0x31; 16];
    let b_ok = [0x32; 16];
    let mut w_ok = managed.begin_staging(op_ok).unwrap();
    let ok_staging_witness = w_ok.witness();
    w_ok.write_chunk(&bytes).unwrap();
    let published = w_ok
        .finish_and_publish(b_ok, bytes.len() as u64, sha)
        .expect("publish should succeed");
    assert_eq!(published.witness.identity, ok_staging_witness.identity);
    let settled_path = managed.settled_path(b_ok).unwrap();
    assert!(settled_path.exists());
    #[cfg(windows)]
    {
        // While the handle is held, external write and delete are denied
        // while read-only inspection succeeds.
        assert!(OpenOptions::new().write(true).open(&settled_path).is_err());
        assert!(fs::remove_file(&settled_path).is_err());
        assert!(open_readonly_no_reparse(&settled_path).is_ok());
    }
    published.hold.finish_committed();
    assert!(!managed.staging_path(op_ok).unwrap().exists());
    assert!(settled_path.exists());

    // 4. Offline restore refuses target inside backup root and existing target
    // leaf, and leaves settled leaf bytes and identity unchanged.
    let nested = backup_root.path().join("nested-restore");
    fs::create_dir_all(&nested).unwrap();
    assert!(
        managed
            .verify_offline_restore(b_ok, &nested, "bad.sqlite3", sha, MAX_BACKUP_BYTES)
            .is_err()
    );
    let settled_id_before =
        file_identity(&open_readonly_no_reparse(&settled_path).unwrap()).unwrap();
    let report = managed
        .verify_offline_restore(
            b_ok,
            restore_dir.path(),
            "ok.sqlite3",
            sha,
            MAX_BACKUP_BYTES,
        )
        .unwrap();
    assert_eq!(report.size_bytes, bytes.len() as u64);
    assert!(
        managed
            .verify_offline_restore(
                b_ok,
                restore_dir.path(),
                "ok.sqlite3",
                sha,
                MAX_BACKUP_BYTES
            )
            .is_err()
    );
    let settled_id_after =
        file_identity(&open_readonly_no_reparse(&settled_path).unwrap()).unwrap();
    assert_eq!(settled_id_before, settled_id_after);
    assert_eq!(fs::read(&settled_path).unwrap(), bytes);

    // 5. Unpublished settled leaf whose identity matches recorded witness IS
    // removed by attributed cleanup (simulating commit failure after link).
    let op_crash = [0x41; 16];
    let b_crash = [0x42; 16];
    let mut w_crash = managed.begin_staging(op_crash).unwrap();
    w_crash.write_chunk(&bytes).unwrap();
    let crashed = w_crash
        .finish_and_publish(b_crash, bytes.len() as u64, sha)
        .unwrap();
    let crashed_witness = crashed.witness;
    drop(crashed.hold); // Drop without finish_committed (commit failed).
    assert!(managed.settled_path(b_crash).unwrap().exists());
    assert!(managed.staging_path(op_crash).unwrap().exists());
    assert!(
        managed
            .cleanup_partial_staging(op_crash, b_crash, Some(crashed_witness))
            .unwrap()
    );
    assert!(!managed.settled_path(b_crash).unwrap().exists());
    assert!(!managed.staging_path(op_crash).unwrap().exists());
    managed.publish_link = |_, _, _| Err(std::io::ErrorKind::Unsupported.into());
    let mut writer = managed.begin_staging(op_crash).unwrap();
    let witness = writer.witness();
    writer.write_chunk(&bytes).unwrap();
    assert_eq!(
        writer
            .finish_and_publish(b_crash, bytes.len() as u64, sha)
            .err(),
        Some(PublishError::HardLinkUnavailable)
    );
    assert!(!managed.settled_path(b_crash).unwrap().exists());
    assert!(
        managed
            .cleanup_partial_staging(op_crash, b_crash, Some(witness))
            .unwrap()
    );
}
