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

fn assert_managed_backup_crash_and_hardlink_cleanup(
    managed: &mut ManagedBackupDir,
    bytes: &[u8],
    sha: [u8; 32],
) {
    let op_crash = [0x41; 16];
    let b_crash = [0x42; 16];
    let mut w_crash = managed.begin_staging(op_crash).unwrap();
    w_crash.write_chunk(bytes).unwrap();
    let crashed = w_crash
        .finish_and_publish(b_crash, bytes.len() as u64, sha)
        .unwrap();
    let crashed_witness = crashed.witness;
    drop(crashed.hold);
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
    writer.write_chunk(bytes).unwrap();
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
        assert!(OpenOptions::new().write(true).open(&settled_path).is_err());
        assert!(fs::remove_file(&settled_path).is_err());
        assert!(open_readonly_no_reparse(&settled_path).is_ok());
    }
    published.hold.finish_committed();
    assert!(!managed.staging_path(op_ok).unwrap().exists());
    assert!(settled_path.exists());

    // 4. Offline restore refuses target inside backup root and existing target
    // leaf, and leaves settled leaf bytes and identity unchanged.
    assert_managed_backup_offline_restore(
        &managed,
        backup_root.path(),
        restore_dir.path(),
        b_ok,
        &settled_path,
        &bytes,
        sha,
    );

    // 5. Unpublished settled leaf whose identity matches recorded witness IS
    // removed by attributed cleanup (simulating commit failure after link).
    assert_managed_backup_crash_and_hardlink_cleanup(&mut managed, &bytes, sha);
}

fn assert_managed_backup_offline_restore(
    managed: &ManagedBackupDir,
    backup_root: &Path,
    restore_dir: &Path,
    b_ok: [u8; 16],
    settled_path: &Path,
    bytes: &[u8],
    sha: [u8; 32],
) {
    let nested = backup_root.join("nested-restore");
    fs::create_dir_all(&nested).unwrap();
    assert!(
        managed
            .verify_offline_restore(b_ok, &nested, "bad.sqlite3", sha, MAX_BACKUP_BYTES)
            .is_err()
    );
    let settled_id_before =
        file_identity(&open_readonly_no_reparse(settled_path).unwrap()).unwrap();
    let report = managed
        .verify_offline_restore(b_ok, restore_dir, "ok.sqlite3", sha, MAX_BACKUP_BYTES)
        .unwrap();
    assert_eq!(report.size_bytes, bytes.len() as u64);
    assert!(
        managed
            .verify_offline_restore(b_ok, restore_dir, "ok.sqlite3", sha, MAX_BACKUP_BYTES)
            .is_err()
    );
    let settled_id_after = file_identity(&open_readonly_no_reparse(settled_path).unwrap()).unwrap();
    assert_eq!(settled_id_before, settled_id_after);
    assert_eq!(fs::read(settled_path).unwrap(), bytes);
}

#[cfg(target_os = "linux")]
fn assert_fd_has_cloexec(target: &Path) -> Result<()> {
    let want = fs::canonicalize(target)?;
    let cloexec = u32::try_from(libc::O_CLOEXEC)?;
    let mut found = false;
    for entry in fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        let Ok(link) = fs::read_link(entry.path()) else {
            continue;
        };
        if link == want {
            let info = fs::read_to_string(Path::new("/proc/self/fdinfo").join(entry.file_name()))?;
            let flags_line = info
                .lines()
                .find_map(|line| line.strip_prefix("flags:"))
                .context("missing flags line in /proc/self/fdinfo")?;
            let flags = u32::from_str_radix(flags_line.trim(), 8)?;
            assert_ne!(
                flags & cloexec,
                0,
                "expected O_CLOEXEC on open descriptor for {}",
                want.display()
            );
            found = true;
        }
    }
    assert!(found, "expected an open descriptor for {}", want.display());
    Ok(())
}

#[test]
fn custody_namespace_id_and_abort_cleanup_verify_staging_custody() -> Result<()> {
    let root = crate::mcp::vm::tests::backup_fixture_root();
    let other_root = crate::mcp::vm::tests::backup_fixture_root();
    let state = tempfile::tempdir()?;
    let managed = ManagedBackupDir::new(root.path(), state.path(), None)?;
    let other = ManagedBackupDir::new(other_root.path(), state.path(), None)?;

    let namespace_id = BackupCustody::namespace_id(&managed)
        .context("managed backup directory must report its namespace ID")?;
    let other_id = BackupCustody::namespace_id(&other)
        .context("distinct backup directory must report its namespace ID")?;
    assert_eq!(namespace_id, managed.namespace.id);
    assert_ne!(namespace_id, Id::default());
    assert_ne!(namespace_id, other_id);

    let op_clean = [0x71; 16];
    let mut writer = managed.begin_staging(op_clean)?;
    assert_eq!(writer.witness().directory_id, namespace_id);
    writer.write_chunk(b"aborted staging payload")?;
    let clean_path = managed.staging_path(op_clean)?;
    let dup = managed
        .begin_staging(op_clean)
        .err()
        .expect("duplicate exclusive staging open must fail");
    assert_eq!(
        dup.downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::AlreadyExists)
    );
    #[cfg(target_os = "linux")]
    assert_fd_has_cloexec(&clean_path)?;
    assert!(writer.abort_and_cleanup()?);
    assert!(!clean_path.exists());

    let op_blocked = [0x72; 16];
    let mut blocked_writer = managed.begin_staging(op_blocked)?;
    blocked_writer.write_chunk(b"blocked staging payload")?;
    let blocked_path = managed.staging_path(op_blocked)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
        let held = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&blocked_path)?;
        assert!(!blocked_writer.abort_and_cleanup()?);
        drop(held);
        assert_eq!(fs::read(&blocked_path)?, b"blocked staging payload");
    }
    #[cfg(unix)]
    {
        let saved = blocked_path.with_extension("saved");
        fs::rename(&blocked_path, &saved)?;
        fs::write(&blocked_path, b"foreign staging replacement")?;
        assert!(!blocked_writer.abort_and_cleanup()?);
        assert_eq!(fs::read(&blocked_path)?, b"foreign staging replacement");
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn custody_remove_verified_refuses_non_symlink_reparse_leaf_even_with_matching_identity()
-> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::process::Command;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    };

    let root = crate::mcp::vm::tests::backup_fixture_root();
    let state = tempfile::tempdir()?;
    let managed = ManagedBackupDir::new(root.path(), state.path(), None)?;
    let leaf = managed.staging_dir.join("reparse-leaf.part");

    // Bind an AF_UNIX socket inside staging_dir and exit without disposing so
    // the NTFS IO_REPARSE_TAG_AF_UNIX reparse point remains on disk. Its Rust
    // Metadata has is_file() == true while is_reparse(&meta) == true, isolating
    // `!meta.is_file() || is_reparse(&meta)` with a matching file identity.
    let status = Command::new("pwsh")
        .current_dir(&managed.staging_dir)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$s = [System.Net.Sockets.Socket]::new([System.Net.Sockets.AddressFamily]::Unix, [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Unspecified); $s.Bind([System.Net.Sockets.UnixDomainSocketEndPoint]::new('reparse-leaf.part')); [Environment]::Exit(0)",
        ])
        .status()
        .context("failed to launch pwsh to create AF_UNIX reparse point fixture")?;
    assert!(status.success(), "pwsh AF_UNIX fixture creation failed");

    let inspect = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&leaf)?;
    let meta = inspect.metadata()?;
    assert!(meta.is_file(), "AF_UNIX leaf must report is_file() == true");
    assert!(
        is_reparse(&meta),
        "AF_UNIX leaf must carry reparse attribute"
    );
    let witness = HostFileWitness {
        identity: file_identity(&inspect)?,
        directory_id: managed.namespace.id,
    };
    drop(inspect);

    assert!(!remove_verified(
        &managed.namespace.staging,
        &leaf,
        witness,
        || panic!("reparse leaf must be rejected before after_verify"),
    )?);
    assert!(
        fs::symlink_metadata(&leaf).is_ok(),
        "refused reparse leaf must remain intact"
    );
    fs::remove_file(&leaf)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn custody_remove_verified_checks_type_identity_and_symlinks_before_rename() -> Result<()> {
    let root = crate::mcp::vm::tests::backup_fixture_root();
    let state = tempfile::tempdir()?;
    let managed = ManagedBackupDir::new(root.path(), state.path(), None)?;
    let dir = &managed.namespace.staging;

    // 1. Foreign regular file must be rejected before after_verify/rename.
    let op = [0x62; 16];
    let mut writer = managed.begin_staging(op)?;
    writer.write_chunk(b"attributed leaf")?;
    let witness = writer.witness();
    drop(writer);
    let path = managed.staging_path(op)?;
    let saved = path.with_extension("saved");
    fs::rename(&path, &saved)?;
    fs::write(&path, b"foreign regular")?;
    assert!(!remove_verified(dir, &path, witness, || {
        panic!("foreign regular leaf must fail pre-rename check");
    })?);
    assert_eq!(fs::read(&path)?, b"foreign regular");

    // 2. Directory leaf with matching identity must be rejected before rename.
    let dir_leaf = managed.staging_dir.join("dir-leaf.part");
    fs::create_dir(&dir_leaf)?;
    let dir_handle = directory_handle(&dir_leaf)?;
    let dir_witness = HostFileWitness {
        identity: file_identity(&dir_handle)?,
        directory_id: managed.namespace.id,
    };
    drop(dir_handle);
    assert!(!remove_verified(dir, &dir_leaf, dir_witness, || {
        panic!("directory leaf must fail pre-rename check");
    })?);
    assert!(fs::symlink_metadata(&dir_leaf)?.is_dir());

    // 3. Symlink leaf pointing to the attributed file triggers ELOOP (non-NotFound),
    // must return Ok(false) without following the symlink or calling after_verify.
    fs::remove_file(&path)?;
    std::os::unix::fs::symlink(&saved, &path)?;
    assert!(!remove_verified(dir, &path, witness, || {
        panic!("symlink leaf must not pass verification");
    })?);
    assert!(fs::symlink_metadata(&path)?.file_type().is_symlink());
    assert_eq!(fs::read(&saved)?, b"attributed leaf");

    // 4. Symlink inside the interrupted cleanup slot must be rejected by O_NOFOLLOW.
    let op_slot = [0x64; 16];
    let slot_path = managed.staging_path(op_slot)?;
    let slot = managed
        .staging_dir
        .join(format!(".cleanup-{}.part", hex::encode(op_slot)));
    fs::create_dir(&slot)?;
    let slot_leaf = slot.join("leaf");
    std::os::unix::fs::symlink(&saved, &slot_leaf)?;
    assert!(
        remove_verified(dir, &slot_path, witness, || {
            panic!("cleanup-slot symlink must not reach after_verify");
        })
        .is_err()
    );
    assert!(fs::symlink_metadata(&slot_leaf)?.file_type().is_symlink());
    assert_eq!(fs::read(&saved)?, b"attributed leaf");

    // 5. Verified removal holds an O_CLOEXEC descriptor across after_verify.
    fs::remove_file(&path)?;
    fs::rename(&saved, &path)?;
    assert!(remove_verified(dir, &path, witness, || {
        #[cfg(target_os = "linux")]
        assert_fd_has_cloexec(&path).unwrap();
    })?);
    assert!(!path.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn custody_remove_verified_unlinks_restored_replacement_from_cleanup_slot() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let root = crate::mcp::vm::tests::backup_fixture_root();
    let state = tempfile::tempdir()?;
    let managed = ManagedBackupDir::new(root.path(), state.path(), None)?;
    let op = [0x63; 16];
    let mut writer = managed.begin_staging(op)?;
    writer.write_chunk(b"original leaf")?;
    let witness = writer.witness();
    drop(writer);
    let leaf = managed.staging_path(op)?;
    let saved = leaf.with_extension("saved");
    let slot_leaf = managed
        .staging_dir
        .join(format!(".cleanup-{}.part", hex::encode(op)))
        .join("leaf");

    let removed = remove_verified(&managed.namespace.staging, &leaf, witness, || {
        fs::rename(&leaf, &saved).unwrap();
        fs::write(&leaf, b"replacement").unwrap();
    })?;
    assert!(!removed);
    assert_eq!(fs::read(&leaf)?, b"replacement");
    assert!(
        fs::symlink_metadata(&slot_leaf).is_err(),
        "restored replacement must be unlinked from the cleanup slot"
    );
    assert_eq!(
        fs::symlink_metadata(&leaf)?.nlink(),
        1,
        "restored replacement must not keep a duplicate hard link in the cleanup slot"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn custody_remove_verified_keeps_the_attributed_leaf_when_the_cleanup_slot_is_unreadable()
-> Result<()> {
    // An interrupted cleanup slot whose entry cannot be inspected (here a
    // symlink refused by O_NOFOLLOW) is unknown state. Cleanup must stop before
    // it verifies, renames or deletes the attributed leaf, and it must report
    // the refusal instead of treating the slot as empty.
    let root = crate::mcp::vm::tests::backup_fixture_root();
    let state = tempfile::tempdir()?;
    let managed = ManagedBackupDir::new(root.path(), state.path(), None)?;
    let op = [0x65; 16];
    let mut writer = managed.begin_staging(op)?;
    writer.write_chunk(b"attributed leaf")?;
    let witness = writer.witness();
    drop(writer);
    let path = managed.staging_path(op)?;
    let decoy = state.path().join("decoy");
    fs::write(&decoy, b"decoy target")?;
    let slot_leaf = managed
        .staging_dir
        .join(format!(".cleanup-{}.part", hex::encode(op)))
        .join("leaf");
    fs::create_dir(slot_leaf.parent().context("slot")?)?;
    std::os::unix::fs::symlink(&decoy, &slot_leaf)?;

    let error = remove_verified(&managed.namespace.staging, &path, witness, || {
        panic!("an uninspectable cleanup slot must not reach verification");
    })
    .expect_err("an uninspectable cleanup slot must be refused");
    let error = error
        .downcast_ref::<std::io::Error>()
        .context("cleanup slot refusal must carry the OS error")?;
    assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
    assert_eq!(fs::read(&path)?, b"attributed leaf");
    assert!(fs::symlink_metadata(&slot_leaf)?.file_type().is_symlink());
    assert_eq!(fs::read(&decoy)?, b"decoy target");
    Ok(())
}

#[cfg(unix)]
fn run_retire_cli_with_pty(
    test_name: &str,
    state: &Path,
    root: &Path,
    backup_id: Id,
) -> Result<(i32, String)> {
    use std::process::Command;

    let exe = std::env::current_exe()?;
    let id_hex = hex::encode(backup_id);
    let output = Command::new("python3")
        .args([
            "-I",
            "-B",
            "-c",
            "import os, pty, subprocess, sys\n\
             exe, test_name = sys.argv[1], sys.argv[2]\n\
             master, slave = pty.openpty()\n\
             os.write(master, (os.environ['ARX_HELPER_ID'] + '\\n').encode('ascii'))\n\
             proc = subprocess.Popen(\n\
                 [exe, '--exact', test_name, '--nocapture', '--test-threads=1'],\n\
                 stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,\n\
             )\n\
             os.close(slave)\n\
             _, err = proc.communicate(timeout=15)\n\
             os.close(master)\n\
             sys.stderr.buffer.write(err)\n\
             sys.exit(proc.returncode)\n",
        ])
        .arg(&exe)
        .arg(test_name)
        .env("ARX_BACKUP_RETIRE_CLI_HELPER", "1")
        .env("ARX_HELPER_STATE", fs::canonicalize(state)?)
        .env("ARX_HELPER_ROOT", fs::canonicalize(root)?)
        .env("ARX_HELPER_ID", &id_hex)
        .output()
        .context("failed to invoke python3 PTY helper for backup_retire_cli")?;
    Ok((
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

#[cfg(unix)]
fn maybe_run_retire_cli_helper() -> Result<()> {
    if std::env::var_os("ARX_BACKUP_RETIRE_CLI_HELPER").is_some() {
        let state = std::env::var_os("ARX_HELPER_STATE").context("missing ARX_HELPER_STATE")?;
        let root = std::env::var_os("ARX_HELPER_ROOT").context("missing ARX_HELPER_ROOT")?;
        let id = std::env::var_os("ARX_HELPER_ID").context("missing ARX_HELPER_ID")?;
        let args = vec![
            OsString::from("--state-dir"),
            state,
            OsString::from("--backup-root"),
            root,
            OsString::from("--backup-id"),
            id,
        ];
        std::process::exit(backup_retire_cli(&args));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn custody_owner_retire_cli_refuses_non_directory_cleanup_slot() -> Result<()> {
    use crate::store::vm::{VmStore, backup_owner_fixture, disk_bytes};

    const NOW: i64 = 1_800_000_000_000;
    const TEST_NAME: &str =
        "vm::compose_backup::tests::custody_owner_retire_cli_refuses_non_directory_cleanup_slot";

    maybe_run_retire_cli_helper()?;

    // Regular file occupying `.cleanup-<op>.part` causes ENOTDIR (non-NotFound)
    // in owner::absent; must be refused rather than treated as proven absence.
    let (state, db, target, generation) = backup_owner_fixture()?;
    let root = crate::mcp::vm::tests::backup_fixture_root();
    let custody = ManagedBackupDir::open(root.path(), state.path(), None, false)?;
    let intent = db
        .transact(|tx| {
            store::admit_backup(
                tx,
                "alice",
                &target,
                crate::vm::RequestId {
                    key: [0x81; 16],
                    issued_at_ms: NOW,
                },
                generation,
                1,
                NOW,
                |_, _| Ok(Ok(())),
            )
        })?
        .expect("fixture backup must be admitted");
    db.transact(|tx| {
        assert!(store::bind_backup_namespace(
            tx,
            intent.backup_id,
            custody.namespace.id
        )?);
        store::settle_backup_failed(tx, &intent, "simulated_crash", true, false, NOW)
    })?;
    let charge_before =
        db.read_backup_owner(|db| disk_bytes(db)?.context("fixture charge unavailable"))?;
    let blocking_slot = root
        .path()
        .join("staging")
        .join(format!(".cleanup-{}.part", hex::encode(intent.id)));
    fs::write(&blocking_slot, b"not a directory")?;
    drop(custody);
    drop(db);

    let (code, stderr) =
        run_retire_cli_with_pty(TEST_NAME, state.path(), root.path(), intent.backup_id)?;
    assert_eq!(
        code, 1,
        "non-directory cleanup slot must be refused: {stderr}"
    );
    assert!(
        stderr.contains("cannot inspect backup cleanup slot"),
        "expected cleanup-slot inspection error, got: {stderr}"
    );
    let check_db = VmStore::open_for_backup_owner(state.path(), false)?;
    let charge_after_refusal =
        check_db.read_backup_owner(|db| disk_bytes(db)?.context("fixture charge unavailable"))?;
    let row = check_db
        .read_backup_owner(|db| store::owner_backups(db, Some(intent.backup_id)))?
        .pop()
        .context("missing backup row")?;
    assert_eq!(row.finished_ms, None);
    assert_eq!(charge_after_refusal, charge_before);
    drop(check_db);

    // Control: removing the non-directory slot allows the same PTY CLI command to retire it.
    fs::remove_file(&blocking_slot)?;
    let (ok_code, ok_stderr) =
        run_retire_cli_with_pty(TEST_NAME, state.path(), root.path(), intent.backup_id)?;
    assert_eq!(ok_code, 0, "control retirement must succeed: {ok_stderr}");
    let verify_db = VmStore::open_for_backup_owner(state.path(), false)?;
    let retired = verify_db
        .read_backup_owner(|db| store::owner_backups(db, Some(intent.backup_id)))?
        .pop()
        .context("missing retired backup row")?;
    assert!(retired.finished_ms.is_some());
    Ok(())
}

#[cfg(unix)]
#[test]
fn custody_owner_retire_cli_refuses_symlink_settled_leaf() -> Result<()> {
    use crate::store::vm::{VmStore, backup_owner_fixture};

    const NOW: i64 = 1_800_000_000_000;
    const TEST_NAME: &str =
        "vm::compose_backup::tests::custody_owner_retire_cli_refuses_symlink_settled_leaf";

    maybe_run_retire_cli_helper()?;

    // Settled leaf replaced with a symlink to the attributed file must be
    // refused by O_NOFOLLOW in owner::open_at before confirmation or ledger updates.
    let (state, db, target, generation) = backup_owner_fixture()?;
    let root = crate::mcp::vm::tests::backup_fixture_root();
    let custody = ManagedBackupDir::open(root.path(), state.path(), None, false)?;
    let intent = db
        .transact(|tx| {
            store::admit_backup(
                tx,
                "alice",
                &target,
                crate::vm::RequestId {
                    key: [0x82; 16],
                    issued_at_ms: NOW,
                },
                generation,
                1,
                NOW,
                |_, _| Ok(Ok(())),
            )
        })?
        .expect("settled fixture backup must be admitted");
    let bytes = b"settled backup bytes";
    let mut writer = custody.begin_staging(intent.id)?;
    let witness = writer.witness();
    writer.write_chunk(bytes)?;
    drop(writer);
    let settled_path = custody.settled_path(intent.backup_id)?;
    fs::hard_link(custody.staging_path(intent.id)?, &settled_path)?;
    db.transact(|tx| {
        store::settle_backup_succeeded(
            tx,
            &intent,
            u64::try_from(bytes.len())?,
            Sha256::digest(bytes).into(),
            witness.identity.volume,
            witness.directory_id,
            witness.identity.file,
            NOW,
        )
    })?;
    let saved_settled = settled_path.with_extension("saved");
    fs::rename(&settled_path, &saved_settled)?;
    std::os::unix::fs::symlink(&saved_settled, &settled_path)?;
    drop(custody);
    drop(db);

    let (code, stderr) =
        run_retire_cli_with_pty(TEST_NAME, state.path(), root.path(), intent.backup_id)?;
    assert_eq!(code, 1, "symlink settled leaf must be refused: {stderr}");
    assert!(
        stderr.contains("settled backup leaf unavailable"),
        "expected O_NOFOLLOW open_leaf refusal, got: {stderr}"
    );
    let check_db = VmStore::open_for_backup_owner(state.path(), false)?;
    let row = check_db
        .read_backup_owner(|db| store::owner_backups(db, Some(intent.backup_id)))?
        .pop()
        .context("missing settled backup row")?;
    assert_eq!(row.started_ms, None);
    assert_eq!(row.finished_ms, None);
    assert!(
        fs::symlink_metadata(&settled_path)?
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&saved_settled)?, bytes);
    Ok(())
}
