use super::files;
use crate::service::application::tests::private_temp;
use rusqlite::{Connection, OpenFlags};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[cfg(windows)]
fn current_user_sid() -> String {
    let output = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    assert!(output.status.success(), "whoami /user failed");
    let text = String::from_utf8_lossy(&output.stdout);
    let (_, sid) = text.trim().rsplit_once(',').unwrap();
    sid.trim_matches('"').to_owned()
}

#[cfg(windows)]
fn run_icacls(path: &Path, args: &[&str]) {
    let status = std::process::Command::new("icacls")
        .arg(path)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "icacls failed for {}", path.display());
}

#[cfg(windows)]
fn grant_everyone_read(path: &Path) {
    run_icacls(path, &["/grant", "*S-1-1-0:R"]);
}

#[cfg(windows)]
fn restore_private_acl(path: &Path, sid: &str) {
    let owner_grant = format!("*{sid}:(OI)(CI)F");
    if path.is_dir() {
        run_icacls(
            path,
            &[
                "/inheritance:r",
                "/grant:r",
                &owner_grant,
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            ],
        );
    } else {
        let file_grant = format!("*{sid}:F");
        run_icacls(
            path,
            &[
                "/inheritance:r",
                "/grant:r",
                &file_grant,
                "*S-1-5-18:F",
                "*S-1-5-32-544:F",
            ],
        );
    }
}

#[cfg(unix)]
fn widen_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = if path.is_dir() { 0o755 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(windows)]
struct DenyGuard {
    dir: PathBuf,
    file: PathBuf,
    sid: String,
}

#[cfg(windows)]
impl Drop for DenyGuard {
    fn drop(&mut self) {
        let principal = format!("*{}", self.sid);
        let _ = std::process::Command::new("icacls")
            .arg(&self.dir)
            .args(["/remove:d", &principal])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let _ = std::process::Command::new("icacls")
            .arg(&self.file)
            .args(["/remove:d", &principal])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

#[cfg(unix)]
struct ModeGuard {
    path: PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl Drop for ModeGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn open_real_sqlite(path: &Path) -> anyhow::Result<Connection> {
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?)
}

#[test]
fn open_creates_persists_locks_and_rejects_bad_state_root() {
    let dir = private_temp();
    let regular = dir.path().join("not-a-dir");
    write_private(&regular, b"x");
    assert_eq!(
        files::open(&regular).err().unwrap().to_string(),
        "vault state directory required"
    );

    let (db, file, lock) = files::open(dir.path()).unwrap();
    db.execute_batch("CREATE TABLE marker(v INTEGER); INSERT INTO marker VALUES (42);")
        .unwrap();
    assert!(files::open(dir.path()).is_err());
    drop((db, file, lock));

    let (reopened, _, _) = files::open(dir.path()).unwrap();
    let value: i64 = reopened
        .query_row("SELECT v FROM marker", [], |row| row.get(0))
        .unwrap();
    assert_eq!(value, 42);
    drop(reopened);

    #[cfg(windows)]
    let sid = current_user_sid();
    #[cfg(windows)]
    grant_everyone_read(dir.path());
    #[cfg(unix)]
    widen_permissions(dir.path());

    let error = files::open(dir.path()).err().unwrap();
    assert_eq!(error.to_string(), "private owner-only permissions required");

    #[cfg(windows)]
    restore_private_acl(dir.path(), &sid);
}

#[test]
fn open_enforces_lock_sidecar_and_database_file_fences() {
    let dir = private_temp();

    let lock_path = dir.path().join("vault.lock");
    fs::create_dir(&lock_path).unwrap();
    assert_eq!(
        files::open(dir.path()).err().unwrap().to_string(),
        "regular vault file required"
    );
    fs::remove_dir(&lock_path).unwrap();

    write_private(&lock_path, b"");
    let lock_alias = dir.path().join("vault.lock.alias");
    fs::hard_link(&lock_path, &lock_alias).unwrap();
    assert_eq!(
        files::open(dir.path()).err().unwrap().to_string(),
        "single-link vault file required"
    );
    fs::remove_file(&lock_alias).unwrap();

    for forbidden in ["-wal", "-shm"] {
        let sidecar = dir.path().join(format!("vault.sqlite3{forbidden}"));
        write_private(&sidecar, b"sidecar");
        assert_eq!(
            files::open(dir.path()).err().unwrap().to_string(),
            "unsupported vault sidecar"
        );
        fs::remove_file(&sidecar).unwrap();
    }

    let journal = dir.path().join("vault.sqlite3-journal");
    fs::create_dir(&journal).unwrap();
    assert_eq!(
        files::open(dir.path()).err().unwrap().to_string(),
        "regular vault file required"
    );
    fs::remove_dir(&journal).unwrap();

    // A regular, private, single-link rollback journal is permitted.
    write_private(&journal, b"");
    drop(files::open(dir.path()).unwrap());
    fs::remove_file(&journal).unwrap();

    let db_path = dir.path().join("vault.sqlite3");
    #[cfg(windows)]
    let sid = current_user_sid();
    #[cfg(windows)]
    grant_everyone_read(&db_path);
    #[cfg(unix)]
    widen_permissions(&db_path);
    assert_eq!(
        files::open(dir.path()).err().unwrap().to_string(),
        "private owner-only permissions required"
    );
    #[cfg(windows)]
    restore_private_acl(&db_path, &sid);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fs::remove_file(&db_path).unwrap();
    fs::create_dir(&db_path).unwrap();
    assert_eq!(
        files::open(dir.path()).err().unwrap().to_string(),
        "regular vault file required"
    );
    fs::remove_dir(&db_path).unwrap();
}

#[test]
fn open_bound_rejects_in_memory_db_and_post_connect_verify_path_tampering() {
    let dir = private_temp();
    drop(files::open(dir.path()).unwrap());

    let mem_err = files::open_bound(dir.path(), |_| Ok(Connection::open_in_memory()?))
        .err()
        .unwrap();
    assert_eq!(
        mem_err.to_string(),
        "unqualified SQLite vault main database"
    );

    // Open the genuine main DB so `sqlite_identity == identity` succeeds, then
    // tamper with the path before returning so only post-connect `verify_path`
    // catches it.
    #[cfg(windows)]
    {
        let sid = current_user_sid();
        let db_path = dir.path().join("vault.sqlite3");
        let err = files::open_bound(dir.path(), |path| {
            let db = open_real_sqlite(path)?;
            grant_everyone_read(path);
            Ok(db)
        })
        .err()
        .unwrap();
        assert_eq!(err.to_string(), "private owner-only permissions required");
        restore_private_acl(&db_path, &sid);
    }

    #[cfg(unix)]
    {
        let moved = dir.path().join("moved.sqlite3");
        let err = files::open_bound(dir.path(), |path| {
            let db = open_real_sqlite(path)?;
            fs::rename(path, &moved)?;
            Ok(db)
        })
        .err()
        .unwrap();
        assert_eq!(err.to_string(), "vault state file disappeared");
        fs::rename(&moved, dir.path().join("vault.sqlite3")).unwrap();

        let swapped = dir.path().join("swapped.sqlite3");
        write_private(&swapped, b"");
        let err = files::open_bound(dir.path(), |path| {
            let db = open_real_sqlite(path)?;
            fs::rename(path, &moved)?;
            fs::rename(&swapped, path)?;
            Ok(db)
        })
        .err()
        .unwrap();
        assert_eq!(err.to_string(), "vault state file changed");
        fs::rename(dir.path().join("vault.sqlite3"), &swapped).unwrap();
        fs::rename(&moved, dir.path().join("vault.sqlite3")).unwrap();
    }
}

#[test]
fn check_file_propagates_non_not_found_metadata_errors() {
    let dir = private_temp();

    #[cfg(windows)]
    {
        let sid = current_user_sid();
        let wal = dir.path().join("vault.sqlite3-wal");
        fs::write(&wal, b"forbidden-sidecar").unwrap();

        let _guard = DenyGuard {
            dir: dir.path().to_path_buf(),
            file: wal.clone(),
            sid: sid.clone(),
        };
        let deny_dir = format!("*{sid}:(RD)");
        let deny_file = format!("*{sid}:(RA)");
        run_icacls(dir.path(), &["/deny", &deny_dir]);
        run_icacls(&wal, &["/deny", &deny_file]);

        assert_eq!(
            fs::symlink_metadata(&wal).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let err = files::open(dir.path()).err().unwrap();
        assert_eq!(
            err.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::PermissionDenied)
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        drop(files::open(dir.path()).unwrap());
        let _guard = ModeGuard {
            path: dir.path().to_path_buf(),
            mode: 0o700,
        };
        let err = files::open_bound(dir.path(), |path| {
            let db = open_real_sqlite(path)?;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o000))?;
            Ok(db)
        })
        .err()
        .unwrap();
        assert_eq!(
            err.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::PermissionDenied)
        );
    }
}
