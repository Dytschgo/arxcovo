#[cfg(all(windows, target_arch = "x86_64"))]
use super::StoreIdentityMismatch;
use super::{
    LiveAccess, StateHeadroom, VM_SCHEMA_VERSION, compose, installed_linux, linux_committed,
    linux_test, native, publish, recover,
    schema::{MIGRATE_V6, MIGRATE_V7, MIGRATE_V8, MIGRATE_V9, SCHEMA_V5},
    snapshot, static_vm,
};
#[cfg(all(windows, target_arch = "x86_64"))]
use crate::vm::paths::FileIdentity;
use crate::{
    store::check_size,
    vm::{Guest, Id},
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, ErrorCode, OpenFlags, Transaction, TransactionBehavior, ffi};
use std::{fs, path::Path, sync::Mutex, time::Duration};

// Leave space for finishing every pending operation, all eight expiry claims
// and their cleanup updates. New admission checks this after all its inserts.
const HEADROOM_PAGES: u64 = 64;

pub(crate) struct VmStore {
    pub(super) db: Mutex<Connection>,
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    storage_admission: std::sync::Arc<tokio::sync::Mutex<()>>,
    #[cfg_attr(
        not(all(windows, target_arch = "x86_64")),
        allow(dead_code, reason = "holds the opened database")
    )]
    pub(super) database_hold: fs::File,
    #[cfg_attr(
        not(all(windows, target_arch = "x86_64")),
        allow(dead_code, reason = "holds the database lock")
    )]
    pub(super) lock_hold: fs::File,
}

fn apply_migrations(tx: &rusqlite::Transaction<'_>, version: u32) -> Result<()> {
    if version == 0 {
        ensure!(
            count(tx, "SELECT count(*) FROM sqlite_schema", [])? == 0,
            "VM state must start with an empty database"
        );
        tx.execute_batch(SCHEMA_V5)?;
    }
    if version < 6 {
        tx.execute_batch(MIGRATE_V6)?;
    }
    if version < 7 {
        tx.execute_batch(MIGRATE_V7)?;
    }
    if version < 8 {
        tx.execute_batch(MIGRATE_V8)?;
    }
    if version < 9 {
        tx.execute_batch(MIGRATE_V9)?;
    }
    if version < 10 {
        tx.execute_batch(publish::MIGRATE_V10)?;
    }
    if version < 11 {
        tx.execute_batch(snapshot::MIGRATE_V11)?;
    }
    if version < 12 {
        tx.execute_batch(compose::MIGRATE_V12)?;
    }
    if version < 13 {
        tx.execute_batch(publish::MIGRATE_V13)?;
    }
    if version < 14 {
        tx.execute_batch(compose::MIGRATE_V14)?;
    }
    if version < 15 {
        tx.execute_batch(compose::MIGRATE_V15)?;
    }
    if version < 16 {
        tx.execute_batch(native::MIGRATE_V16)?;
    }
    if version < 17 {
        tx.execute_batch(native::recovery::MIGRATE_V17)?;
    }
    if version < 18 {
        tx.execute_batch(static_vm::MIGRATE_V18)?;
    }
    if version < 19 {
        tx.execute_batch(linux_test::MIGRATE_V19)?;
    }
    if version < 20 {
        linux_committed::migrate(tx)?;
    }
    if version < 21 {
        tx.execute_batch(linux_test::MIGRATE_V21)?;
    }
    if version < 22 {
        tx.execute_batch(installed_linux::MIGRATE_V22)?;
    }
    if version < 23 {
        tx.execute_batch(linux_test::MIGRATE_V23)?;
    }
    if version < 24 {
        tx.execute_batch(linux_test::MIGRATE_V24)?;
    }
    if version < 25 {
        tx.execute_batch(linux_test::MIGRATE_V25)?;
    }
    if version < 26 {
        tx.execute_batch(linux_test::MIGRATE_V26)?;
    }
    Ok(())
}

thread_local! {
    static NO_WAIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl VmStore {
    /// A guest release guard orders after the VM store. A nested observation
    /// or settlement can only try the connection, never wait for a transaction
    /// which may itself be waiting for the guard. Also used on the custody thread.
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(crate) fn without_waiting<T>(run: impl FnOnce() -> T) -> T {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                NO_WAIT.set(self.0);
            }
        }
        let _restore = Restore(NO_WAIT.replace(true));
        run()
    }

    fn transaction_connection(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        if NO_WAIT.get() {
            return self
                .db
                .try_lock()
                .map_err(|_| anyhow::anyhow!("VM state busy"));
        }
        self.db
            .lock()
            .map_err(|_| anyhow::anyhow!("VM state unavailable"))
    }

    #[cfg(test)]
    pub(crate) const SCHEMA_VERSION: u32 = VM_SCHEMA_VERSION;

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn initialize_g3(dir: &Path) -> Result<()> {
        // The staging script exclusively creates both empty, ACL-sealed files.
        // Check freshness inside the normal open path after taking the VM lock.
        let store = Self::open_inner(dir, 0, |path| {
            ensure!(fs::metadata(path)?.len() == 0, "fresh VM database required");
            open_sqlite(path)
        })?;
        drop(store);
        Ok(())
    }

    pub(crate) fn open(dir: &Path, now: i64) -> Result<Self> {
        Self::open_inner_with(dir, now, open_sqlite, |_, _| Ok(()))
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn open_with_pre_recovery(
        dir: &Path,
        now: i64,
        pre_recover: impl FnOnce(&Connection, i64) -> Result<()>,
    ) -> Result<Self> {
        Self::open_inner_with(dir, now, open_sqlite, pre_recover)
    }

    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(super) fn open_inner(
        dir: &Path,
        now: i64,
        connect: impl FnOnce(&Path) -> Result<Connection>,
    ) -> Result<Self> {
        Self::open_inner_with(dir, now, connect, |_, _| Ok(()))
    }

    fn open_inner_with(
        dir: &Path,
        now: i64,
        connect: impl FnOnce(&Path) -> Result<Connection>,
        pre_recover: impl FnOnce(&Connection, i64) -> Result<()>,
    ) -> Result<Self> {
        let (mut db, database, lock) = Self::open_locked(dir, false, connect)?;
        db.busy_timeout(Duration::from_millis(250))?;
        check_size(&db)?;
        let version: u32 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        ensure!(
            matches!(version, 0 | 5..=VM_SCHEMA_VERSION),
            "unsupported VM state version"
        );
        let upgrade = version != VM_SCHEMA_VERSION;
        db.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA temp_store=MEMORY;
            PRAGMA foreign_keys=ON; PRAGMA max_page_count=1024;",
        )?;
        // SQLite's table replacement procedure suspends FK enforcement on this
        // connection so the original activity name can retain its dependents.
        // Validate every FK before publishing the replacement and restore
        // enforcement before handing the connection to any caller.
        if upgrade {
            db.pragma_update(None, "foreign_keys", false)?;
        }
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            tx.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))? == version,
            "VM state version changed"
        );
        apply_migrations(&tx, version)?;
        installed_linux::verify_v22_schema(&tx)?;
        linux_test::start_permit::verify_schema(&tx)?;
        linux_test::qualification::check_reopen(&tx)?;
        pre_recover(&tx, now)?;
        recover(&tx, now)?;
        check_size(&tx)?;
        if upgrade {
            require_headroom(&tx)?;
            ensure!(
                count(
                    &tx,
                    "SELECT NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
                    []
                )? == 1,
                "invalid VM state foreign keys"
            );
            tx.pragma_update(None, "user_version", VM_SCHEMA_VERSION)?;
        }
        tx.commit()?;
        if upgrade {
            db.pragma_update(None, "foreign_keys", true)?;
        }
        Ok(Self {
            db: Mutex::new(db),
            #[cfg(all(
                target_os = "linux",
                target_arch = "x86_64",
                target_pointer_width = "64",
                any(target_env = "gnu", target_env = "musl")
            ))]
            storage_admission: std::sync::Arc::default(),
            database_hold: database,
            lock_hold: lock,
        })
    }

    pub(crate) fn open_for_backup_owner(dir: &Path, write: bool) -> Result<Self> {
        let (db, database, lock) = Self::open_locked(dir, true, |path| {
            let mode = if write {
                OpenFlags::SQLITE_OPEN_READ_WRITE
            } else {
                OpenFlags::SQLITE_OPEN_READ_ONLY
            };
            let db = Connection::open_with_flags(
                path,
                mode | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            // A dashboard catalog read may hold a shared lock while the owner
            // commits a retirement (and vice versa). rusqlite 0.37 already
            // waits up to its 5 s default; set the 250 ms every other VM store
            // connection uses, so this wait is bounded the same way.
            db.busy_timeout(Duration::from_millis(250))?;
            Ok(db)
        })?;
        check_size(&db)?;
        ensure!(
            db.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?
                == VM_SCHEMA_VERSION,
            "start the current controller once to upgrade the VM store"
        );
        installed_linux::verify_v22_schema(&db)?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA temp_store=MEMORY;",
        )?;
        if write {
            db.execute_batch(
                "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA max_page_count=1024;",
            )?;
        }
        Ok(Self {
            db: Mutex::new(db),
            #[cfg(all(
                target_os = "linux",
                target_arch = "x86_64",
                target_pointer_width = "64",
                any(target_env = "gnu", target_env = "musl")
            ))]
            storage_admission: std::sync::Arc::default(),
            database_hold: database,
            lock_hold: lock,
        })
    }

    /// Acquire before taking the database lock. Storage can drain a writer
    /// with admission barred and the database still available.
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(crate) fn storage_admission(&self) -> Result<tokio::sync::OwnedMutexGuard<()>> {
        self.storage_admission
            .clone()
            .try_lock_owned()
            .map_err(|_| anyhow::anyhow!("installed storage admission unavailable"))
    }

    fn open_locked(
        dir: &Path,
        existing_owner_only: bool,
        connect: impl FnOnce(&Path) -> Result<Connection>,
    ) -> Result<(Connection, fs::File, fs::File)> {
        crate::config::checked_path(dir)?;
        crate::security::private(dir)?;
        ensure!(dir.is_dir(), "VM state directory required");

        let lock_path = dir.join("activity.lock");
        let lock_exists = check_existing_file(&lock_path)?;
        if existing_owner_only {
            ensure!(lock_exists, "VM store lock missing");
            crate::local::require_owner(dir)?;
            crate::local::require_owner(&lock_path)?;
        }
        let lock = state_options()
            .write(true)
            .create(!existing_owner_only)
            .open(&lock_path)?;
        lock.try_lock()
            .map_err(|_| anyhow::anyhow!("VM store lock unavailable; stop the controller"))?;
        verify_state_identity(&lock, &lock_path)?;

        let path = dir.join("activity.sqlite3");
        let exists = check_existing_file(&path)?;
        if existing_owner_only {
            ensure!(exists, "VM store missing");
            crate::local::require_owner(&path)?;
        }
        for suffix in ["-journal", "-wal", "-shm"] {
            let companion = dir.join(format!("activity.sqlite3{suffix}"));
            if check_existing_file(&companion)? && existing_owner_only {
                crate::local::require_owner(&companion)?;
            }
        }
        let database = if exists {
            state_options().open(&path)?
        } else {
            state_options().write(true).create_new(true).open(&path)?
        };
        // The guard stays unlocked because SQLite owns the database locks.
        verify_state_identity(&database, &path)?;
        let expected = state_identity(&database)?;
        let mut db = connect(&path)?;
        ensure!(
            sqlite_main_identity(&mut db)? == expected && state_identity(&database)? == expected,
            "SQLite VM main database identity changed"
        );
        verify_state_identity(&database, &path)?;
        Ok((db, database, lock))
    }

    pub(crate) fn read_backup_owner<T>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("VM state unavailable"))?;
        read(&db)
    }

    /// Never waits for the connection. Live qualification runs on the task
    /// responsible for stopping the child.
    pub(crate) fn try_live_connection(
        &self,
    ) -> std::result::Result<std::sync::MutexGuard<'_, Connection>, LiveAccess> {
        self.db.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => LiveAccess::Contended,
            std::sync::TryLockError::Poisoned(_) => LiveAccess::Poisoned,
        })
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn read_host_for_identity(
        &self,
        expected_database: FileIdentity,
        expected_lock: FileIdentity,
    ) -> Result<Id> {
        use std::os::windows::io::AsRawHandle;
        let mut db = self.try_live_connection()?;
        let main_handle = sqlite_main_handle(&mut db)?;
        if windows_file_identity(main_handle)? != expected_database
            || windows_file_identity(self.database_hold.as_raw_handle())? != expected_database
            || windows_file_identity(self.lock_hold.as_raw_handle())? != expected_lock
        {
            return Err(StoreIdentityMismatch.into());
        }
        static_vm::host_id(&db)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn try_native_transaction<T>(
        &self,
        run: impl FnOnce(&Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        let mut db = self.try_live_connection()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = run(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    pub(crate) fn read_only<T>(
        &self,
        read: impl FnOnce(&Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        let mut db = self.transaction_connection()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Deferred)?;
        read(&tx)
    }

    pub(crate) fn transact<T>(&self, run: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut db = self.transaction_connection()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = run(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    /// Acquire the exclusive `SQLite` lock before the caller checks its cutoff.
    /// In rollback journal mode this moves the wait for readers ahead of the write.
    #[cfg(target_os = "linux")]
    pub(crate) fn transact_exclusive<T>(
        &self,
        run: impl FnOnce(&Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        let mut db = self.transaction_connection()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let result = run(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn set_test_busy_handler(&self, callback: Option<fn(i32) -> bool>) -> Result<()> {
        let db = self.transaction_connection()?;
        if let Some(handler) = callback {
            db.busy_handler(Some(handler))?;
        } else {
            db.busy_timeout(Duration::from_millis(250))?;
        }
        Ok(())
    }

    /// Execute a `SQLite` IMMEDIATE transaction while holding the caller-supplied
    /// commit guard ACROSS `tx.commit()` so release revocation/expiry/selection turnover
    /// cannot interleave between the final authorization check and durable commit.
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn transact_guarded<T, G>(
        &self,
        run: impl FnOnce(&Transaction<'_>) -> Result<T>,
        commit_guard: impl FnOnce(&Connection) -> Result<G>,
    ) -> Result<T> {
        let mut db = self.transaction_connection()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = run(&tx)?;
        let guard = commit_guard(&tx)?;
        tx.commit()?;
        drop(guard);
        Ok(result)
    }

    /// Re-verify held VM database and lock file identities against their on-disk directory.
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn verify_custody(&self, dir: &Path) -> Result<()> {
        verify_state_identity(&self.lock_hold, &dir.join("activity.lock"))?;
        verify_state_identity(&self.database_hold, &dir.join("activity.sqlite3"))?;
        Ok(())
    }
}

pub(super) fn open_sqlite(path: &Path) -> Result<Connection> {
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?)
}

pub(crate) struct DashboardCatalog {
    db: Mutex<Connection>,
    _database: fs::File,
}

pub(crate) struct DashboardVm {
    pub id: Id,
    pub template: Id,
    pub guest: Guest,
    pub state: &'static str,
    pub expires_at_ms: i64,
    pub cpus: Option<u32>,
    pub memory: Option<u64>,
    pub disk: u64,
    pub snapshots: Vec<DashboardSnapshot>,
}

pub(crate) struct DashboardSnapshot {
    pub id: Id,
    pub created_at_ms: Option<i64>,
    pub size: Option<u64>,
}

impl DashboardCatalog {
    /// Acquire a read-only connection to the controller's catalog without
    /// running recovery or taking ownership from the controller.
    pub(crate) fn open(dir: &Path) -> Result<Self> {
        crate::config::checked_path(dir)?;
        crate::security::private(dir)?;
        let path = dir.join("activity.sqlite3");
        ensure!(check_existing_file(&path)?, "VM catalog not found");
        for suffix in ["-journal", "-wal", "-shm"] {
            check_existing_file(&dir.join(format!("activity.sqlite3{suffix}")))?;
        }
        let database = state_options().open(&path)?;
        let mut db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        verify_state_identity(&database, &path)?;
        ensure!(
            sqlite_main_identity(&mut db)? == state_identity(&database)?,
            "VM catalog changed"
        );
        db.busy_timeout(Duration::from_millis(250))?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
        check_size(&db)?;
        let version: u32 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        ensure!(
            version == VM_SCHEMA_VERSION,
            "VM catalog must be opened by the current controller"
        );
        Ok(Self {
            db: Mutex::new(db),
            _database: database,
        })
    }

    pub(crate) fn list(&self, id: Option<Id>, now: i64) -> Result<Vec<DashboardVm>> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("VM catalog unavailable"))?;
        let tx = db.transaction()?;
        check_size(&tx)?;
        let mut stmt = tx.prepare(
            "SELECT v.id,v.template,t.guest,v.state,v.expires_ms,
                    v.dashboard_cpus,v.dashboard_memory,
                    (SELECT coalesce(sum(d.persistent),0) FROM vm_disk_claims d
                     WHERE d.vm=v.id AND d.snapshot IS NULL),
                    EXISTS(SELECT 1 FROM activity a WHERE a.vm=v.id AND a.status=0 AND a.action=5)
             FROM vm_instances v JOIN vm_templates t ON t.id=v.template
             WHERE (?1 IS NULL OR v.id=?1)
               AND v.id NOT IN (SELECT vm FROM linux_test_qualification_v1)
             ORDER BY v.id LIMIT 1024",
        )?;
        let rows = stmt.query_map([id], |row| {
            let expires = row.get::<_, i64>(4)?;
            let state = match (
                row.get::<_, i64>(3)?,
                expires <= now,
                row.get::<_, bool>(8)?,
            ) {
                (0..=4, true, _) | (4, _, _) => "destroying",
                (0, _, _) => "creating",
                (1 | 2, _, true) => "snapshotting",
                (1, _, _) => "stopped",
                (2, _, _) => "running",
                (3, _, _) => "failed",
                _ => return Err(rusqlite::Error::InvalidQuery),
            };
            Ok(DashboardVm {
                id: row.get(0)?,
                template: row.get(1)?,
                guest: match row.get::<_, i64>(2)? {
                    1 => Guest::UbuntuX86_64,
                    2 => Guest::WindowsX86_64,
                    _ => return Err(rusqlite::Error::InvalidQuery),
                },
                state,
                expires_at_ms: expires,
                cpus: row.get(5)?,
                memory: row.get(6)?,
                disk: row.get(7)?,
                snapshots: Vec::new(),
            })
        })?;
        let mut vms = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        let mut snapshots = tx.prepare(
            "SELECT s.id,s.dashboard_created_ms,
                    (SELECT sum(d.persistent) FROM vm_disk_claims d WHERE d.vm=s.vm AND d.snapshot=s.id)
             FROM vm_snapshots s WHERE s.vm=?1 AND s.ready=1
             UNION ALL SELECT id,captured_ms,charge FROM vm_restore_points WHERE vm=?1 AND state='ready'
             ORDER BY 1 LIMIT 256",
        )?;
        for vm in &mut vms {
            vm.snapshots = snapshots
                .query_map([vm.id], |row| {
                    Ok(DashboardSnapshot {
                        id: row.get(0)?,
                        created_at_ms: row.get(1)?,
                        size: row.get(2)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
        }
        Ok(vms)
    }
}

fn check_existing_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            crate::config::checked_path(path)?;
            ensure!(meta.is_file(), "regular VM state file required");
            crate::security::private(path)?;
            path_identity(path)?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn state_options() -> fs::OpenOptions {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        // Deny deletion/replacement while an identity guard is held.
        options
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options
}

fn verify_state_identity(file: &fs::File, path: &Path) -> Result<()> {
    ensure!(check_existing_file(path)?, "VM state file disappeared");
    ensure!(
        state_identity(file)? == path_identity(path)?,
        "VM state file identity changed"
    );
    Ok(())
}

/// Read the identity of the file currently at `path` without opening it.
///
/// POSIX `fcntl` locks belong to the process and inode, so closing any
/// descriptor for the inode releases every lock the process holds on it,
/// including `SQLite`'s database locks during an open transaction.
#[cfg(unix)]
fn path_identity(path: &Path) -> Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(path)?;
    ensure!(
        !m.file_type().is_symlink() && m.is_file() && m.nlink() == 1,
        "single-link regular VM state file required"
    );
    Ok((m.dev(), m.ino()))
}

/// Windows locks are per handle, and the volume serial and file index come
/// from an open handle.
#[cfg(windows)]
fn path_identity(path: &Path) -> Result<(u64, u64)> {
    state_identity(&state_options().open(path)?)
}

#[cfg(unix)]
fn state_identity(file: &fs::File) -> Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata()?;
    ensure!(
        m.is_file() && m.nlink() == 1,
        "single-link regular VM state file required"
    );
    Ok((m.dev(), m.ino()))
}

#[cfg(windows)]
fn state_identity(file: &fs::File) -> Result<(u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    windows_identity(file.as_raw_handle())
}

#[cfg(windows)]
fn windows_identity(handle: windows_sys::Win32::Foundation::HANDLE) -> Result<(u64, u64)> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_TYPE_DISK,
    };
    ensure!(
        !handle.is_null() && handle != INVALID_HANDLE_VALUE,
        "invalid VM state handle"
    );
    // Both the retained Rust file and SQLite's borrowed handle outlive this query.
    // SAFETY: the retained file and SQLite's borrowed handle stay open
    // through both queries.
    let borrowed = unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(handle) };
    let info = if crate::win32::file_type(borrowed) == FILE_TYPE_DISK {
        crate::win32::file_information(borrowed)
    } else {
        None
    };
    ensure!(info.is_some(), "unavailable VM state file identity");
    let info = info.expect("disk file information");
    ensure!(
        info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
            && info.nNumberOfLinks == 1,
        "single-link regular VM state file required"
    );
    Ok((
        u64::from(info.dwVolumeSerialNumber),
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    ))
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) fn windows_file_identity(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> Result<FileIdentity> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE,
        FILE_ATTRIBUTE_TAG_INFO, FILE_ID_INFO, FILE_STANDARD_INFO, FILE_TYPE_DISK,
        FileAttributeTagInfo, FileIdInfo, FileStandardInfo, GetFileInformationByHandleEx,
        GetFileType,
    };
    ensure!(
        !handle.is_null() && handle != INVALID_HANDLE_VALUE,
        "invalid VM state handle"
    );
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    let mut standard = FILE_STANDARD_INFO::default();
    let mut id = FILE_ID_INFO::default();
    // Both retained Rust files and SQLite's borrowed handle outlive these queries.
    unsafe {
        ensure!(GetFileType(handle) == FILE_TYPE_DISK, "disk file required");
        for (class, buffer, size) in [
            (
                FileAttributeTagInfo,
                std::ptr::from_mut(&mut tag).cast(),
                size_of_val(&tag),
            ),
            (
                FileStandardInfo,
                std::ptr::from_mut(&mut standard).cast(),
                size_of_val(&standard),
            ),
            (
                FileIdInfo,
                std::ptr::from_mut(&mut id).cast(),
                size_of_val(&id),
            ),
        ] {
            ensure!(
                GetFileInformationByHandleEx(handle, class, buffer, u32::try_from(size)?) != 0,
                "unavailable VM state file identity"
            );
        }
    }
    ensure!(
        tag.FileAttributes
            & (FILE_ATTRIBUTE_REPARSE_POINT
                | FILE_ATTRIBUTE_SPARSE_FILE
                | FILE_ATTRIBUTE_COMPRESSED)
            == 0
            && !standard.Directory
            && !standard.DeletePending
            && standard.NumberOfLinks == 1,
        "single-link regular VM state file required"
    );
    Ok(FileIdentity {
        volume: id.VolumeSerialNumber,
        file: id.FileId.Identifier,
    })
}

fn qualify_sqlite_main(db: &mut Connection) -> Result<*mut ffi::sqlite3> {
    use std::ffi::CStr;

    // The bundled extension qualifies both the native VFS and the main file's
    // I/O methods before we use either platform's file-control contract.
    // The exclusive connection borrow spans qualification and measurement.
    let handle = unsafe { db.handle() };
    ensure!(
        unsafe {
            ffi::sqlite3_libversion_number() == 3_050_002
                && CStr::from_ptr(ffi::sqlite3_sourceid()).to_bytes() == b"2025-06-28 14:00:48 2af157d77fb1304a74176eaee7fbc7c7e932d946bf25325e9c26c91db19e3079"
                && ffi::sqlite3_arxcovo_bound_abi_v1() == 1
                && ffi::sqlite3_arxcovo_qualify_main_v1(handle) == ffi::SQLITE_OK
        },
        "unqualified SQLite VM main database"
    );
    Ok(handle)
}

#[cfg(windows)]
fn sqlite_main_handle(db: &mut Connection) -> Result<windows_sys::Win32::Foundation::HANDLE> {
    let handle = qualify_sqlite_main(db)?;
    let mut borrowed: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    let rc = unsafe {
        ffi::sqlite3_file_control(
            handle,
            c"main".as_ptr(),
            ffi::SQLITE_FCNTL_WIN32_GET_HANDLE,
            std::ptr::from_mut(&mut borrowed).cast(),
        )
    };
    ensure!(
        rc == ffi::SQLITE_OK,
        "unavailable SQLite VM main database handle"
    );
    Ok(borrowed)
}

fn sqlite_main_identity(db: &mut Connection) -> Result<(u64, u64)> {
    #[cfg(unix)]
    {
        const MAGIC: u32 = 0x4152_5849;
        const _: () = assert!(size_of::<ffi::ArxIdentityV1>() == 80);
        let handle = qualify_sqlite_main(db)?;
        let mut identity = ffi::ArxIdentityV1 {
            magic: MAGIC,
            abi_version: 1,
            struct_bytes: 80,
            status: u32::MAX,
            os_errno: 0,
            vfs_kind: 0,
            dev_lo: 0,
            dev_hi: 0,
            ino_lo: 0,
            ino_hi: 0,
            nlink_lo: 0,
            nlink_hi: 0,
            mode: 0,
            flags: 0,
            reserved: [0; 6],
        };
        // The pinned Unix operation fstats the actual descriptor and writes
        // exactly the versioned result structure supplied here.
        let rc = unsafe {
            ffi::sqlite3_file_control(
                handle,
                c"main".as_ptr(),
                ffi::ARX_FCNTL_IDENTITY_V1,
                std::ptr::from_mut(&mut identity).cast(),
            )
        };
        let vfs_kind = if cfg!(target_os = "macos") { 2 } else { 1 };
        ensure!(
            rc == ffi::SQLITE_OK
                && identity.magic == MAGIC
                && identity.abi_version == 1
                && identity.struct_bytes == 80
                && identity.status == 0
                && identity.os_errno == 0
                && identity.vfs_kind == vfs_kind
                && identity.nlink_lo == 1
                && identity.nlink_hi == 0
                && identity.mode & 0o170_077 == 0o100_000
                && identity.flags == 0
                && identity.reserved == [0; 6],
            "unavailable SQLite VM main database identity"
        );
        Ok((
            (u64::from(identity.dev_hi) << 32) | u64::from(identity.dev_lo),
            (u64::from(identity.ino_hi) << 32) | u64::from(identity.ino_lo),
        ))
    }
    #[cfg(windows)]
    {
        let borrowed = sqlite_main_handle(db)?;
        // SQLite retains ownership. Inspect the handle without adopting or closing it.
        windows_identity(borrowed)
    }
}

pub(crate) fn count(db: &Connection, sql: &str, args: impl rusqlite::Params) -> Result<i64> {
    Ok(db.query_row(sql, args, |row| row.get(0))?)
}

pub(crate) fn headroom(db: &Connection) -> Result<bool> {
    let pages: u64 = db.pragma_query_value(None, "page_count", |row| row.get(0))?;
    let free: u64 = db.pragma_query_value(None, "freelist_count", |row| row.get(0))?;
    let max: u64 = db.pragma_query_value(None, "max_page_count", |row| row.get(0))?;
    Ok(pages
        .checked_sub(free)
        .and_then(|used| max.checked_sub(used))
        .is_some_and(|remaining| remaining >= HEADROOM_PAGES))
}

/// Contention that a later attempt can clear: the in-process connection
/// is held, or `SQLite` reports BUSY or LOCKED after its bounded wait.
pub(crate) fn contended(error: &anyhow::Error) -> bool {
    error.downcast_ref::<LiveAccess>() == Some(&LiveAccess::Contended)
        || matches!(
            error.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(err, _))
                if matches!(err.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
        )
}

pub(crate) fn require_headroom(db: &Connection) -> Result<()> {
    ensure!(headroom(db)?, StateHeadroom);
    Ok(())
}

pub(crate) fn full(error: &anyhow::Error) -> bool {
    error.is::<StateHeadroom>()
        || matches!(
            error.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(err, _)) if err.code == ErrorCode::DiskFull
        )
}

/// Held custody handles pinning a private `SQLite` database and its lock file.
#[cfg(any(test, target_os = "linux"))]
pub(crate) struct CustodyHandles {
    database: fs::File,
    lock: fs::File,
}

#[cfg(any(test, target_os = "linux"))]
impl CustodyHandles {
    /// Verify the held handles still refer to single-link regular private files with unchanged identity.
    pub(crate) fn verify(&self, dir: &Path, stem: &str) -> Result<()> {
        verify_state_identity(&self.lock, &dir.join(format!("{stem}.lock")))?;
        verify_state_identity(&self.database, &dir.join(format!("{stem}.sqlite3")))?;
        Ok(())
    }
}

/// Open a private `SQLite` database with the same held-handle custody guarantees as `VmStore`:
/// single-link regular files, sidecar privacy checks propagating all non-`NotFound` errors,
/// exclusive lock file, and pinned main-file identity verification before and after `SQLite` open.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn open_custody_sqlite(dir: &Path, stem: &str) -> Result<(Connection, CustodyHandles)> {
    crate::config::checked_path(dir)?;
    crate::security::private(dir)?;
    ensure!(dir.is_dir(), "private SQLite state directory required");

    let lock_path = dir.join(format!("{stem}.lock"));
    check_existing_file(&lock_path)?;
    let lock = state_options().write(true).create(true).open(&lock_path)?;
    lock.try_lock()
        .map_err(|_| anyhow::anyhow!("private SQLite lock unavailable"))?;
    verify_state_identity(&lock, &lock_path)?;

    let path = dir.join(format!("{stem}.sqlite3"));
    let exists = check_existing_file(&path)?;
    for suffix in ["-journal", "-wal", "-shm"] {
        let companion = dir.join(format!("{stem}.sqlite3{suffix}"));
        check_existing_file(&companion)?;
    }
    let database = if exists {
        state_options().open(&path)?
    } else {
        state_options().write(true).create_new(true).open(&path)?
    };
    verify_state_identity(&database, &path)?;
    let expected = state_identity(&database)?;
    let mut db = open_sqlite(&path)?;
    ensure!(
        sqlite_main_identity(&mut db)? == expected && state_identity(&database)? == expected,
        "private SQLite main database identity changed"
    );
    verify_state_identity(&database, &path)?;
    Ok((db, CustodyHandles { database, lock }))
}
