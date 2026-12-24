use crate::service::preflight::ExecutionUnavailable;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use std::{path::Path, sync::Mutex, time::Duration};

pub(crate) mod vm;

#[cfg(test)]
mod account_choice_tests;
#[cfg(all(test, windows))]
mod crash_tests;
#[cfg(all(test, target_os = "linux"))]
mod delegated_build_tests;
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "installed Linux owner dispatch is dormant under ADR 0094"
    )
)]
pub(crate) mod linux_owner;
#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "musl",
    target_feature = "crt-static"
))]
mod static_sqlite_tests;

const RETAIN_READ_ACTIVITY: &str = "DELETE FROM activity
    WHERE class='read' AND identity_mode IS NOT 'installed_linux_owner'
        AND id NOT IN (SELECT id FROM activity WHERE class='read'
            AND identity_mode IS NOT 'installed_linux_owner' AND id NOT IN (SELECT activity_id FROM delegated_build)
            ORDER BY id DESC LIMIT 200)
        AND id NOT IN (SELECT activity_id FROM delegated_build)";

// Keep the rejection visible to include_reads while retaining it separately
// from ordinary reads. A delayed completion takes one of the 200 slots.
const RETAIN_LINUX_OWNER_REJECTIONS: &str = "DELETE FROM activity
    WHERE identity_mode='installed_linux_owner' AND outcome='rejected'
        AND id NOT IN (SELECT id FROM activity WHERE identity_mode='installed_linux_owner' AND outcome='rejected'
            ORDER BY (id=?1) DESC,id DESC LIMIT 200)";

/// Memory-only cache of released discovery response metadata.
#[derive(Clone)]
pub(crate) struct ToolCache {
    pub(crate) ticket: u64,
    pub(crate) tools: serde_json::Value,
    pub(crate) observed_identity: serde_json::Value,
    pub(crate) observed_at_ms: u64,
    pub(crate) current_user: bool,
}
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BuildActivity {
    pub(crate) activity_id: i64,
    pub(crate) outcome: Outcome,
    pub(crate) exit_code: Option<i32>,
    pub(crate) cleanup_confirmed: Option<bool>,
    pub(crate) uid: Option<u32>,
    pub(crate) gid: Option<u32>,
}

#[cfg(target_os = "linux")]
const BUILD_ACTIVITY_FIELDS: &str = "a.id, CASE WHEN length(a.outcome)<=16 THEN a.outcome END,
    a.exit_code, a.cleanup_confirmed,
    CASE WHEN a.observed_kind='unix_uid' AND length(a.observed_id)<=10
              THEN CAST(a.observed_id AS INTEGER) END,
    a.observed_gid";

#[cfg(target_os = "linux")]
impl BuildActivity {
    fn decode(row: &rusqlite::Row<'_>) -> Result<Self> {
        Ok(Self {
            activity_id: row.get(0)?,
            outcome: Outcome::parse(&row.get::<_, String>(1)?)?,
            exit_code: row.get(2)?,
            cleanup_confirmed: row.get(3)?,
            uid: row.get(4)?,
            gid: row.get(5)?,
        })
    }

    pub(crate) fn terminal(&self) -> bool {
        (matches!(self.outcome, Outcome::Succeeded | Outcome::Failed)
            && self.cleanup_confirmed == Some(true)
            && self.uid.is_some()
            && self.gid.is_some())
            || self.outcome == Outcome::Refused
    }
}

/// Private local identity and bounded activity; no credentials or host paths.
pub struct Activity {
    tool_cache: Mutex<Option<ToolCache>>,
    discovery_ticket: std::sync::atomic::AtomicU64,
    db: Mutex<Connection>,
    pub(crate) dedicated: Option<std::sync::Arc<crate::service::executor::Execution>>,
    pub(crate) owner_execution: Option<crate::service::owner_worker::OwnerExecution>,
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) linux_owner_execution:
        Option<std::sync::Arc<crate::service::linux_owner_execution::Execution>>,
    service_reason: Mutex<Option<ExecutionUnavailable>>,
    _lock: std::fs::File,
    _service_pins: Vec<crate::service::native::Observed>,
}
impl Activity {
    /// # Errors
    ///
    /// Returns an error if the directory fails path/permission checks, locking
    /// fails, or the `SQLite` store cannot be opened or migrated.
    pub fn open(dir: &Path) -> Result<Self> {
        Self::open_inner(dir, Vec::new(), false)
    }
    pub(crate) fn open_service(layout: &crate::service::layout::Layout) -> Result<Self> {
        let pins = crate::service::native::state_guard(layout)?;
        Self::open_inner(layout.state(), pins, true)
    }
    #[cfg(test)]
    pub(crate) fn open_service_fixture(dir: &Path) -> Result<Self> {
        // Explicit current-user fixture policy; unreachable from Native hooks.
        Self::open_inner(dir, Vec::new(), true)
    }
    #[cfg(all(test, windows))]
    fn open_pinned_fixture(dir: &Path) -> Result<Self> {
        Self::open_inner(dir, crate::service::native::state_fixture_pins(dir)?, true)
    }
    fn migrate_activity_store(tx: &rusqlite::Transaction<'_>) -> Result<()> {
        let version: u32 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        match version {
            0 => {
                tx.execute_batch("CREATE TABLE local_host_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1), host_id TEXT NOT NULL);")?;
                let mut random = [0u8; 32];
                getrandom::fill(&mut random)
                    .map_err(|_| anyhow::anyhow!("host identity randomness unavailable"))?;
                tx.execute(
                    "INSERT INTO local_host_identity VALUES(1, ?1)",
                    [hex::encode(random)],
                )?;
            }
            1..=6 => {}
            _ => anyhow::bail!("unsupported local state version"),
        }
        read_host_id(tx)?;
        if version < 2 {
            tx.execute_batch("CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY AUTOINCREMENT, principal TEXT NOT NULL, tool TEXT NOT NULL, outcome TEXT NOT NULL);")?;
            // Reconcile first so any recovery failure rolls back identity and schema too.
            tx.execute(
                "UPDATE activity SET outcome='interrupted' WHERE outcome='started'",
                [],
            )?;
            tx.execute_batch("ALTER TABLE activity RENAME TO activity_v1;")?;
            tx.execute_batch(&schema())?;
            tx.execute_batch("INSERT INTO activity(id,principal,tool,outcome,actor_kind,class) SELECT id,principal,tool,outcome,'agent','read' FROM activity_v1; UPDATE sqlite_sequence SET seq=max(seq,coalesce((SELECT seq FROM sqlite_sequence WHERE name='activity_v1'),0)) WHERE name='activity'; DROP TABLE activity_v1; PRAGMA user_version=2;")?;
        }
        if version < 3 {
            tx.execute_batch("ALTER TABLE activity ADD COLUMN identity_mode TEXT CHECK(identity_mode IS NULL OR (typeof(identity_mode)='text' AND identity_mode IN ('dedicated_account','development_current_user'))) CHECK(identity_mode IS NOT 'development_current_user' OR (observed_kind IS NULL AND observed_id IS NULL AND observed_gid IS NULL AND rights IS NULL AND (elevation IS NULL OR elevation=0) AND (integrity_rid IS NULL OR integrity_rid=8192) AND (observation_point IS NULL OR observation_point='pre_exec') AND (tree_boundary IS NULL OR tree_boundary='windows_job'))); PRAGMA user_version=3;")?;
        }
        if version < 6 {
            validate_columns(tx)?;
            // SQLite cannot widen a CHECK in place. Rebuild transactionally,
            // copying every historical value and the deleted-row sequence.
            tx.execute_batch(
                "DROP INDEX activity_visibility; ALTER TABLE activity RENAME TO activity_previous;",
            )?;
            tx.execute_batch(&schema())?;
            tx.execute_batch(linux_owner::IDENTITY_MODE_DDL)?;
            let mut columns = vec![
                "id",
                "principal",
                "actor_kind",
                "class",
                "tool",
                "outcome",
                "started_at_ms",
                "finished_at_ms",
            ];
            columns.extend(FIELDS.iter().map(|(name, _)| *name));
            let columns = columns.join(",");
            tx.execute_batch(&format!("INSERT INTO activity({columns}) SELECT {columns} FROM activity_previous; INSERT INTO sqlite_sequence(name,seq) SELECT 'activity',seq FROM sqlite_sequence WHERE name='activity_previous' AND NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='activity'); UPDATE sqlite_sequence SET seq=max(seq,coalesce((SELECT seq FROM sqlite_sequence WHERE name='activity_previous'),0)) WHERE name='activity'; DROP TABLE activity_previous; PRAGMA user_version=6;"))?;
        }
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS delegated_build(
                operation BLOB PRIMARY KEY NOT NULL CHECK(typeof(operation)='blob' AND length(operation)=32),
                scope BLOB NOT NULL CHECK(typeof(scope)='blob' AND length(scope)=32),
                activity_id INTEGER NOT NULL UNIQUE CHECK(activity_id>0),
                forwarded INTEGER NOT NULL CHECK(forwarded IN (0,1))
            ) WITHOUT ROWID;",
        )?;
        tx.execute(
            "UPDATE activity SET outcome='interrupted',finished_at_ms=?1 WHERE outcome='started'",
            [now_ms()?],
        )?;
        validate_columns(tx)?;
        check_size(tx)?;
        Ok(())
    }

    fn open_inner(
        dir: &Path,
        pins: Vec<crate::service::native::Observed>,
        service: bool,
    ) -> Result<Self> {
        crate::config::checked_path(dir)?;
        crate::security::private(dir)?;
        let lock_path = dir.join("activity.lock");
        if std::fs::symlink_metadata(&lock_path).is_ok() {
            crate::config::checked_path(&lock_path)?;
            crate::security::private(&lock_path)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(&lock_path)?;
        lock.try_lock()?;
        let path = dir.join("activity.sqlite3");
        if std::fs::symlink_metadata(&path).is_ok() {
            crate::config::checked_path(&path)?;
            crate::security::private(&path)?;
        }
        #[cfg(unix)]
        if !path.exists() {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
        }
        for suffix in ["-journal", "-wal", "-shm"] {
            let companion = dir.join(format!("activity.sqlite3{suffix}"));
            if std::fs::symlink_metadata(&companion).is_ok() {
                crate::config::checked_path(&companion)?;
                crate::security::private(&companion)?;
            }
        }
        let mut db = Connection::open(path)?;
        db.busy_timeout(Duration::from_millis(250))?;
        if service {
            // journal_mode itself loads the schema and recovers a hot journal
            // in the default DELETE mode. Exclusive locking keeps that journal
            // in place during recovery, preserving its protected object and
            // no-delete-sharing pin. Return to normal locking only after
            // TRUNCATE has been selected. The activity lock stays held throughout.
            db.execute_batch("PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=TRUNCATE; PRAGMA locking_mode=NORMAL;")?;
        }
        let page_size: u64 = db.pragma_query_value(None, "page_size", |r| r.get(0))?;
        let page_count: u64 = db.pragma_query_value(None, "page_count", |r| r.get(0))?;
        if page_size > 4096 || page_count > 1024 {
            anyhow::bail!("activity store exceeds size bound");
        }
        db.execute_batch(if service {
            "PRAGMA synchronous=FULL; PRAGMA temp_store=MEMORY; PRAGMA max_page_count=1024;"
        } else {
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA max_page_count=1024;"
        })?;
        let tx = db.transaction()?;
        Self::migrate_activity_store(&tx)?;
        tx.commit()?;
        Ok(Self {
            tool_cache: Mutex::new(None),
            discovery_ticket: std::sync::atomic::AtomicU64::new(0),
            db: Mutex::new(db),
            dedicated: service.then(crate::service::executor::Execution::unavailable),
            owner_execution: None,
            #[cfg(any(test, target_os = "linux"))]
            linux_owner_execution: None,
            service_reason: Mutex::new(
                service.then_some(ExecutionUnavailable::MechanismUnavailable),
            ),
            _lock: lock,
            _service_pins: pins,
        })
    }
    pub(crate) fn service_reason(&self) -> Option<ExecutionUnavailable> {
        self.service_reason.lock().ok().and_then(|r| *r)
    }
    pub(crate) fn discovery_observation(&self) -> Result<(u64, u64)> {
        use std::sync::atomic::Ordering;
        let ticket = self
            .discovery_ticket
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_add(1))
            .map_err(|_| anyhow::anyhow!("discovery unavailable"))?
            + 1;
        Ok((
            ticket,
            u64::try_from(now_ms()?).map_err(|_| anyhow::anyhow!("invalid clock"))?,
        ))
    }
    pub(crate) fn cache_discovery(&self, observation: (u64, u64), response: &serde_json::Value) {
        if response["outcome"] != "succeeded" {
            return;
        }
        if let Ok(mut cache) = self.tool_cache.lock()
            && cache.as_ref().is_none_or(|c| observation.0 > c.ticket)
        {
            *cache = Some(ToolCache {
                ticket: observation.0,
                tools: response["tools"].clone(),
                observed_identity: response["observed_identity"].clone(),
                observed_at_ms: observation.1,
                current_user: response["execution_mode"] == "current_user",
            });
        }
    }
    pub(crate) fn tool_cache(&self) -> Option<ToolCache> {
        self.tool_cache.lock().ok().and_then(|c| c.clone())
    }
    #[cfg(test)]
    pub(crate) fn start_daemon_discovery(&self) -> Result<i64> {
        self.start_typed(
            "arxd",
            Tool::DiscoverTools,
            true,
            Some(IdentityMode::DedicatedAccount),
        )
    }
    pub(crate) fn set_service_reason(&self, reason: ExecutionUnavailable) {
        if let Some(e) = &self.dedicated {
            e.set_reason(reason);
        }
        if let Ok(mut r) = self.service_reason.lock() {
            *r = Some(reason);
        }
    }
    /// Called only after service connections and dedicated workers have drained.
    pub(crate) fn shutdown_pending(&self) -> Result<()> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("activity unavailable"))?;
        db.execute("UPDATE activity SET outcome='failed',reason='shutdown',stop_reason='shutdown',finished_at_ms=?1 WHERE outcome='started' AND actor_kind='agent' AND class='read'", [now_ms()?])?;
        Ok(())
    }
    /// Application host identity only, unrelated to Raft node IDs or certificates.
    ///
    /// # Errors
    ///
    /// Returns an error if the store lock is unavailable or the identity row is
    /// missing or malformed.
    pub fn host_id(&self) -> Result<String> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("activity unavailable"))?;
        read_host_id(&db)
    }
    /// # Errors
    ///
    /// Returns an error if the tool or principal is invalid or the record cannot
    /// be persisted.
    pub fn start(&self, principal: &str, tool: &str) -> Result<i64> {
        let tool = Tool::parse(tool)?;
        if matches!(tool, Tool::ServiceStart | Tool::ServiceStop) {
            anyhow::bail!("invalid agent tool");
        }
        self.start_typed(principal, tool, false, None)
    }
    pub(crate) fn start_dedicated(&self, principal: &str, tool: &str) -> Result<i64> {
        let tool = Tool::parse(tool)?;
        if !matches!(tool, Tool::RunCommand | Tool::DiscoverTools) {
            anyhow::bail!("invalid dedicated tool");
        }
        self.start_typed(principal, tool, false, Some(IdentityMode::DedicatedAccount))
    }
    /// # Errors
    ///
    /// Returns an error if the tool or principal is invalid or the record cannot
    /// be persisted.
    pub fn start_development(&self, principal: &str, tool: &str) -> Result<i64> {
        self.start_execution(principal, tool, IdentityMode::DevelopmentCurrentUser)
    }
    /// # Errors
    ///
    /// Returns an error if the tool or principal is invalid or the record cannot
    /// be persisted.
    pub fn start_execution(&self, principal: &str, tool: &str, mode: IdentityMode) -> Result<i64> {
        if mode == IdentityMode::InstalledLinuxOwner {
            anyhow::bail!("installed Linux owner requires authenticated activity");
        }
        self.start_typed(principal, Tool::parse(tool)?, false, Some(mode))
    }

    pub(crate) fn start_owner_command(&self, metadata: &Metadata) -> Result<i64> {
        metadata.validate()?;
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("activity unavailable"))?;
        let tx = db.transaction()?;
        tx.execute(
            "INSERT INTO activity(principal,tool,outcome,actor_kind,class,started_at_ms,identity_mode,program,argc)
             VALUES ('owner','run_command','started','owner','action',?1,'current_user',?2,?3)",
            params![now_ms()?, metadata.program.map(Program::as_str), metadata.argc],
        )?;
        Self::retain_activity(tx)
    }
    /// Lifecycle records are daemon-only, with a fixed principal.
    ///
    /// # Errors
    ///
    /// Returns an error if the lifecycle record cannot be persisted.
    pub fn start_lifecycle(&self, event: Lifecycle) -> Result<i64> {
        self.start_typed(
            "arxd",
            match event {
                Lifecycle::Start => Tool::ServiceStart,
                Lifecycle::Stop => Tool::ServiceStop,
            },
            true,
            None,
        )
    }
    fn start_typed(
        &self,
        principal: &str,
        tool: Tool,
        daemon: bool,
        mode: Option<IdentityMode>,
    ) -> Result<i64> {
        validate_principal(principal)?;
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("activity unavailable"))?;
        let tx = db.transaction()?;
        tx.execute("INSERT INTO activity(principal,tool,outcome,actor_kind,class,started_at_ms,identity_mode) VALUES (?1,?2,'started',?3,?4,?5,?6)", params![principal,tool.as_str(),if daemon {"daemon"} else {"agent"},tool.class(),now_ms()?,mode.map(IdentityMode::as_str)])?;
        Self::retain_activity(tx)
    }

    fn retain_activity(tx: rusqlite::Transaction<'_>) -> Result<i64> {
        let id = tx.last_insert_rowid();
        tx.execute(RETAIN_READ_ACTIVITY, [])?;
        tx.execute_batch("DELETE FROM activity WHERE class<>'read'
                AND NOT (outcome='started' AND (actor_kind='owner' OR identity_mode IS 'installed_linux_owner'))
                AND id NOT IN (SELECT id FROM activity WHERE class<>'read' AND id NOT IN (SELECT activity_id FROM delegated_build) ORDER BY id DESC LIMIT 1000)
                AND id NOT IN (SELECT activity_id FROM delegated_build);")?;
        check_size(&tx)?;
        tx.commit()?;
        Ok(id)
    }
    /// # Errors
    ///
    /// Returns an error if the outcome is invalid or the activity cannot be
    /// completed.
    pub fn finish(&self, id: i64, outcome: &str) -> Result<()> {
        self.finish_typed(id, Outcome::parse(outcome)?, &Metadata::default())
    }
    /// Cancellation, timeout and shutdown complete as `Outcome::Failed` with
    /// `StopReason::Cancelled`, `Timeout` or `Shutdown`; never as outcome strings.
    ///
    /// # Errors
    ///
    /// Returns an error if the outcome or metadata is invalid or the activity is
    /// not in the started state.
    pub fn finish_typed(&self, id: i64, outcome: Outcome, metadata: &Metadata) -> Result<()> {
        if metadata.identity_mode == Some(IdentityMode::InstalledLinuxOwner) {
            anyhow::bail!("installed Linux owner requires authenticated activity");
        }
        self.finish_matching(
            id,
            outcome,
            metadata,
            "outcome='started' AND identity_mode IS NOT 'installed_linux_owner'",
        )
    }

    fn finish_matching(
        &self,
        id: i64,
        outcome: Outcome,
        metadata: &Metadata,
        predicate: &str,
    ) -> Result<()> {
        if outcome == Outcome::Started {
            anyhow::bail!("invalid completion");
        }
        metadata.validate()?;
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("activity unavailable"))?;
        let tx = db.transaction()?;
        let changed = Self::update_completion(&tx, id, outcome, metadata, predicate, &[])?;
        if changed != 1 {
            anyhow::bail!("activity completion refused");
        }
        tx.commit()?;
        Ok(())
    }

    fn update_completion(
        tx: &rusqlite::Transaction<'_>,
        id: i64,
        outcome: Outcome,
        metadata: &Metadata,
        predicate: &str,
        predicate_values: &[rusqlite::types::Value],
    ) -> Result<usize> {
        // The mode recorded at start is authoritative; completion cannot relabel it.
        if let Some(mode) = metadata.identity_mode {
            let matches_start: Option<bool> = tx
                .query_row(
                    "SELECT identity_mode IS ?2 OR
                         (identity_mode IS NULL AND ?2 <> 'installed_linux_owner')
                     FROM activity WHERE id=?1",
                    params![id, mode.as_str()],
                    |r| r.get(0),
                )
                .optional()?;
            if matches_start == Some(false) {
                anyhow::bail!("activity completion refused");
            }
        }
        let value = serde_json::to_value(metadata)?;
        let mut values = vec![
            rusqlite::types::Value::Text(outcome.as_str().into()),
            now_ms()?.into(),
        ];
        for (name, _) in FIELDS {
            values.push(sql_value(&value[name])?);
        }
        values.push(id.into());
        values.extend_from_slice(predicate_values);
        let assignments = FIELDS
            .iter()
            .map(|(n, _)| {
                if *n == "identity_mode" {
                    "identity_mode=coalesce(identity_mode,?)".into()
                } else {
                    format!("{n}=?")
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        let changed = tx.execute(&format!("UPDATE activity SET outcome=?,finished_at_ms=?,class=CASE WHEN ?1='rejected' THEN 'read' ELSE class END,{assignments} WHERE id=? AND {predicate}"), rusqlite::params_from_iter(values))?;
        if changed == 1 {
            tx.execute(RETAIN_READ_ACTIVITY, [])?;
            if outcome == Outcome::Rejected
                && metadata.identity_mode == Some(IdentityMode::InstalledLinuxOwner)
            {
                tx.execute(RETAIN_LINUX_OWNER_REJECTIONS, [id])?;
            }
            check_size(tx)?;
        }
        Ok(changed)
    }

    /// Returns false if the matching forwarded row was already resolved.
    #[cfg(target_os = "linux")]
    pub(crate) fn finish_forwarded_build(
        &self,
        id: i64,
        operation: [u8; 32],
        scope: [u8; 32],
        outcome: Outcome,
        metadata: &Metadata,
    ) -> Result<bool> {
        if !matches!(
            outcome,
            Outcome::Succeeded | Outcome::Failed | Outcome::Refused
        ) {
            anyhow::bail!("invalid completion");
        }
        metadata.validate()?;
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("activity unavailable"))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let changed = Self::update_completion(
            &tx,
            id,
            outcome,
            metadata,
            "outcome IN ('started','interrupted') AND identity_mode IS NOT 'installed_linux_owner'
             AND EXISTS (
                SELECT 1 FROM delegated_build d WHERE d.activity_id=activity.id
                AND d.forwarded=1 AND d.operation=? AND d.scope=?
            )",
            &[operation.to_vec().into(), scope.to_vec().into()],
        )?;
        let result = Self::read_delegated_build(&tx, operation, scope, true)?;
        if !result.is_some_and(|row| row.activity_id == id && row.terminal()) {
            anyhow::bail!("activity completion refused");
        }
        tx.commit()?;
        Ok(changed == 1)
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn start_delegated_build(
        &self,
        operation: [u8; 32],
        scope: [u8; 32],
        forwarder: Option<&str>,
    ) -> Result<i64> {
        self.start_delegated_build_checked(operation, scope, forwarder, || true)?
            .ok_or_else(|| anyhow::anyhow!("delegated activity refused"))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn start_delegated_build_checked(
        &self,
        operation: [u8; 32],
        scope: [u8; 32],
        forwarder: Option<&str>,
        authorized: impl FnOnce() -> bool,
    ) -> Result<Option<i64>> {
        if let Some(principal) = forwarder {
            validate_principal(principal)?;
        }
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("activity unavailable"))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let forwarded = forwarder.is_some();
        let count: u32 = tx.query_row(
            "SELECT count(*) FROM delegated_build WHERE forwarded=?1",
            [forwarded],
            |row| row.get(0),
        )?;
        let evict = match count {
            0..128 => None,
            128 => {
                let mut query = tx.prepare(&format!(
                    "SELECT {BUILD_ACTIVITY_FIELDS}
                     FROM delegated_build d JOIN activity a ON a.id=d.activity_id
                     WHERE d.forwarded=?1 ORDER BY a.id LIMIT 128"
                ))?;
                let mut rows = query.query([forwarded])?;
                let mut terminal = None;
                while let Some(row) = rows.next()? {
                    let activity = BuildActivity::decode(row)?;
                    if activity.terminal() {
                        terminal = Some(activity.activity_id);
                        break;
                    }
                }
                if terminal.is_none() {
                    return Ok(None);
                }
                terminal
            }
            _ => return Ok(None),
        };
        let started = now_ms()?;
        if !authorized() {
            return Ok(None);
        }
        if let Some(id) = evict {
            tx.execute("DELETE FROM delegated_build WHERE activity_id=?1", [id])?;
            tx.execute("DELETE FROM activity WHERE id=?1", [id])?;
        }
        tx.execute(
            "INSERT INTO activity(principal,tool,outcome,actor_kind,class,started_at_ms,identity_mode)
             VALUES (?1,'run_command','started',?2,'action',?3,'dedicated_account')",
            params![forwarder.unwrap_or("arxd"), if forwarded { "agent" } else { "daemon" }, started],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO delegated_build VALUES(?1,?2,?3,?4)",
            params![operation, scope, id, forwarded],
        )?;
        check_size(&tx)?;
        tx.commit()?;
        Ok(Some(id))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn delegated_build(
        &self,
        operation: [u8; 32],
        scope: [u8; 32],
        forwarded: bool,
    ) -> Result<Option<BuildActivity>> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("activity unavailable"))?;
        Self::read_delegated_build(&db, operation, scope, forwarded)
    }

    #[cfg(target_os = "linux")]
    fn read_delegated_build(
        db: &Connection,
        operation: [u8; 32],
        scope: [u8; 32],
        forwarded: bool,
    ) -> Result<Option<BuildActivity>> {
        let mut query = db.prepare(&format!(
            "SELECT {BUILD_ACTIVITY_FIELDS}
             FROM delegated_build d JOIN activity a ON a.id=d.activity_id
             WHERE d.operation=?1 AND d.scope=?2 AND d.forwarded=?3"
        ))?;
        let mut rows = query.query(params![operation, scope, forwarded])?;
        rows.next()?.map(BuildActivity::decode).transpose()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn forwarded_builds(&self, scope: [u8; 32]) -> Result<Vec<[u8; 32]>> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("activity unavailable"))?;
        let mut query = db.prepare(
            "SELECT d.operation FROM delegated_build d JOIN activity a ON a.id=d.activity_id
             WHERE d.scope=?1 AND d.forwarded=1 AND a.outcome IN ('started','interrupted')
             AND typeof(d.operation)='blob' AND length(d.operation)=32 ORDER BY a.id DESC LIMIT 32",
        )?;
        let rows = query.query_map([scope], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Caller must use its own committed read id; SQL bounds both rows and values.
    ///
    /// # Errors
    ///
    /// Returns an error if the arguments or cursor are invalid or the database
    /// query fails.
    pub fn list(&self, principal: &str, read_id: i64, args: &ListActivity) -> Result<ActivityPage> {
        self.list_filtered(principal, read_id, args, None)
    }

    /// The authenticated dashboard is an owner reader. This projection has no
    /// MCP principal or audit id and cannot be called through the MCP tool.
    pub(crate) fn dashboard_list(
        &self,
        args: &ListActivity,
        outcome: Option<Outcome>,
        tool: Option<&str>,
    ) -> Result<Vec<DashboardActivity>> {
        args.validate()?;
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("activity unavailable"))?;
        validate_columns(&db)?;
        let mut stmt = db.prepare(
            "SELECT id, CASE WHEN length(CAST(principal AS BLOB)) BETWEEN 1 AND 64 THEN principal END,
                    actor_kind, CASE WHEN length(CAST(tool AS BLOB)) <= 64 THEN tool END,
                    CASE WHEN length(CAST(outcome AS BLOB)) <= 16 THEN outcome END,
                    exit_code, started_at_ms, finished_at_ms
             FROM activity WHERE (?1 IS NULL OR id<?1) AND (?2 OR class<>'read')
                AND (?3 IS NULL OR outcome=?3) AND (?4 IS NULL OR tool=?4)
             ORDER BY id DESC LIMIT ?5",
        )?;
        let mut result = Vec::new();
        let mut rows = stmt.query(params![
            args.before_id,
            args.include_reads,
            outcome.map(Outcome::as_str),
            tool,
            args.limit + 1
        ])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            validate_principal(&name)?;
            let tool = Tool::parse(&row.get::<_, String>(3)?)?;
            let outcome = Outcome::parse(&row.get::<_, String>(4)?)?;
            let actor = match row.get_ref(2)?.as_str()? {
                "agent" => "agent",
                "daemon" if name == "arxd" => "system",
                "owner" if name == "owner" && tool == Tool::RunCommand => "owner",
                _ => anyhow::bail!("invalid activity actor"),
            };
            result.push(DashboardActivity {
                id: row.get(0)?,
                name,
                actor,
                tool,
                outcome,
                exit_code: row.get(5)?,
                started: row.get(6)?,
                finished: row.get(7)?,
            });
        }
        Ok(result)
    }
    /// Exact IDs share all pagination visibility and bounded decoding fences.
    pub(crate) fn list_filtered(
        &self,
        principal: &str,
        read_id: i64,
        args: &ListActivity,
        activity_id: Option<i64>,
    ) -> Result<ActivityPage> {
        validate_principal(principal)?;
        args.validate()?;
        if activity_id.is_some_and(|id| id <= 0 || args.before_id.is_some()) {
            anyhow::bail!("invalid activity arguments");
        }
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("activity unavailable"))?;
        validate_columns(&db)?;
        let own: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM activity WHERE id=?1 AND principal=?2 AND actor_kind='agent' AND tool='list_activity' AND outcome='started')", params![read_id,principal], |r| r.get(0))?;
        if !own {
            anyhow::bail!("invalid activity cursor");
        }
        let names = [
            vec![
                ("id", "integer"),
                ("tool", "text"),
                ("outcome", "text"),
                ("started_at_ms", "integer"),
                ("finished_at_ms", "integer"),
            ],
            FIELDS.to_vec(),
        ]
        .concat();
        // No arbitrary text/blob is ever loaded into Rust, even from a tampered DB.
        let columns = names.iter().map(|(n,_)| format!("CASE WHEN typeof({n})='text' AND length(CAST({n} AS BLOB))<=184 THEN {n} WHEN typeof({n}) IN ('null','integer') THEN {n} ELSE NULL END, typeof({n}), length(CAST({n} AS BLOB))")).collect::<Vec<_>>().join(",");
        let mut stmt = db.prepare(&format!(
            "SELECT {columns}, class IN ('read','action','lifecycle') AND
                 (identity_mode IS NOT 'installed_linux_owner' OR
                  class=CASE WHEN outcome='rejected' THEN 'read' ELSE 'action' END)
             FROM activity WHERE actor_kind='agent' AND principal=?1 AND id<?2
                 AND (?3=1 OR class<>'read') AND (?5 IS NULL OR id=?5)
             ORDER BY id DESC LIMIT ?4"
        ))?;
        let mut rows = stmt.query(params![
            principal,
            args.before_id.unwrap_or(read_id).min(read_id),
            args.include_reads,
            args.limit + 1,
            activity_id
        ])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            if !row.get::<_, bool>(names.len() * 3)? {
                anyhow::bail!("invalid activity record");
            }
            let mut object = serde_json::Map::new();
            for (i, (name, kind)) in names.iter().enumerate() {
                let ty: String = row.get(i * 3 + 1)?;
                if ty != "null" && ty != *kind {
                    anyhow::bail!("invalid activity record");
                }
                let v = match ty.as_str() {
                    "null" => serde_json::Value::Null,
                    "integer" => {
                        let n: i64 = row.get(i * 3)?;
                        if ["cleanup_confirmed", "identity_matches_pin", "elevation"].contains(name)
                        {
                            if !(0..=1).contains(&n) {
                                anyhow::bail!("invalid activity record");
                            }
                            serde_json::json!(n == 1)
                        } else {
                            serde_json::json!(n)
                        }
                    }
                    "text" => {
                        let length: i64 = row.get(i * 3 + 2)?;
                        if length > 184 {
                            anyhow::bail!("invalid activity record");
                        }
                        serde_json::json!(row.get::<_, String>(i * 3)?)
                    }
                    _ => anyhow::bail!("invalid activity record"),
                };
                object.insert((*name).into(), v);
            }
            let mut entry: ActivityRow = serde_json::from_value(object.into())
                .map_err(|_| anyhow::anyhow!("invalid activity record"))?;
            entry.validate()?;
            entry.execution_mode = entry.metadata.identity_mode;
            if entry.execution_mode == Some(IdentityMode::DevelopmentCurrentUser) {
                entry.claim = Some(crate::development::CLAIM.into());
            } else if entry.execution_mode == Some(IdentityMode::CurrentUser) {
                entry.claim = Some(crate::development::CURRENT_USER_CLAIM.into());
            }
            result.push(entry);
        }
        let more = result.len() > args.limit as usize;
        result.truncate(args.limit as usize);
        let next_before_id = if more {
            result.last().map(|r| r.id)
        } else {
            None
        };
        Ok(ActivityPage {
            activities: result,
            next_before_id,
        })
    }
}

fn read_host_id(db: &Connection) -> Result<String> {
    // Bound even malformed values and reject missing/extra rows and non-text data.
    let mut stmt = db.prepare(
        "SELECT singleton, length(host_id), substr(host_id,1,65) FROM local_host_identity LIMIT 2",
    )?;
    let mut rows = stmt.query([])?;
    let row = rows
        .next()?
        .ok_or_else(|| anyhow::anyhow!("missing host identity"))?;
    let singleton: i64 = row.get(0)?;
    let length: i64 = row.get(1)?;
    let id: String = row.get(2)?;
    if singleton != 1
        || length != 64
        || id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || rows.next()?.is_some()
    {
        anyhow::bail!("invalid host identity");
    }
    Ok(id)
}

use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tool {
    #[serde(rename = "list_hosts")]
    ListHosts,
    #[serde(rename = "list_activity")]
    ListActivity,
    #[serde(rename = "unknown_tool")]
    UnknownTool,
    #[serde(rename = "run_command")]
    RunCommand,
    #[serde(rename = "discover_tools")]
    DiscoverTools,
    #[serde(rename = "service_start")]
    ServiceStart,
    #[serde(rename = "service_stop")]
    ServiceStop,
}
impl Tool {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ListHosts => "list_hosts",
            Self::ListActivity => "list_activity",
            Self::UnknownTool => "unknown_tool",
            Self::RunCommand => "run_command",
            Self::DiscoverTools => "discover_tools",
            Self::ServiceStart => "service_start",
            Self::ServiceStop => "service_stop",
        }
    }
    /// # Errors
    ///
    /// Returns an error if `value` is not a recognized tool name.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "list_hosts" => Ok(Self::ListHosts),
            "list_activity" => Ok(Self::ListActivity),
            "unknown_tool" => Ok(Self::UnknownTool),
            "run_command" => Ok(Self::RunCommand),
            "discover_tools" => Ok(Self::DiscoverTools),
            "service_start" => Ok(Self::ServiceStart),
            "service_stop" => Ok(Self::ServiceStop),
            _ => anyhow::bail!("invalid activity metadata"),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    #[serde(rename = "started")]
    Started,
    #[serde(rename = "succeeded")]
    Succeeded,
    #[serde(rename = "failed")]
    Failed,
    #[serde(rename = "rejected")]
    Rejected,
    #[serde(rename = "refused")]
    Refused,
    #[serde(rename = "interrupted")]
    Interrupted,
}
impl Outcome {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
            Self::Refused => "refused",
            Self::Interrupted => "interrupted",
        }
    }
    /// # Errors
    ///
    /// Returns an error if `value` is not a recognized outcome name.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "started" => Ok(Self::Started),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "rejected" => Ok(Self::Rejected),
            "refused" => Ok(Self::Refused),
            "interrupted" => Ok(Self::Interrupted),
            _ => anyhow::bail!("invalid activity metadata"),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reason {
    #[serde(rename = "unavailable")]
    Unavailable,
    #[serde(rename = "busy")]
    Busy,
    #[serde(rename = "quarantined")]
    Quarantined,
    #[serde(rename = "invalid_arguments")]
    InvalidArguments,
    #[serde(rename = "preflight_failed")]
    PreflightFailed,
    #[serde(rename = "storage_failed")]
    StorageFailed,
    #[serde(rename = "execution_failed")]
    ExecutionFailed,
    #[serde(rename = "identity_mismatch")]
    IdentityMismatch,
    #[serde(rename = "cleanup_unconfirmed")]
    CleanupUnconfirmed,
    #[serde(rename = "shutdown")]
    Shutdown,
}
impl Reason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Busy => "busy",
            Self::Quarantined => "quarantined",
            Self::InvalidArguments => "invalid_arguments",
            Self::PreflightFailed => "preflight_failed",
            Self::StorageFailed => "storage_failed",
            Self::ExecutionFailed => "execution_failed",
            Self::IdentityMismatch => "identity_mismatch",
            Self::CleanupUnconfirmed => "cleanup_unconfirmed",
            Self::Shutdown => "shutdown",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Program {
    #[serde(rename = "cargo")]
    Cargo,
    #[serde(rename = "rustc")]
    Rustc,
    #[serde(rename = "rustup")]
    Rustup,
    #[serde(rename = "git")]
    Git,
    #[serde(rename = "python3")]
    Python3,
    #[serde(rename = "python")]
    Python,
    #[serde(rename = "node")]
    Node,
    #[serde(rename = "qemu-system-x86_64")]
    QemuSystemX8664,
    #[serde(rename = "qemu-img")]
    QemuImg,
    #[serde(rename = "path")]
    Path,
}
impl Program {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Rustc => "rustc",
            Self::Rustup => "rustup",
            Self::Git => "git",
            Self::Python3 => "python3",
            Self::Python => "python",
            Self::Node => "node",
            Self::QemuSystemX8664 => "qemu-system-x86_64",
            Self::QemuImg => "qemu-img",
            Self::Path => "path",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Rights {
    #[serde(rename = "standard")]
    Standard,
    #[serde(rename = "admin")]
    Admin,
}
impl Rights {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Admin => "admin",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservedKind {
    #[serde(rename = "windows_sid")]
    WindowsSid,
    #[serde(rename = "unix_uid")]
    UnixUid,
}
impl ObservedKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WindowsSid => "windows_sid",
            Self::UnixUid => "unix_uid",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservationPoint {
    #[serde(rename = "post_switch")]
    PostSwitch,
    #[serde(rename = "pre_exec")]
    PreExec,
    #[serde(rename = "child")]
    Child,
}
impl ObservationPoint {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PostSwitch => "post_switch",
            Self::PreExec => "pre_exec",
            Self::Child => "child",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StopReason {
    #[serde(rename = "exited")]
    Exited,
    #[serde(rename = "timeout")]
    Timeout,
    #[serde(rename = "cancelled")]
    Cancelled,
    #[serde(rename = "output_limit")]
    OutputLimit,
    #[serde(rename = "shutdown")]
    Shutdown,
    #[serde(rename = "failed")]
    Failed,
}
impl StopReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exited => "exited",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::OutputLimit => "output_limit",
            Self::Shutdown => "shutdown",
            Self::Failed => "failed",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TreeBoundary {
    #[serde(rename = "windows_job")]
    WindowsJob,
    #[serde(rename = "linux_cgroup")]
    LinuxCgroup,
    #[serde(rename = "mac_uid_sweep")]
    MacUidSweep,
    #[serde(rename = "process_group")]
    ProcessGroup,
}
impl TreeBoundary {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WindowsJob => "windows_job",
            Self::LinuxCgroup => "linux_cgroup",
            Self::MacUidSweep => "mac_uid_sweep",
            Self::ProcessGroup => "process_group",
        }
    }
}
impl Tool {
    fn class(self) -> &'static str {
        match self {
            Self::RunCommand | Self::DiscoverTools => "action",
            Self::ServiceStart | Self::ServiceStop => "lifecycle",
            _ => "read",
        }
    }
}
#[derive(Clone, Copy)]
pub enum Lifecycle {
    Start,
    Stop,
}
#[derive(Default, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub identity_mode: Option<IdentityMode>,
    pub reason: Option<Reason>,
    pub program: Option<Program>,
    pub argc: Option<u16>,
    pub rights: Option<Rights>,
    pub observed_kind: Option<ObservedKind>,
    pub observed_id: Option<String>,
    pub observed_gid: Option<u32>,
    pub integrity_rid: Option<u32>,
    pub elevation: Option<bool>,
    pub observation_point: Option<ObservationPoint>,
    pub identity_matches_pin: Option<bool>,
    pub stop_reason: Option<StopReason>,
    pub exit_code: Option<i32>,
    pub tree_boundary: Option<TreeBoundary>,
    pub cleanup_confirmed: Option<bool>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityMode {
    DedicatedAccount,
    DevelopmentCurrentUser,
    CurrentUser,
    InstalledLinuxOwner,
}
impl IdentityMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DedicatedAccount => "dedicated_account",
            Self::DevelopmentCurrentUser => "development_current_user",
            Self::CurrentUser => "current_user",
            Self::InstalledLinuxOwner => "installed_linux_owner",
        }
    }
}
impl Metadata {
    fn validate(&self) -> Result<()> {
        if matches!(
            self.identity_mode,
            Some(IdentityMode::DevelopmentCurrentUser | IdentityMode::CurrentUser)
        ) && (self.observed_id.is_some()
            || self.observed_kind.is_some()
            || self.observed_gid.is_some()
            || self.rights.is_some())
        {
            anyhow::bail!("invalid development metadata");
        }
        if self.argc.is_some_and(|n| n > 128) {
            anyhow::bail!("invalid activity metadata");
        }
        if let Some(id) = &self.observed_id
            && !self
                .observed_kind
                .is_some_and(|kind| observed_id_valid(kind, id))
        {
            anyhow::bail!("invalid observed identity");
        }
        Ok(())
    }
}
pub(crate) fn observed_id_valid(kind: ObservedKind, id: &str) -> bool {
    id.len() <= 184
        && match kind {
            ObservedKind::UnixUid => decimal(id) && id.parse::<u32>().is_ok(),
            ObservedKind::WindowsSid => id.strip_prefix("S-1-").is_some_and(|s| {
                let parts: Vec<_> = s.split('-').collect();
                (2..=16).contains(&parts.len())
                    && decimal(parts[0])
                    && parts[0]
                        .parse::<u64>()
                        .is_ok_and(|n| n <= 281_474_976_710_655)
                    && parts[1..]
                        .iter()
                        .all(|p| decimal(p) && p.parse::<u32>().is_ok())
            }),
        }
}
fn decimal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}
#[derive(Debug, Serialize, Deserialize)]
pub struct ActivityRow {
    pub id: i64,
    pub tool: Tool,
    pub outcome: Outcome,
    pub started_at_ms: Option<i64>,
    pub finished_at_ms: Option<i64>,
    #[serde(flatten)]
    pub metadata: Metadata,
    #[serde(default)]
    pub execution_mode: Option<IdentityMode>,
    #[serde(default)]
    pub claim: Option<String>,
}
impl ActivityRow {
    fn validate(&self) -> Result<()> {
        if self.id <= 0
            || [self.started_at_ms, self.finished_at_ms]
                .into_iter()
                .flatten()
                .any(|n| !(0..=253_402_300_799_999).contains(&n))
        {
            anyhow::bail!("invalid activity record");
        }
        self.metadata.validate()?;
        if self.metadata.identity_mode == Some(IdentityMode::InstalledLinuxOwner) {
            anyhow::ensure!(
                self.started_at_ms.is_some()
                    && (self.outcome == Outcome::Started) == self.finished_at_ms.is_none(),
                "invalid Linux owner activity timestamps"
            );
            linux_owner::validate(self.tool, self.outcome, &self.metadata)?;
        }
        Ok(())
    }
}
#[derive(Debug, Serialize)]
pub struct ActivityPage {
    pub activities: Vec<ActivityRow>,
    pub next_before_id: Option<i64>,
}

pub(crate) struct DashboardActivity {
    pub id: i64,
    pub name: String,
    pub actor: &'static str,
    pub tool: Tool,
    pub outcome: Outcome,
    pub exit_code: Option<i64>,
    pub started: Option<i64>,
    pub finished: Option<i64>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListActivity {
    #[serde(default = "default_limit")]
    pub limit: u8,
    pub before_id: Option<i64>,
    #[serde(default)]
    pub include_reads: bool,
}
fn default_limit() -> u8 {
    20
}
impl ListActivity {
    /// # Errors
    ///
    /// Returns an error if `limit` or `before_id` is outside the allowed bounds.
    pub fn validate(&self) -> Result<()> {
        if !(1..=50).contains(&self.limit) || self.before_id.is_some_and(|n| n <= 0) {
            anyhow::bail!("invalid activity arguments");
        }
        Ok(())
    }
}
pub(crate) fn validate_principal(s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 64
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
    {
        anyhow::bail!("invalid principal");
    }
    Ok(())
}
fn now_ms() -> Result<i64> {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis();
    if n > 253_402_300_799_999 {
        anyhow::bail!("invalid clock");
    }
    i64::try_from(n).map_err(|_| anyhow::anyhow!("invalid clock"))
}
fn check_size(db: &Connection) -> Result<()> {
    let pages: u64 = db.pragma_query_value(None, "page_count", |r| r.get(0))?;
    let size: u64 = db.pragma_query_value(None, "page_size", |r| r.get(0))?;
    if pages > 1024 || size > 4096 {
        anyhow::bail!("activity store exceeds size bound");
    }
    Ok(())
}
fn sql_value(v: &serde_json::Value) -> Result<rusqlite::types::Value> {
    Ok(match v {
        serde_json::Value::Null => rusqlite::types::Value::Null,
        serde_json::Value::Bool(b) => i64::from(*b).into(),
        serde_json::Value::Number(n) => n
            .as_i64()
            .ok_or_else(|| anyhow::anyhow!("invalid metadata"))?
            .into(),
        serde_json::Value::String(s) => s.clone().into(),
        _ => anyhow::bail!("invalid metadata"),
    })
}
const FIELDS: &[(&str, &str)] = &[
    ("identity_mode", "text"),
    ("reason", "text"),
    ("program", "text"),
    ("argc", "integer"),
    ("rights", "text"),
    ("observed_kind", "text"),
    ("observed_id", "text"),
    ("observed_gid", "integer"),
    ("integrity_rid", "integer"),
    ("elevation", "integer"),
    ("observation_point", "text"),
    ("identity_matches_pin", "integer"),
    ("stop_reason", "text"),
    ("exit_code", "integer"),
    ("tree_boundary", "text"),
    ("cleanup_confirmed", "integer"),
];
fn schema() -> String {
    r"CREATE TABLE activity(
    id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(id>0),
    principal TEXT NOT NULL CHECK(typeof(principal)='text' AND length(CAST(principal AS BLOB)) BETWEEN 1 AND 64 AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
    actor_kind TEXT NOT NULL CHECK(actor_kind IN ('agent','daemon','owner')
        AND (actor_kind<>'daemon' OR principal='arxd')
        AND (actor_kind<>'owner' OR (principal='owner' AND tool='run_command' AND class='action'))),
    class TEXT NOT NULL CHECK(class IN ('read','action','lifecycle')),
    tool TEXT NOT NULL CHECK(tool IS NULL OR (typeof(tool)='text' AND tool IN ('list_hosts','list_activity','unknown_tool','run_command','discover_tools','service_start','service_stop'))),
    outcome TEXT NOT NULL CHECK(outcome IS NULL OR (typeof(outcome)='text' AND outcome IN ('started','succeeded','failed','rejected','refused','interrupted'))),
    reason TEXT CHECK(reason IS NULL OR (typeof(reason)='text' AND reason IN ('unavailable','busy','quarantined','invalid_arguments','preflight_failed','storage_failed','execution_failed','identity_mismatch','cleanup_unconfirmed','shutdown'))),
    program TEXT CHECK(program IS NULL OR (typeof(program)='text' AND program IN ('cargo','rustc','rustup','git','python3','python','node','qemu-system-x86_64','qemu-img','path'))),
    argc INTEGER CHECK(argc IS NULL OR (typeof(argc)='integer' AND argc BETWEEN 0 AND 128)),
    rights TEXT CHECK(rights IS NULL OR (typeof(rights)='text' AND rights IN ('standard','admin'))),
    observed_kind TEXT CHECK(observed_kind IS NULL OR (typeof(observed_kind)='text' AND observed_kind IN ('windows_sid','unix_uid'))),
    observed_id TEXT CHECK(observed_id IS NULL OR (typeof(observed_id)='text' AND length(CAST(observed_id AS BLOB)) BETWEEN 1 AND 184 AND observed_id NOT GLOB '*[^S0-9-]*')),
    observed_gid INTEGER CHECK(observed_gid IS NULL OR (typeof(observed_gid)='integer' AND observed_gid BETWEEN 0 AND 4294967295)),
    integrity_rid INTEGER CHECK(integrity_rid IS NULL OR (typeof(integrity_rid)='integer' AND integrity_rid BETWEEN 0 AND 4294967295)),
    elevation INTEGER CHECK(elevation IS NULL OR (typeof(elevation)='integer' AND elevation IN (0,1))),
    observation_point TEXT CHECK(observation_point IS NULL OR (typeof(observation_point)='text' AND observation_point IN ('post_switch','pre_exec','child'))),
    identity_matches_pin INTEGER CHECK(identity_matches_pin IS NULL OR (typeof(identity_matches_pin)='integer' AND identity_matches_pin IN (0,1))),
    stop_reason TEXT CHECK(stop_reason IS NULL OR (typeof(stop_reason)='text' AND stop_reason IN ('exited','timeout','cancelled','output_limit','shutdown','failed'))),
    exit_code INTEGER CHECK(exit_code IS NULL OR (typeof(exit_code)='integer' AND exit_code BETWEEN -2147483648 AND 2147483647)),
    tree_boundary TEXT CHECK(tree_boundary IS NULL OR (typeof(tree_boundary)='text' AND tree_boundary IN ('windows_job','linux_cgroup','mac_uid_sweep','process_group'))),
    cleanup_confirmed INTEGER CHECK(cleanup_confirmed IS NULL OR (typeof(cleanup_confirmed)='integer' AND cleanup_confirmed IN (0,1))),
    started_at_ms INTEGER CHECK(started_at_ms IS NULL OR (typeof(started_at_ms)='integer' AND started_at_ms BETWEEN 0 AND 253402300799999)),
    finished_at_ms INTEGER CHECK(finished_at_ms IS NULL OR (typeof(finished_at_ms)='integer' AND finished_at_ms BETWEEN 0 AND 253402300799999)),CHECK(observed_id IS NULL OR (observed_kind IS NOT NULL AND ((observed_kind='unix_uid' AND observed_id NOT GLOB '*[^0-9]*' AND CAST(observed_id AS INTEGER)<=4294967295) OR (observed_kind='windows_sid' AND observed_id GLOB 'S-1-*-*' AND json_valid('['||replace(substr(observed_id,5),'-',',')||']'))))));
CREATE INDEX activity_visibility ON activity(principal,
    actor_kind,id);".into()
}

fn validate_columns(db: &Connection) -> Result<()> {
    let mut expected = vec![
        "id",
        "principal",
        "actor_kind",
        "class",
        "tool",
        "outcome",
        "started_at_ms",
        "finished_at_ms",
    ];
    expected.extend(FIELDS.iter().map(|(name, _)| *name));
    let mut stmt = db.prepare("SELECT CASE WHEN length(CAST(name AS BLOB))<=64 THEN name ELSE NULL END FROM pragma_table_info('activity') LIMIT 25")?;
    let names = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if names.len() != expected.len() || names.iter().any(|n| !expected.contains(&n.as_str())) {
        anyhow::bail!("invalid activity schema");
    }
    Ok(())
}

#[cfg(all(test, any(target_os = "windows", target_os = "linux")))]
pub(crate) mod perf;
