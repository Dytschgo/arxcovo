//! Bounded installed-scope associations and cross-journal outbox for Linux TEST VMs.
#![forbid(unsafe_code)]

#[cfg(any(test, target_os = "linux"))]
pub(crate) mod boot_intent;
use crate::vm::Id;
#[cfg(any(test, target_os = "linux"))]
use crate::{
    store::validate_principal,
    vm::{
        FailureReason, Guest, OperationRef, OperationStatus, Receipt, Refusal, RequestId, Status,
        Subject, VmStatus,
    },
};
use anyhow::{Result, ensure};
#[cfg(any(test, target_os = "linux"))]
pub(crate) use boot_intent::{BootIntent, StartReconciliationStatus};
#[cfg(any(test, target_os = "linux"))]
use rusqlite::OptionalExtension;
use rusqlite::{Connection, params};

pub(super) const MIGRATE_V22: &str = "
    CREATE TABLE installed_linux_enrollments (
        id BLOB PRIMARY KEY CHECK(length(id)=16 AND id<>zeroblob(16)),
        owner_id BLOB NOT NULL CHECK(length(owner_id)=16 AND owner_id<>zeroblob(16)),
        credential_incarnation INTEGER NOT NULL CHECK(credential_incarnation>0),
        principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
            AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
        uid INTEGER NOT NULL CHECK(uid BETWEEN 1 AND 4294967294),
        gid INTEGER NOT NULL CHECK(gid BETWEEN 1 AND 4294967294),
        template_id BLOB NOT NULL CHECK(length(template_id)=16 AND template_id<>zeroblob(16)),
        golden_generation BLOB NOT NULL CHECK(length(golden_generation)=16 AND golden_generation<>zeroblob(16)),
        binding_digest BLOB NOT NULL UNIQUE CHECK(length(binding_digest)=32),
        UNIQUE(owner_id, principal, template_id, golden_generation)
    ) STRICT, WITHOUT ROWID;

    CREATE TABLE installed_linux_vms (
        vm_id BLOB PRIMARY KEY CHECK(length(vm_id)=16 AND vm_id<>zeroblob(16))
            REFERENCES vm_instances(id) ON DELETE CASCADE,
        enrollment_id BLOB NOT NULL REFERENCES installed_linux_enrollments(id),
        owner_id BLOB NOT NULL CHECK(length(owner_id)=16 AND owner_id<>zeroblob(16)),
        credential_incarnation INTEGER NOT NULL CHECK(credential_incarnation>0),
        principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
            AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
        template_id BLOB NOT NULL CHECK(length(template_id)=16 AND template_id<>zeroblob(16)),
        golden_generation BLOB NOT NULL CHECK(length(golden_generation)=16 AND golden_generation<>zeroblob(16)),
        generation BLOB NOT NULL CHECK(length(generation)=16 AND generation<>zeroblob(16)),
        claim_scope BLOB NOT NULL UNIQUE CHECK(length(claim_scope)=16 AND claim_scope<>zeroblob(16)),
        create_operation BLOB NOT NULL UNIQUE CHECK(length(create_operation)=16 AND create_operation<>zeroblob(16)),
        create_activity_id INTEGER NOT NULL UNIQUE CHECK(create_activity_id>0),
        expires_ms INTEGER NOT NULL CHECK(expires_ms BETWEEN 0 AND 253402300799999),
        boot_delivery_state INTEGER NOT NULL DEFAULT 0 CHECK(boot_delivery_state IN (0,1,2))
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX installed_linux_vms_scope
        ON installed_linux_vms(enrollment_id, owner_id, principal, vm_id);

    CREATE TABLE installed_linux_tombstones (
        vm_id BLOB PRIMARY KEY CHECK(length(vm_id)=16 AND vm_id<>zeroblob(16))
            REFERENCES vm_tombstones(id) ON DELETE CASCADE,
        enrollment_id BLOB NOT NULL REFERENCES installed_linux_enrollments(id),
        owner_id BLOB NOT NULL CHECK(length(owner_id)=16 AND owner_id<>zeroblob(16)),
        principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
            AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
        template_id BLOB NOT NULL CHECK(length(template_id)=16 AND template_id<>zeroblob(16)),
        golden_generation BLOB NOT NULL CHECK(length(golden_generation)=16 AND golden_generation<>zeroblob(16)),
        generation BLOB NOT NULL CHECK(length(generation)=16 AND generation<>zeroblob(16)),
        cleanup_activity_id INTEGER NOT NULL UNIQUE CHECK(cleanup_activity_id>0),
        expired_at_ms INTEGER NOT NULL CHECK(expired_at_ms BETWEEN 0 AND 253402300799999)
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX installed_linux_tombstones_scope
        ON installed_linux_tombstones(enrollment_id, owner_id, principal, vm_id);
    CREATE INDEX installed_linux_tombstones_cleanup
        ON installed_linux_tombstones(cleanup_activity_id);

    CREATE TABLE installed_linux_operations (
        operation_id BLOB PRIMARY KEY CHECK(length(operation_id)=16 AND operation_id<>zeroblob(16))
            REFERENCES vm_operations(operation_id) ON DELETE CASCADE,
        enrollment_id BLOB NOT NULL REFERENCES installed_linux_enrollments(id),
        owner_id BLOB NOT NULL CHECK(length(owner_id)=16 AND owner_id<>zeroblob(16)),
        principal TEXT NOT NULL CHECK(length(CAST(principal AS BLOB)) BETWEEN 1 AND 64
            AND principal NOT GLOB '*[^a-zA-Z0-9_-]*'),
        vm_id BLOB NOT NULL CHECK(length(vm_id)=16 AND vm_id<>zeroblob(16)),
        request_key BLOB NOT NULL CHECK(length(request_key)=16),
        request_time_ms INTEGER NOT NULL CHECK(request_time_ms BETWEEN 0 AND 253402300799999),
        live_key BLOB NOT NULL CHECK(length(live_key)=16 AND live_key<>zeroblob(16))
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX installed_linux_ops_scope
        ON installed_linux_operations(enrollment_id, owner_id, principal, operation_id);
    CREATE INDEX installed_linux_ops_vm
        ON installed_linux_operations(vm_id, operation_id);

    CREATE TABLE installed_linux_outbox (
        operation_id BLOB PRIMARY KEY CHECK(length(operation_id)=16 AND operation_id<>zeroblob(16)),
        enrollment_id BLOB NOT NULL REFERENCES installed_linux_enrollments(id),
        owner_id BLOB NOT NULL CHECK(length(owner_id)=16 AND owner_id<>zeroblob(16)),
        vm_id BLOB NOT NULL CHECK(length(vm_id)=16 AND vm_id<>zeroblob(16)),
        generation BLOB NOT NULL CHECK(length(generation)=16 AND generation<>zeroblob(16)),
        claim_scope BLOB NOT NULL CHECK(length(claim_scope)=16 AND claim_scope<>zeroblob(16)),
        activity_id INTEGER NOT NULL CHECK(activity_id>0),
        kind TEXT NOT NULL CHECK(kind IN ('enroll','start','stop','expire')),
        live_key BLOB NOT NULL CHECK(length(live_key)=16 AND live_key<>zeroblob(16)),
        expires_ms INTEGER CHECK(expires_ms IS NULL OR expires_ms BETWEEN 0 AND 253402300799999),
        state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','dispatched','settled','failed')),
        created_ms INTEGER NOT NULL CHECK(created_ms BETWEEN 0 AND 253402300799999),
        boot_intent BLOB CHECK(boot_intent IS NULL OR (kind='start' AND length(boot_intent) IN (82,170)))
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX installed_linux_outbox_pending
        ON installed_linux_outbox(state, created_ms, operation_id);";

#[cfg(test)]
pub(crate) const DROP_V22: &str = "
    DROP TABLE installed_linux_outbox;
    DROP TABLE installed_linux_operations;
    DROP TABLE installed_linux_tombstones;
    DROP TABLE installed_linux_vms;
    DROP TABLE installed_linux_enrollments;";

/// Reject incompatible unpublished same-version v22 shapes (such as R2 without
/// `boot_delivery_state` or parked R4 without `boot_intent`) BEFORE any recovery writes.
pub(super) fn verify_v22_schema(db: &Connection) -> Result<()> {
    for (kind, name) in [
        ("table", "installed_linux_enrollments"),
        ("table", "installed_linux_vms"),
        ("table", "installed_linux_tombstones"),
        ("table", "installed_linux_operations"),
        ("table", "installed_linux_outbox"),
        ("index", "installed_linux_vms_scope"),
        ("index", "installed_linux_tombstones_scope"),
        ("index", "installed_linux_tombstones_cleanup"),
        ("index", "installed_linux_ops_scope"),
        ("index", "installed_linux_ops_vm"),
        ("index", "installed_linux_outbox_pending"),
    ] {
        let present: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type=?1 AND name=?2)",
            params![kind, name],
            |r| r.get(0),
        )?;
        ensure!(present, "incompatible v22 VM schema: missing {kind} {name}");
    }
    let has_cols: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('installed_linux_vms')
                       WHERE name='boot_delivery_state' AND type='INTEGER' AND \"notnull\"=1)
            AND EXISTS(SELECT 1 FROM pragma_table_info('installed_linux_outbox')
                       WHERE name='boot_intent' AND type='BLOB' AND \"notnull\"=0)",
        [],
        |r| r.get(0),
    )?;
    ensure!(
        has_cols,
        "incompatible unpublished v22 VM schema: required column missing"
    );
    let outbox_ddl: String = db.query_row(
        "SELECT sql FROM sqlite_schema WHERE type='table' AND name='installed_linux_outbox'",
        [],
        |r| r.get(0),
    )?;
    ensure!(
        outbox_ddl.contains("length(boot_intent) IN (82,170)")
            && outbox_ddl.contains("STRICT, WITHOUT ROWID"),
        "incompatible v22 VM schema: installed_linux_outbox boot_intent constraint missing"
    );
    Ok(())
}

/// Persist the installed-scope tombstone metadata before active origin/claim/instance deletion.
pub(super) fn record_tombstone(
    db: &Connection,
    vm_id: Id,
    cleanup_activity_id: i64,
    expired_at_ms: i64,
) -> Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO installed_linux_tombstones(
            vm_id, enrollment_id, owner_id, principal, template_id,
            golden_generation, generation, cleanup_activity_id, expired_at_ms
         )
         SELECT vm_id, enrollment_id, owner_id, principal, template_id,
                golden_generation, generation, ?2, ?3
         FROM installed_linux_vms
         WHERE vm_id=?1",
        params![vm_id, cleanup_activity_id, expired_at_ms],
    )?;
    Ok(())
}

// Part 1 seam: production Linux builds gain these once Part 2 composes a consumer.
#[cfg(any(test, target_os = "linux"))]
mod scoped {
    use super::{
        BootIntent, Connection, FailureReason, Guest, Id, OperationRef, OperationStatus,
        OptionalExtension, Receipt, Refusal, RequestId, Result, Status, Subject, VmStatus, ensure,
        params, validate_principal,
    };

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct InstalledScope {
        pub(crate) enrollment_id: Id,
        pub(crate) owner_id: Id,
        pub(crate) credential_incarnation: u64,
        pub(crate) principal: String,
        pub(crate) uid: u32,
        pub(crate) gid: u32,
        pub(crate) template_id: Id,
        pub(crate) golden_generation: Id,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct ScopedVmRecord {
        pub(crate) vm_id: Id,
        pub(crate) enrollment_id: Id,
        pub(crate) owner_id: Id,
        pub(crate) generation: Id,
        pub(crate) claim_scope: Id,
        pub(crate) create_operation: Id,
        pub(crate) create_activity_id: i64,
        pub(crate) expires_ms: i64,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum OutboxKind {
        Enroll,
        Start,
        Stop,
        Expire,
    }

    impl OutboxKind {
        #[must_use]
        pub(crate) const fn as_str(self) -> &'static str {
            match self {
                Self::Enroll => "enroll",
                Self::Start => "start",
                Self::Stop => "stop",
                Self::Expire => "expire",
            }
        }

        pub(in crate::store::vm::installed_linux) fn parse(text: &str) -> rusqlite::Result<Self> {
            match text {
                "enroll" => Ok(Self::Enroll),
                "start" => Ok(Self::Start),
                "stop" => Ok(Self::Stop),
                "expire" => Ok(Self::Expire),
                _ => Err(rusqlite::Error::InvalidQuery),
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum OutboxState {
        Pending,
        Dispatched,
        Settled,
        Failed,
    }

    impl OutboxState {
        #[must_use]
        pub(crate) const fn as_str(self) -> &'static str {
            match self {
                Self::Pending => "pending",
                Self::Dispatched => "dispatched",
                Self::Settled => "settled",
                Self::Failed => "failed",
            }
        }

        pub(in crate::store::vm::installed_linux) fn parse(text: &str) -> rusqlite::Result<Self> {
            match text {
                "pending" => Ok(Self::Pending),
                "dispatched" => Ok(Self::Dispatched),
                "settled" => Ok(Self::Settled),
                "failed" => Ok(Self::Failed),
                _ => Err(rusqlite::Error::InvalidQuery),
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct OutboxRecord {
        pub(crate) operation_id: Id,
        pub(crate) enrollment_id: Id,
        pub(crate) owner_id: Id,
        pub(crate) vm_id: Id,
        pub(crate) generation: Id,
        pub(crate) claim_scope: Id,
        pub(crate) activity_id: i64,
        pub(crate) kind: OutboxKind,
        pub(crate) live_key: Id,
        pub(crate) expires_ms: Option<i64>,
        pub(crate) state: OutboxState,
        pub(crate) created_ms: i64,
        pub(crate) boot_intent: Option<BootIntent>,
    }

    #[derive(Clone, Debug)]
    pub(crate) struct EnrollmentInput<'a> {
        pub(crate) principal: &'a str,
        pub(crate) uid: u32,
        pub(crate) gid: u32,
        pub(crate) credential_incarnation: u64,
        pub(crate) template_id: Id,
        pub(crate) golden_generation: Id,
        pub(crate) binding_digest: [u8; 32],
    }

    fn nonzero_id() -> Result<Id> {
        loop {
            let id = super::super::new_id()?;
            if id != [0; 16] {
                return Ok(id);
            }
        }
    }

    /// Persist or look up the stable nonzero opaque enrollment and owner IDs
    /// bound to a trusted identity and asset revision. Never derives IDs from UID.
    pub(crate) fn ensure_enrollment(
        db: &Connection,
        input: &EnrollmentInput<'_>,
    ) -> Result<InstalledScope> {
        validate_principal(input.principal)?;
        ensure!(
            input.uid > 0
                && input.uid < u32::MAX
                && input.gid > 0
                && input.gid < u32::MAX
                && input.credential_incarnation > 0
                && input.template_id != [0; 16]
                && input.golden_generation != [0; 16],
            "invalid installed Linux enrollment scope"
        );
        let existing = db
            .query_row(
                "SELECT id, owner_id, credential_incarnation, principal, uid, gid,
                        template_id, golden_generation
                 FROM installed_linux_enrollments
                 WHERE binding_digest=?1",
                [input.binding_digest],
                |r| {
                    let ids: (Id, Id) = (r.get(0)?, r.get(1)?);
                    let who: (i64, String, u32, u32) = (r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?);
                    Ok((ids, who, (r.get::<_, Id>(6)?, r.get::<_, Id>(7)?)))
                },
            )
            .optional()?;
        if let Some(((id, owner_id), (inc, principal, uid, gid), assets)) = existing {
            ensure!(
                (principal.as_str(), uid, gid) == (input.principal, input.uid, input.gid)
                    && assets == (input.template_id, input.golden_generation)
                    && u64::try_from(inc).ok() == Some(input.credential_incarnation),
                "installed Linux enrollment binding mismatch"
            );
            let (template_id, golden_generation) = assets;
            let inc = input.credential_incarnation;
            return Ok(InstalledScope {
                enrollment_id: id,
                owner_id,
                credential_incarnation: inc,
                principal,
                uid,
                gid,
                template_id,
                golden_generation,
            });
        }
        let enrollment_id = nonzero_id()?;
        let owner_id = nonzero_id()?;
        let inc = i64::try_from(input.credential_incarnation)?;
        db.execute(
            "INSERT INTO installed_linux_enrollments(
                id, owner_id, credential_incarnation, principal, uid, gid,
                template_id, golden_generation, binding_digest
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                enrollment_id,
                owner_id,
                inc,
                input.principal,
                input.uid,
                input.gid,
                input.template_id,
                input.golden_generation,
                input.binding_digest,
            ],
        )?;
        Ok(InstalledScope {
            enrollment_id,
            owner_id,
            credential_incarnation: input.credential_incarnation,
            principal: input.principal.to_owned(),
            uid: input.uid,
            gid: input.gid,
            template_id: input.template_id,
            golden_generation: input.golden_generation,
        })
    }

    /// Bind a newly admitted clone VM to its installed scope inside the admission transaction.
    pub(crate) fn bind_vm(
        db: &Connection,
        scope: &InstalledScope,
        record: ScopedVmRecord,
    ) -> Result<()> {
        ensure!(
            record.enrollment_id == scope.enrollment_id && record.owner_id == scope.owner_id,
            "installed VM scope mismatch"
        );
        let inc = i64::try_from(scope.credential_incarnation)?;
        db.execute(
            "INSERT INTO installed_linux_vms(
                vm_id, enrollment_id, owner_id, credential_incarnation, principal,
                template_id, golden_generation, generation, claim_scope,
                create_operation, create_activity_id, expires_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                record.vm_id,
                scope.enrollment_id,
                scope.owner_id,
                inc,
                scope.principal,
                scope.template_id,
                scope.golden_generation,
                record.generation,
                record.claim_scope,
                record.create_operation,
                record.create_activity_id,
                record.expires_ms,
            ],
        )?;
        Ok(())
    }

    /// Bind an admitted VM operation (create/start/stop) to its installed scope,
    /// explicitly mapping public `request_key` -> canonical `operation_id` -> `live_key`.
    pub(crate) fn bind_operation(
        db: &Connection,
        scope: &InstalledScope,
        operation_id: Id,
        vm_id: Id,
        request: RequestId,
        live_key: Id,
    ) -> Result<()> {
        db.execute(
            "INSERT INTO installed_linux_operations(
                operation_id, enrollment_id, owner_id, principal, vm_id,
                request_key, request_time_ms, live_key
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                operation_id,
                scope.enrollment_id,
                scope.owner_id,
                scope.principal,
                vm_id,
                request.key,
                request.issued_at_ms,
                live_key,
            ],
        )?;
        Ok(())
    }

    /// Insert an outbox intent inside the VM DB transaction before cross-journal dispatch.
    pub(crate) fn insert_outbox(db: &Connection, entry: &OutboxRecord) -> Result<()> {
        let intent_bytes = match entry.boot_intent {
            Some(intent) => {
                intent.validate_for_outbox(entry)?;
                Some(intent.encode()?)
            }
            None => None,
        };
        db.execute(
            "INSERT INTO installed_linux_outbox(
                operation_id, enrollment_id, owner_id, vm_id, generation, claim_scope,
                activity_id, kind, live_key, expires_ms, state, created_ms, boot_intent
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                entry.operation_id,
                entry.enrollment_id,
                entry.owner_id,
                entry.vm_id,
                entry.generation,
                entry.claim_scope,
                entry.activity_id,
                entry.kind.as_str(),
                entry.live_key,
                entry.expires_ms,
                entry.state.as_str(),
                entry.created_ms,
                intent_bytes,
            ],
        )?;
        Ok(())
    }

    /// Update exactly one existing outbox row only when the durable row (identity, state and
    /// decoded boot intent) still equals `r`. Callers run inside the store transaction, so
    /// the comparison and the update are serialized. `?2` binds the optional blob.
    pub(crate) fn update_exact_row(
        db: &Connection,
        r: &OutboxRecord,
        set: &str,
        blob: Option<&[u8]>,
    ) -> Result<()> {
        let current = load_outbox_row(db, r.operation_id)?;
        ensure!(current.as_ref() == Some(r), "scoped outbox row mismatch");
        let sql = format!("UPDATE installed_linux_outbox SET {set} WHERE operation_id=?1");
        let n = match blob {
            Some(b) => db.execute(&sql, params![r.operation_id, b])?,
            None => db.execute(&sql, [r.operation_id])?,
        };
        ensure!(n == 1, "scoped outbox row mismatch");
        Ok(())
    }

    /// Move one exact scoped outbox row along an allowed edge. A durable Start boot intent is
    /// cleared only by the attributable reconciliation that consumes it at a terminal state.
    pub(crate) fn transition_outbox(
        db: &Connection,
        r: &OutboxRecord,
        to: OutboxState,
        consume_intent: bool,
    ) -> Result<()> {
        use OutboxState::{Dispatched, Failed, Pending, Settled};
        let terminal = matches!(to, Settled | Failed);
        ensure!(
            matches!(
                (r.state, to),
                (Pending, Dispatched) | (Pending | Dispatched, Settled | Failed)
            ) && (r.boot_intent.is_none() || (consume_intent && terminal)),
            "outbox transition refused"
        );
        let clear = if terminal { ", boot_intent=NULL" } else { "" };
        update_exact_row(db, r, &format!("state='{}'{clear}", to.as_str()), None)
    }

    /// Load one outbox row by canonical operation ID with its validated boot intent.
    pub(crate) fn load_outbox_row(db: &Connection, op: Id) -> Result<Option<OutboxRecord>> {
        let sql = format!("{OUTBOX_SELECT} WHERE operation_id=?1");
        let raw = db.query_row(&sql, [op], parse_outbox_row).optional()?;
        Ok(decode_outbox_rows(raw.into_iter().collect())?.pop())
    }

    const OUTBOX_SELECT: &str =
        "SELECT operation_id, enrollment_id, owner_id, vm_id, generation, claim_scope, activity_id,
                kind, live_key, expires_ms, state, created_ms, boot_intent FROM installed_linux_outbox";

    fn decode_outbox_rows(raw: Vec<(OutboxRecord, Option<Vec<u8>>)>) -> Result<Vec<OutboxRecord>> {
        let mut out = Vec::with_capacity(raw.len());
        for (mut row, blob) in raw {
            if let Some(bytes) = blob {
                let intent = BootIntent::decode(&bytes)?;
                intent.validate_for_outbox(&row)?;
                row.boot_intent = Some(intent);
            }
            out.push(row);
        }
        Ok(out)
    }

    pub(in crate::store::vm::installed_linux) fn parse_outbox_row(
        row: &rusqlite::Row<'_>,
    ) -> rusqlite::Result<(OutboxRecord, Option<Vec<u8>>)> {
        Ok((
            OutboxRecord {
                operation_id: row.get(0)?,
                enrollment_id: row.get(1)?,
                owner_id: row.get(2)?,
                vm_id: row.get(3)?,
                generation: row.get(4)?,
                claim_scope: row.get(5)?,
                activity_id: row.get(6)?,
                kind: OutboxKind::parse(&row.get::<_, String>(7)?)?,
                live_key: row.get(8)?,
                expires_ms: row.get(9)?,
                state: OutboxState::parse(&row.get::<_, String>(10)?)?,
                created_ms: row.get(11)?,
                boot_intent: None,
            },
            row.get::<_, Option<Vec<u8>>>(12)?,
        ))
    }

    pub(crate) fn pending_outbox(
        db: &Connection,
        scope: &InstalledScope,
    ) -> Result<Vec<OutboxRecord>> {
        let mut stmt = db.prepare(&format!(
            "{OUTBOX_SELECT} WHERE enrollment_id=?1 AND owner_id=?2
               AND (state IN ('pending','dispatched') OR boot_intent IS NOT NULL)
             ORDER BY created_ms, operation_id"
        ))?;
        let raw = stmt
            .query_map(
                params![scope.enrollment_id, scope.owner_id],
                parse_outbox_row,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        decode_outbox_rows(raw)
    }

    /// Prune settled/failed outbox entries STRICTLY within `(enrollment_id, owner_id)`
    /// while preserving all pending/dispatched work and any unreconciled `boot_intent`.
    pub(crate) fn storage_expiry_receipt(
        db: &Connection,
        scope: &InstalledScope,
        vm: Id,
        activity: i64,
    ) -> Result<bool> {
        Ok(db.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM installed_linux_tombstones t
                JOIN vm_tombstones x ON x.id=t.vm_id AND x.principal=t.principal
                  AND x.activity_id=t.cleanup_activity_id
                JOIN activity a ON a.id=x.activity_id AND a.vm=x.id
                  AND a.action=7 AND a.status=1 AND a.cleanup_confirmed=1
                JOIN linux_test_disposal_v1 d ON d.vm=t.vm_id AND d.generation=t.generation
                  AND d.principal=t.principal
                JOIN vm_operations o ON o.operation_id=d.operation AND o.vm=d.vm
                  AND o.activity_id=d.activity_id AND o.principal=d.principal
                WHERE t.vm_id=?1 AND t.cleanup_activity_id=?2 AND t.enrollment_id=?3
                  AND t.owner_id=?4 AND t.principal=?5 AND t.template_id=?6 AND t.golden_generation=?7
            )",
            params![vm, activity, scope.enrollment_id, scope.owner_id, scope.principal,
                    scope.template_id, scope.golden_generation],
            |r| r.get(0),
        )?)
    }

    pub(crate) fn complete_expiry_outbox(
        db: &Connection,
        scope: &InstalledScope,
        vm: Id,
    ) -> Result<()> {
        db.execute(
            "UPDATE installed_linux_outbox SET state='settled', boot_intent=NULL
             WHERE vm_id=?1 AND enrollment_id=?2 AND owner_id=?3
               AND state IN ('pending','dispatched')",
            params![vm, scope.enrollment_id, scope.owner_id],
        )?;
        prune_outbox(db, scope.enrollment_id, scope.owner_id)
    }

    pub(crate) fn prune_outbox(db: &Connection, enrollment_id: Id, owner_id: Id) -> Result<()> {
        db.execute(
            "DELETE FROM installed_linux_outbox
             WHERE enrollment_id=?1 AND owner_id=?2
               AND state IN ('settled','failed')
               AND boot_intent IS NULL
               AND operation_id NOT IN (
                   SELECT operation_id FROM installed_linux_outbox
                   WHERE enrollment_id=?1 AND owner_id=?2
                     AND state IN ('settled','failed')
                     AND boot_intent IS NULL
                   ORDER BY created_ms DESC, operation_id DESC LIMIT 64
               )",
            params![enrollment_id, owner_id],
        )?;
        Ok(())
    }

    /// Monotonically advance an installed VM's affirmative boot/enrollment delivery state:
    /// `0` = `NeverDelivered`, `1` = `EnrolledNeverBooted`, `2` = `BootAdmitted`.
    pub(crate) fn advance_boot_delivery_state(
        db: &Connection,
        vm_id: Id,
        state: i64,
    ) -> Result<()> {
        ensure!((1..=2).contains(&state), "invalid boot_delivery_state");
        db.execute(
            "UPDATE installed_linux_vms SET boot_delivery_state=?2
             WHERE vm_id=?1 AND boot_delivery_state<?2",
            params![vm_id, state],
        )?;
        Ok(())
    }

    fn vm_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScopedVmRecord> {
        Ok(ScopedVmRecord {
            vm_id: row.get(0)?,
            enrollment_id: row.get(1)?,
            owner_id: row.get(2)?,
            generation: row.get(3)?,
            claim_scope: row.get(4)?,
            create_operation: row.get(5)?,
            create_activity_id: row.get(6)?,
            expires_ms: row.get(7)?,
        })
    }

    /// Look up an active scoped VM association by `(enrollment_id, owner_id, principal, vm_id)`.
    pub(crate) fn load_scoped_vm(
        db: &Connection,
        scope: &InstalledScope,
        vm_id: Id,
    ) -> Result<Option<ScopedVmRecord>> {
        Ok(db
            .query_row(
                "SELECT vm_id, enrollment_id, owner_id, generation, claim_scope,
                        create_operation, create_activity_id, expires_ms
                 FROM installed_linux_vms
                 WHERE enrollment_id=?1 AND owner_id=?2 AND principal=?3 AND vm_id=?4",
                params![scope.enrollment_id, scope.owner_id, scope.principal, vm_id],
                vm_record,
            )
            .optional()?)
    }

    /// List all live scoped VMs for internal expiry scheduling (without needing public release).
    pub(crate) fn list_live_scoped_vms(
        db: &Connection,
        scope: &InstalledScope,
    ) -> Result<Vec<ScopedVmRecord>> {
        let mut stmt = db.prepare(
            "SELECT s.vm_id, s.enrollment_id, s.owner_id, s.generation, s.claim_scope,
                    s.create_operation, s.create_activity_id, v.expires_ms
             FROM installed_linux_vms s
             JOIN vm_instances v ON v.id=s.vm_id
             WHERE s.enrollment_id=?1 AND s.owner_id=?2 AND s.principal=?3
             ORDER BY v.expires_ms, s.vm_id",
        )?;
        let rows = stmt.query_map(
            params![scope.enrollment_id, scope.owner_id, scope.principal],
            vm_record,
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Scoped live + tombstone list: joins scope BEFORE `ORDER BY`, cursor predicate, and `LIMIT`.
    pub(crate) fn scoped_list(
        db: &Connection,
        scope: &InstalledScope,
        after: Option<Id>,
        limit: u32,
        now: i64,
    ) -> Result<Vec<VmStatus>> {
        scoped_rows(db, scope, after, None, limit, now)
    }

    /// Scoped exact VM lookup (live or tombstone). Foreign scopes and unknown IDs both return `None`.
    pub(crate) fn scoped_get(
        db: &Connection,
        scope: &InstalledScope,
        vm_id: Id,
        now: i64,
    ) -> Result<Option<VmStatus>> {
        Ok(scoped_rows(db, scope, None, Some(vm_id), 1, now)?.pop())
    }

    fn scoped_rows(
        db: &Connection,
        scope: &InstalledScope,
        after: Option<Id>,
        exact: Option<Id>,
        limit: u32,
        now: i64,
    ) -> Result<Vec<VmStatus>> {
        let mut stmt = db.prepare(
            "SELECT id, template, guest, state_code, expires_ms, expired_at_ms,
                    cleanup_confirmed, cleanup_activity
             FROM (
                 SELECT v.id AS id, v.template AS template, t.guest AS guest,
                        v.state AS state_code, v.expires_ms AS expires_ms,
                        NULL AS expired_at_ms, a.cleanup_confirmed AS cleanup_confirmed,
                        NULL AS cleanup_activity
                 FROM installed_linux_vms s
                 JOIN vm_instances v ON v.id=s.vm_id AND v.principal=s.principal
                 JOIN vm_templates t ON t.id=v.template
                 LEFT JOIN activity a ON a.id=v.cleanup_id
                 WHERE s.enrollment_id=?1 AND s.owner_id=?2 AND s.principal=?3
                   AND s.template_id=?4 AND s.golden_generation=?5
                   AND (?9 IS NULL OR s.vm_id=?9)
                 UNION ALL
                 SELECT tb.id AS id, st.template_id AS template, 1 AS guest,
                        5 AS state_code, NULL AS expires_ms,
                        tb.expired_at_ms AS expired_at_ms, a.cleanup_confirmed AS cleanup_confirmed,
                        tb.activity_id AS cleanup_activity
                 FROM installed_linux_tombstones st
                 JOIN vm_tombstones tb ON tb.id=st.vm_id AND tb.principal=st.principal
                    AND tb.activity_id=st.cleanup_activity_id
                 LEFT JOIN activity a ON a.id=tb.activity_id
                 WHERE st.enrollment_id=?1 AND st.owner_id=?2 AND st.principal=?3
                   AND st.template_id=?4 AND st.golden_generation=?5
                   AND tb.expired_at_ms>?8 AND (?9 IS NULL OR st.vm_id=?9)
             )
             WHERE (?6 IS NULL OR id>?6)
             ORDER BY id
             LIMIT ?7",
        )?;
        let tombstone_cutoff = now.saturating_sub(super::super::recovery::TOMBSTONE_LIFETIME_MS);
        let rows = stmt.query_map(
            params![
                scope.enrollment_id,
                scope.owner_id,
                scope.principal,
                scope.template_id,
                scope.golden_generation,
                after,
                limit,
                tombstone_cutoff,
                exact,
            ],
            |row| decode_scoped_vm_status(row, now),
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn decode_scoped_vm_status(row: &rusqlite::Row<'_>, now: i64) -> rusqlite::Result<VmStatus> {
        let state_code: i64 = row.get(3)?;
        if state_code == 5 {
            let cleanup = match row.get::<_, Option<bool>>(6)? {
                Some(true) => Some("confirmed"),
                Some(false) => Some("unconfirmed"),
                None => None,
            };
            return Ok(VmStatus {
                id: row.get(0)?,
                template: None,
                guest: None,
                state: "expired",
                ready: false,
                expires_at_ms: None,
                expired_at_ms: row.get(5)?,
                cleanup,
                snapshots: [],
                cleanup_activity: row.get(7)?,
            });
        }
        let expires: i64 = row.get(4)?;
        let state = match (state_code, expires <= now) {
            (0..=4, true) | (4, _) => "teardown",
            (0, _) => "creating",
            (1, _) => "stopped",
            (2, _) => "running",
            (3, _) => "recovering",
            _ => return Err(rusqlite::Error::InvalidQuery),
        };
        let cleanup = match (row.get::<_, Option<bool>>(6)?, state) {
            (Some(false), _) => Some("unconfirmed"),
            (_, "teardown" | "recovering") => Some("pending"),
            _ => None,
        };
        Ok(VmStatus {
            id: row.get(0)?,
            template: Some(row.get(1)?),
            guest: Some(match row.get::<_, i64>(2)? {
                1 => Guest::UbuntuX86_64,
                2 => Guest::WindowsX86_64,
                _ => return Err(rusqlite::Error::InvalidQuery),
            }),
            state,
            ready: false,
            expires_at_ms: Some(expires),
            expired_at_ms: None,
            cleanup,
            snapshots: [],
            cleanup_activity: None,
        })
    }

    /// Scoped exact operation lookup joining `installed_linux_operations` BEFORE returning status.
    /// Foreign scopes and unknown IDs both return `None`.
    pub(crate) fn scoped_operation(
        db: &Connection,
        scope: &InstalledScope,
        operation_id: Id,
        now: i64,
    ) -> Result<Option<OperationStatus>> {
        let retry_now: i64 = db.query_row(
            "SELECT max(high_water_ms,?1) FROM vm_retry_clock",
            [now],
            |row| row.get(0),
        )?;
        Ok(db
            .query_row(
                "SELECT o.action, o.status, o.vm, o.recipe_id,
                        CASE WHEN o.action=1 AND o.binding_kind='template' THEN o.subject_id END,
                        o.lease_end_ms, o.cleanup_confirmed, o.failure_reason
                 FROM installed_linux_operations s
                 JOIN vm_operations o ON o.operation_id=s.operation_id AND o.principal=s.principal
                 WHERE s.enrollment_id=?1 AND s.owner_id=?2 AND s.principal=?3
                   AND s.operation_id=?4 AND (o.status=0 OR o.valid_through_ms>=?5)",
                params![
                    scope.enrollment_id,
                    scope.owner_id,
                    scope.principal,
                    operation_id,
                    retry_now,
                ],
                |row| {
                    let action_code: i64 = row.get(0)?;
                    let state = Status::from_code(row.get(1)?)?;
                    let (action, phase) = match action_code {
                        1 => ("create", Some("cloning")),
                        3 => ("start", Some("booting")),
                        4 => ("stop", Some("stopping")),
                        _ => return Err(rusqlite::Error::InvalidQuery),
                    };
                    let cleanup = row.get::<_, Option<bool>>(6)?.map(|confirmed| {
                        if confirmed {
                            "confirmed"
                        } else {
                            "unconfirmed"
                        }
                    });
                    Ok(OperationStatus {
                        id: operation_id,
                        action,
                        state,
                        stage: phase.filter(|_| state == Status::Pending),
                        cleanup,
                        vm: row.get(2)?,
                        recipe: row.get(3)?,
                        template: if action == "create" {
                            row.get(4)?
                        } else {
                            None
                        },
                        expires_at_ms: row.get(5)?,
                        snapshot: None,
                        script: None,
                        failure: row
                            .get::<_, Option<i64>>(7)?
                            .map(FailureReason::from_code)
                            .transpose()?,
                    })
                },
            )
            .optional()?)
    }

    /// Check whether a scoped operation expired at `now` while still stored above `high_water_ms`.
    pub(crate) fn scoped_operation_expiry_needs_clock_advance(
        db: &Connection,
        scope: &InstalledScope,
        operation_id: Id,
        now: i64,
    ) -> Result<bool> {
        Ok(db.query_row(
            "SELECT EXISTS(
                SELECT 1
                FROM installed_linux_operations s
                JOIN vm_operations o ON o.operation_id=s.operation_id AND o.principal=s.principal
                CROSS JOIN vm_retry_clock c
                WHERE s.enrollment_id=?1 AND s.owner_id=?2 AND s.principal=?3
                  AND s.operation_id=?4 AND o.status<>0
                  AND o.valid_through_ms>=c.high_water_ms AND o.valid_through_ms<?5
            )",
            params![
                scope.enrollment_id,
                scope.owner_id,
                scope.principal,
                operation_id,
                now,
            ],
            |row| row.get(0),
        )?)
    }

    /// Scoped replay lookup. Scope is checked before any clock, high-water, or pruning effect;
    /// this lookup itself never mutates the store (see `scoped_fresh_admission`).
    pub(crate) fn scoped_replay(
        db: &Connection,
        scope: &InstalledScope,
        key: RequestId,
        subject: Subject<'_>,
        action: i64,
        now: i64,
    ) -> Result<Result<Option<super::super::Replay>, Refusal>> {
        let retry_now: i64 = db.query_row(
            "SELECT max(high_water_ms,?1) FROM vm_retry_clock",
            [now],
            |row| row.get(0),
        )?;
        if key.issued_at_ms + crate::vm::RETRY_WINDOW_MS < retry_now {
            return Ok(Err(Refusal::StaleKey));
        }
        let row = db
            .query_row(
                "SELECT o.action, o.vm, o.activity_id, o.status, o.lease_end_ms, o.operation_id,
                        o.binding_kind, o.subject_id, o.request_digest,
                        s.enrollment_id, s.owner_id
                 FROM vm_operations o
                 LEFT JOIN installed_linux_operations s ON s.operation_id=o.operation_id
                 WHERE o.principal=?1 AND o.request_key=?2",
                params![scope.principal, key.key],
                |row| {
                    let row_enrollment: Option<Id> = row.get(9)?;
                    let row_owner: Option<Id> = row.get(10)?;
                    let same_scope = row_enrollment == Some(scope.enrollment_id)
                        && row_owner == Some(scope.owner_id);
                    let matches = same_scope
                        && row.get::<_, i64>(0)? == action
                        && match (subject, row.get::<_, String>(6)?.as_str()) {
                            (Subject::Vm(id), "vm") => row.get::<_, Option<Id>>(1)? == Some(id),
                            (Subject::Template(id, digest), "template") => {
                                row.get::<_, Option<Id>>(7)? == Some(id)
                                    && row.get::<_, Option<[u8; 32]>>(8)? == Some(digest)
                            }
                            _ => false,
                        };
                    Ok((
                        matches,
                        super::super::Replay {
                            operation: OperationRef {
                                id: row.get(5)?,
                                receipt: Receipt {
                                    activity_id: row.get(2)?,
                                    status: Status::from_code(row.get(3)?)?,
                                },
                            },
                            lease_end: row.get(4)?,
                        },
                    ))
                },
            )
            .optional()?;
        if let Some((matches, prior)) = row {
            return Ok(if matches {
                Ok(Some(prior))
            } else {
                Err(Refusal::KeyCollision)
            });
        }
        if key.issued_at_ms > now {
            return Ok(Err(Refusal::StaleKey));
        }
        Ok(Ok(None))
    }

    /// Admit a fresh scoped operation after every business check passed: advance the shared
    /// retry clock and prune expired terminal receipts owned by THIS installed scope only.
    pub(crate) fn scoped_fresh_admission(
        db: &Connection,
        scope: &InstalledScope,
        now: i64,
    ) -> Result<Result<(), Refusal>> {
        if !super::super::headroom(db)? {
            return Ok(Err(Refusal::StateHeadroom));
        }
        let retry_now = super::super::retry_time(db, now)?;
        db.execute(
            "DELETE FROM vm_operations WHERE status<>0 AND valid_through_ms<?1
             AND operation_id IN (SELECT operation_id FROM installed_linux_operations
                                  WHERE enrollment_id=?2 AND owner_id=?3 AND principal=?4)
             AND NOT EXISTS (SELECT 1 FROM linux_test_allocation_v1
                             WHERE operation=operation_id AND held_generation IS NOT NULL)",
            params![
                retry_now,
                scope.enrollment_id,
                scope.owner_id,
                scope.principal
            ],
        )?;
        if super::super::count(db, "SELECT count(*) FROM vm_operations", [])? >= 512 {
            return Ok(Err(Refusal::ReplayFull));
        }
        Ok(Ok(()))
    }

    /// Select and claim expired VMs STRICTLY within `scope` BEFORE purging tombstones,
    /// mutating state, assigning cleanup activities, or applying `LIMIT 8`.
    pub(crate) fn scoped_expiry_claims(
        db: &Connection,
        scope: &InstalledScope,
        now: i64,
    ) -> Result<Vec<(ScopedVmRecord, crate::vm::ExpiryClaim)>> {
        db.execute(
            "DELETE FROM vm_tombstones
             WHERE expired_at_ms<=?1
               AND id IN (
                   SELECT vm_id FROM installed_linux_tombstones
                   WHERE enrollment_id=?2 AND owner_id=?3 AND principal=?4
               )",
            params![
                now - super::super::recovery::TOMBSTONE_LIFETIME_MS,
                scope.enrollment_id,
                scope.owner_id,
                scope.principal,
            ],
        )?;
        let mut stmt = db.prepare(
            "SELECT s.vm_id, s.enrollment_id, s.owner_id, s.generation, s.claim_scope,
                    s.create_operation, s.create_activity_id, s.expires_ms,
                    v.state, v.cleanup_id, v.cleanup_route
             FROM installed_linux_vms s
             JOIN vm_instances v ON v.id=s.vm_id
             WHERE s.enrollment_id=?1 AND s.owner_id=?2 AND s.principal=?3
               AND v.expires_ms<=?4
               AND (v.state<>4 OR (v.state=4 AND v.cleanup_route='lease' AND v.cleanup_id IS NOT NULL))
             ORDER BY v.expires_ms, v.id
             LIMIT 8",
        )?;
        let rows = stmt
            .query_map(
                params![scope.enrollment_id, scope.owner_id, scope.principal, now],
                |row| {
                    let state = row.get::<_, i64>(8)?;
                    Ok((vm_record(row)?, state, row.get::<_, Option<i64>>(9)?))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut claimed = Vec::with_capacity(rows.len());
        for (record, state, previous) in rows {
            let claim = if state == 4
                && let Some(activity_id) = previous
            {
                crate::vm::ExpiryClaim {
                    vm: record.vm_id,
                    activity_id,
                }
            } else {
                super::super::recovery::begin_expiry(db, record.vm_id, previous, now)?
            };
            claimed.push((record, claim));
        }
        Ok(claimed)
    }

    /// Load all pending or dispatched `Start`/`Stop` outbox rows across scopes BEFORE generic
    /// `store::recover` finalizes pending activities as `Interrupted`.
    pub(crate) fn pending_run_outbox_for_pre_recovery(
        db: &Connection,
    ) -> Result<Vec<OutboxRecord>> {
        let mut stmt = db.prepare(&format!(
            "{OUTBOX_SELECT} WHERE (state IN ('pending','dispatched') OR boot_intent IS NOT NULL)
               AND kind IN ('start','stop') ORDER BY created_ms, operation_id"
        ))?;
        let raw = stmt
            .query_map([], parse_outbox_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        decode_outbox_rows(raw)
    }

    /// Typed writer custody identity (test fixtures; native custody is F-2a's `StorageWriter`).
    #[cfg(test)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct StorageWriterCustody {
        pub(crate) journal: [u8; 32],
        pub(crate) boot_id: Id,
        pub(crate) binding: [u8; 32],
    }

    /// Typed native allocation scope obtained from the F-2a storage port (unique quota `gid`
    /// and `anchor` per clone under the writer's `journal`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct StorageScopeCustody {
        pub(crate) id: Id,
        pub(crate) gid: u32,
        pub(crate) anchor: Id,
        pub(crate) baseline_objects: i64,
        pub(crate) baseline_bytes: i64,
    }

    /// Typed 52-byte preparation member matching `vm/linux_storage/preparation/ledger.rs`.
    /// Bytes 36..52 carry a genuine nonzero incarnation required by the native decoder.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct PreparationMember {
        pub(crate) volume: u64,
        pub(crate) file: Id,
        pub(crate) created_secs: u64,
        pub(crate) created_nanos: u32,
        pub(crate) incarnation: Id,
    }

    impl PreparationMember {
        pub(crate) fn encode(self) -> Result<[u8; 52]> {
            ensure!(
                self.volume != 0
                    && self.file != [0; 16]
                    && self.created_nanos < 1_000_000_000
                    && self.incarnation != [0; 16],
                "invalid F-2a preparation member custody identity"
            );
            let mut out = [0u8; 52];
            out[..8].copy_from_slice(&self.volume.to_le_bytes());
            out[8..24].copy_from_slice(&self.file);
            out[24..32].copy_from_slice(&self.created_secs.to_le_bytes());
            out[32..36].copy_from_slice(&self.created_nanos.to_le_bytes());
            out[36..].copy_from_slice(&self.incarnation);
            Ok(out)
        }
    }

    /// Complete typed prepared clone custody bundle returned by `InstalledTestEffects::prepare_clone`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct PreparedCloneCustody {
        pub(crate) evidence: [crate::vm::ArtifactEvidence; 2],
        pub(crate) seed: crate::vm::paths::ArtifactPin,
        pub(crate) root: PreparationMember,
        pub(crate) slot: PreparationMember,
        pub(crate) seed_member: PreparationMember,
        pub(crate) disk_member: PreparationMember,
        pub(crate) vars_member: PreparationMember,
    }

    /// Opaque proof that a restart checkpoint holds the clone's reopened writable disk and VARS.
    /// Only `hold` constructs it from the verified `CommittedClone` and concrete media handles,
    /// which stay owned until AFTER `record_restart` commits.
    pub(crate) struct RestartMediaProof {
        scope_id: Id,
        prior_epoch: i64,
        _media: (std::fs::File, std::fs::File),
    }

    impl RestartMediaProof {
        pub(crate) fn hold(
            committed: &super::super::linux_committed::proof::CommittedClone,
            prior: super::super::linux_test::BootEpoch,
            disk: std::fs::File,
            vars: std::fs::File,
        ) -> Result<Self> {
            let (d, v) = (disk.metadata()?, vars.metadata()?);
            ensure!(
                d.is_file()
                    && v.is_file()
                    && d.len() > 0
                    && v.len() == committed.pair[1].pin.size
                    && d.len()
                        .checked_add(v.len())
                        .is_some_and(|total| total <= committed.disk.images),
                "restart media does not match CommittedClone bounds"
            );
            let (scope_id, prior_epoch) = (committed.scope, prior.epoch);
            Ok(Self {
                scope_id,
                prior_epoch,
                _media: (disk, vars),
            })
        }

        pub(crate) fn proves(&self, scope: Id, prior: super::super::linux_test::BootEpoch) -> bool {
            (self.scope_id, self.prior_epoch) == (scope, prior.epoch)
        }
    }

    /// Writer epoch borrowed for one storage reservation; it must still be current at bind.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct HeldWriterEpoch {
        pub(crate) journal: [u8; 32],
        pub(crate) binding: [u8; 32],
        pub(crate) epoch: i64,
    }

    /// Reserved clone identity handed to storage after `plan_clone` (F-2a `Allocation`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct StorageAllocation {
        pub(crate) vm: Id,
        pub(crate) operation: Id,
        pub(crate) generation: Id,
        pub(crate) activity: i64,
        pub(crate) disk_key: Id,
        pub(crate) vars_key: Id,
    }

    /// Storage side of the single clone admission transaction. `reserve` runs only after exact
    /// replay, gate, capacity and fresh admission passed, so replays and refusals never touch
    /// the writer epoch or select a scope; it writes no allocation row itself.
    pub(crate) trait InstalledStorageAdmission {
        fn reserve(
            &self,
            db: &Connection,
            allocation: StorageAllocation,
        ) -> Result<Result<(HeldWriterEpoch, StorageScopeCustody), Refusal>>;
    }

    /// One create owns the session gate from before Tx 1 through the publication commit.
    /// Both callbacks on borrowed connections are strictly local.
    pub(crate) trait CreateSession: InstalledStorageAdmission + Send + Sync {
        fn verify_prepared(
            &self,
            db: &Connection,
            plan: &crate::vm::InstalledCreatePlan,
            custody: &PreparedCloneCustody,
        ) -> Result<()>;
        fn published(&self);
        fn checkpointed(&self) -> bool {
            true
        }
    }

    /// Bind `linux_test_{scope,allocation,preparation}_v1` with `plan_with_layout(Prepared)` row
    /// semantics inside the admission transaction; the held writer epoch must still be current.
    pub(crate) fn bind_storage_allocation(
        db: &Connection,
        scope: &InstalledScope,
        record: &ScopedVmRecord,
        slots: crate::vm::PairSlots,
        held: HeldWriterEpoch,
        storage_scope: StorageScopeCustody,
    ) -> Result<Result<(), Refusal>> {
        ensure!(
            storage_scope.id == record.claim_scope
                && storage_scope.anchor != [0; 16]
                && (1..=4_294_967_294).contains(&storage_scope.gid)
                && storage_scope.baseline_objects > 0
                && storage_scope.baseline_bytes >= 0,
            "invalid F-2a scope custody"
        );
        let (current, unsettled): (bool, bool) = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM linux_test_writer_v1
                           WHERE singleton=1 AND journal=?1 AND binding=?2 AND epoch=?3),
                    EXISTS(SELECT 1 FROM linux_test_allocation_v1
                           WHERE state<>'settled' OR held_generation IS NOT NULL)",
            params![held.journal, held.binding, held.epoch],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if !current {
            return Ok(Err(Refusal::CleanupUnconfirmed));
        } else if unsettled {
            return Ok(Err(Refusal::Busy));
        }
        db.execute(
            "DELETE FROM linux_test_allocation_v1 WHERE singleton=1 AND state='settled' AND held_generation IS NULL",
            [],
        )?;
        db.execute(
            "INSERT INTO linux_test_scope_v1(id, journal, gid, anchor, baseline_objects, baseline_bytes)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                storage_scope.id,
                held.journal,
                storage_scope.gid,
                storage_scope.anchor,
                storage_scope.baseline_objects,
                storage_scope.baseline_bytes,
            ],
        )?;
        db.execute(
            "INSERT INTO linux_test_allocation_v1(
                singleton, operation, vm, activity_id, generation, object_key, vars_key,
                scope_id, principal, recovering, dispose_intent, writer_epoch, identity, state, held_generation
             ) VALUES(1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0, ?9, NULL, 'preparing', ?4)",
            params![
                record.create_operation,
                record.vm_id,
                record.create_activity_id,
                record.generation,
                slots.disk.key,
                slots.vars.key,
                record.claim_scope,
                scope.principal,
                held.epoch,
            ],
        )?;
        db.execute(
            "INSERT INTO linux_test_preparation_v1(scope_id) VALUES(?1)",
            [record.claim_scope],
        )?;
        Ok(Ok(()))
    }

    fn write_preparation_members(
        db: &Connection,
        claim_scope: Id,
        custody: &PreparedCloneCustody,
    ) -> Result<()> {
        let evidence = custody.evidence;
        let volume = evidence[0].identity.volume;
        ensure!(
            volume != 0
                && evidence[1].identity.volume == volume
                && evidence[0].directory == evidence[1].directory
                && evidence[0].identity.file != evidence[1].identity.file
                && custody.root.volume == volume
                && custody.slot.volume == volume
                && custody.slot.file == evidence[0].directory
                && custody.seed_member.volume == volume
                && custody.disk_member.volume == volume
                && custody.disk_member.file == evidence[0].identity.file
                && custody.vars_member.volume == volume
                && custody.vars_member.file == evidence[1].identity.file,
            "installed Linux TEST preparation custody does not match artifact evidence"
        );
        let root = custody.root.encode()?;
        let slot = custody.slot.encode()?;
        let seed_id = custody.seed_member.encode()?;
        let disk_id = custody.disk_member.encode()?;
        let vars_id = custody.vars_member.encode()?;
        ensure!(
            db.execute(
                "UPDATE linux_test_preparation_v1
                 SET root=?2, slot=?3, seed=?4, disk=?5, vars=?6, progress=0, cleanup_owner=NULL
                 WHERE scope_id=?1",
                params![claim_scope, root, slot, seed_id, disk_id, vars_id],
            )? == 1,
            "installed Linux TEST preparation row missing"
        );
        crate::vm::linux_storage::verify_recorded_preparation(db, claim_scope)?;
        Ok(())
    }

    /// Input bundle for publishing a prepared installed clone into the F-2a storage custody chain.
    pub(crate) struct PublishCloneInput {
        pub(crate) operation: Id,
        pub(crate) activity_id: i64,
        pub(crate) vm_id: Id,
        pub(crate) claim_scope: Id,
        pub(crate) slots: crate::vm::PairSlots,
        pub(crate) custody: PreparedCloneCustody,
        pub(crate) disk: crate::vm::DiskClaim,
    }

    /// Publish a prepared installed clone into `linux_test_preparation_v1`, `linux_test_allocation_v1`,
    /// and immutable `linux_test_clone_origin`, verifying both the native `RecordedPreparation`
    /// decoder and `CommittedClone::read` before returning.
    pub(crate) fn publish_storage_clone(
        db: &Connection,
        scope: &InstalledScope,
        input: &PublishCloneInput,
        now: i64,
    ) -> Result<super::super::linux_committed::proof::CommittedClone> {
        write_preparation_members(db, input.claim_scope, &input.custody)?;
        super::super::linux_test::finish_prepared(
            db,
            input.operation,
            input.slots,
            input.custody.evidence,
            now,
        )?;
        let request_key: Id = db.query_row(
            "SELECT request_key FROM installed_linux_operations WHERE operation_id=?1",
            [input.operation],
            |r| r.get(0),
        )?;
        super::super::linux_committed::proof::publish(
            db,
            input.operation,
            input.activity_id,
            request_key,
            scope.golden_generation,
            input.disk,
            input.custody.seed,
        )?;
        let committed = super::super::linux_committed::proof::CommittedClone::read(
            db,
            &scope.principal,
            input.vm_id,
            input.slots.disk.generation,
            input.operation,
            now,
        )?
        .ok_or_else(|| anyhow::anyhow!("CommittedClone::read failed after publication"))?;
        Ok(committed)
    }

    /// Preserve prepared F-2a member custody and keep `held_generation` held (`recovering=1`)
    /// when clone preparation already produced artifacts on disk but release authorization ended
    /// before public publication could commit.
    pub(crate) fn preserve_unconfirmed_preparation(
        db: &Connection,
        claim_scope: Id,
        operation: Id,
        custody: &PreparedCloneCustody,
    ) -> Result<()> {
        write_preparation_members(db, claim_scope, custody)?;
        db.execute(
            "UPDATE linux_test_allocation_v1 SET recovering=1 WHERE operation=?1",
            [operation],
        )?;
        Ok(())
    }

    /// Release or mark recovering the `linux_test_allocation_v1` row on failed create.
    pub(crate) fn settle_failed_storage_allocation(
        db: &Connection,
        operation: Id,
        cleanup_confirmed: bool,
    ) -> Result<()> {
        if cleanup_confirmed {
            db.execute(
                "UPDATE linux_test_allocation_v1 SET state='settled', held_generation=NULL
                 WHERE operation=?1",
                [operation],
            )?;
        } else {
            db.execute(
                "UPDATE linux_test_allocation_v1 SET recovering=1 WHERE operation=?1",
                [operation],
            )?;
        }
        Ok(())
    }

    /// Load `(create_operation, claim_scope, generation)` for an installed VM if present.
    pub(crate) fn load_vm_storage_meta(db: &Connection, vm_id: Id) -> Result<Option<(Id, Id, Id)>> {
        Ok(db
            .query_row(
                "SELECT create_operation, claim_scope, generation FROM installed_linux_vms WHERE vm_id=?1",
                [vm_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?)
    }

    /// Check whether `vm_id` currently has a prepared `linux_test_allocation_v1` hold.
    pub(crate) fn has_prepared_allocation(db: &Connection, vm_id: Id) -> Result<bool> {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM linux_test_allocation_v1
                           WHERE vm=?1 AND state='prepared' AND held_generation IS NOT NULL)",
            [vm_id],
            |r| r.get(0),
        )?)
    }

    /// Derive distinct nonzero `worker` and `transport` IDs from `boot_id` and `op_id`.
    pub(crate) fn derive_boot_request(
        operation: Id,
        activity: i64,
        boot: Id,
    ) -> super::super::linux_test::BootRequest {
        use sha2::{Digest, Sha256};
        let derive = |tag: &[u8]| -> Id {
            let hash = Sha256::new()
                .chain_update(tag)
                .chain_update(operation)
                .chain_update(boot)
                .chain_update(activity.to_le_bytes())
                .finalize();
            let mut id = [0u8; 16];
            id.copy_from_slice(&hash[..16]);
            if id == [0; 16] {
                id[0] = 1;
            }
            id
        };
        super::super::linux_test::BootRequest {
            operation,
            activity,
            boot,
            worker: derive(b"arxcovo.linux.test.worker.v1\0"),
            transport: derive(b"arxcovo.linux.test.transport.v1\0"),
        }
    }
}

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(crate) use scoped::PreparationMember;
#[cfg(test)]
pub(crate) use scoped::StorageWriterCustody;
#[cfg(any(test, target_os = "linux"))]
pub(crate) use scoped::{
    CreateSession, EnrollmentInput, HeldWriterEpoch, InstalledScope, InstalledStorageAdmission,
    OutboxKind, OutboxRecord, OutboxState, PreparedCloneCustody, PublishCloneInput,
    RestartMediaProof, ScopedVmRecord, StorageAllocation, StorageScopeCustody,
    advance_boot_delivery_state, bind_operation, bind_storage_allocation, bind_vm,
    complete_expiry_outbox, derive_boot_request, ensure_enrollment, has_prepared_allocation,
    insert_outbox, list_live_scoped_vms, load_outbox_row, load_scoped_vm, load_vm_storage_meta,
    pending_outbox, pending_run_outbox_for_pre_recovery, preserve_unconfirmed_preparation,
    prune_outbox, publish_storage_clone, scoped_expiry_claims, scoped_fresh_admission, scoped_get,
    scoped_list, scoped_operation, scoped_operation_expiry_needs_clock_advance, scoped_replay,
    settle_failed_storage_allocation, storage_expiry_receipt, transition_outbox, update_exact_row,
};

#[cfg(test)]
mod tests;
