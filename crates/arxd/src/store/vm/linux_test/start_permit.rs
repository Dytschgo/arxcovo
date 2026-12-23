//! Durable, single-use Start reservation permissions (ADR 0096 addition, 2026-12-23).
//!
//! The boot registration transaction issues one `Pending` permission per registered boot epoch,
//! bound to the full run identity and the writer that registered it. The guest reservation
//! transaction moves it to `Reserved` together with the attempt insert. Recovery may move only a
//! `Pending` permission to `Cancelled`, and only after one shared verifier re-checks every stored
//! fact against independent rows on the registering writer's own host boot. Exactly one
//! transition wins; neither terminal state returns to `Pending` (the trigger refuses every other
//! update). A cancelled, unused permission is the only accepted proof that a registered boot never
//! launched, and storage replay accepts it only on the host boot that registered it. A missing,
//! conflicting or legacy permission proves nothing and is never backfilled.

use anyhow::{Result, ensure};
use rusqlite::Connection;

pub(in crate::store::vm) const MIGRATE_V26: &str = "
    CREATE TABLE linux_test_start_permit_v1 (
        schema_version INTEGER NOT NULL CHECK (schema_version=1),
        scope_id BLOB NOT NULL CHECK (length(scope_id)=16 AND scope_id<>zeroblob(16)),
        epoch INTEGER NOT NULL CHECK (epoch>0),
        preparation BLOB NOT NULL CHECK (length(preparation)=16 AND preparation<>zeroblob(16)),
        principal TEXT NOT NULL CHECK (length(CAST(principal AS BLOB)) BETWEEN 1 AND 256),
        vm BLOB NOT NULL CHECK (length(vm)=16 AND vm<>zeroblob(16)),
        generation BLOB NOT NULL CHECK (length(generation)=16 AND generation<>zeroblob(16)),
        owner BLOB NOT NULL CHECK (length(owner)=16 AND owner<>zeroblob(16)),
        claim BLOB NOT NULL CHECK (length(claim)=16 AND claim<>zeroblob(16)),
        enrollment BLOB CHECK (enrollment IS NULL
            OR (length(enrollment)=16 AND enrollment<>zeroblob(16))),
        incarnation INTEGER CHECK (incarnation IS NULL OR incarnation>0),
        operation BLOB NOT NULL CHECK (length(operation)=16 AND operation<>zeroblob(16)),
        activity INTEGER NOT NULL CHECK (activity>0),
        boot BLOB NOT NULL UNIQUE CHECK (length(boot)=16 AND boot<>zeroblob(16)),
        worker BLOB NOT NULL CHECK (length(worker)=16 AND worker<>zeroblob(16)),
        transport BLOB NOT NULL CHECK (length(transport)=16 AND transport<>zeroblob(16)),
        writer_journal BLOB NOT NULL CHECK (length(writer_journal)=32),
        host_boot BLOB NOT NULL CHECK (length(host_boot)=16),
        writer_binding BLOB NOT NULL CHECK (length(writer_binding)=32),
        writer_epoch INTEGER NOT NULL CHECK (writer_epoch>0),
        state INTEGER NOT NULL CHECK (state IN (1,2,3)),
        installation BLOB CHECK (installation IS NULL
            OR (length(installation)=16 AND installation<>zeroblob(16))),
        CHECK ((enrollment IS NULL) = (incarnation IS NULL)),
        CHECK ((state=2) = (installation IS NOT NULL)),
        PRIMARY KEY (scope_id, epoch)
    ) STRICT, WITHOUT ROWID;

    CREATE UNIQUE INDEX linux_test_start_permit_pending
        ON linux_test_start_permit_v1 (scope_id) WHERE state=1;

    CREATE TRIGGER linux_test_start_permit_single_use
    BEFORE UPDATE ON linux_test_start_permit_v1
    WHEN NOT (OLD.state=1 AND NEW.state IN (2,3)
        AND NEW.schema_version IS OLD.schema_version AND NEW.scope_id IS OLD.scope_id
        AND NEW.epoch IS OLD.epoch AND NEW.preparation IS OLD.preparation
        AND NEW.principal IS OLD.principal AND NEW.vm IS OLD.vm
        AND NEW.generation IS OLD.generation AND NEW.owner IS OLD.owner
        AND NEW.claim IS OLD.claim AND NEW.enrollment IS OLD.enrollment
        AND NEW.incarnation IS OLD.incarnation
        AND NEW.operation IS OLD.operation AND NEW.activity IS OLD.activity
        AND NEW.boot IS OLD.boot AND NEW.worker IS OLD.worker
        AND NEW.transport IS OLD.transport AND NEW.writer_journal IS OLD.writer_journal
        AND NEW.host_boot IS OLD.host_boot AND NEW.writer_binding IS OLD.writer_binding
        AND NEW.writer_epoch IS OLD.writer_epoch)
    BEGIN
        SELECT RAISE(ABORT, 'Linux TEST start permit is single-use');
    END;
";

#[cfg(test)]
pub(crate) const DROP_V26: &str = "
    DROP TRIGGER linux_test_start_permit_single_use;
    DROP INDEX linux_test_start_permit_pending;
    DROP TABLE linux_test_start_permit_v1;
";

/// The guest attempt ledger's one canonical table. The ledger creates it lazily; the first boot
/// registration creates it too, so a later absence is lost history, never a fresh ledger.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) const GUEST_ATTEMPT_V1: &str = "CREATE TABLE IF NOT EXISTS linux_test_guest_attempt_v1 (
    schema_version INTEGER NOT NULL CHECK (schema_version=1),
    installation BLOB NOT NULL CHECK (length(installation)=16 AND installation<>zeroblob(16)),
    principal TEXT NOT NULL CHECK (length(principal) BETWEEN 1 AND 256),
    vm_id BLOB NOT NULL CHECK (length(vm_id)=16 AND vm_id<>zeroblob(16)),
    generation BLOB NOT NULL CHECK (length(generation)=16 AND generation<>zeroblob(16)),
    boot_id BLOB NOT NULL CHECK (length(boot_id)=16 AND boot_id<>zeroblob(16)),
    operation_id BLOB NOT NULL CHECK (length(operation_id)=16 AND operation_id<>zeroblob(16)),
    boot_nonce BLOB NOT NULL CHECK (length(boot_nonce)=16 AND boot_nonce<>zeroblob(16)),
    revision INTEGER NOT NULL CHECK (revision>=1),
    phase INTEGER NOT NULL CHECK (phase BETWEEN 0 AND 15),
    active_slot INTEGER CHECK (active_slot IS NULL OR active_slot=1),
    disposition INTEGER NOT NULL CHECK (disposition BETWEEN 0 AND 3),
    sticky_charge INTEGER NOT NULL DEFAULT 0 CHECK (sticky_charge IN (0,1)),
    foreign_present INTEGER NOT NULL DEFAULT 0 CHECK (foreign_present IN (0,1)),
    record BLOB NOT NULL CHECK (length(record) BETWEEN 2 AND 4096),
    UNIQUE (installation,operation_id), UNIQUE (installation,vm_id,generation,boot_id),
    UNIQUE (installation,boot_nonce), UNIQUE (installation,active_slot),
    CHECK (foreign_present=0 OR phase<>13),
    CHECK ((phase IN (13,14) AND active_slot IS NULL AND sticky_charge=0)
        OR (phase NOT IN (13,14) AND active_slot=1))
) STRICT;";

type Definitions = Vec<(String, String, Option<String>)>;

/// Every schema object on `table`, exactly as `SQLite` stores it.
fn definitions(db: &Connection, table: &str) -> Result<Definitions> {
    let mut rows =
        db.prepare("SELECT type,name,sql FROM sqlite_schema WHERE tbl_name=?1 ORDER BY type,name")?;
    let found = rows.query_map([table], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(found.collect::<rusqlite::Result<_>>()?)
}

/// The objects on `table` match exactly what `ddl` creates on an empty database: the actual
/// definitions, never only their names.
pub(in crate::store::vm) fn require_canonical(
    db: &Connection,
    ddl: &str,
    table: &str,
) -> Result<()> {
    let expected = Connection::open_in_memory()?;
    expected.execute_batch(ddl)?;
    ensure!(
        definitions(db, table)? == definitions(&expected, table)?,
        "incompatible {table} schema"
    );
    Ok(())
}

/// Every open: the permit table, its indexes and its trigger are exactly V26's.
pub(in crate::store::vm) fn verify_schema(db: &Connection) -> Result<()> {
    require_canonical(db, MIGRATE_V26, "linux_test_start_permit_v1")
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
mod rows;
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) use rows::{
    CancelOutcome, CurrentWriter, PermitRun, PermitTarget, cancel_unreserved, cancelled,
    ensure_attempt_table, issue, require_unspent, reserve,
};
#[cfg(test)]
pub(crate) use rows::{CancelledStart, cancel, settle_for_fixture};
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
pub(super) use rows::{discard_scope, withdraw_unstarted};

#[cfg(test)]
mod tests;
