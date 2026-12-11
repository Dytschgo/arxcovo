//! Private qualification provenance, independent of public installed VM enrollment.

use anyhow::{Result, ensure};
use rusqlite::Connection;

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
mod records;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) use records::*;

pub(in crate::store::vm) const MIGRATE_V24: &str = "
    CREATE TABLE linux_test_qualification_v1 (
        preparation BLOB PRIMARY KEY CHECK (length(preparation)=16 AND preparation<>zeroblob(16)),
        nonce BLOB NOT NULL UNIQUE CHECK (length(nonce)=32 AND nonce<>zeroblob(32)),
        stage_digest BLOB NOT NULL CHECK (length(stage_digest)=32 AND stage_digest<>zeroblob(32)),
        deployment BLOB NOT NULL CHECK (length(deployment)=16 AND deployment<>zeroblob(16)),
        release_digest BLOB NOT NULL CHECK (length(release_digest)=32 AND release_digest<>zeroblob(32)),
        candidate_digest BLOB NOT NULL CHECK (length(candidate_digest)=32 AND candidate_digest<>zeroblob(32)),
        invocation BLOB NOT NULL CHECK (length(invocation)=16 AND invocation<>zeroblob(16)),
        boot BLOB NOT NULL CHECK (length(boot)=16 AND boot<>zeroblob(16)),
        selection_incarnation INTEGER NOT NULL CHECK (selection_incarnation>=0),
        deadline_utc_ms INTEGER NOT NULL CHECK (deadline_utc_ms>0),
        deadline_monotonic_ms INTEGER NOT NULL CHECK (deadline_monotonic_ms>0),
        operation BLOB NOT NULL UNIQUE CHECK (length(operation)=16 AND operation<>zeroblob(16)),
        vm BLOB NOT NULL UNIQUE CHECK (length(vm)=16 AND vm<>zeroblob(16)),
        activity INTEGER NOT NULL UNIQUE CHECK (activity>0),
        generation BLOB NOT NULL UNIQUE CHECK (length(generation)=16 AND generation<>zeroblob(16)),
        disk_key BLOB NOT NULL CHECK (length(disk_key)=16 AND disk_key<>zeroblob(16)),
        vars_key BLOB NOT NULL CHECK (length(vars_key)=16 AND vars_key<>zeroblob(16) AND vars_key<>disk_key),
        claim_bytes INTEGER NOT NULL CHECK (claim_bytes>0),
        journal BLOB NOT NULL CHECK (length(journal)=32 AND journal<>zeroblob(32)),
        scope BLOB NOT NULL CHECK (length(scope)=16 AND scope<>zeroblob(16)),
        gid INTEGER NOT NULL CHECK (gid BETWEEN 1 AND 4294967294),
        anchor BLOB NOT NULL CHECK (length(anchor)=16 AND anchor<>zeroblob(16)),
        baseline_objects INTEGER NOT NULL CHECK (baseline_objects>0),
        baseline_bytes INTEGER NOT NULL CHECK (baseline_bytes>=0),
        phase TEXT NOT NULL CHECK (phase IN ('reserved','materialized','cancelled','disposed')),
        cleanup_activity INTEGER CHECK (cleanup_activity>0),
        trigger TEXT CHECK (trigger IN ('live_probe','reopen')),
        writer_helper BLOB CHECK (length(writer_helper)=16 AND writer_helper<>zeroblob(16)),
        writer_boot BLOB CHECK (length(writer_boot)=16 AND writer_boot<>zeroblob(16)),
        writer_binding BLOB CHECK (length(writer_binding)=32 AND writer_binding<>zeroblob(32)),
        writer_epoch INTEGER CHECK (writer_epoch>0),
        writer_lease BLOB REFERENCES linux_test_grant_v1(lease),
        writer_generation INTEGER CHECK (writer_generation>0),
        CHECK ((writer_helper IS NULL AND writer_boot IS NULL AND writer_binding IS NULL
                AND writer_epoch IS NULL AND writer_lease IS NULL AND writer_generation IS NULL)
            OR (writer_helper IS NOT NULL AND writer_boot IS NOT NULL AND writer_binding IS NOT NULL
                AND writer_epoch IS NOT NULL AND writer_lease IS NOT NULL AND writer_generation IS NOT NULL)),
        CHECK (phase<>'disposed' OR (cleanup_activity IS NOT NULL AND trigger IS NOT NULL)),
        CHECK (phase<>'cancelled' OR (cleanup_activity IS NULL AND trigger='reopen' AND trigger IS NOT NULL)),
        CHECK (phase<>'reserved' OR (cleanup_activity IS NULL AND trigger IS NULL))
    ) STRICT, WITHOUT ROWID;

    CREATE UNIQUE INDEX linux_test_qualification_outstanding
        ON linux_test_qualification_v1 ((1)) WHERE phase IN ('reserved','materialized');

    CREATE TABLE linux_test_qualification_start_v1 (
        preparation BLOB PRIMARY KEY REFERENCES linux_test_qualification_v1(preparation),
        boot BLOB NOT NULL CHECK (length(boot)=16 AND boot<>zeroblob(16)),
        scope BLOB NOT NULL CHECK (length(scope)=16 AND scope<>zeroblob(16)),
        supervisor BLOB NOT NULL CHECK (length(supervisor)=16 AND supervisor<>zeroblob(16)),
        challenge BLOB NOT NULL UNIQUE CHECK (length(challenge)=16 AND challenge<>zeroblob(16)),
        state TEXT NOT NULL CHECK (state IN ('pending','started','not_submitted','prior_boot')),
        helper BLOB CHECK (length(helper)=16 AND helper<>zeroblob(16)),
        last_started BLOB CHECK (length(last_started)=16 AND last_started<>zeroblob(16)),
        CHECK ((state='started')=(helper IS NOT NULL))
    ) STRICT, WITHOUT ROWID;
";

#[cfg(test)]
pub(crate) const DROP_V24: &str = "
    DROP TABLE linux_test_qualification_start_v1;
    DROP TABLE linux_test_qualification_v1;
";

/// Read the private marker before any generic reconciliation gets the database.
/// A missing half of an uncompleted reservation must never be treated as
/// evidence that the ordinary recovery paths can take over.
pub(in crate::store::vm) fn check_reopen(db: &Connection) -> Result<()> {
    let inconsistent: bool = db.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM linux_test_qualification_v1 q
             LEFT JOIN vm_operations o ON o.operation_id=q.operation
             WHERE q.phase IN ('reserved','materialized')
               AND (o.operation_id IS NULL OR o.vm<>q.vm OR o.activity_id<>q.activity
                    OR o.binding_kind<>'template' OR o.action<>1)
         )",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        !inconsistent,
        "qualification reservation ledger is incomplete"
    );
    Ok(())
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn has_outstanding(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM linux_test_qualification_v1 WHERE phase IN ('reserved','materialized'))",
        [],
        |row| row.get(0),
    )?)
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) fn private_operation(db: &Connection, operation: crate::vm::Id) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM linux_test_qualification_v1 WHERE operation=?1)",
        [operation],
        |row| row.get(0),
    )?)
}
