//! Shared ledger custody for a dormant Linux TEST allocation.

use crate::vm::Id;
use rusqlite::Connection;

pub(crate) mod qualification;
#[cfg(test)]
pub(crate) use qualification::DROP_V24;
pub(super) use qualification::MIGRATE_V24;
pub(crate) mod qualifier_anchor;
#[cfg(test)]
pub(crate) use qualifier_anchor::DROP_V25;
pub(super) use qualifier_anchor::MIGRATE_V25;
pub(crate) mod start_permit;
#[cfg(test)]
pub(crate) use start_permit::DROP_V26;
pub(super) use start_permit::MIGRATE_V26;

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[allow(dead_code, reason = "the installed Linux TEST dispatcher is dormant")]
mod boots;

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
mod settlement;

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) use boots::{
    BootEpoch, BootRequest, ReleaseOwner, ReleaseRoute, current_boot, record_boot, record_restart,
    require_released_boot,
};
#[cfg(any(test, target_os = "linux"))]
pub(crate) use boots::{current_boot_with_release, record_release, rollback_unstarted_boot};

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) use settlement::{
    designate_disposal, finish_prepared, pin_disposal_release, pin_flat_disposal, release_boot,
    require_disposal_release, settle_released,
};
#[cfg(any(test, target_os = "linux"))]
pub(crate) use settlement::{disposal_owner, settle_released_scoped};

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) use settlement::live_release_owner;

pub(super) const MIGRATE_V19: &str = "
    CREATE TABLE linux_test_writer_v1 (
        singleton INTEGER PRIMARY KEY CHECK (singleton=1),
        journal BLOB NOT NULL CHECK (length(journal)=32),
        boot_id BLOB NOT NULL CHECK (length(boot_id)=16),
        binding BLOB NOT NULL CHECK (length(binding)=32),
        epoch INTEGER NOT NULL CHECK (epoch>0)
    ) STRICT;
    CREATE TABLE linux_test_scope_v1 (
        id BLOB PRIMARY KEY CHECK (length(id)=16),
        journal BLOB NOT NULL CHECK (length(journal)=32),
        gid INTEGER NOT NULL CHECK (gid BETWEEN 1 AND 4294967294),
        anchor BLOB NOT NULL CHECK (length(anchor)=16),
        baseline_objects INTEGER NOT NULL CHECK (baseline_objects>0),
        baseline_bytes INTEGER NOT NULL CHECK (baseline_bytes>=0),
        UNIQUE (journal,gid),
        UNIQUE (journal,anchor)
    ) STRICT;
    CREATE TABLE linux_test_allocation_v1 (
        singleton INTEGER PRIMARY KEY CHECK (singleton=1)
            REFERENCES linux_test_writer_v1(singleton),
        operation BLOB NOT NULL CHECK (length(operation)=16),
        vm BLOB NOT NULL CHECK (length(vm)=16),
        activity_id INTEGER NOT NULL CHECK (activity_id>0),
        generation BLOB NOT NULL CHECK (length(generation)=16),
        object_key BLOB NOT NULL CHECK (length(object_key)=16),
        vars_key BLOB NOT NULL CHECK (length(vars_key)=16 AND vars_key<>object_key),
        scope_id BLOB NOT NULL REFERENCES linux_test_scope_v1(id),
        principal TEXT NOT NULL,
        recovering INTEGER NOT NULL DEFAULT 0 CHECK (recovering IN (0,1)),
        dispose_intent INTEGER NOT NULL DEFAULT 0 CHECK (dispose_intent IN (0,1)),
        writer_epoch INTEGER NOT NULL CHECK (writer_epoch>0),
        identity BLOB CHECK (identity IS NULL OR length(identity)=16),
        state TEXT NOT NULL CHECK (state IN
            ('pending','identified','linking','active','preparing','prepared','settled')),
        held_generation BLOB REFERENCES vm_generations(id) ON DELETE RESTRICT,
        CHECK ((state='settled' AND held_generation IS NULL)
            OR (state<>'settled' AND held_generation IS generation)),
        CHECK (dispose_intent=0 OR (recovering=1 AND identity IS NOT NULL)),
        CHECK (state<>'pending' OR identity IS NULL),
        CHECK (state NOT IN ('identified','linking','active') OR identity IS NOT NULL)
    ) STRICT;

    CREATE TABLE linux_test_preparation_v1 (
        scope_id BLOB PRIMARY KEY REFERENCES linux_test_scope_v1(id),
        root BLOB CHECK (length(root)=52),
        slot BLOB CHECK (length(slot)=52),
        seed BLOB CHECK (length(seed)=52),
        vars BLOB CHECK (length(vars)=52),
        disk BLOB CHECK (length(disk)=52),
        cleanup_owner INTEGER CHECK (cleanup_owner>0),
        progress INTEGER NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 4),
        CHECK (slot IS NULL OR root IS NOT NULL),
        CHECK ((seed IS NULL AND vars IS NULL AND disk IS NULL) OR slot IS NOT NULL)
    ) STRICT;

    CREATE TABLE linux_test_run_v1 (
        scope_id BLOB PRIMARY KEY REFERENCES linux_test_scope_v1(id),
        epoch INTEGER NOT NULL CHECK (epoch>0),
        operation BLOB NOT NULL CHECK (length(operation)=16),
        activity INTEGER NOT NULL CHECK (activity>0),
        boot BLOB NOT NULL CHECK (length(boot)=16),
        worker BLOB NOT NULL CHECK (length(worker)=16),
        transport BLOB NOT NULL CHECK (length(transport)=16),
        release_owner INTEGER CHECK (release_owner>0)
    ) STRICT;

    CREATE TABLE linux_test_disposal_v1 (
        operation BLOB PRIMARY KEY REFERENCES vm_operations(operation_id) ON DELETE CASCADE,
        vm BLOB NOT NULL CHECK (length(vm)=16),
        activity_id INTEGER NOT NULL CHECK (activity_id>0),
        generation BLOB NOT NULL CHECK (length(generation)=16),
        object_key BLOB NOT NULL CHECK (length(object_key)=16),
        vars_key BLOB NOT NULL CHECK (length(vars_key)=16),
        scope_id BLOB NOT NULL REFERENCES linux_test_scope_v1(id),
        principal TEXT NOT NULL
    ) STRICT;

    -- The original VM claim contributes the full liability to all admissions.
    -- An outstanding Linux journal forbids any independent change to that claim.
    CREATE TRIGGER linux_test_claim_held_update BEFORE UPDATE ON vm_disk_claims
    WHEN EXISTS (SELECT 1 FROM linux_test_allocation_v1
                 WHERE activity_id=OLD.activity_id AND held_generation IS NOT NULL)
      AND (NEW.activity_id IS NOT OLD.activity_id OR NEW.vm IS NOT OLD.vm
           OR NEW.persistent IS NOT OLD.persistent OR NEW.staging IS NOT OLD.staging
           OR NEW.snapshot IS NOT OLD.snapshot)
    BEGIN SELECT RAISE(ABORT,'unsettled Linux TEST charge'); END;

    CREATE TRIGGER linux_test_claim_held_delete BEFORE DELETE ON vm_disk_claims
    WHEN EXISTS (SELECT 1 FROM linux_test_allocation_v1
                 WHERE activity_id=OLD.activity_id AND held_generation IS NOT NULL)
    BEGIN SELECT RAISE(ABORT,'unsettled Linux TEST charge'); END;

    CREATE TRIGGER linux_test_generation_held BEFORE UPDATE OF active ON vm_generations
    WHEN NEW.active<>0 AND EXISTS (SELECT 1 FROM linux_test_allocation_v1
                                  WHERE held_generation=OLD.id)
    BEGIN SELECT RAISE(ABORT,'unsettled Linux TEST generation'); END;";

pub(super) const MIGRATE_V21: &str = "
    ALTER TABLE linux_test_allocation_v1 ADD COLUMN flat_cleanup_owner INTEGER
        CHECK (flat_cleanup_owner>0);";

pub(super) const MIGRATE_V23: &str = "
    CREATE TABLE linux_test_grant_v1 (
        lease BLOB PRIMARY KEY CHECK (length(lease)=16 AND lease<>zeroblob(16)),
        generation INTEGER NOT NULL CHECK (generation>0),
        -- Assignment.enrollment: EnrollmentPin, one column per field.
        pin_binding BLOB NOT NULL CHECK (length(pin_binding)=32 AND pin_binding<>zeroblob(32)),
        journal BLOB NOT NULL CHECK (length(journal)=32 AND journal<>zeroblob(32)),
        pin_issuer BLOB NOT NULL CHECK (length(pin_issuer)=16 AND pin_issuer<>zeroblob(16)),
        pin_invocation BLOB NOT NULL CHECK (length(pin_invocation)=16 AND pin_invocation<>zeroblob(16)),
        pin_boot BLOB NOT NULL CHECK (length(pin_boot)=16 AND pin_boot<>zeroblob(16)),
        ws_mount INTEGER NOT NULL CHECK (ws_mount>0),
        ws_major INTEGER NOT NULL CHECK (ws_major>=0),
        ws_minor INTEGER NOT NULL CHECK (ws_minor>=0),
        ws_inode INTEGER NOT NULL CHECK (ws_inode>0),
        outer_mount INTEGER NOT NULL CHECK (outer_mount>0),
        outer_major INTEGER NOT NULL CHECK (outer_major>=0),
        outer_minor INTEGER NOT NULL CHECK (outer_minor>=0),
        outer_inode INTEGER NOT NULL CHECK (outer_inode>0),
        outer_fsid BLOB NOT NULL CHECK (length(outer_fsid)=16 AND outer_fsid<>zeroblob(16)),
        metadata_profile INTEGER NOT NULL CHECK (metadata_profile<>0),
        ext4_uuid BLOB NOT NULL CHECK (length(ext4_uuid)=16 AND ext4_uuid<>zeroblob(16)),
        ws_incarnation BLOB NOT NULL CHECK (length(ws_incarnation)=16 AND ws_incarnation<>zeroblob(16)),
        pin_owner INTEGER NOT NULL CHECK (pin_owner BETWEEN 1000 AND 4294967294),
        pin_primary_gid INTEGER NOT NULL CHECK (pin_primary_gid BETWEEN 1 AND 4294967294),
        -- Assignment.scope is an immutable snapshot, including before the first claim.
        scope_id BLOB NOT NULL CHECK (length(scope_id)=16 AND scope_id<>zeroblob(16)),
        scope_gid INTEGER NOT NULL CHECK (scope_gid BETWEEN 1 AND 4294967294 AND scope_gid<>pin_primary_gid),
        scope_anchor BLOB NOT NULL CHECK (length(scope_anchor)=16 AND scope_anchor<>zeroblob(16)),
        scope_baseline_objects INTEGER NOT NULL CHECK (scope_baseline_objects>0),
        scope_baseline_bytes INTEGER NOT NULL CHECK (scope_baseline_bytes>=0),
        -- Assignment.allocation: Option<Allocation>, all NULL or all set.
        alloc_operation BLOB CHECK (alloc_operation IS NULL OR (length(alloc_operation)=16 AND alloc_operation<>zeroblob(16))),
        alloc_generation BLOB CHECK (alloc_generation IS NULL OR (length(alloc_generation)=16 AND alloc_generation<>zeroblob(16))),
        alloc_activity INTEGER CHECK (alloc_activity IS NULL OR alloc_activity>0),
        alloc_vars BLOB CHECK (alloc_vars IS NULL OR (length(alloc_vars)=16 AND alloc_vars<>zeroblob(16))),
        alloc_key BLOB CHECK (alloc_key IS NULL OR (length(alloc_key)=16 AND alloc_key<>zeroblob(16) AND alloc_key<>alloc_vars)),
        -- The WriterEpoch.number that bind() checked; NULL for a lease granted
        -- with its allocation already set (it is never bound).
        bound_writer_epoch INTEGER CHECK (bound_writer_epoch IS NULL OR bound_writer_epoch>0),
        -- Assignment.limits: QuotaLimits.
        limit_objects INTEGER NOT NULL CHECK (limit_objects>0),
        limit_bytes INTEGER NOT NULL CHECK (limit_bytes>0),
        -- GrantFacts, matching GrantFacts::require (lease.rs:56-75).
        unlinked_bytes INTEGER NOT NULL CHECK (unlinked_bytes>=0),
        reserved_bytes INTEGER NOT NULL CHECK (reserved_bytes>=0),
        live_inodes INTEGER NOT NULL CHECK (live_inodes>0),
        peak_live_objects INTEGER NOT NULL CHECK (peak_live_objects>0),
        peak_charged_bytes INTEGER NOT NULL CHECK (peak_charged_bytes>0),
        legacy_mount_workspace INTEGER NOT NULL CHECK (legacy_mount_workspace>0),
        legacy_mount_outer INTEGER NOT NULL CHECK (legacy_mount_outer>0 AND legacy_mount_outer<>legacy_mount_workspace),
        backing BLOB NOT NULL CHECK (length(backing)=16 AND backing<>zeroblob(16)),
        CHECK ((alloc_operation IS NULL) = (alloc_generation IS NULL)
           AND (alloc_operation IS NULL) = (alloc_activity IS NULL)
           AND (alloc_operation IS NULL) = (alloc_vars IS NULL)
           AND (alloc_operation IS NULL) = (alloc_key IS NULL)),
        CHECK (bound_writer_epoch IS NULL OR alloc_operation IS NOT NULL),
        UNIQUE (journal, generation)
    ) STRICT, WITHOUT ROWID;
";

#[cfg(test)]
pub(crate) const DROP_V23: &str = "
    DROP TABLE linux_test_grant_v1;
";

#[cfg(test)]
pub(crate) const DROP_V19: &str = "
    DROP TRIGGER linux_test_claim_held_update;
    DROP TRIGGER linux_test_claim_held_delete;
    DROP TRIGGER linux_test_generation_held;
    DROP TABLE linux_test_disposal_v1;
    DROP TABLE linux_test_run_v1;
    DROP TABLE linux_test_preparation_v1;
    DROP TABLE linux_test_allocation_v1;
    DROP TABLE linux_test_scope_v1;
    DROP TABLE linux_test_writer_v1;";

pub(crate) fn holds_generation(db: &Connection, generation: Id) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM linux_test_allocation_v1 WHERE held_generation=?1)",
        [generation],
        |row| row.get(0),
    )
}

pub(crate) fn holds_vm(db: &Connection, vm: Id) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM linux_test_allocation_v1
                       WHERE vm=?1 AND held_generation IS NOT NULL)",
        [vm],
        |row| row.get(0),
    )
}

/// Settle exactly the pending Start whose launch could never have been
/// handed off. Launch authority is issued only after boot registration
/// commits. Run selection and receipt settlement share the startup
/// transaction, so registration cannot win after this receipt is interrupted.
pub(super) fn recover_unregistered_starts(db: &Connection, now: i64) -> anyhow::Result<()> {
    let mut query = db.prepare(
        "SELECT r.id FROM linux_test_allocation_v1 a
         JOIN vm_instances v ON v.id=a.vm AND v.principal=a.principal
         JOIN vm_generations g ON g.id=a.held_generation AND g.vm_id=v.id
         JOIN activity r ON r.vm=v.id AND r.principal=v.principal
         JOIN vm_operations o ON o.activity_id=r.id AND o.vm=v.id AND o.principal=v.principal
         LEFT JOIN linux_test_run_v1 b ON b.scope_id=a.scope_id
         WHERE a.state='prepared' AND a.recovering=0 AND g.active=1
           AND v.state=1 AND v.cleanup_id IS NULL AND v.cleanup_route IS NULL
           AND r.action=3 AND r.status=0 AND o.action=3 AND o.status=0
           AND o.binding_kind='vm' AND o.subject_id=v.id
           AND (b.scope_id IS NULL OR
                (b.release_owner IS NOT NULL AND b.activity<r.id AND b.operation<>o.operation_id))
           AND r.id NOT IN (
                SELECT activity_id FROM installed_linux_outbox
                WHERE kind='start' AND state IN ('pending','dispatched')
           )",
    )?;
    let pending = query
        .query_map([], |r| r.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for start in pending {
        super::finish(db, start, crate::vm::Status::Interrupted, now, Some(true))?;
    }
    Ok(())
}

/// Generic lifecycle settlement cannot publish or release a prepared run
/// without the matching durable storage-side epoch or release receipt.
pub(super) fn permits_run_completion(
    db: &Connection,
    vm: Id,
    activity: i64,
    starting: bool,
) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT NOT EXISTS(
             SELECT 1 FROM linux_test_allocation_v1 a WHERE a.vm=?1
               AND a.state='prepared' AND a.held_generation IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM linux_test_run_v1 b WHERE b.scope_id=a.scope_id
                     AND ((?3 AND b.activity=?2 AND b.release_owner IS NULL)
                          OR (NOT ?3 AND b.release_owner=?2))))",
        rusqlite::params![vm, activity, starting],
        |r| r.get(0),
    )
}
