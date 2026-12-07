const MIGRATE_V20: &str = "
    CREATE TABLE linux_test_clone_origin (
        generation BLOB PRIMARY KEY CHECK(length(generation)=16)
            REFERENCES vm_generations(id) ON DELETE CASCADE,
        activity_id INTEGER NOT NULL UNIQUE
            REFERENCES vm_disk_claims(activity_id) ON DELETE CASCADE,
        operation BLOB NOT NULL UNIQUE CHECK(length(operation)=16 AND operation<>zeroblob(16)),
        principal TEXT NOT NULL,
        request_key BLOB NOT NULL CHECK(length(request_key)=16),
        scope_id BLOB NOT NULL REFERENCES linux_test_scope_v1(id),
        template BLOB NOT NULL CHECK(length(template)=16),
        golden BLOB NOT NULL CHECK(length(golden)=16),
        disk_key BLOB NOT NULL CHECK(length(disk_key)=16),
        vars_key BLOB NOT NULL CHECK(length(vars_key)=16 AND vars_key<>disk_key),
        persistent INTEGER NOT NULL CHECK(persistent>0),
        staging INTEGER NOT NULL CHECK(staging>=0),
        images INTEGER NOT NULL CHECK(images>0 AND images<=persistent),
        disk_size INTEGER NOT NULL CHECK(disk_size>0 AND disk_size<=images),
        vars_size INTEGER NOT NULL CHECK(vars_size>0 AND vars_size<=images-disk_size),
        disk_pin BLOB NOT NULL CHECK(length(disk_pin)=32),
        vars_pin BLOB NOT NULL CHECK(length(vars_pin)=32),
        seed_size INTEGER NOT NULL CHECK(seed_size BETWEEN 1 AND 67108864),
        seed_pin BLOB NOT NULL CHECK(length(seed_pin)=32)
    ) STRICT, WITHOUT ROWID;

    CREATE TRIGGER linux_test_clone_origin_immutable BEFORE UPDATE ON linux_test_clone_origin
    BEGIN SELECT RAISE(ABORT,'immutable Linux TEST clone origin'); END;";

pub(super) fn migrate(db: &rusqlite::Connection) -> rusqlite::Result<()> {
    // Refuse the flat draft v19 before recovery can act on its retained rows.
    db.prepare(
        "SELECT a.scope_id,j.root,j.slot FROM linux_test_allocation_v1 a
                JOIN linux_test_preparation_v1 j USING(scope_id)",
    )?;
    db.execute_batch(MIGRATE_V20)
}

#[cfg(test)]
pub(crate) const DROP_V20: &str = "
    DROP TRIGGER linux_test_clone_origin_immutable;
    DROP TABLE linux_test_clone_origin;";

#[cfg(any(test, target_os = "linux"))]
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "installed Linux TEST boot dispatch is dormant")
)]
pub(crate) mod proof;
