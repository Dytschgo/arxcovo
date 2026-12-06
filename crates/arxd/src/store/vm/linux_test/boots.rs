//! Exact boot and cleanup ownership for Linux TEST media.

use crate::vm::Id;
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BootRequest {
    pub(crate) operation: Id,
    pub(crate) activity: i64,
    pub(crate) boot: Id,
    pub(crate) worker: Id,
    pub(crate) transport: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BootEpoch {
    pub(crate) epoch: i64,
    pub(crate) request: BootRequest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReleaseRoute {
    Stop,
    Recovery,
    Expiry,
    Staging,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReleaseOwner {
    pub(crate) activity: i64,
    pub(crate) route: ReleaseRoute,
    pub(crate) boot: Option<BootEpoch>,
}

/// The initial preparation proof is valid only for a first dispatch.
pub(crate) fn record_boot(
    db: &Connection,
    preparation: Id,
    scope: Id,
    boot: BootRequest,
) -> Result<BootEpoch> {
    write_boot(db, preparation, scope, boot, None)
}

pub(crate) fn require_released_boot(db: &Connection, scope: Id, prior: BootEpoch) -> Result<()> {
    ensure!(
        current_boot(db, scope)? == Some(prior)
            && db.query_row(
                "SELECT release_owner > 0 FROM linux_test_run_v1 WHERE scope_id=?1",
                [scope],
                |row| row.get::<_, Option<bool>>(0),
            )? == Some(true),
        "Linux TEST previous boot release unavailable"
    );
    Ok(())
}

/// Only the storage restart transaction calls this after re-attesting media
/// under its writer fence. Keep the prior epoch comparison in the same write.
pub(crate) fn record_restart(
    db: &Connection,
    preparation: Id,
    scope: Id,
    prior: BootEpoch,
    boot: BootRequest,
) -> Result<BootEpoch> {
    require_released_boot(db, scope, prior)?;
    write_boot(db, preparation, scope, boot, Some(prior.epoch))
}

/// Commit this identity before the worker or transport receives launch
/// authority. Startup can prove no launch when the pending Start lacks it.
fn write_boot(
    db: &Connection,
    preparation: Id,
    scope: Id,
    boot: BootRequest,
    previous_epoch: Option<i64>,
) -> Result<BootEpoch> {
    ensure!(
        [boot.operation, boot.boot, boot.worker, boot.transport]
            .iter()
            .all(|id| *id != [0; 16]),
        "Linux TEST boot identity missing"
    );
    let epoch = db.query_row(
        "INSERT INTO linux_test_run_v1(scope_id,epoch,operation,activity,boot,worker,transport)
         SELECT a.scope_id,1,o.operation_id,o.activity_id,?5,?6,?7
         FROM linux_test_allocation_v1 a
         JOIN vm_instances v ON v.id=a.vm
         JOIN vm_generations g ON g.id=a.held_generation AND g.vm_id=v.id
         JOIN vm_operations o ON o.vm=v.id AND o.principal=a.principal
         JOIN activity r ON r.id=o.activity_id AND r.vm=v.id AND r.action=3 AND r.status=0
         WHERE a.operation=?1 AND a.scope_id=?2 AND a.state='prepared' AND a.recovering=0
           AND v.state=1 AND v.cleanup_id IS NULL AND g.active=1
           AND o.operation_id=?3 AND o.activity_id=?4 AND o.action=3 AND o.status=0
           AND o.binding_kind='vm' AND o.subject_id=v.id
           AND (?8 IS NULL OR EXISTS (
               SELECT 1 FROM linux_test_run_v1 p WHERE p.scope_id=a.scope_id AND p.epoch=?8
           ))
         ON CONFLICT(scope_id) DO UPDATE SET epoch=epoch+1,
             operation=excluded.operation, activity=excluded.activity, boot=excluded.boot,
             worker=excluded.worker, transport=excluded.transport, release_owner=NULL
         WHERE release_owner > 0 AND epoch=?8 AND epoch<9223372036854775807
           AND operation<>excluded.operation AND activity<>excluded.activity AND boot<>excluded.boot
           AND worker<>excluded.worker AND transport<>excluded.transport
         RETURNING epoch",
        params![
            preparation,
            scope,
            boot.operation,
            boot.activity,
            boot.boot,
            boot.worker,
            boot.transport,
            previous_epoch
        ],
        |row| row.get(0),
    )?;
    Ok(BootEpoch {
        epoch,
        request: boot,
    })
}

pub(crate) fn current_boot(db: &Connection, scope: Id) -> Result<Option<BootEpoch>> {
    Ok(db.query_row(
        "SELECT epoch,operation,activity,boot,worker,transport FROM linux_test_run_v1 WHERE scope_id=?1",
        [scope],
        |r| Ok(BootEpoch {
            epoch: r.get(0)?,
            request: BootRequest {
                operation: r.get(1)?, activity: r.get(2)?, boot: r.get(3)?,
                worker: r.get(4)?, transport: r.get(5)?,
            },
        }),
    ).optional()?)
}

pub(super) fn record_release(
    db: &Connection,
    scope: Id,
    boot: BootEpoch,
    owner: i64,
) -> Result<()> {
    let key = boot.request;
    ensure!(
        db.execute(
            "UPDATE linux_test_run_v1 SET release_owner=?8
             WHERE scope_id=?1 AND epoch=?2 AND operation=?3 AND activity=?4
               AND boot=?5 AND worker=?6 AND transport=?7
               AND (release_owner IS NULL OR release_owner=?8)",
            params![
                scope,
                boot.epoch,
                key.operation,
                key.activity,
                key.boot,
                key.worker,
                key.transport,
                owner
            ],
        )? == 1,
        "Linux TEST run release proof is stale"
    );
    Ok(())
}
