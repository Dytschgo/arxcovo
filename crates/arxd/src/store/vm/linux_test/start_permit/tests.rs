//! The Start reservation permission against the real VM schema and boot registration: exactly
//! one of reservation and cancellation wins, in either order and across independent
//! connections; recovery is idempotent across reopen; anything missing or inconsistent refuses.
#![forbid(unsafe_code)]

use super::{CancelledStart, CurrentWriter, PermitRun, PermitTarget, cancel, cancelled, reserve};
use crate::{
    service::application::tests::private_temp,
    store::vm::{
        VmStore,
        connection::open_sqlite,
        linux_test::{
            BootEpoch, BootRequest, current_boot_with_release, record_boot, record_release,
            record_restart, rollback_unstarted_boot,
        },
    },
    vm::{Action, Id, Status},
};
use rusqlite::{Connection, TransactionBehavior, params};

const NOW: i64 = 1_800_000_000_000;
const PRINCIPAL: &str = "owner-local";
const OWNER: Id = [0x14; 16];
const JOURNAL: [u8; 32] = [0x21; 32];
const HOST_BOOT: Id = [0x22; 16];
const BINDING: [u8; 32] = [0x23; 32];
const INSTALLATION: Id = [0x24; 16];
const OWNER_UID: u32 = 1002;

struct Fx {
    dir: tempfile::TempDir,
    store: Option<VmStore>,
    scope: Id,
    prep: Id,
    vm: Id,
    generation: Id,
    owner: Id,
    claim: Id,
}

const INSTALLED_OWNER: Id = [0x15; 16];
const ENROLLMENT: Id = [0x16; 16];

impl Fx {
    /// As [`Self::new`], for an installed VM: bound to its enrollment, owner and claim scope.
    fn installed() -> Self {
        let mut fx = Self::new();
        let (vm, generation, scope) = (fx.vm, fx.generation, fx.scope);
        fx.store()
            .transact(|db| {
                db.execute(
                    "INSERT INTO installed_linux_enrollments (id,owner_id,credential_incarnation,
                     principal,uid,gid,template_id,golden_generation,binding_digest)
                     VALUES (?1,?2,1,?3,?4,?4,?5,?6,?7)",
                    params![
                        ENROLLMENT,
                        INSTALLED_OWNER,
                        PRINCIPAL,
                        OWNER_UID,
                        [0x99u8; 16],
                        [0x98u8; 16],
                        [0x97u8; 32]
                    ],
                )?;
                db.execute(
                    "INSERT INTO installed_linux_vms (vm_id,enrollment_id,owner_id,
                     credential_incarnation,principal,template_id,golden_generation,generation,
                     claim_scope,create_operation,create_activity_id,expires_ms)
                     SELECT ?1,?2,?3,1,?4,?5,?6,?7,?8,operation,activity_id,?9
                     FROM linux_test_allocation_v1",
                    params![
                        vm,
                        ENROLLMENT,
                        INSTALLED_OWNER,
                        PRINCIPAL,
                        [0x99u8; 16],
                        [0x98u8; 16],
                        generation,
                        scope,
                        NOW + 600_000
                    ],
                )?;
                Ok(())
            })
            .unwrap();
        (fx.owner, fx.claim) = (INSTALLED_OWNER, scope);
        fx
    }

    /// A prepared, anchored Linux TEST allocation and its stopped VM, under writer epoch 1.
    fn new() -> Self {
        let dir = private_temp();
        let store = VmStore::open(dir.path(), NOW).unwrap();
        let (scope, prep, vm, generation) = ([0x31; 16], [0x40; 16], [0x20; 16], [0x30; 16]);
        store
            .transact(|db| {
                db.execute(
                    "INSERT INTO linux_test_writer_v1 (singleton,journal,boot_id,binding,epoch)
                     VALUES (1,?1,?2,?3,1)",
                    params![JOURNAL, HOST_BOOT, BINDING],
                )?;
                db.execute(
                    "INSERT INTO vm_templates (id,guest,recipe_digest,disk_digest,vars_digest,bytes)
                     VALUES (?1,1,?2,?3,?4,4096)",
                    params![[0x99u8; 16], [1u8; 32], [2u8; 32], [3u8; 32]],
                )?;
                db.execute(
                    "INSERT INTO linux_test_scope_v1
                     (id,journal,gid,anchor,baseline_objects,baseline_bytes)
                     VALUES (?1,?2,1002,?3,1,4096)",
                    params![scope, JOURNAL, OWNER],
                )?;
                db.execute(
                    "INSERT INTO vm_instances (id,template,principal,expires_ms,state)
                     VALUES (?1,?2,?3,?4,1)",
                    params![vm, [0x99u8; 16], PRINCIPAL, NOW + 600_000],
                )?;
                db.execute(
                    "INSERT INTO vm_generations (id,vm_id,generation,active) VALUES (?1,?2,1,1)",
                    params![generation, vm],
                )?;
                let act = crate::store::vm::activity(db, PRINCIPAL, vm, Action::Clone, NOW)?;
                crate::store::vm::finish(db, act, Status::Succeeded, NOW, Some(true))?;
                db.execute(
                    "INSERT INTO linux_test_allocation_v1
                     (singleton,operation,vm,activity_id,generation,object_key,vars_key,scope_id,
                      principal,recovering,dispose_intent,writer_epoch,state,held_generation)
                     VALUES (1,?1,?2,?3,?4,?5,?6,?7,?8,0,0,1,'prepared',?4)",
                    params![
                        prep,
                        vm,
                        act,
                        generation,
                        [0x55u8; 16],
                        [0x65u8; 16],
                        scope,
                        PRINCIPAL
                    ],
                )?;
                db.execute_batch(
                    "CREATE TABLE linux_test_guest_attempt_v1 (boot_id BLOB, operation_id BLOB)",
                )?;
                Ok(())
            })
            .unwrap();
        Self {
            dir,
            store: Some(store),
            scope,
            prep,
            vm,
            generation,
            owner: OWNER,
            claim: prep,
        }
    }

    fn store(&self) -> &VmStore {
        self.store.as_ref().unwrap()
    }

    /// Daemon or host crash: the process holding the store is gone; nothing else runs.
    fn crash_and_reopen(&mut self) {
        drop(self.store.take());
        self.store = Some(VmStore::open(self.dir.path(), NOW).unwrap());
    }

    /// An admitted Start of the VM, not yet registered.
    fn start(&self, nonce: u8) -> BootRequest {
        let vm = self.vm;
        let activity = self
            .store()
            .transact(|db| {
                // The previous Start (failed or released) has finished before another is admitted.
                let open: Vec<i64> = db
                    .prepare("SELECT activity_id FROM vm_operations WHERE vm=?1 AND status=0")?
                    .query_map([vm], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                for previous in open {
                    crate::store::vm::finish(db, previous, Status::Succeeded, NOW, None)?;
                    db.execute(
                        "UPDATE vm_operations SET status=1 WHERE activity_id=?1",
                        [previous],
                    )?;
                }
                let act = crate::store::vm::activity(db, PRINCIPAL, vm, Action::Start, NOW)?;
                db.execute(
                    "INSERT INTO vm_operations (principal,request_key,operation_id,vm,action,
                     activity_id,valid_through_ms,status,binding_kind,subject_id)
                     VALUES (?1,?2,?3,?4,3,?5,?6,0,'vm',?4)",
                    params![PRINCIPAL, [nonce; 16], [nonce; 16], vm, act, NOW + 60_000],
                )?;
                Ok(act)
            })
            .unwrap();
        BootRequest {
            operation: [nonce; 16],
            activity,
            boot: [nonce.wrapping_add(1); 16],
            worker: [nonce.wrapping_add(2); 16],
            transport: [nonce.wrapping_add(3); 16],
        }
    }

    fn register(&self, nonce: u8) -> BootEpoch {
        let request = self.start(nonce);
        let (prep, scope) = (self.prep, self.scope);
        self.store()
            .transact(|db| record_boot(db, prep, scope, request))
            .unwrap()
    }

    fn target(&self, boot: BootEpoch) -> PermitTarget {
        PermitTarget {
            owner: self.owner,
            vm: self.vm,
            generation: self.generation,
            claim: self.claim,
            boot: boot.request.boot,
        }
    }

    fn run(&self, boot: BootEpoch) -> PermitRun<'static> {
        PermitRun {
            preparation: self.prep,
            boot,
            principal: PRINCIPAL,
            owner: self.owner,
            vm: self.vm,
            generation: self.generation,
            claim: self.claim,
        }
    }

    fn cancel_with(
        &self,
        boot: BootEpoch,
        current: CurrentWriter,
    ) -> anyhow::Result<CancelledStart> {
        let target = self.target(boot);
        self.store().transact(|db| cancel(db, &target, &current))
    }

    fn cancel(&self, boot: BootEpoch) -> anyhow::Result<CancelledStart> {
        self.cancel_with(boot, writer(1))
    }

    fn reserve(&self, boot: BootEpoch) -> bool {
        let run = self.run(boot);
        self.store()
            .transact(|db| reserve(db, &run, INSTALLATION))
            .unwrap()
    }

    fn cancelled(&self, boot: BootEpoch) -> bool {
        let (scope, prep) = (self.scope, self.prep);
        self.store()
            .read_only(|db| cancelled(db, scope, prep, boot))
            .unwrap()
    }

    fn state(&self, boot: BootEpoch) -> Option<i64> {
        self.store().read_only(|db| state(db, boot)).unwrap()
    }

    fn sql(&self, sql: &str) {
        self.store()
            .transact(|db| Ok(db.execute_batch(sql)?))
            .unwrap();
    }
}

fn state(db: &Connection, boot: BootEpoch) -> anyhow::Result<Option<i64>> {
    use rusqlite::OptionalExtension;
    Ok(db
        .query_row(
            "SELECT state FROM linux_test_start_permit_v1 WHERE boot=?1",
            [boot.request.boot],
            |r| r.get(0),
        )
        .optional()?)
}

fn writer(epoch: i64) -> CurrentWriter {
    CurrentWriter {
        owner_uid: OWNER_UID,
        owner_gid: OWNER_UID,
        binding: BINDING,
        epoch,
    }
}

#[test]
fn boot_registration_issues_one_pending_permit_bound_to_the_run() {
    let fx = Fx::new();
    let boot = fx.register(0x60);
    assert_eq!(fx.state(boot), Some(1));
    let bound: (i64, Id, Id, Id, Id, [u8; 32], Id, [u8; 32], i64) = fx
        .store()
        .read_only(|db| {
            Ok(db.query_row(
                "SELECT epoch,operation,owner,claim,preparation,writer_journal,host_boot,
                        writer_binding,writer_epoch FROM linux_test_start_permit_v1",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                },
            )?)
        })
        .unwrap();
    assert_eq!(
        bound,
        (
            1,
            boot.request.operation,
            OWNER,
            fx.prep,
            fx.prep,
            JOURNAL,
            HOST_BOOT,
            BINDING,
            1
        )
    );
    // A boot whose registration transaction failed leaves no permit behind.
    let request = fx.start(0x70);
    let (prep, scope) = (fx.prep, fx.scope);
    let failed: anyhow::Result<()> = fx.store().transact(|db| {
        record_boot(db, prep, scope, request)?;
        anyhow::bail!("injected crash before commit")
    });
    assert!(failed.is_err());
    let permits: i64 = fx
        .store()
        .read_only(|db| {
            Ok(
                db.query_row("SELECT count(*) FROM linux_test_start_permit_v1", [], |r| {
                    r.get(0)
                })?,
            )
        })
        .unwrap();
    assert_eq!(permits, 1);
}

#[test]
fn cancel_and_reserve_are_mutually_exclusive() {
    // Cancellation first: the delayed reservation loses and spends nothing.
    let fx = Fx::new();
    let boot = fx.register(0x60);
    assert_eq!(fx.cancel(boot).unwrap().boot, boot);
    assert!(!fx.reserve(boot), "a cancelled permit cannot be reserved");
    assert_eq!(fx.state(boot), Some(3));

    // Reservation first: cancellation refuses and the attempt keeps its permit.
    let fx = Fx::new();
    let boot = fx.register(0x60);
    assert!(fx.reserve(boot));
    assert!(
        fx.cancel(boot).is_err(),
        "a reserved permit cannot be cancelled"
    );
    assert!(!fx.reserve(boot), "and it is single-use");
    assert_eq!((fx.state(boot), fx.cancelled(boot)), (Some(2), false));

    // Independent connections: whichever immediate transaction holds the write lock first wins,
    // and the other sees the spent permission once it gets the lock.
    for cancel_first in [true, false] {
        let fx = Fx::new();
        let boot = fx.register(0x60);
        let mut other = open_sqlite(&fx.dir.path().join("activity.sqlite3")).unwrap();
        let run = fx.run(boot);
        let target = fx.target(boot);
        let tx = other
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let first = if cancel_first {
            cancel(&tx, &target, &writer(1)).is_ok()
        } else {
            reserve(&tx, &run, INSTALLATION).unwrap()
        };
        assert!(first);
        // The store's own connection cannot start its transaction while the other holds it.
        let blocked = if cancel_first {
            fx.store()
                .transact(|db| reserve(db, &run, INSTALLATION))
                .is_err()
        } else {
            fx.cancel(boot).is_err()
        };
        assert!(blocked);
        tx.commit().unwrap();
        let second = if cancel_first {
            fx.reserve(boot)
        } else {
            fx.cancel(boot).is_ok()
        };
        assert!(
            !second,
            "the second transition loses after the first commits"
        );
        assert_eq!(fx.state(boot), Some(if cancel_first { 3 } else { 2 }));
    }

    // Racing threads, each on its own connection: exactly one transition wins.
    for _ in 0..8 {
        let fx = Fx::new();
        let boot = fx.register(0x60);
        let path = fx.dir.path().join("activity.sqlite3");
        let (run, target) = (fx.run(boot), fx.target(boot));
        let barrier = std::sync::Barrier::new(2);
        let attempt = |reserving: bool| {
            let mut db = open_sqlite(&path).unwrap();
            db.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
            barrier.wait();
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            let won = if reserving {
                reserve(&tx, &run, INSTALLATION).unwrap()
            } else {
                cancel(&tx, &target, &writer(1)).is_ok()
            };
            tx.commit().unwrap();
            won
        };
        let (reserved, cancelled) = std::thread::scope(|s| {
            let r = s.spawn(|| attempt(true));
            let c = s.spawn(|| attempt(false));
            (r.join().unwrap(), c.join().unwrap())
        });
        assert!(reserved ^ cancelled, "exactly one wins");
        assert_eq!(fx.state(boot), Some(if reserved { 2 } else { 3 }));
    }
}

#[test]
fn terminal_permits_never_change_or_return_to_pending() {
    let fx = Fx::new();
    let boot = fx.register(0x60);
    let edits = [
        "UPDATE linux_test_start_permit_v1 SET boot=X'00000000000000000000000000000001'",
        "UPDATE linux_test_start_permit_v1 SET writer_epoch=writer_epoch+1",
        "UPDATE linux_test_start_permit_v1 SET state=1",
    ];
    for edit in edits {
        assert!(
            fx.store()
                .transact(|db| Ok(db.execute_batch(edit)?))
                .is_err(),
            "{edit}"
        );
    }
    fx.cancel(boot).unwrap();
    for edit in [
        "UPDATE linux_test_start_permit_v1 SET state=1",
        "UPDATE linux_test_start_permit_v1 SET state=2, installation=X'00000000000000000000000000000001'",
    ] {
        assert!(
            fx.store()
                .transact(|db| Ok(db.execute_batch(edit)?))
                .is_err(),
            "{edit}"
        );
    }
    assert_eq!(fx.state(boot), Some(3));
}

#[test]
fn reservation_commit_lost_reply_never_cancels() {
    let mut fx = Fx::new();
    let boot = fx.register(0x60);
    // The reservation and its attempt commit; the reply is lost and the daemon crashes.
    let (run, operation, id) = (fx.run(boot), boot.request.operation, boot.request.boot);
    fx.store()
        .transact(|db| {
            anyhow::ensure!(reserve(db, &run, INSTALLATION)?);
            db.execute(
                "INSERT INTO linux_test_guest_attempt_v1 (boot_id,operation_id) VALUES (?1,?2)",
                params![id, operation],
            )?;
            Ok(())
        })
        .unwrap();
    fx.crash_and_reopen();
    for _ in 0..2 {
        assert!(
            fx.cancel(boot).is_err(),
            "ordinary attempt reconciliation only"
        );
        assert!(!fx.cancelled(boot));
        fx.crash_and_reopen();
    }
    assert_eq!(fx.state(boot), Some(2));
}

#[test]
fn accepted_start_crash_before_reserve_recovers_once() {
    let mut fx = Fx::new();
    let boot = fx.register(0x60);
    // A reservation transaction that fails before its commit (refusal, deadline, crash) spends
    // nothing: the permission is still pending after the restart.
    let run = fx.run(boot);
    let failed: anyhow::Result<()> = fx.store().transact(|db| {
        anyhow::ensure!(reserve(db, &run, INSTALLATION)?);
        anyhow::bail!("injected crash before the attempt commit")
    });
    assert!(failed.is_err());
    fx.crash_and_reopen();
    assert_eq!(fx.state(boot), Some(1));
    let first = fx.cancel(boot).unwrap();
    fx.crash_and_reopen();
    assert_eq!(
        fx.cancel(boot).unwrap(),
        first,
        "the same proof after reopen"
    );
    fx.crash_and_reopen();
    assert!(fx.cancelled(boot));
    assert!(!fx.reserve(boot), "no second launch");
}

#[test]
fn cancel_commit_crash_before_projection_recovers_once() {
    let mut fx = Fx::new();
    let boot = fx.register(0x60);
    // A crash inside the cancellation transaction cancels nothing.
    let target = fx.target(boot);
    let failed: anyhow::Result<()> = fx.store().transact(|db| {
        cancel(db, &target, &writer(1))?;
        anyhow::bail!("injected crash before the cancellation commit")
    });
    assert!(failed.is_err());
    assert_eq!(fx.state(boot), Some(1));
    // Committed, then the daemon dies before F-1 projects the failed Start.
    let proof = fx.cancel(boot).unwrap();
    fx.crash_and_reopen();
    assert_eq!(fx.cancel(boot).unwrap(), proof);
    // The projection records the failed Start's release; recovery stays identical after it.
    let scope = fx.scope;
    fx.store()
        .transact(|db| record_release(db, scope, boot, boot.request.activity))
        .unwrap();
    fx.crash_and_reopen();
    assert_eq!(fx.cancel(boot).unwrap(), proof);
    assert!(fx.cancelled(boot));
    let run = fx
        .store()
        .read_only(|db| current_boot_with_release(db, scope))
        .unwrap();
    assert_eq!(run, Some((boot, Some(boot.request.activity))));
}

#[test]
fn cancelled_restart_preserves_prior_release() {
    let fx = Fx::new();
    let (prep, scope) = (fx.prep, fx.scope);
    let first = fx.register(0x60);
    fx.cancel(first).unwrap();
    // Recovery after restart releases the cancelled boot under its own activity.
    fx.store()
        .transact(|db| record_release(db, scope, first, first.request.activity))
        .unwrap();
    let next = fx.start(0x70);
    let second = fx
        .store()
        .transact(|db| record_restart(db, prep, scope, first, next))
        .unwrap();
    assert_eq!(second.epoch, first.epoch + 1);
    assert_eq!((fx.state(first), fx.state(second)), (Some(3), Some(1)));
    // Confirmed non-delivery rolls the restart back: the prior release and its proof survive,
    // the tentative permit is gone.
    let prior = Some((first, first.request.activity));
    fx.store()
        .transact(|db| rollback_unstarted_boot(db, scope, prior, second))
        .unwrap();
    assert_eq!(fx.state(second), None);
    assert!(fx.cancelled(first));
    let run = fx
        .store()
        .read_only(|db| current_boot_with_release(db, scope))
        .unwrap();
    assert_eq!(run, Some((first, Some(first.request.activity))));
    // A restart after an ordinary (reserved) release keeps that permit and retires nothing else.
    let again = fx.start(0x80);
    let third = fx
        .store()
        .transact(|db| record_restart(db, prep, scope, first, again))
        .unwrap();
    assert!(fx.reserve(third));
    fx.store()
        .transact(|db| record_release(db, scope, third, third.request.activity))
        .unwrap();
    let fourth = fx.start(0x90);
    let fourth = fx
        .store()
        .transact(|db| record_restart(db, prep, scope, third, fourth))
        .unwrap();
    assert_eq!(
        (fx.state(first), fx.state(third), fx.state(fourth)),
        (None, Some(2), Some(1)),
        "history keeps only the prior epoch"
    );
}

#[test]
fn missing_or_conflicting_permission_stays_quarantined() {
    // Legacy: a boot registered before V26 has no permit, and none is ever backfilled.
    let fx = Fx::new();
    let boot = fx.register(0x60);
    fx.sql("DELETE FROM linux_test_start_permit_v1");
    assert!(fx.cancel(boot).is_err());
    assert!(!fx.reserve(boot) && !fx.cancelled(boot));
    assert_eq!(fx.state(boot), None);

    // Every mismatched identity refuses and changes nothing.
    let fx = Fx::new();
    let boot = fx.register(0x60);
    let base = fx.target(boot);
    let mut targets = Vec::new();
    for field in 0..5 {
        let mut t = base;
        let id = match field {
            0 => &mut t.owner,
            1 => &mut t.vm,
            2 => &mut t.generation,
            3 => &mut t.claim,
            _ => &mut t.boot,
        };
        id[0] ^= 1;
        targets.push(t);
    }
    for t in &targets {
        assert!(fx.store().transact(|db| cancel(db, t, &writer(1))).is_err());
    }
    let mut stale = boot;
    stale.request.worker[0] ^= 1;
    assert!(
        !fx.reserve(stale),
        "reservation binds the full run identity"
    );
    stale = boot;
    stale.epoch += 1;
    assert!(!fx.reserve(stale));
    assert_eq!(fx.state(boot), Some(1));

    // An attempt naming the boot or its operation, a changed run row, an unprepared
    // allocation or an installed-VM row on an anchored boot: all refuse.
    let (id, operation) = (boot.request.boot, boot.request.operation);
    let conflicts: [(&str, &str); 4] = [
        (
            "INSERT INTO linux_test_guest_attempt_v1 (boot_id,operation_id)
             SELECT ?1,NULL WHERE ?2 IS NOT NULL",
            "DELETE FROM linux_test_guest_attempt_v1",
        ),
        (
            "INSERT INTO linux_test_guest_attempt_v1 (boot_id,operation_id)
             SELECT NULL,?2 WHERE ?1 IS NOT NULL",
            "DELETE FROM linux_test_guest_attempt_v1",
        ),
        (
            "UPDATE linux_test_run_v1 SET transport=X'00000000000000000000000000000001' WHERE ?1 IS NOT ?2",
            "",
        ),
        (
            "UPDATE linux_test_allocation_v1 SET state='preparing' WHERE ?1 IS NOT ?2",
            "UPDATE linux_test_allocation_v1 SET state='prepared'",
        ),
    ];
    for (conflict, undo) in conflicts {
        let fx = Fx::new();
        let boot = fx.register(0x60);
        assert_eq!((boot.request.boot, boot.request.operation), (id, operation));
        fx.store()
            .transact(|db| Ok(db.execute(conflict, params![id, operation])?))
            .unwrap();
        assert!(fx.cancel(boot).is_err(), "{conflict}");
        assert_eq!(fx.state(boot), Some(1));
        if !undo.is_empty() {
            fx.sql(undo);
            assert!(fx.cancel(boot).is_ok(), "{undo}");
        }
    }

    // A cancelled permit that a later attempt contradicts is no release proof.
    let fx = Fx::new();
    let boot = fx.register(0x60);
    fx.cancel(boot).unwrap();
    fx.store()
        .transact(|db| {
            Ok(db.execute(
                "INSERT INTO linux_test_guest_attempt_v1 (boot_id,operation_id) VALUES (?1,?2)",
                params![boot.request.boot, boot.request.operation],
            )?)
        })
        .unwrap();
    let (scope, prep) = (fx.scope, fx.prep);
    assert!(
        fx.store()
            .read_only(|db| cancelled(db, scope, prep, boot))
            .is_err()
    );
    assert!(fx.cancel(boot).is_err());
}

#[test]
fn prior_boot_cancellation_requires_writer_reconciliation() {
    let set_writer = |fx: &Fx, journal: [u8; 32], host: Id, epoch: i64| {
        fx.store()
            .transact(|db| {
                Ok(db.execute(
                    "UPDATE linux_test_writer_v1 SET journal=?1,boot_id=?2,epoch=?3",
                    params![journal, host, epoch],
                )?)
            })
            .unwrap();
    };
    let rebooted: Id = [0x77; 16];
    // A changed host boot under the same writer epoch is not reconciled.
    let mut fx = Fx::new();
    let boot = fx.register(0x60);
    set_writer(&fx, JOURNAL, rebooted, 1);
    fx.crash_and_reopen();
    assert!(fx.cancel_with(boot, writer(1)).is_err());
    // Another journal, or a caller whose writer is not the store's, never cancels.
    set_writer(&fx, [0x29; 32], rebooted, 2);
    assert!(fx.cancel_with(boot, writer(2)).is_err());
    set_writer(&fx, JOURNAL, rebooted, 2);
    assert!(fx.cancel_with(boot, writer(1)).is_err());
    let mut other = writer(2);
    other.binding[0] ^= 1;
    assert!(fx.cancel_with(boot, other).is_err());
    assert_eq!(fx.state(boot), Some(1));
    // The reconciled writer on the new boot (same journal, newer epoch) cancels exactly once.
    let proof = fx.cancel_with(boot, writer(2)).unwrap();
    assert_eq!(proof.boot, boot);
    fx.crash_and_reopen();
    assert_eq!(fx.cancel_with(boot, writer(2)).unwrap(), proof);

    // On the same host boot, a restarted daemon's newer writer epoch is enough; an older one
    // (a stale grant) is not.
    let fx = Fx::new();
    let boot = fx.register(0x60);
    set_writer(&fx, JOURNAL, HOST_BOOT, 3);
    assert!(fx.cancel_with(boot, writer(2)).is_err());
    assert!(fx.cancel_with(boot, writer(3)).is_ok());
}

#[test]
fn an_existing_v25_database_gains_an_empty_permit_table() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            db.execute_batch(super::DROP_V26)?;
            db.pragma_update(None, "user_version", 25)?;
            Ok(())
        })
        .unwrap();
    drop(store);
    let store = VmStore::open(dir.path(), NOW).unwrap();
    let (version, permits): (i64, i64) = store
        .read_only(|db| {
            Ok((
                db.query_row("PRAGMA user_version", [], |r| r.get(0))?,
                db.query_row("SELECT count(*) FROM linux_test_start_permit_v1", [], |r| {
                    r.get(0)
                })?,
            ))
        })
        .unwrap();
    assert_eq!((version, permits), (26, 0));
    drop(store);
    // An unknown future version still refuses to open.
    let db = open_sqlite(&dir.path().join("activity.sqlite3")).unwrap();
    db.pragma_update(None, "user_version", 27).unwrap();
    drop(db);
    assert!(VmStore::open(dir.path(), NOW).is_err());
}

#[test]
fn an_installed_vm_permit_binds_its_enrollment_and_owner_credentials() {
    let fx = Fx::installed();
    let boot = fx.register(0x60);
    let bound: (Id, Id, Option<Id>) = fx
        .store()
        .read_only(|db| {
            Ok(db.query_row(
                "SELECT owner,claim,enrollment FROM linux_test_start_permit_v1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap();
    assert_eq!(bound, (INSTALLED_OWNER, fx.scope, Some(ENROLLMENT)));
    // The anchored identity of the same VM names no permit.
    let mut anchored = fx.target(boot);
    (anchored.owner, anchored.claim) = (OWNER, fx.prep);
    assert!(
        fx.store()
            .transact(|db| cancel(db, &anchored, &writer(1)))
            .is_err()
    );
    // Another owner's credentials never cancel it.
    let mut stranger = writer(1);
    stranger.owner_uid += 1;
    assert!(fx.cancel_with(boot, stranger).is_err());
    // An enrollment whose credentials changed underneath refuses.
    fx.sql("UPDATE installed_linux_enrollments SET gid=gid+1");
    assert!(fx.cancel(boot).is_err());
    fx.sql("UPDATE installed_linux_enrollments SET gid=gid-1");
    assert_eq!(fx.state(boot), Some(1));
    assert_eq!(fx.cancel(boot).unwrap().boot, boot);
    assert!(!fx.reserve(boot));

    let fx = Fx::installed();
    let boot = fx.register(0x60);
    assert!(
        fx.reserve(boot),
        "the installed identity reserves its own permit"
    );
    assert!(fx.cancel(boot).is_err());
}
