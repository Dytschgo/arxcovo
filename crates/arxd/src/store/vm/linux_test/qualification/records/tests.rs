use super::*;
use crate::service::application::tests::private_temp;
use crate::store::vm::{VmStore, disk_bytes, operation_status, vm_status_rows};

mod isolation;

const NOW: i64 = 1_000;
const TEMPLATE: Id = [5; 16];
const JOURNAL: [u8; 32] = [6; 32];
const SCOPE: QualificationScope = QualificationScope {
    id: [7; 16],
    gid: 2500,
    anchor: [8; 16],
    objects: 1,
    bytes: 4096,
};

fn input(id: u8) -> PreparationPin {
    PreparationPin {
        id: [id; 16],
        nonce: [id; 32],
        stage: [21; 32],
        deployment: [22; 16],
        release: [23; 32],
        candidate: [24; 32],
        invocation: [25; 16],
        boot: [26; 16],
        selection: 1,
        deadline_utc_ms: 2_000,
        deadline_monotonic_ms: 10_000,
    }
}

fn seed(store: &VmStore) -> Result<()> {
    store.transact(|db| {
        db.execute(
            "INSERT INTO vm_templates(id,guest,recipe_digest,disk_digest,vars_digest,bytes)
             VALUES(?1,1,?2,?3,?4,4096)",
            params![TEMPLATE, [9_u8; 32], [10_u8; 32], [11_u8; 32]],
        )?;
        Ok(())
    })
}

fn reserve_at(store: &VmStore, id: u8, scope: QualificationScope) -> Result<Reservation> {
    store.transact(|db| reserve_in(db, id, scope))
}

fn reserve_in(db: &Connection, id: u8, scope: QualificationScope) -> Result<Reservation> {
    reserve(
        db,
        &Reserve {
            pin: &input(id),
            journal: JOURNAL,
            scope,
            charge: 8192,
            template: TEMPLATE,
            recipe: [9; 32],
            principal: "alice",
            now: NOW,
        },
    )
}

#[test]
fn v24_reservation_and_cancellation_survive_commit_cuts_and_lost_replies() -> Result<()> {
    for migrate in [false, true] {
        let dir = private_temp();
        let open = || VmStore::open(dir.path(), NOW);
        let store = open()?;
        seed(&store)?;
        if migrate {
            store.transact(|db| {
                db.execute_batch(vm::linux_test::DROP_V26)?;
                db.execute_batch(vm::linux_test::DROP_V25)?;
                db.execute_batch(vm::linux_test::DROP_V24)?;
                db.pragma_update(None, "user_version", 23)?;
                Ok(())
            })?;
        }
        drop(store);
        let store = open()?;
        let stop = |_: &Connection| -> Result<()> { anyhow::bail!("before commit") };
        let aborted = store.transact_guarded(|db| reserve_in(db, 48, SCOPE), stop);
        assert_eq!(aborted.unwrap_err().to_string(), "before commit");
        drop(store);

        let store = open()?;
        store.read_only(|db| {
            assert_eq!(outstanding(db)?, None);
            assert_eq!(disk_bytes(db)?, Some(4096));
            assert_eq!(
                vm::count(
                    db,
                    "SELECT
                (SELECT count(*) FROM linux_test_qualification_v1) +
                (SELECT count(*) FROM vm_operations) + (SELECT count(*) FROM activity) +
                (SELECT count(*) FROM vm_instances) + (SELECT count(*) FROM vm_disk_claims) +
                (SELECT count(*) FROM vm_generations) + (SELECT count(*) FROM vm_artifacts)",
                    []
                )?,
                0
            );
            Ok(())
        })?;
        // Lose the result of the successful commit. Discover the only charged
        // tuple through the reopen path, without submitting another reservation.
        reserve_at(&store, 48, SCOPE)?;
        drop(store);
        let store = open()?;
        let record = store.read_only(|db| Ok(outstanding(db)?.unwrap()))?;
        let aborted = store.transact_guarded(|db| cancel(db, record, NOW + 1), stop);
        assert_eq!(aborted.unwrap_err().to_string(), "before commit");
        drop(store);

        let store = open()?;
        store.transact(|db| {
            verify_admitted(db, record, &input(48))?;
            assert_eq!(disk_bytes(db)?, Some(12288));
            cancel(db, record, NOW + 2)
        })?;
        drop(store);
        for _ in 0..2 {
            let store = open()?;
            store.read_only(|db| {
                assert_eq!(outstanding(db)?, None);
                assert_eq!(
                    reservation(db, record.id)?,
                    Some(Reservation {
                        phase: Phase::Cancelled,
                        ..record
                    })
                );
                assert_eq!(disk_bytes(db)?, Some(4096));
                assert_eq!(vm::count(db, "SELECT count(*) FROM vm_disk_claims", [])?, 0);
                assert_eq!(
                    vm::count(db, "SELECT count(*) FROM linux_test_disposal_v1", [])?,
                    0
                );
                assert_eq!(start_attempt(db, record.id)?, None);
                Ok(())
            })?;
        }
    }
    Ok(())
}

#[test]
fn qualification_charge_is_private_and_preplan_rows_survive_reopen() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    seed(&store)?;
    let record = reserve_at(&store, 42, SCOPE)?;
    assert!(reserve_at(&store, 42, SCOPE).is_err());
    drop(store);
    let store = VmStore::open(dir.path(), 3_000)?;
    store.transact(|db| {
        assert_eq!(outstanding(db)?, Some(record));
        verify_admitted(db, record, &input(42))?;
        let changes: [fn(&mut PreparationPin); 11] = [
            |pin| pin.id = [19; 16],
            |pin| pin.nonce = [19; 32],
            |pin| pin.stage = [19; 32],
            |pin| pin.deployment = [19; 16],
            |pin| pin.release = [19; 32],
            |pin| pin.candidate = [19; 32],
            |pin| pin.invocation = [19; 16],
            |pin| pin.boot = [19; 16],
            |pin| pin.selection += 1,
            |pin| pin.deadline_utc_ms += 1,
            |pin| pin.deadline_monotonic_ms += 1,
        ];
        for (field, change) in changes.into_iter().enumerate() {
            let mut pin = input(42);
            change(&mut pin);
            assert!(verify_admitted(db, record, &pin).is_err(), "field {field}");
        }
        assert_eq!(disk_bytes(db)?, Some(12288));
        assert_eq!(
            vm::count(db, "SELECT count(*) FROM vm_instances WHERE state=0", [])?,
            1
        );
        assert_eq!(
            vm::count(db, "SELECT count(*) FROM activity WHERE status=0", [])?,
            1
        );
        assert_eq!(
            vm::count(
                db,
                "SELECT count(*) FROM vm_artifacts WHERE state='planned'",
                []
            )?,
            2
        );
        assert_eq!(
            vm::count(db, "SELECT count(*) FROM linux_test_scope_v1", [])?,
            0
        );
        assert_eq!(
            vm::count(db, "SELECT count(*) FROM linux_test_allocation_v1", [])?,
            0
        );
        assert!(operation_status(db, "alice", record.operation, NOW)?.is_none());
        assert!(vm_status_rows(db, "alice", Some(record.vm), None, 1, NOW, None)?.is_empty());
        assert!(vm::cleanup_kinds(db)?.is_empty());
        assert!(vm::expiry_claims(db, 3_000)?.is_empty());
        assert!(writer_pin(db, record).is_err());
        assert!(finish_disposed(db, record).is_err());
        cancel(db, record, 3_000)?;
        assert!(cancel(db, record, 3_001).is_err());
        assert_eq!(outstanding(db)?, None);
        assert_eq!(reservation(db, record.id)?.unwrap().phase, Phase::Cancelled);
        assert_eq!(disk_bytes(db)?, Some(4096));
        assert_eq!(
            vm::count(db, "SELECT count(*) FROM linux_test_disposal_v1", [])?,
            0
        );
        assert_eq!(vm::count(db, "SELECT count(*) FROM vm_artifacts", [])?, 0);
        Ok(())
    })
}

#[test]
fn historical_scope_and_both_independent_aliases_refuse_before_charge() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    seed(&store)?;
    store.transact(|db| {
        db.execute(
            "INSERT INTO linux_test_scope_v1 VALUES(?1,?2,?3,?4,1,4096)",
            params![SCOPE.id, JOURNAL, SCOPE.gid, SCOPE.anchor],
        )?;
        Ok(())
    })?;
    for scope in [
        SCOPE,
        QualificationScope {
            id: [12; 16],
            anchor: [13; 16],
            ..SCOPE
        },
        QualificationScope {
            id: [14; 16],
            gid: 2501,
            ..SCOPE
        },
    ] {
        assert!(reserve_at(&store, 43, scope).is_err());
    }
    store.read_only(|db| {
        assert_eq!(outstanding(db)?, None);
        assert_eq!(disk_bytes(db)?, Some(4096));
        assert_eq!(
            vm::count(db, "SELECT count(*) FROM linux_test_scope_v1", [])?,
            1
        );
        Ok(())
    })
}

#[test]
fn pending_start_refuses_resubmission_and_cancellation_on_the_same_boot() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    seed(&store)?;
    let record = reserve_at(&store, 44, SCOPE)?;
    let start = StartAttempt {
        preparation: record.id,
        boot: input(44).boot,
        scope: SCOPE.id,
        supervisor: input(44).invocation,
        challenge: [16; 16],
    };
    store.transact(|db| begin_start(db, start))?;
    drop(store);
    let store = VmStore::open(dir.path(), 3_000)?;
    store.transact(|db| {
        assert_eq!(
            start_attempt(db, record.id)?,
            Some((start, StartOutcome::Pending))
        );
        assert!(retire_old_start(db, record.id, start.boot).is_err());
        assert!(cancel(db, record, 3_000).is_err());
        let other = StartAttempt {
            challenge: [17; 16],
            ..start
        };
        assert!(begin_start(db, other).is_err());
        assert!(resolve_start(db, other, StartOutcome::Started([18; 16])).is_err());
        assert_eq!(disk_bytes(db)?, Some(12288));
        retire_old_start(db, record.id, [19; 16])?;
        assert_eq!(
            start_attempt(db, record.id)?,
            Some((start, StartOutcome::PriorBoot))
        );
        cancel(db, record, 3_000)?;
        assert_eq!(disk_bytes(db)?, Some(4096));
        Ok(())
    })
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[test]
fn v24_pre_spawn_refusals_preserve_the_last_helper_for_the_next_sweep() -> Result<()> {
    let dir = private_temp();
    let open = || VmStore::open(dir.path(), NOW);
    let store = open()?;
    seed(&store)?;
    let record = reserve_at(&store, 47, SCOPE)?;
    let first = StartAttempt {
        preparation: record.id,
        boot: input(47).boot,
        scope: SCOPE.id,
        supervisor: input(47).invocation,
        challenge: [31; 16],
    };
    let helper = [32; 16];
    store.transact(|db| begin_start(db, first))?;
    store.transact(|db| resolve_start(db, first, StartOutcome::Started(helper)))?;
    drop(store);

    // The first refusal moves the helper into last_started. A second one
    // must carry it forward even though the preceding attempt had no helper.
    let mut previous = first;
    for challenge in [33, 34] {
        let retry = StartAttempt {
            challenge: [challenge; 16],
            ..first
        };
        let store = open()?;
        store.transact(|db| {
            assert_eq!(last_started(db, retry)?, Some(helper));
            begin_start(db, retry)
        })?;
        drop(store);

        let store = open()?;
        store.transact(|db| {
            assert!(resolve_start(db, previous, StartOutcome::NotSubmitted).is_err());
            assert_eq!(
                start_attempt(db, record.id)?,
                Some((retry, StartOutcome::Pending))
            );
            assert_eq!(disk_bytes(db)?, Some(12288));
            resolve_start(db, retry, StartOutcome::NotSubmitted)
        })?;
        previous = retry;
    }

    let store = open()?;
    store.read_only(|db| {
        assert_eq!(
            start_attempt(db, record.id)?,
            Some((previous, StartOutcome::NotSubmitted))
        );
        assert_eq!(last_started(db, previous)?, Some(helper));
        assert_eq!(disk_bytes(db)?, Some(12288));
        Ok(())
    })
}

#[test]
fn v24_migrates_existing_v23_grants_and_retains_start_outcomes_across_reopen() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    seed(&store)?;
    store.transact(|db| {
        db.execute_batch(vm::linux_test::DROP_V26)?;
        db.execute_batch(vm::linux_test::DROP_V25)?;
        db.execute_batch(vm::linux_test::DROP_V24)?;
        db.pragma_update(None, "user_version", 23)?;
        db.execute_batch("INSERT INTO linux_test_grant_v1 (
            lease,generation,pin_binding,journal,pin_issuer,pin_invocation,pin_boot,
            ws_mount,ws_major,ws_minor,ws_inode,outer_mount,outer_major,outer_minor,outer_inode,
            outer_fsid,metadata_profile,ext4_uuid,ws_incarnation,pin_owner,pin_primary_gid,
            scope_id,scope_gid,scope_anchor,scope_baseline_objects,scope_baseline_bytes,
            limit_objects,limit_bytes,unlinked_bytes,reserved_bytes,live_inodes,peak_live_objects,
            peak_charged_bytes,legacy_mount_workspace,legacy_mount_outer,backing)
          VALUES(randomblob(16),1,randomblob(32),randomblob(32),randomblob(16),randomblob(16),
            randomblob(16),1,1,1,2,2,1,1,3,randomblob(16),1,randomblob(16),randomblob(16),
            1000,1000,randomblob(16),2500,randomblob(16),1,4096,4,16384,0,0,1,2,8192,1,2,randomblob(16));")?;
        Ok(())
    })?;
    drop(store);
    let store = VmStore::open(dir.path(), NOW)?;
    let grant: Id = store.read_only(|db| {
        assert_eq!(
            vm::count(db, "PRAGMA user_version", [])?,
            i64::from(vm::VM_SCHEMA_VERSION)
        );
        assert_eq!(
            vm::count(db, "SELECT count(*) FROM linux_test_grant_v1", [])?,
            1
        );
        Ok(
            db.query_row("SELECT lease FROM linux_test_grant_v1", [], |row| {
                row.get(0)
            })?,
        )
    })?;
    let record = reserve_at(&store, 45, SCOPE)?;
    let start = StartAttempt {
        preparation: record.id,
        boot: input(45).boot,
        scope: SCOPE.id,
        supervisor: input(45).invocation,
        challenge: [31; 16],
    };
    store.transact(|db| {
        begin_start(db, start)?;
        resolve_start(db, start, StartOutcome::NotSubmitted)?;
        assert!(resolve_start(db, start, StartOutcome::Started([32; 16])).is_err());
        Ok(())
    })?;
    drop(store);
    let store = VmStore::open(dir.path(), NOW)?;
    store.transact(|db| {
        assert_eq!(
            start_attempt(db, record.id)?,
            Some((start, StartOutcome::NotSubmitted))
        );
        assert_eq!(
            vm::count(
                db,
                "SELECT count(*) FROM linux_test_grant_v1 WHERE lease=?1",
                [grant]
            )?,
            1
        );
        assert!(begin_start(db, start).is_err());
        let next = StartAttempt {
            challenge: [33; 16],
            ..start
        };
        begin_start(db, next)?;
        resolve_start(db, next, StartOutcome::Started([34; 16]))?;
        assert_eq!(
            start_attempt(db, record.id)?,
            Some((next, StartOutcome::Started([34; 16])))
        );
        Ok(())
    })
}

#[cfg(target_os = "linux")]
#[test]
fn settled_qualification_keeps_joined_evidence_through_pruning_and_reopen() -> Result<()> {
    use crate::store::vm::linux_test::{designate_disposal, pin_flat_disposal, settle_released};
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    seed(&store)?;
    let mut record = reserve_at(&store, 46, SCOPE)?;
    let cleanup = store.transact(|db| {
        materialize(db, record)?;
        record.phase = Phase::Materialized;
        db.execute(
            "INSERT INTO linux_test_writer_v1 VALUES(1,?1,?2,?3,1)",
            params![JOURNAL, input(46).boot, [36_u8; 32]],
        )?;
        db.execute(
            "INSERT INTO linux_test_scope_v1 VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                SCOPE.id,
                JOURNAL,
                SCOPE.gid,
                SCOPE.anchor,
                SCOPE.objects,
                SCOPE.bytes
            ],
        )?;
        db.execute(
            "INSERT INTO linux_test_allocation_v1
            (singleton,operation,vm,activity_id,generation,object_key,vars_key,scope_id,
             principal,writer_epoch,identity,state,held_generation)
            VALUES(1,?1,?2,?3,?4,?5,?6,?7,'alice',1,NULL,'pending',?4)",
            params![
                record.operation,
                record.vm,
                record.activity,
                record.slots.disk.generation,
                record.slots.disk.key,
                record.slots.vars.key,
                SCOPE.id
            ],
        )?;
        let owner = designate_disposal(db, record.operation, SCOPE.id, 2_000)?.unwrap();
        pin_flat_disposal(db, record.operation, SCOPE.id, owner)?;
        pin_cleanup(db, record, owner.activity, true)?;
        // Exactly fill the audit window with linked receipts. That puts both
        // unlinked qualification activities outside it when the pin is absent.
        let last_order = vm::count(
            db,
            "SELECT coalesce(max(terminal_order),0) FROM activity",
            [],
        )?;
        db.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1)
            INSERT INTO activity(principal,vm,action,started_ms,actor,status,finished_ms,
                                 terminal_order,cleanup_confirmed,vm_owner)
            SELECT 'arxd',randomblob(16),7,1,'daemon',1,1,i+?2,1,'alice' FROM n",
            params![vm::ledger::MAX_RECEIPTS, last_order],
        )?;
        db.execute(
            "INSERT INTO vm_tombstones(id,principal,activity_id,expired_at_ms)
             SELECT vm,'alice',id,200000000 FROM activity WHERE terminal_order>?1",
            [last_order],
        )?;
        settle_released(db, record.operation, owner, 3_000)?;
        Ok(owner.activity)
    })?;
    store.transact(|db| {
        vm::prune(db)?;
        let now = 100_000_000;
        let public = Binding {
            principal: "alice",
            key: RequestId {
                key: [37; 16],
                issued_at_ms: now,
            },
            subject: Subject::Template(TEMPLATE, [9; 32]),
            action: Action::Clone as i64,
        };
        assert!(matches!(public.replay(db, now, false)?, Ok(None)));
        Ok(())
    })?;
    drop(store);
    let store = VmStore::open(dir.path(), 100_000_000)?;
    store.transact(|db| {
        assert_eq!(outstanding(db)?, Some(record));
        assert_eq!(
            vm::count(
                db,
                "SELECT count(*) FROM activity WHERE id=?1 AND status=1",
                [cleanup]
            )?,
            1
        );
        assert_eq!(
            vm::count(
                db,
                "SELECT count(*) FROM linux_test_disposal_v1 WHERE operation=?1",
                [record.operation]
            )?,
            1
        );
        finish_disposed(db, record)?;
        assert!(finish_disposed(db, record).is_err());
        assert_eq!(outstanding(db)?, None);
        assert_eq!(disk_bytes(db)?, Some(4096));
        Ok(())
    })?;
    assert!(reserve_at(&store, 47, SCOPE).is_err());
    Ok(())
}
