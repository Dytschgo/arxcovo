#![forbid(unsafe_code)]

use super::{
    BootIntent, EnrollmentInput, InstalledScope, OutboxKind, OutboxRecord, OutboxState,
    ScopedVmRecord, bind_operation, bind_vm,
    boot_intent::{FIRST_INTENT_LEN, RESTART_INTENT_LEN},
    ensure_enrollment, insert_outbox, pending_outbox, pending_run_outbox_for_pre_recovery,
    prune_outbox, scoped_fresh_admission, scoped_get, scoped_list,
};
use crate::{
    store::vm::{
        VmStore, activity, count,
        linux_test::{BootEpoch, BootRequest},
        record_expired_scoped,
    },
    vm::{Action, ExpiryClaim, Id, RequestId, Status},
};
use anyhow::Result;
use rusqlite::{Connection, OpenFlags, params};

const NOW: i64 = 1_760_000_000_000;

use crate::service::application::tests::private_temp;

fn open_raw(path: &std::path::Path) -> Result<Connection> {
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?)
}

fn epoch(num: i64, op: u8, act: i64, boot: u8, worker: u8, transport: u8) -> BootEpoch {
    BootEpoch {
        epoch: num,
        request: BootRequest {
            operation: [op; 16],
            activity: act,
            boot: [boot; 16],
            worker: [worker; 16],
            transport: [transport; 16],
        },
    }
}

fn seed_template_and_vm(
    db: &Connection,
    scope: &InstalledScope,
    vm_id: Id,
    gen_id: Id,
    claim_scope: Id,
    create_op: Id,
) -> Result<i64> {
    db.execute(
        "INSERT OR IGNORE INTO vm_templates(id,guest,recipe_digest,disk_digest,vars_digest,bytes)
         VALUES(?1,1,?2,?3,?4,4096)",
        params![scope.template_id, [1u8; 32], [2u8; 32], [3u8; 32]],
    )?;
    let act = activity(db, &scope.principal, vm_id, Action::Clone, NOW)?;
    db.execute(
        "INSERT INTO vm_instances(id,principal,template,state,expires_ms)
         VALUES(?1,?2,?3,1,?4)",
        params![vm_id, scope.principal, scope.template_id, NOW + 3_600_000],
    )?;
    bind_vm(
        db,
        scope,
        ScopedVmRecord {
            vm_id,
            enrollment_id: scope.enrollment_id,
            owner_id: scope.owner_id,
            generation: gen_id,
            claim_scope,
            create_operation: create_op,
            create_activity_id: act,
            expires_ms: NOW + 3_600_000,
        },
    )?;
    Ok(act)
}

#[test]
fn boot_intent_codec_round_trips_and_rejects_malformed_inputs() -> Result<()> {
    let first = BootIntent::first(epoch(1, 0x11, 10, 0x22, 0x33, 0x44))?;
    let bytes = first.encode()?;
    assert_eq!(bytes.len(), FIRST_INTENT_LEN);
    assert_eq!(bytes[0], 1);
    assert_eq!(bytes[1], 0);
    assert_eq!(&bytes[2..10], &1i64.to_be_bytes());
    assert_eq!(&bytes[10..26], &[0x11u8; 16]);
    assert_eq!(&bytes[26..34], &10i64.to_be_bytes());
    assert_eq!(BootIntent::decode(&bytes)?, first);

    let prior = epoch(1, 0x11, 10, 0x22, 0x33, 0x44);
    let next = epoch(2, 0x55, 12, 0x66, 0x77, 0x88);
    let restart = BootIntent::restart(next, prior, 11)?;
    let rbytes = restart.encode()?;
    assert_eq!(rbytes.len(), RESTART_INTENT_LEN);
    assert_eq!(rbytes[0], 1);
    assert_eq!(rbytes[1], 1);
    assert_eq!(&rbytes[162..170], &11i64.to_be_bytes());
    assert_eq!(BootIntent::decode(&rbytes)?, restart);

    // Reject unknown version, tag, truncated, trailing bytes.
    let mut bad_ver = bytes.clone();
    bad_ver[0] = 2;
    assert!(BootIntent::decode(&bad_ver).is_err());
    let mut bad_tag = bytes.clone();
    bad_tag[1] = 2;
    assert!(BootIntent::decode(&bad_tag).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(BootIntent::decode(&trailing).is_err());
    assert!(BootIntent::decode(&bytes[..81]).is_err());
    assert!(BootIntent::decode(&rbytes[..169]).is_err());
    let mut wrong_tag_len = rbytes.clone();
    wrong_tag_len[1] = 0;
    assert!(BootIntent::decode(&wrong_tag_len).is_err());

    // Reject nonpositive counters, zero IDs, and inconsistent progression.
    assert!(BootIntent::first(epoch(2, 1, 10, 2, 3, 4)).is_err());
    assert!(BootIntent::first(epoch(0, 1, 10, 2, 3, 4)).is_err());
    assert!(BootIntent::first(epoch(1, 1, 0, 2, 3, 4)).is_err());
    assert!(BootIntent::first(epoch(1, 0, 10, 2, 3, 4)).is_err());
    assert!(BootIntent::first(epoch(1, 1, 10, 0, 3, 4)).is_err());
    assert!(BootIntent::first(epoch(1, 1, 10, 2, 0, 4)).is_err());
    assert!(BootIntent::first(epoch(1, 1, 10, 2, 3, 0)).is_err());
    assert!(BootIntent::restart(epoch(3, 5, 12, 6, 7, 8), prior, 11).is_err());
    assert!(BootIntent::restart(epoch(2, 5, 12, 6, 7, 8), prior, 0).is_err());
    assert!(BootIntent::restart(epoch(2, 0x11, 12, 6, 7, 8), prior, 11).is_err());
    assert!(BootIntent::restart(epoch(2, 5, 10, 6, 7, 8), prior, 11).is_err());
    assert!(BootIntent::restart(epoch(2, 5, 11, 6, 7, 8), prior, 11).is_err());
    assert!(BootIntent::restart(epoch(2, 5, 12, 0x22, 7, 8), prior, 11).is_err());
    Ok(())
}

fn assert_v22_tables_strict_without_rowid(db: &Connection) -> Result<()> {
    for table in [
        "installed_linux_enrollments",
        "installed_linux_vms",
        "installed_linux_tombstones",
        "installed_linux_operations",
        "installed_linux_outbox",
    ] {
        let ddl: String = db.query_row(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?1",
            [table],
            |r| r.get(0),
        )?;
        assert!(
            ddl.contains("STRICT, WITHOUT ROWID"),
            "{table} must be STRICT WITHOUT ROWID"
        );
    }
    Ok(())
}

#[test]
fn v22_schema_strict_without_rowid_indexes_and_check_constraints() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    store.transact(|db| {
        assert_eq!(
            count(db, "PRAGMA user_version", [])?,
            i64::from(crate::store::vm::VM_SCHEMA_VERSION)
        );
        assert_v22_tables_strict_without_rowid(db)?;
        let scope = ensure_enrollment(
            db,
            &EnrollmentInput {
                principal: "alice",
                uid: 1000,
                gid: 1000,
                credential_incarnation: 1,
                template_id: [0x10; 16],
                golden_generation: [0x20; 16],
                binding_digest: [0x30; 32],
            },
        )?;
        // Default boot_delivery_state is 0; bad value 3 fails CHECK.
        seed_template_and_vm(db, &scope, [0x41; 16], [0x42; 16], [0x43; 16], [0x44; 16])?;
        let delivery: i64 = db.query_row(
            "SELECT boot_delivery_state FROM installed_linux_vms WHERE vm_id=?1",
            [[0x41u8; 16]],
            |r| r.get(0),
        )?;
        assert_eq!(delivery, 0);
        assert!(
            db.execute(
                "UPDATE installed_linux_vms SET boot_delivery_state=3 WHERE vm_id=?1",
                [[0x41u8; 16]],
            )
            .is_err()
        );
        // SQL CHECK enforces kind='start' and exact length 82 or 170 on boot_intent.
        let valid_blob = vec![1u8; FIRST_INTENT_LEN];
        assert!(
            db.execute(
                "INSERT INTO installed_linux_outbox(
                    operation_id,enrollment_id,owner_id,vm_id,generation,claim_scope,
                    activity_id,kind,live_key,expires_ms,state,created_ms,boot_intent
                 ) VALUES(?1,?2,?3,?4,?5,?6,1,'stop',?1,NULL,'pending',?7,?8)",
                params![
                    [0x51u8; 16],
                    scope.enrollment_id,
                    scope.owner_id,
                    [0x41u8; 16],
                    [0x42u8; 16],
                    [0x43u8; 16],
                    NOW,
                    valid_blob
                ],
            )
            .is_err()
        );
        for bad_len in [0usize, 81, 83, 169, 171] {
            let bad_blob = vec![1u8; bad_len];
            assert!(
                db.execute(
                    "INSERT INTO installed_linux_outbox(
                        operation_id,enrollment_id,owner_id,vm_id,generation,claim_scope,
                        activity_id,kind,live_key,expires_ms,state,created_ms,boot_intent
                     ) VALUES(?1,?2,?3,?4,?5,?6,1,'start',?1,NULL,'pending',?7,?8)",
                    params![
                        [0x52u8; 16],
                        scope.enrollment_id,
                        scope.owner_id,
                        [0x41u8; 16],
                        [0x42u8; 16],
                        [0x43u8; 16],
                        NOW,
                        bad_blob
                    ],
                )
                .is_err()
            );
        }
        assert_eq!(
            count(
                db,
                "SELECT NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
                []
            )?,
            1
        );
        Ok(())
    })
}

fn assert_bad_v22_rejected_without_recovery(
    drop_and_recreate: &str,
    table: &str,
    missing_col: &str,
    tag: u8,
) -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    let pending_act = store.transact(|db| {
        db.execute(
            "INSERT INTO vm_templates(id,guest,recipe_digest,disk_digest,vars_digest,bytes)
             VALUES(?1,1,?2,?3,?4,4096)",
            params![[tag; 16], [1u8; 32], [2u8; 32], [3u8; 32]],
        )?;
        db.execute(
            "INSERT INTO vm_instances(id,principal,template,state,expires_ms)
             VALUES(?1,'alice',?2,1,?3)",
            params![[tag + 1; 16], [tag; 16], NOW + 3_600_000],
        )?;
        activity(db, "alice", [tag + 1; 16], Action::Start, NOW)
    })?;
    drop(store);
    {
        let db = open_raw(&dir.path().join("activity.sqlite3"))?;
        db.execute_batch(drop_and_recreate)?;
    }
    assert!(VmStore::open(dir.path(), NOW).is_err());
    let db = open_raw(&dir.path().join("activity.sqlite3"))?;
    assert_eq!(
        count(&db, "PRAGMA user_version", [])?,
        i64::from(crate::store::vm::VM_SCHEMA_VERSION)
    );
    let status: i64 = db.query_row(
        "SELECT status FROM activity WHERE id=?1",
        [pending_act],
        |r| r.get(0),
    )?;
    assert_eq!(status, Status::Pending.code());
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name='{missing_col}')"
    );
    let has_col: bool = db.query_row(&sql, [], |r| r.get(0))?;
    assert!(!has_col);
    Ok(())
}

#[test]
fn rejects_unpublished_r2_and_parked_r4_v22_shapes_without_recovery_writes() -> Result<()> {
    assert_bad_v22_rejected_without_recovery(
        "PRAGMA foreign_keys=OFF;
         DROP TABLE installed_linux_vms;
         CREATE TABLE installed_linux_vms (
             vm_id BLOB PRIMARY KEY CHECK(length(vm_id)=16 AND vm_id<>zeroblob(16))
                 REFERENCES vm_instances(id) ON DELETE CASCADE,
             enrollment_id BLOB NOT NULL REFERENCES installed_linux_enrollments(id),
             owner_id BLOB NOT NULL CHECK(length(owner_id)=16 AND owner_id<>zeroblob(16)),
             credential_incarnation INTEGER NOT NULL CHECK(credential_incarnation>0),
             principal TEXT NOT NULL, template_id BLOB NOT NULL, golden_generation BLOB NOT NULL,
             generation BLOB NOT NULL, claim_scope BLOB NOT NULL UNIQUE,
             create_operation BLOB NOT NULL UNIQUE, create_activity_id INTEGER NOT NULL UNIQUE,
             expires_ms INTEGER NOT NULL
         ) STRICT, WITHOUT ROWID;
         CREATE INDEX installed_linux_vms_scope
             ON installed_linux_vms(enrollment_id, owner_id, principal, vm_id);",
        "installed_linux_vms",
        "boot_delivery_state",
        0x11,
    )?;
    assert_bad_v22_rejected_without_recovery(
        "PRAGMA foreign_keys=OFF;
         DROP TABLE installed_linux_outbox;
         CREATE TABLE installed_linux_outbox (
             operation_id BLOB PRIMARY KEY CHECK(length(operation_id)=16 AND operation_id<>zeroblob(16)),
             enrollment_id BLOB NOT NULL REFERENCES installed_linux_enrollments(id),
             owner_id BLOB NOT NULL, vm_id BLOB NOT NULL, generation BLOB NOT NULL,
             claim_scope BLOB NOT NULL, activity_id INTEGER NOT NULL CHECK(activity_id>0),
             kind TEXT NOT NULL CHECK(kind IN ('enroll','start','stop','expire')),
             live_key BLOB NOT NULL, expires_ms INTEGER,
             state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','dispatched','settled','failed')),
             created_ms INTEGER NOT NULL
         ) STRICT, WITHOUT ROWID;
         CREATE INDEX installed_linux_outbox_pending
             ON installed_linux_outbox(state, created_ms, operation_id);",
        "installed_linux_outbox",
        "boot_intent",
        0x21,
    )
}

fn seed_settled_outbox_batch(
    db: &Connection,
    scope: &InstalledScope,
    count_n: u8,
    scope_tag: u8,
    base_vm: u8,
) -> Result<()> {
    for i in 1u8..=count_n {
        let mut op = [0u8; 16];
        op[0] = i;
        op[15] = scope_tag;
        insert_outbox(
            db,
            &OutboxRecord {
                operation_id: op,
                enrollment_id: scope.enrollment_id,
                owner_id: scope.owner_id,
                vm_id: [base_vm; 16],
                generation: [base_vm + 1; 16],
                claim_scope: [base_vm + 2; 16],
                activity_id: i64::from(i),
                kind: OutboxKind::Enroll,
                live_key: op,
                expires_ms: None,
                state: OutboxState::Settled,
                created_ms: NOW + i64::from(i),
                boot_intent: None,
            },
        )?;
    }
    Ok(())
}

#[test]
fn outbox_pruning_preserves_64_terminal_pending_and_boot_intent_per_scope() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    store.transact(|db| {
        let scope_a = ensure_enrollment(
            db,
            &EnrollmentInput {
                principal: "alice",
                uid: 1000,
                gid: 1000,
                credential_incarnation: 1,
                template_id: [0x10; 16],
                golden_generation: [0x20; 16],
                binding_digest: [0x31; 32],
            },
        )?;
        let scope_b = ensure_enrollment(
            db,
            &EnrollmentInput {
                principal: "bob",
                uid: 1001,
                gid: 1001,
                credential_incarnation: 1,
                template_id: [0x10; 16],
                golden_generation: [0x20; 16],
                binding_digest: [0x32; 32],
            },
        )?;
        seed_settled_outbox_batch(db, &scope_a, 70, 1, 0x41)?;
        // Old pending Start with durable boot_intent must survive pruning!
        let intent_op = [0xAA; 16];
        let intent = BootIntent::first(epoch(1, 0xAA, 99, 0xBB, 0xCC, 0xDD))?;
        insert_outbox(
            db,
            &OutboxRecord {
                operation_id: intent_op,
                enrollment_id: scope_a.enrollment_id,
                owner_id: scope_a.owner_id,
                vm_id: [0x41; 16],
                generation: [0x42; 16],
                claim_scope: [0x43; 16],
                activity_id: 99,
                kind: OutboxKind::Start,
                live_key: intent_op,
                expires_ms: None,
                state: OutboxState::Pending,
                created_ms: NOW - 10_000,
                boot_intent: Some(intent),
            },
        )?;
        // Scope B rows must never be touched by Scope A pruning.
        seed_settled_outbox_batch(db, &scope_b, 5, 2, 0x61)?;
        prune_outbox(db, scope_a.enrollment_id, scope_a.owner_id)?;
        let a_terminal: i64 = db.query_row(
            "SELECT count(*) FROM installed_linux_outbox
             WHERE enrollment_id=?1 AND owner_id=?2 AND state IN ('settled','failed')",
            params![scope_a.enrollment_id, scope_a.owner_id],
            |r| r.get(0),
        )?;
        assert_eq!(a_terminal, 64);
        let pending = pending_outbox(db, &scope_a)?;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].operation_id, intent_op);
        assert_eq!(pending[0].boot_intent, Some(intent));
        let pre_rec = pending_run_outbox_for_pre_recovery(db)?;
        assert_eq!(pre_rec.len(), 1);
        assert_eq!(pre_rec[0].operation_id, intent_op);
        let b_total: i64 = db.query_row(
            "SELECT count(*) FROM installed_linux_outbox
             WHERE enrollment_id=?1 AND owner_id=?2",
            params![scope_b.enrollment_id, scope_b.owner_id],
            |r| r.get(0),
        )?;
        assert_eq!(b_total, 5);
        Ok(())
    })
}

#[test]
fn scope_first_pagination_and_tombstone_isolation() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    store.transact(|db| {
        let scope_a = ensure_enrollment(
            db,
            &EnrollmentInput {
                principal: "alice",
                uid: 1000,
                gid: 1000,
                credential_incarnation: 1,
                template_id: [0x10; 16],
                golden_generation: [0x20; 16],
                binding_digest: [0x41; 32],
            },
        )?;
        // Same principal and template, distinct enrollment/owner.
        let scope_b = ensure_enrollment(
            db,
            &EnrollmentInput {
                principal: "alice",
                uid: 1000,
                gid: 1000,
                credential_incarnation: 2,
                template_id: [0x10; 16],
                golden_generation: [0x20; 16],
                binding_digest: [0x42; 32],
            },
        )?;
        let alice_first = [0x01; 16];
        let other_scope_vm = [0x02; 16];
        let alice_second = [0x03; 16];
        let vm_legacy = [0x04; 16];
        seed_template_and_vm(
            db,
            &scope_a,
            alice_first,
            [0x11; 16],
            [0x21; 16],
            [0x31; 16],
        )?;
        seed_template_and_vm(
            db,
            &scope_b,
            other_scope_vm,
            [0x12; 16],
            [0x22; 16],
            [0x32; 16],
        )?;
        seed_template_and_vm(
            db,
            &scope_a,
            alice_second,
            [0x13; 16],
            [0x23; 16],
            [0x33; 16],
        )?;
        // Unassociated legacy VM for the same principal must remain invisible.
        db.execute(
            "INSERT INTO vm_instances(id,principal,template,state,expires_ms)
             VALUES(?1,'alice',?2,1,?3)",
            params![vm_legacy, scope_a.template_id, NOW + 3_600_000],
        )?;
        // Tombstone alice_second under scope_a (Action::Expire requires daemon principal 'arxd').
        let exp_act = activity(db, "arxd", alice_second, Action::Expire, NOW + 50)?;
        db.execute(
            "UPDATE vm_instances SET state=4, cleanup_route='lease', cleanup_id=?2 WHERE id=?1",
            params![alice_second, exp_act],
        )?;
        // The scoped tombstone write refuses a foreign scope and a VM without installed origin.
        let claim = ExpiryClaim {
            vm: alice_second,
            activity_id: exp_act,
        };
        let legacy = ExpiryClaim {
            vm: vm_legacy,
            ..claim
        };
        assert!(record_expired_scoped(db, claim, &scope_b, NOW + 50).is_err());
        assert!(record_expired_scoped(db, legacy, &scope_a, NOW + 50).is_err());
        record_expired_scoped(db, claim, &scope_a, NOW + 50)?;

        // Page size 1 must join scope BEFORE cursor/limit and skip other_scope_vm and vm_legacy!
        let p1 = scoped_list(db, &scope_a, None, 1, NOW + 60)?;
        assert_eq!(p1.len(), 1);
        assert_eq!(p1[0].id, alice_first);
        let p2 = scoped_list(db, &scope_a, Some(p1[0].id), 1, NOW + 60)?;
        assert_eq!(p2.len(), 1);
        assert_eq!(p2[0].id, alice_second);
        assert_eq!(p2[0].state, "expired");
        assert!(scoped_list(db, &scope_a, Some(p2[0].id), 1, NOW + 60)?.is_empty());

        // Foreign scope and unknown ID both yield identical None.
        assert!(scoped_get(db, &scope_a, other_scope_vm, NOW + 60)?.is_none());
        assert!(scoped_get(db, &scope_a, vm_legacy, NOW + 60)?.is_none());
        assert!(scoped_get(db, &scope_a, [0xEE; 16], NOW + 60)?.is_none());
        assert!(scoped_get(db, &scope_b, alice_second, NOW + 60)?.is_none());
        assert_eq!(
            scoped_get(db, &scope_b, other_scope_vm, NOW + 60)?
                .unwrap()
                .id,
            other_scope_vm
        );
        Ok(())
    })
}

#[test]
fn fresh_admission_prunes_only_this_scopes_expired_receipts() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    store.transact(|db| {
        let enroll = |principal, n: u8| {
            let input = EnrollmentInput {
                principal,
                uid: 1000 + u32::from(n),
                gid: 1000 + u32::from(n),
                credential_incarnation: 1,
                template_id: [0x10; 16],
                golden_generation: [0x20; 16],
                binding_digest: [n; 32],
            };
            ensure_enrollment(db, &input)
        };
        let (alice, bob) = (enroll("alice", 1)?, enroll("bob", 2)?);
        let receipt = |principal: &str, op: u8, owner: Option<&InstalledScope>| -> Result<()> {
            let (id, act) = ([op; 16], i64::from(op));
            db.execute(
                "INSERT INTO vm_operations(principal,request_key,operation_id,vm,action,
                     activity_id,valid_through_ms,status) VALUES(?1,?2,?2,?2,3,?3,?4,1)",
                params![principal, id, act, NOW],
            )?;
            if let Some(scope) = owner {
                let request = RequestId {
                    key: id,
                    issued_at_ms: NOW,
                };
                bind_operation(db, scope, id, id, request, id)?;
            }
            Ok(())
        };
        // An unrelated legacy receipt of the same principal, another enrollment's expired
        // receipt, and this scope's expired receipt.
        receipt("alice", 1, None)?;
        receipt("bob", 2, Some(&bob))?;
        receipt("alice", 3, Some(&alice))?;
        assert_eq!(scoped_fresh_admission(db, &alice, NOW + 1)?, Ok(()));
        let left = |op: u8| {
            count(
                db,
                "SELECT count(*) FROM vm_operations WHERE operation_id=?1",
                [[op; 16]],
            )
        };
        assert_eq!((left(1)?, left(2)?, left(3)?), (1, 1, 0));
        Ok(())
    })
}
