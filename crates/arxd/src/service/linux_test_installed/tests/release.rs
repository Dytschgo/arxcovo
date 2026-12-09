//! Release store migration, one-use nonce and activation-intent journal tests.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    service::application::tests::private_temp,
    store::vm::{CustodyHandles, open_custody_sqlite},
};
use rusqlite::TransactionBehavior;

const NOW: i64 = 1_800_000_000_000;
const MONO: i64 = 90_000;

fn open(dir: &std::path::Path) -> (Connection, CustodyHandles) {
    let (db, custody) = open_custody_sqlite(dir, "release").unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
    )
    .unwrap();
    (db, custody)
}

fn migrated(dir: &std::path::Path) -> (Connection, CustodyHandles) {
    let (mut db, custody) = open(dir);
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert_eq!(migrate(&tx).unwrap(), SCHEMA_VERSION);
    tx.commit().unwrap();
    (db, custody)
}

fn prep(tag: u8) -> Preparation {
    Preparation {
        nonce: [tag; 32],
        transaction_id: [tag; 16],
        deployment_id: [0x21; 16],
        release_digest: [0x22; 32],
        candidate_digest: [0x23; 32],
        invocation_id: [0x24; 16],
        boot_id: [0x25; 16],
        deadline_utc_ms: NOW + 60_000,
        deadline_monotonic_ms: MONO + 60_000,
    }
}

fn receipt(tag: u8, seccomp: Option<[u8; 32]>) -> Receipt {
    Receipt {
        id: [tag; 16],
        source_revision: source_revision(&"a".repeat(40)).unwrap(),
        elf_digest: [0x31; 32],
        invocation_id: [0x24; 16],
        boot_id: [0x25; 16],
        enrollment_generation: 1,
        golden_generation: [0x32; 16],
        asset_generation: [0x33; 32],
        identities: [0x34; 32],
        seccomp_digest: seccomp,
        observed: (NOW - 5_000, MONO - 5_000),
        expires: (NOW + 600_000, MONO + 600_000),
    }
}

fn intent(tag: u8, transaction: u8) -> ActivationIntent {
    ActivationIntent {
        activation_digest: [tag; 32],
        transaction_id: [transaction; 16],
        nonce: [tag ^ 0x80; 32],
        preimage: Preimage::Disabled([0x41; 32]),
        prior_binding_digest: [0x42; 32],
        invocation_id: [0x24; 16],
        boot_id: [0x25; 16],
        incarnation: 3,
        receipts: ([0x51; 16], [0x52; 16]),
    }
}

fn qualified(db: &mut Connection, tag: u8) {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert_eq!(
        consume_preparation(&tx, &prep(tag), NOW, MONO).unwrap(),
        Consumed::Fresh
    );
    let lh02 = receipt(0x51, Some(LH02_SECCOMP_DIGEST));
    record_receipt_pair(&tx, [tag; 32], &lh02, &receipt(0x52, None)).unwrap();
    tx.commit().unwrap();
}

#[test]
fn migration_is_versioned_idempotent_and_requires_settings() {
    let dir = private_temp();
    let (mut db, _custody) = migrated(dir.path());
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert_eq!(migrate(&tx).unwrap(), SCHEMA_VERSION);
    tx.execute_batch(&format!("PRAGMA user_version={}", SCHEMA_VERSION + 1))
        .unwrap();
    assert!(migrate(&tx).is_err(), "unknown future version refuses");
    drop(tx);
    db.execute_batch("PRAGMA synchronous=NORMAL").unwrap();
    assert!(verify_settings(&db).is_err());
}

/// N3: an existing `user_version=2` store without the v3 preimage table upgrades in place:
/// the table appears, the version steps to 3, v2 rows survive and a re-open is idempotent.
#[test]
fn schema_v2_store_upgrades_cleanly_to_v3() {
    let dir = private_temp();
    let (mut db, _custody) = open(dir.path());
    db.execute_batch(V2).unwrap();
    db.execute_batch("PRAGMA user_version=2").unwrap();
    reserve_preparation(&db, &prep(0x41), NOW, MONO).unwrap();
    let has_v3 = |db: &Connection| -> bool {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema
                 WHERE type='table' AND name='release_public_preimage_v3')",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert!(!has_v3(&db), "a v2 store has no v3 table");
    for _ in 0..2 {
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert_eq!(migrate(&tx).unwrap(), 3);
        tx.commit().unwrap();
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 3);
        assert!(has_v3(&db));
        let kept: i64 = db
            .query_row("SELECT count(*) FROM release_preparation_v2", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(kept, 1, "the v2 preparation survives the upgrade");
    }
}

#[test]
fn stage_preparation_is_one_use_by_insert_unique() {
    let dir = private_temp();
    let (mut db, custody) = migrated(dir.path());
    qualified(&mut db, 0x11);
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert_eq!(
        consume_preparation(&tx, &prep(0x11), NOW, MONO).unwrap(),
        Consumed::Replayed
    );
    let mut same_tx = prep(0x12);
    same_tx.transaction_id = [0x11; 16];
    assert!(consume_preparation(&tx, &same_tx, NOW, MONO).is_err());
    drop(tx);
    // Equality at either deadline is expired; nothing is spent.
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let p = prep(0x13);
    assert!(consume_preparation(&tx, &p, p.deadline_utc_ms, MONO).is_err());
    assert!(consume_preparation(&tx, &p, NOW, p.deadline_monotonic_ms).is_err());
    tx.commit().unwrap();
    // Reopen (restart) never makes the spent preparation reusable.
    drop((db, custody));
    let (mut db, _custody) = migrated(dir.path());
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert_eq!(
        consume_preparation(&tx, &prep(0x11), NOW, MONO).unwrap(),
        Consumed::Replayed
    );
}

/// P2: the stage reader's one-use check reads the reservation durably (read-only, never
/// creating the DB): pristine is unspent, a reserved preparation stays spent after the
/// service closes, and an unreadable DB counts as spent.
#[test]
fn stage_reader_sees_a_reserved_preparation_as_spent_across_close() {
    let dir = private_temp();
    let nonce = [0x31; 32];
    assert!(!preparation_spent(dir.path(), &nonce), "pristine");
    assert!(
        !dir.path().join("release.sqlite3").exists(),
        "nothing created"
    );
    let (mut db, custody) = migrated(dir.path());
    assert!(!preparation_spent(dir.path(), &nonce));
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    reserve_preparation(&tx, &prep(0x31), NOW, MONO).unwrap();
    tx.commit().unwrap();
    assert!(preparation_spent(dir.path(), &nonce));
    assert!(!preparation_spent(dir.path(), &[0x32; 32]));
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert!(
        reserve_preparation(&tx, &prep(0x31), NOW, MONO).is_err(),
        "one use"
    );
    drop(tx);
    drop((db, custody));
    assert!(
        preparation_spent(dir.path(), &nonce),
        "still spent after close"
    );
    std::fs::write(dir.path().join("release.sqlite3"), b"not a database").unwrap();
    assert!(
        preparation_spent(dir.path(), &[0x33; 32]),
        "unreadable counts as spent"
    );
}

#[test]
fn receipt_pair_is_atomic_and_enforces_seccomp_rules() {
    let dir = private_temp();
    let (mut db, _custody) = migrated(dir.path());
    let count = |db: &Connection| -> i64 {
        db.query_row("SELECT count(*) FROM release_receipt_v2", [], |r| r.get(0))
            .unwrap()
    };
    for (lh02, lh03) in [
        (receipt(0x51, Some([9; 32])), receipt(0x52, None)),
        (
            receipt(0x51, Some(LH02_SECCOMP_DIGEST)),
            receipt(0x52, Some([7; 32])),
        ),
        (
            receipt(0x51, Some(LH02_SECCOMP_DIGEST)),
            receipt(0x51, None),
        ),
    ] {
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        consume_preparation(&tx, &prep(0x14), NOW, MONO).unwrap();
        assert!(record_receipt_pair(&tx, [0x14; 32], &lh02, &lh03).is_err());
        drop(tx); // rollback: neither receipt nor the preparation survives
        assert_eq!(count(&db), 0);
    }
    qualified(&mut db, 0x14);
    assert_eq!(count(&db), 2);
    let lh03: Option<Vec<u8>> = db
        .query_row(
            "SELECT seccomp_digest FROM release_receipt_v2 WHERE key='lh03'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(lh03.is_none());
    // The SQL CHECK itself refuses a NULL `lh02` policy digest (not only the Rust check).
    let null_lh02 = "UPDATE release_receipt_v2 SET seccomp_digest=NULL WHERE key='lh02'";
    assert!(db.execute(null_lh02, []).is_err());
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let again = record_receipt_pair(
        &tx,
        [0x14; 32],
        &receipt(0x61, Some(LH02_SECCOMP_DIGEST)),
        &receipt(0x62, None),
    );
    assert!(again.is_err(), "one pair per key");
}

#[test]
fn activation_intent_phases_and_distinct_nonces_are_recoverable() {
    let dir = private_temp();
    let (mut db, custody) = migrated(dir.path());
    qualified(&mut db, 0x15);
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let a = intent(0x71, 0x15);
    assert!(
        journal_activation(
            &tx,
            &ActivationIntent {
                receipts: ([0x51; 16], [0x99; 16]),
                ..a
            },
            NOW
        )
        .is_err()
    );
    // The preparation nonce cannot be reused as an activation nonce.
    let reuse = ActivationIntent {
        nonce: [0x15; 32],
        activation_digest: [0x72; 32],
        ..a
    };
    assert_eq!(
        journal_activation(&tx, &reuse, NOW).unwrap(),
        Consumed::Replayed
    );
    assert_eq!(journal_activation(&tx, &a, NOW).unwrap(), Consumed::Fresh);
    assert_eq!(
        journal_activation(&tx, &a, NOW).unwrap(),
        Consumed::Replayed
    );
    // A second unsettled transaction cannot replace the pending one.
    let rival = ActivationIntent {
        nonce: [0x73; 32],
        activation_digest: [0x74; 32],
        ..a
    };
    assert!(journal_activation(&tx, &rival, NOW).is_err());
    assert!(advance_phase(&tx, a.activation_digest, Phase::Intent, Phase::Committed).unwrap());
    assert!(!advance_phase(&tx, a.activation_digest, Phase::Intent, Phase::Committed).unwrap());
    assert!(!advance_phase(&tx, a.activation_digest, Phase::Committed, Phase::Restored).unwrap());
    assert!(
        advance_phase(
            &tx,
            a.activation_digest,
            Phase::Committed,
            Phase::InversePending
        )
        .unwrap()
    );
    tx.commit().unwrap();
    drop((db, custody));
    let (mut db, _custody) = migrated(dir.path());
    assert_eq!(
        load_phase(&db, a.activation_digest).unwrap(),
        Some(Phase::InversePending)
    );
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    for (from, to) in [
        (Phase::InversePending, Phase::InverseDrained),
        (Phase::InverseDrained, Phase::Restored),
    ] {
        assert!(advance_phase(&tx, a.activation_digest, from, to).unwrap());
    }
    assert!(!advance_phase(&tx, a.activation_digest, Phase::Restored, Phase::Published).unwrap());
    // Once restored, a successor over an absent public preimage journals with no digest.
    let absent = ActivationIntent {
        nonce: [0x75; 32],
        activation_digest: [0x76; 32],
        preimage: Preimage::Absent,
        ..a
    };
    assert_eq!(
        journal_activation(&tx, &absent, NOW).unwrap(),
        Consumed::Fresh
    );
    let recorded: (String, [u8; 32]) = tx
        .query_row(
            "SELECT preimage_kind, preimage_digest FROM release_activation_intent_v2
             WHERE activation_digest=?1",
            [absent.activation_digest],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(recorded, ("absent".to_owned(), [0; 32]));
    tx.commit().unwrap();
    assert_eq!(load_phase(&db, [0xee; 32]).unwrap(), None);
}

#[test]
fn historic_active_rows_fail_closed_and_keep_nonces() {
    let dir = private_temp();
    let (mut db, _custody) = open(dir.path());
    db.execute_batch(
        "CREATE TABLE release_activations (activation_digest BLOB PRIMARY KEY,
             transaction_id BLOB, invocation_id BLOB, preimage_digest BLOB,
             enrollment_generation INTEGER, status TEXT);
         CREATE TABLE release_nonces (nonce BLOB PRIMARY KEY, transaction_id BLOB, used_at_utc_ms INTEGER);",
    )
    .unwrap();
    db.execute(
        "INSERT INTO release_activations VALUES(?1, ?2, ?2, ?1, 1, 'active')",
        params![[0x71u8; 32], [0x15u8; 16]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO release_nonces VALUES(?1, ?2, 1)",
        params![[0x99u8; 32], [0x15u8; 16]],
    )
    .unwrap();
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    migrate(&tx).unwrap();
    tx.commit().unwrap();
    qualified(&mut db, 0x15);
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert!(journal_activation(&tx, &intent(0x71, 0x15), NOW).is_err());
    // A nonce spent before the migration is never fresh again.
    let reuse = ActivationIntent {
        nonce: [0x99; 32],
        ..intent(0x72, 0x15)
    };
    assert_eq!(
        journal_activation(&tx, &reuse, NOW).unwrap(),
        Consumed::Replayed
    );
    assert_eq!(load_phase(&tx, [0x72; 32]).unwrap(), None);
    drop(tx);
    let legacy_nonce: i64 = db
        .query_row("SELECT count(*) FROM release_nonces", [], |r| r.get(0))
        .unwrap();
    assert_eq!(legacy_nonce, 1, "historic nonce retained");
    assert_eq!(
        load_phase(&db, [0x71; 32]).unwrap(),
        None,
        "never relabelled active"
    );
}

/// F-3b N4: the legacy carry-forward is idempotent and repeats on every open, so nonces and
/// active rows a rolled-back pre-v2 binary wrote after the version step are spent and held on
/// the next open, without relabelling an existing v2 nonce use.
#[test]
fn legacy_rows_written_after_rollback_carry_forward_on_every_open() {
    let dir = private_temp();
    let (mut db, _custody) = open(dir.path());
    db.execute_batch(
        "CREATE TABLE release_activations (activation_digest BLOB PRIMARY KEY,
             transaction_id BLOB, invocation_id BLOB, preimage_digest BLOB,
             enrollment_generation INTEGER, status TEXT);
         CREATE TABLE release_nonces (nonce BLOB PRIMARY KEY, transaction_id BLOB, used_at_utc_ms INTEGER);",
    )
    .unwrap();
    let reopen = |db: &mut Connection| {
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert_eq!(migrate(&tx).unwrap(), SCHEMA_VERSION);
        tx.commit().unwrap();
    };
    reopen(&mut db);
    // A v2 use of a nonce the old binary later also records keeps its v2 purpose.
    db.execute(
        "INSERT INTO release_nonce_use_v2(nonce,purpose,transaction_id,used_utc_ms)
         VALUES(?1,'activate',?2,5)",
        params![[0x31u8; 32], [0x16u8; 16]],
    )
    .unwrap();
    // Rollback: the pre-v2 binary writes legacy rows while user_version stays 2.
    for nonce in [[0x31u8; 32], [0x32u8; 32]] {
        db.execute(
            "INSERT INTO release_nonces VALUES(?1, ?2, 9)",
            params![nonce, [0x16u8; 16]],
        )
        .unwrap();
    }
    db.execute(
        "INSERT INTO release_activations VALUES(?1, ?2, ?2, ?1, 1, 'active')",
        params![[0x73u8; 32], [0x16u8; 16]],
    )
    .unwrap();
    for _ in 0..2 {
        reopen(&mut db);
    }
    let purposes: Vec<(Vec<u8>, String)> = db
        .prepare("SELECT nonce, purpose FROM release_nonce_use_v2 ORDER BY nonce")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        purposes,
        vec![
            (vec![0x31; 32], "activate".to_owned()),
            (vec![0x32; 32], "legacy".to_owned()),
        ]
    );
    let held: i64 = db
        .query_row(
            "SELECT count(*) FROM release_legacy_hold_v2 WHERE activation_digest=?1",
            [[0x73u8; 32]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(held, 1, "rolled-back active row held exactly once");
    qualified(&mut db, 0x16);
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let reuse = ActivationIntent {
        nonce: [0x32; 32],
        ..intent(0x74, 0x16)
    };
    assert_eq!(
        journal_activation(&tx, &reuse, NOW).unwrap(),
        Consumed::Replayed
    );
}

#[test]
fn source_revision_is_domain_separated_full_commit_digest() {
    let commit = "9e6cccb634d702cf0ef9b5ea2332cd9e81a0afd2";
    let expected: [u8; 32] = Sha256::new()
        .chain_update(b"arxcovo.linux-test.source-revision.v1\0")
        .chain_update(commit.as_bytes())
        .finalize()
        .into();
    assert_eq!(source_revision(commit).unwrap(), expected);
    assert_ne!(
        expected[..20],
        hex::decode(commit).unwrap()[..],
        "not padded SHA-1"
    );
    for bad in [
        "9E6CCCB634D702CF0EF9B5EA2332CD9E81A0AFD2",
        "9e6cccb6",
        "",
        &"g".repeat(40),
    ] {
        assert!(source_revision(bad).is_err(), "{bad}");
    }
    assert!(source_revision(&"0".repeat(64)).is_ok());
}
