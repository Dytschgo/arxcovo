//! ADR 0100 X06 contract 4: the V25 anchor schema round-trips every `u64` losslessly, refuses
//! the reserved values and admits one outstanding `issued` row.

use super::*;
use crate::service::application::tests::private_temp;
use crate::store::vm::VmStore;
use anyhow::Result;

const NOW: i64 = 1_000;

fn anchor(attempt: u8, wide: u64) -> QualifierAnchor {
    QualifierAnchor {
        attempt: [attempt; 16],
        host: [2; 16],
        boot: [3; 16],
        invocation: [4; 16],
        claim: [5; 16],
        challenge: [attempt.wrapping_add(100); 16],
        worker_generation: wide,
        qemu: (wide, wide),
        bios: (wide, wide),
        bootstrap: (wide, wide),
        peer_registration: [6; 16],
        peer_generation: wide,
        writer_journal: [7; 32],
        writer_binding: [8; 32],
        writer_epoch: wide,
        released_boot: None,
    }
}

#[test]
fn every_u64_column_round_trips_two_to_the_63_and_max_minus_one() -> Result<()> {
    let dir = private_temp();
    for (n, wide) in [(1_u8, 1_u64 << 63), (2, u64::MAX - 1)] {
        let row = anchor(n, wide);
        let store = VmStore::open(dir.path(), NOW)?;
        store.transact(|db| issue(db, &row))?;
        drop(store);
        let store = VmStore::open(dir.path(), NOW)?;
        assert_eq!(
            store.read_only(|db| get(db, row.attempt))?,
            Some(row.clone())
        );
        assert_eq!(store.read_only(|db| outstanding(db))?, Some(row.attempt));
        assert!(store.transact(|db| release(db, row.attempt, [9; 16]))?);
        // Idempotent: an already released row is no `issued` row.
        assert!(!store.transact(|db| release(db, row.attempt, [9; 16]))?);
        let released = store.read_only(|db| get(db, row.attempt))?.unwrap();
        assert_eq!(released.released_boot, Some([9; 16]));
        assert_eq!(released.worker_generation, wide);
        assert_eq!(released.peer_generation, wide);
        assert_eq!(released.writer_epoch, wide);
        assert_eq!(store.read_only(|db| outstanding(db))?, None);
    }
    Ok(())
}

#[test]
fn reserved_values_and_a_second_outstanding_row_are_refused() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    let valid = anchor(1, 7);
    let reserved: [(&str, QualifierAnchor); 8] = [
        (
            "zero generation",
            QualifierAnchor {
                worker_generation: 0,
                ..valid.clone()
            },
        ),
        (
            "zero inode",
            QualifierAnchor {
                qemu: (7, 0),
                ..valid.clone()
            },
        ),
        (
            "zero epoch",
            QualifierAnchor {
                writer_epoch: 0,
                ..valid.clone()
            },
        ),
        (
            "max peer generation",
            QualifierAnchor {
                peer_generation: u64::MAX,
                ..valid.clone()
            },
        ),
        (
            "zero peer generation",
            QualifierAnchor {
                peer_generation: 0,
                ..valid.clone()
            },
        ),
        (
            "zero attempt",
            QualifierAnchor {
                attempt: [0; 16],
                ..valid.clone()
            },
        ),
        (
            "zero BIOS inode",
            QualifierAnchor {
                bios: (7, 0),
                ..valid.clone()
            },
        ),
        (
            "zero bootstrap inode",
            QualifierAnchor {
                bootstrap: (7, 0),
                ..valid.clone()
            },
        ),
    ];
    for (label, row) in reserved {
        assert!(store.transact(|db| issue(db, &row)).is_err(), "{label}");
    }
    // Device numbers have no reserved value.
    let zero_device = QualifierAnchor {
        qemu: (0, 7),
        ..valid.clone()
    };
    store.transact(|db| issue(db, &zero_device))?;
    // One outstanding row at a time, and a challenge is never reused.
    assert!(store.transact(|db| issue(db, &anchor(2, 8))).is_err());
    assert!(store.transact(|db| release(db, valid.attempt, [9; 16]))?);
    let repeated_challenge = QualifierAnchor {
        challenge: valid.challenge,
        ..anchor(3, 8)
    };
    assert!(store.transact(|db| issue(db, &repeated_challenge)).is_err());
    store.transact(|db| issue(db, &anchor(2, 8)))?;
    // A 7-byte value, an INTEGER and an inconsistent state/boot pair refuse at the schema.
    for sql in [
        "UPDATE linux_test_qualifier_anchor_v1 SET writer_epoch=X'01020304050607'",
        "UPDATE linux_test_qualifier_anchor_v1 SET writer_epoch=5",
        "UPDATE linux_test_qualifier_anchor_v1 SET state='released'",
        "UPDATE linux_test_qualifier_anchor_v1 SET released_boot=X'09090909090909090909090909090909'
         WHERE state='issued'",
    ] {
        assert!(store.transact(|db| Ok(db.execute(sql, [])?)).is_err(), "{sql}");
    }
    Ok(())
}
