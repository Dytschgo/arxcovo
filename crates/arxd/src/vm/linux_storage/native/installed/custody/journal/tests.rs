use super::*;
use crate::{
    service::application::tests::private_temp,
    store::vm::count,
    vm::linux_storage::native::{
        effects::owner_authority::contract::{INNER_CEILING, OUTER_RESERVE},
        lease::{
            Features, INODE_RESERVE, STATE_RESERVE,
            tests::{ALLOCATION, assignment, pin},
        },
    },
};

const NOW: i64 = 100;

pub(in super::super) fn candidate(
    assignment: Assignment,
    lease_byte: u8,
    generation: u64,
) -> GrantCandidate {
    let enrollment = assignment.enrollment;
    GrantCandidate {
        pin: LeasePin {
            lease: [lease_byte; 16],
            generation,
            ..pin(&assignment)
        },
        volume: VolumeFacts {
            workspace: enrollment.workspace,
            outer: enrollment.outer,
            ext4_uuid: enrollment.ext4_uuid,
            outer_fsid: enrollment.outer_fsid,
            legacy_mounts: [33, 34],
            backing: [35; 16],
            backing_bytes: INNER_CEILING,
            features: Features::REQUIRED,
            outer_available: OUTER_RESERVE,
            state_available: STATE_RESERVE,
            inodes_available: INODE_RESERVE + 4,
        },
        facts: GrantFacts {
            unlinked_bytes: 11,
            reserved_bytes: 13,
            live_inodes: 2,
            peak: ClaimAllocation {
                live_objects: 4,
                charged_bytes: 12_288,
            },
            legacy_mounts: [33, 34],
            backing: [35; 16],
        },
    }
}

fn insert_writer(db: &Connection, assignment: &Assignment, number: i64) -> Result<()> {
    let p = assignment.enrollment;
    db.execute(
        "INSERT INTO linux_test_writer_v1 VALUES(1,?1,?2,?3,?4)",
        params![p.journal, p.boot, p.binding, number],
    )?;
    Ok(())
}

#[test]
fn unbound_and_preassigned_grants_round_trip_with_empty_claim_tables() -> Result<()> {
    let dir = private_temp();
    let admission = assignment();
    let assigned = Assignment {
        allocation: Some(ALLOCATION),
        ..admission
    };
    let mut records = Vec::new();
    {
        let store = VmStore::open(dir.path(), NOW)?;
        let journal = SupervisorJournal(&store);
        let first = candidate(admission, 51, 1);
        let next = candidate(assigned, 52, 2);
        for rejected in [
            candidate(admission, 51, 0),
            candidate(admission, 51, 2),
            candidate(assigned, 51, 1),
        ] {
            assert_eq!(
                journal
                    .grant(StorageTx::open(), &admission, rejected)
                    .unwrap_err()
                    .0,
                UNCONFIRMED.0
            );
        }
        records.push(journal.grant(StorageTx::open(), &admission, first)?);
        let duplicate = candidate(admission, 51, 2);
        assert_eq!(
            journal
                .grant(StorageTx::open(), &admission, duplicate)
                .unwrap_err()
                .0,
            UNCONFIRMED.0
        );
        records.push(journal.grant(StorageTx::open(), &assigned, next)?);
        assert_eq!(records[0].pin, first.pin);
        assert_eq!(records[0].facts, first.facts);
        assert_eq!(records[1].pin, next.pin);
        assert_eq!(records[1].facts, next.facts);
        store.transact(|db| {
            for sql in [
                "UPDATE linux_test_grant_v1 SET generation=1 WHERE generation=2",
                "UPDATE linux_test_grant_v1 SET alloc_vars=NULL WHERE generation=2",
                "UPDATE linux_test_grant_v1 SET bound_writer_epoch=1 WHERE generation=1",
                "UPDATE linux_test_grant_v1 SET scope_gid=pin_primary_gid",
            ] {
                assert!(db.execute(sql, []).is_err(), "{sql}");
            }
            Ok(())
        })?;
    }
    let store = VmStore::open(dir.path(), NOW)?;
    let journal = SupervisorJournal(&store);
    for record in records {
        assert_eq!(
            journal.current(StorageTx::open(), record.pin.lease)?,
            record
        );
        assert_eq!(record.bound_writer_epoch, None);
    }
    store.read_only(|db| {
        assert_eq!(
            count(db, "SELECT count(*) FROM linux_test_scope_v1", [])?,
            0
        );
        assert_eq!(
            count(db, "SELECT count(*) FROM linux_test_allocation_v1", [])?,
            0
        );
        Ok(())
    })?;
    assert_eq!(
        journal.next_generation(StorageTx::open(), admission.enrollment.journal)?,
        3
    );
    assert_eq!(journal.next_generation(StorageTx::open(), [91; 32])?, 1);
    Ok(())
}

#[test]
fn borrowed_snapshot_sees_writes_that_rollback_with_the_caller() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    let journal = SupervisorJournal(&store);
    let a = assignment();
    let candidate = candidate(a, 51, 1);
    let rejected = store.transact(|db| -> Result<()> {
        insert_writer(db, &a, 1)?;
        let tx = StorageTx::within(db);
        let record = journal.grant(tx, &a, candidate)?;
        assert_eq!(journal.current(tx, candidate.pin.lease)?, record);
        assert_eq!(journal.next_generation(tx, a.enrollment.journal)?, 2);
        Err(UNCONFIRMED.into())
    });
    assert!(rejected.is_err());
    assert_eq!(
        journal
            .current(StorageTx::open(), candidate.pin.lease)
            .unwrap_err()
            .0,
        UNCONFIRMED.0
    );
    assert_eq!(
        journal.next_generation(StorageTx::open(), a.enrollment.journal)?,
        1
    );
    store.read_only(|db| {
        assert_eq!(
            count(db, "SELECT count(*) FROM linux_test_writer_v1", [])?,
            0
        );
        Ok(())
    })?;
    Ok(())
}

#[test]
fn grant_refuses_out_of_range_values_and_rejects_corrupt_integer_readback() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    let journal = SupervisorJournal(&store);
    let good = assignment();
    let mut overflow = good;
    overflow.enrollment.metadata_profile = u64::try_from(i64::MAX)? + 1;
    assert_eq!(
        journal
            .grant(StorageTx::open(), &overflow, candidate(overflow, 51, 1))
            .unwrap_err()
            .0,
        UNCONFIRMED.0
    );
    let candidate = candidate(good, 51, 1);
    journal.grant(StorageTx::open(), &good, candidate)?;
    // The DDL requires a nonzero metadata profile. A negative nonzero integer
    // still cannot decode as its Rust u64 representation.
    store.transact(|db| {
        for sql in [
            "UPDATE linux_test_grant_v1 SET metadata_profile=-1",
            "UPDATE linux_test_grant_v1 SET metadata_profile=32,ws_major=4294967296",
        ] {
            db.execute(sql, [])?;
            assert_eq!(
                journal
                    .current(StorageTx::within(db), candidate.pin.lease)
                    .unwrap_err()
                    .0,
                UNCONFIRMED.0
            );
        }
        Ok(())
    })?;
    Ok(())
}

#[test]
fn bind_requires_current_epoch_is_single_use_and_rolls_back_with_its_transaction() -> Result<()> {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW)?;
    let journal = SupervisorJournal(&store);
    let a = assignment();
    let epoch = WriterEpoch {
        binding: a.enrollment.binding,
        number: 7,
    };
    let stale_grant = candidate(a, 53, 1);
    journal.grant(StorageTx::open(), &a, stale_grant)?;
    let first = candidate(a, 51, 2);
    let lease = first.pin.lease;
    let unbound = journal.grant(StorageTx::open(), &a, first)?;
    assert_eq!(
        journal
            .bind(StorageTx::open(), lease, epoch, ALLOCATION)
            .unwrap_err()
            .0,
        UNCONFIRMED.0
    );
    store.transact(|db| insert_writer(db, &a, epoch.number))?;
    assert_eq!(
        journal
            .bind(StorageTx::open(), stale_grant.pin.lease, epoch, ALLOCATION)
            .unwrap_err()
            .0,
        UNCONFIRMED.0
    );
    for stale in [
        WriterEpoch {
            number: epoch.number - 1,
            ..epoch
        },
        WriterEpoch {
            binding: [83; 32],
            ..epoch
        },
    ] {
        assert_eq!(
            journal
                .bind(StorageTx::open(), lease, stale, ALLOCATION)
                .unwrap_err()
                .0,
            UNCONFIRMED.0
        );
    }
    let result = store.transact(|db| -> Result<()> {
        let bound = journal.bind(StorageTx::within(db), lease, epoch, ALLOCATION)?;
        assert_eq!(bound.pin.assignment.allocation, Some(ALLOCATION));
        assert_eq!(bound.pin.generation, unbound.pin.generation);
        assert_eq!(bound.bound_writer_epoch, Some(epoch.number));
        Err(UNCONFIRMED.into())
    });
    assert!(result.is_err());
    assert_eq!(journal.current(StorageTx::open(), lease)?, unbound);
    let bound = journal.bind(StorageTx::open(), lease, epoch, ALLOCATION)?;
    assert_eq!(bound.pin.lease, lease);
    assert_eq!(bound.pin.generation, first.pin.generation);
    assert_eq!(bound.pin.assignment.allocation, Some(ALLOCATION));
    assert_eq!(bound.bound_writer_epoch, Some(epoch.number));
    assert_eq!(
        journal
            .bind(StorageTx::open(), lease, epoch, ALLOCATION)
            .unwrap_err()
            .0,
        UNCONFIRMED.0
    );
    drop(store);
    let store = VmStore::open(dir.path(), NOW)?;
    assert_eq!(
        SupervisorJournal(&store).current(StorageTx::open(), lease)?,
        bound
    );
    Ok(())
}

// Ledger fixtures use the real GuestLedger closes so a fabricated phase
// number cannot satisfy the custody readback.
mod readbacks;
