#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_preparation::{DisposalProgress, ReleasedPreparation, dispose_checkpointed};

pub(super) fn check_preparation_disposal(
    writer: &StorageWriter<'_, Guard<'_>>,
    session: &preparation::PreparationSession<'_, '_, Guard<'_>>,
    custody: &Custody,
    [slot, vars, disk]: [PreparedIdentity; 3],
) {
    let key = session.key();
    let CleanupClaim::Released(mut cleanup) = session.claim_released(key).unwrap() else {
        panic!("expected released claim");
    };
    assert!(matches!(
        session.claim_released(key).unwrap(),
        CleanupClaim::Refused
    ));
    cleanup.verify_allocation(&[slot, vars, disk]).unwrap();
    cleanup
        .begin_disposal(
            DisposalProgress::Leaf(PreparationLeaf::Vars),
            &[slot, vars, disk],
        )
        .unwrap();
    let (vm, old_owner, new_owner) = writer.store.transact(|db| {
        let (vm, current): (Id, i64) = db.query_row(
            "SELECT a.vm,v.cleanup_id FROM linux_test_allocation_v1 a JOIN vm_instances v ON v.id=a.vm",
            [], |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let replacement = crate::store::vm::activity(db, "arxd", vm, Action::Expire, NOW)?;
        db.execute("UPDATE vm_instances SET cleanup_id=?2 WHERE id=?1", params![vm,replacement])?;
        Ok((vm, current, replacement))
    }).unwrap();
    assert!(
        cleanup
            .begin_disposal(
                DisposalProgress::Leaf(PreparationLeaf::Disk),
                &[slot, vars, disk]
            )
            .is_err()
    );
    let ran = Cell::new(false);
    assert!(
        cleanup
            .disposal_effect(
                DisposalProgress::Leaf(PreparationLeaf::Vars),
                &[slot, vars, disk],
                &mut || {
                    ran.set(true);
                    Ok(())
                }
            )
            .is_err()
    );
    assert!(!ran.get());
    assert!(cleanup.verify_allocation(&[slot, vars, disk]).is_err());
    writer
        .store
        .transact(|db| {
            assert_eq!(
                db.execute(
                    "UPDATE vm_instances SET cleanup_id=?2 WHERE id=?1 AND cleanup_id=?3",
                    params![vm, old_owner, new_owner]
                )?,
                1
            );
            Ok(())
        })
        .unwrap();
    remove_fixture_member(
        &mut cleanup,
        custody,
        Checkpoint::Leaf(PreparationLeaf::Vars, vars),
        DisposalProgress::Leaf(PreparationLeaf::Vars),
        &[slot, vars, disk],
    );
    custody.hidden_objects.set(1);
    assert!(cleanup.verify_allocation(&[slot, disk]).is_err());
    custody.hidden_objects.set(0);
    cleanup.verify_allocation(&[slot, disk]).unwrap();
    remove_fixture_member(
        &mut cleanup,
        custody,
        Checkpoint::Leaf(PreparationLeaf::Disk, disk),
        DisposalProgress::Leaf(PreparationLeaf::Disk),
        &[slot, disk],
    );
    remove_fixture_member(
        &mut cleanup,
        custody,
        Checkpoint::Slot(slot),
        DisposalProgress::Slot,
        &[slot],
    );
    custody.hidden_bytes.set(1);
    assert!(cleanup.settle().is_err());
    assert_eq!(writer.charged_bytes().unwrap(), DISK.total().unwrap());
    custody.hidden_bytes.set(0);
    let CleanupClaim::Released(cleanup) = session.claim_released(key).unwrap() else {
        panic!("expected scoped retry");
    };
    cleanup.settle().unwrap();
    assert!(
        matches!(session.claim_released(key).unwrap(), CleanupClaim::Settled(found) if found == key)
    );
    assert_eq!(writer.charged_bytes().unwrap(), 0);
}

fn remove_fixture_member(
    cleanup: &mut impl ReleasedPreparation,
    custody: &Custody,
    checkpoint: Checkpoint,
    step: DisposalProgress,
    survivors: &[PreparedIdentity],
) {
    dispose_checkpointed(cleanup, step, survivors, || -> io::Result<()> {
        custody
            .preparation
            .borrow_mut()
            .retain(|entry| *entry != checkpoint);
        Ok(())
    })
    .unwrap();
}

#[path = "admission.rs"]
mod admission;
