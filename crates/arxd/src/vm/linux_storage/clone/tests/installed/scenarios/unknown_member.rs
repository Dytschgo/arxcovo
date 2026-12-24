#![forbid(unsafe_code)]

use super::*;

/// What the prior boot left in the clone slot without a durable row for it.
#[derive(Clone, Copy, Debug)]
enum Unknown {
    /// A file under a name the clone never uses, outside this scope's quota.
    Foreign,
    /// The disk, created and charged just before the crash that lost its row.
    Unrecorded,
}

type Members = Vec<(std::ffi::OsString, u64, Vec<u8>)>;

fn members(slot: &Path) -> Members {
    let mut found: Members = fs::read_dir(slot)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let contents = fs::read(entry.path()).unwrap();
            (entry.file_name(), entry.metadata().unwrap().ino(), contents)
        })
        .collect();
    found.sort();
    found
}

#[test]
fn p1_refuses_a_prior_boot_clone_with_an_unknown_member_before_removing_anything() {
    for (phase, unknown) in [
        (PreparationPhase::InProgress, Unknown::Foreign),
        (PreparationPhase::Complete, Unknown::Foreign),
        (PreparationPhase::InProgress, Unknown::Unrecorded),
    ] {
        refuse_then_settle(phase, unknown);
    }
}

fn refuse_then_settle(phase: PreparationPhase, unknown: Unknown) {
    let fixture = Fixture::new();
    let paths = ["work", "outer", "golden"].map(|part| fixture.data.path().join(part));
    let case = Case::new(&fixture, &paths);
    let (allocation, epoch, slot, now) = stage(&case, phase);
    let golden_pins = case.enrollment.golden_pins;
    let Case { controller, .. } = case;
    let store = controller.compose_store();
    fixture.enrollment_boot.set(BOOT_B);
    fixture.prior_boot.set(BOOT);
    let current = Enrollment {
        golden_pins,
        ..fixture.enrollment(&paths)
    };

    let foreign = slot.join("disk.qcow2.partial");
    let disk_row = |row: Option<Vec<u8>>| {
        store
            .transact(|db| {
                let held = db.query_row(
                    "SELECT disk FROM linux_test_preparation_v1 WHERE scope_id=?1",
                    [SCOPE],
                    |found| found.get::<_, Option<Vec<u8>>>(0),
                )?;
                db.execute(
                    "UPDATE linux_test_preparation_v1 SET disk=?2 WHERE scope_id=?1",
                    params![SCOPE, row],
                )?;
                Ok(held)
            })
            .unwrap()
    };
    let recorded = match unknown {
        Unknown::Foreign => {
            fs::write(&foreign, b"not a clone member").unwrap();
            fixture.uncharged.replace(Some(foreign.clone()));
            None
        }
        Unknown::Unrecorded => Some(disk_row(None).expect("the staged disk row")),
    };
    let before = members(&slot);
    assert_eq!(before.len(), 3 + usize::from(foreign.exists()));
    let fixture = Arc::new(Mutex::new(fixture));

    // A repeated start refuses again. It neither narrows nor adopts the unknown member.
    for attempt in [Attempt::Refuses, Attempt::Refuses, Attempt::Settles] {
        let settles = attempt == Attempt::Settles;
        if settles {
            // The same rows and files settle once no member is unknown.
            match &recorded {
                None => fs::remove_file(&foreign).unwrap(),
                Some(row) => assert_eq!(disk_row(Some(row.clone())), None),
            }
        }
        let journal = Journal {
            phase,
            now,
            confirmed: Cell::new(0),
        };
        recover(
            store,
            (&current, &paths),
            &journal,
            allocation,
            &fixture,
            attempt,
            settles.then_some(epoch + 1),
        );
        let (writer, charged, settled) = store
            .read_only(|db| {
                Ok((
                    db.query_row(
                        "SELECT boot_id,epoch FROM linux_test_writer_v1",
                        [],
                        |row| Ok((row.get::<_, Id>(0)?, row.get::<_, i64>(1)?)),
                    )?,
                    db.query_row(
                        "SELECT COALESCE(SUM(persistent+staging),0) FROM vm_disk_claims
                         WHERE activity_id=?1",
                        [allocation.activity],
                        |row| row.get::<_, u64>(0),
                    )?,
                    receipt(db, allocation, current.journal_binding())?,
                ))
            })
            .unwrap();
        assert_eq!(settled, settles, "{unknown:?}");
        assert_eq!(slot.exists(), !settles);
        if settles {
            assert_eq!((writer, charged), ((BOOT_B, epoch + 1), 0));
        } else {
            // No removal was confirmed, so the prior writer and the whole charge stay.
            assert_eq!(journal.confirmed.get(), 0);
            assert_eq!(writer, (BOOT, epoch));
            assert_eq!(charged, CHARGE.total().unwrap());
            assert!(members(&slot) == before, "{unknown:?}");
        }
    }
}
