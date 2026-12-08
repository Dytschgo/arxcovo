//! Single storage-aware clone admission: replay and refusals never select a storage scope, and
//! the admission keeps the writer epoch held since before the VM gate.
#![forbid(unsafe_code)]

use super::*;

fn reserves(storage: &FixtureStorage) -> u32 {
    storage.reserves.load(Ordering::SeqCst)
}

fn writer_epoch(s: &Setup) -> Result<i64> {
    s.ctrl.store.read_only(|db| {
        Ok(db.query_row(
            "SELECT epoch FROM linux_test_writer_v1 WHERE singleton=1",
            [],
            |r| r.get(0),
        )?)
    })
}

fn operations(s: &Setup) -> Result<i64> {
    s.ctrl
        .store
        .read_only(|db| count(db, "SELECT count(*) FROM vm_operations", []))
}

#[test]
fn create_replay_and_refusals_never_select_scope() -> Result<()> {
    let s = Setup::open()?;
    let (c, sc) = (&s.ctrl, &s.scope);

    // Exact replay returns the prior receipt before any storage call.
    s.create_and_publish([0x31; 16], [0x41; 16], 1)?;
    let (req, storage) = s.new_req([0x31; 16], [0x41; 16], 1, 2001);
    let replay = c.installed_admit_create(sc, &req, &storage, || Ok(()))?;
    assert!(matches!(replay, Ok(InstalledCreateAdmission::Existing(..))));
    assert_eq!(reserves(&storage), 0);

    // Release-gate refusal at entry.
    let (req, storage) = s.new_req([0x32; 16], [0x42; 16], 2, 2002);
    let refused = c.installed_admit_create(sc, &req, &storage, || {
        Err::<(), _>(Refusal::QualificationMissing)
    })?;
    assert!(matches!(refused, Err(Refusal::QualificationMissing)));
    assert_eq!(reserves(&storage), 0);

    // Capacity refusal: a template outside the scope.
    let (mut req, storage) = s.new_req([0x33; 16], [0x43; 16], 3, 2003);
    req.template_id = [0x77; 16];
    let refused = c.installed_admit_create(sc, &req, &storage, || Ok(()))?;
    assert!(matches!(refused, Err(Refusal::NotFound)));
    assert_eq!(reserves(&storage), 0);

    // Pending-full refusal.
    let before = operations(&s)?;
    c.store.transact(|db| {
        for n in 0..8_i64 {
            db.execute(
                "INSERT INTO vm_operations(principal, request_key, vm, action, activity_id,
                     valid_through_ms, binding_kind)
                 VALUES('zed', randomblob(16), randomblob(16), 2, ?1, 0, 'legacy_vm')",
                [900_000 + n],
            )?;
        }
        Ok(())
    })?;
    let (req, storage) = s.new_req([0x34; 16], [0x44; 16], 4, 2004);
    let refused = c.installed_admit_create(sc, &req, &storage, || Ok(()))?;
    assert!(matches!(refused, Err(Refusal::PendingFull)));
    assert_eq!(reserves(&storage), 0);
    c.store.transact(|db| {
        db.execute("DELETE FROM vm_operations WHERE principal='zed'", [])?;
        Ok(())
    })?;
    assert_eq!(operations(&s)?, before);

    // Fresh-admission refusal: the replay table is full.
    c.store.transact(|db| {
        for n in 0..512_i64 {
            db.execute(
                "INSERT INTO vm_operations(principal, request_key, vm, action, activity_id,
                     valid_through_ms, status, binding_kind, script_result)
                 VALUES('zed', randomblob(16), randomblob(16), 2, ?1, ?2, 1, 'legacy_vm', 'legacy')",
                params![910_000 + n, i64::MAX / 2],
            )?;
        }
        Ok(())
    })?;
    let (req, storage) = s.new_req([0x35; 16], [0x45; 16], 5, 2005);
    let refused = c.installed_admit_create(sc, &req, &storage, || Ok(()))?;
    assert!(matches!(refused, Err(Refusal::ReplayFull)));
    assert_eq!(reserves(&storage), 0);
    c.store.transact(|db| {
        db.execute("DELETE FROM vm_operations WHERE principal='zed'", [])?;
        Ok(())
    })?;

    // Closed admission (shutdown fence).
    let (req, storage) = s.new_req([0x36; 16], [0x46; 16], 6, 2006);
    c.fence_admission();
    let refused = c.installed_admit_create(sc, &req, &storage, || Ok(()))?;
    assert!(matches!(refused, Err(Refusal::Shutdown)));
    assert_eq!(reserves(&storage), 0);
    Ok(())
}

#[test]
fn admission_preserves_held_writer_epoch() -> Result<()> {
    let s = Setup::open()?;
    let (c, sc) = (&s.ctrl, &s.scope);
    // A writer re-acquired after a storage admission was built makes that admission stale:
    // it refuses and rolls back every row it would have written.
    let (stale_req, stale_storage) = s.new_req([0x52; 16], [0x62; 16], 2, 2002);
    let (req, storage) = s.new_req([0x51; 16], [0x61; 16], 1, 2001);
    let held = storage.held;
    assert_eq!(
        (held.epoch, writer_epoch(&s)?),
        (stale_storage.held.epoch + 1, held.epoch)
    );
    let ops = operations(&s)?;
    let refused = c.installed_admit_create(sc, &stale_req, &stale_storage, || Ok(()))?;
    assert!(matches!(refused, Err(Refusal::CleanupUnconfirmed)));
    assert_eq!((operations(&s)?, writer_epoch(&s)?), (ops, held.epoch));
    assert!(matches!(
        c.installed_get(sc, [0x52; 16])?,
        Err(Refusal::NotFound)
    ));

    let InstalledCreateAdmission::Fresh(plan) = c
        .installed_admit_create(sc, &req, &storage, || Ok(()))?
        .expect("fresh")
    else {
        anyhow::bail!("fresh create");
    };
    assert_eq!(reserves(&storage), 1);
    // No epoch bump inside admission; the allocation records the held epoch, NULL identity
    // and an empty preparation row exactly like `plan_with_layout(Prepared)`.
    assert_eq!(writer_epoch(&s)?, held.epoch);
    let (epoch, identity_null, state, progress): (i64, bool, String, i64) =
        c.store.read_only(|db| {
            Ok(db.query_row(
                "SELECT a.writer_epoch, a.identity IS NULL, a.state, p.progress
                 FROM linux_test_allocation_v1 a
                 JOIN linux_test_preparation_v1 p ON p.scope_id=a.scope_id
                 WHERE a.operation=?1 AND a.held_generation=a.generation",
                [plan.operation.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?)
        })?;
    assert_eq!(
        (epoch, identity_null, state.as_str(), progress),
        (held.epoch, true, "preparing", 0)
    );
    Ok(())
}

#[test]
fn concurrent_create_one_allocation() -> Result<()> {
    let s = Setup::open()?;
    let (a, storage_a) = s.new_req([0x71; 16], [0x81; 16], 1, 2001);
    let (b, storage_b) = s.new_req([0x72; 16], [0x82; 16], 2, 2002);
    // Both writer custodies were acquired before either admission; only the later one is
    // current, so build both from the current epoch to race on the singleton allocation.
    let storage_a = FixtureStorage {
        held: storage_b.held,
        ..storage_a
    };
    let barrier = std::sync::Barrier::new(2);
    let run = |req: &InstalledCreateRequest, storage: &FixtureStorage| {
        barrier.wait();
        s.ctrl
            .installed_admit_create(&s.scope, req, storage, || Ok(()))
            .map(|r| r.map(|admission| matches!(admission, InstalledCreateAdmission::Fresh(_))))
    };
    let (ra, rb) = std::thread::scope(|scope| {
        let ja = scope.spawn(|| run(&a, &storage_a));
        let jb = scope.spawn(|| run(&b, &storage_b));
        (ja.join().expect("a"), jb.join().expect("b"))
    });
    let outcomes = [ra?, rb?];
    let fresh = outcomes.iter().filter(|o| matches!(o, Ok(true))).count();
    assert_eq!(fresh, 1, "{outcomes:?}");
    assert!(
        outcomes
            .iter()
            .any(|o| matches!(o, Err(Refusal::Busy | Refusal::PendingFull)))
    );
    let allocations = s.ctrl.store.read_only(|db| {
        count(
            db,
            "SELECT count(*) FROM linux_test_allocation_v1 WHERE held_generation IS NOT NULL",
            [],
        )
    })?;
    assert_eq!(allocations, 1);
    Ok(())
}
