//! Portable controller checks for the installed two-transaction boundary.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn fresh_id_and_publication_replay_stay_on_the_original_allocation() -> Result<()> {
    let setup = Setup::open()?;
    let (ctrl, scope) = (&setup.ctrl, &setup.scope);
    let (request, storage) = setup.new_req([0; 16], [62; 16], 32, 2021);
    let preflight = || ctrl.installed_create_preflight(scope, &request, |_| Ok(()));
    assert_eq!(preflight()?, Ok(None));
    let InstalledCreateAdmission::Fresh(plan) = ctrl
        .installed_admit_create(scope, &request, &storage, |_| Ok(()))?
        .unwrap()
    else {
        panic!("fresh create")
    };
    assert_ne!(plan.owned_vm.vm_id, [0; 16]);
    assert_ne!(plan.slots.disk.key, plan.slots.vars.key);
    let receipt = Some((plan.operation.id, Some(plan.expires_ms)));
    assert_eq!(preflight()?, Ok(receipt));
    let custody = prepared_custody(32);
    let refusal =
        ctrl.installed_publish_create_guarded(scope, &plan, &custody, &storage, |db| {
            assert!(
                load_vm_storage_meta(db, plan.owned_vm.vm_id)
                    .unwrap()
                    .is_some()
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM linux_test_clone_origin", []).unwrap(),
                1
            );
            Err::<(), _>(Refusal::QualificationMissing)
        })?;
    assert!(matches!(refusal, Err(Refusal::QualificationMissing)));
    ctrl.store.read_only(|db| {
        assert_eq!(count(db, "SELECT count(*) FROM linux_test_clone_origin", [])?, 0);
        assert_eq!(count(db, "SELECT count(*) FROM linux_test_allocation_v1 a
            JOIN vm_disk_claims c ON a.activity_id=c.activity_id AND c.vm=a.vm
            WHERE a.state='preparing' AND a.held_generation=a.generation AND c.persistent+c.staging=?1",
            [request.disk.total().unwrap()])?, 1);
        Ok(())
    })?;
    let (status, committed) = ctrl
        .installed_publish_create_guarded(scope, &plan, &custody, &storage, |_| Ok(()))?
        .unwrap();
    assert_eq!(status, Status::Succeeded);
    assert_eq!(committed.vm, plan.owned_vm.vm_id);
    // Simulate losing the successful commit result and going through the failure path.
    assert_eq!(
        ctrl.installed_fail_create(&plan, None, false, None)?,
        Status::Succeeded
    );
    assert_eq!(preflight()?, Ok(receipt));
    assert_eq!(storage.reserves.load(Ordering::SeqCst), 1);
    assert_eq!(
        setup.outbox(plan.operation.id)?.state,
        OutboxState::Dispatched
    );
    Ok(())
}

#[test]
fn refusal_at_tx1_commit_rolls_back_the_whole_create() -> Result<()> {
    let setup = Setup::open()?;
    let (request, storage) = setup.new_req([0; 16], [72; 16], 45, 2031);
    let denied = setup
        .ctrl
        .installed_admit_create(&setup.scope, &request, &storage, |db| {
            if count(db, "SELECT count(*) FROM installed_linux_outbox", []).unwrap() == 0 {
                Ok(())
            } else {
                Err(Refusal::Shutdown)
            }
        })?;
    assert!(matches!(denied, Err(Refusal::Shutdown)));
    assert_eq!(storage.reserves.load(Ordering::SeqCst), 1);
    setup.ctrl.store.read_only(|db| {
        assert_eq!(count(db, "SELECT (SELECT count(*) FROM vm_operations)
        +(SELECT count(*) FROM installed_linux_outbox)+(SELECT count(*) FROM vm_instances)
        +(SELECT count(*) FROM activity)+(SELECT count(*) FROM vm_disk_claims)
        +(SELECT count(*) FROM linux_test_allocation_v1)+(SELECT count(*) FROM linux_test_scope_v1)
        +(SELECT count(*) FROM linux_test_preparation_v1)+(SELECT count(*) FROM vm_generations WHERE vm_id IS NOT NULL)", [])?, 0);
        Ok(())
    })
}
