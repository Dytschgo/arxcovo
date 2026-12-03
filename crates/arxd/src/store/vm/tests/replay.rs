fn legacy_binding(nonce: u64, vm: Id, action: Action) -> Binding<'static> {
    Binding {
        principal: "alice",
        key: RequestId::parse(&format!("{:016x}{nonce:016x}", 0_u64)).unwrap(),
        subject: Subject::Vm(vm),
        action: action as i64,
    }
}

#[test]
fn legacy_clone_receipt_survives_vm_id_reuse() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store.transact(|db| {
        assert_eq!(count(db, "PRAGMA user_version", [])?, i64::from(VM_SCHEMA_VERSION));
        let vm = [1; 16];
        let [original_template, replacement_template]: [Id; 2] = [[2; 16], [3; 16]];
        for template in [original_template, replacement_template] {
            db.execute(
                "INSERT INTO vm_templates VALUES(?1,1,?2,zeroblob(32),zeroblob(32),40)",
                params![template, [template[0]; 32]],
            )?;
        }
        // Publish strictly before expiry; settlement at the deadline is
        // refused, matching the reaper's inclusive `expires_ms <= now`.
        let create = |nonce, template, published_at: i64| -> Result<OperationRef> {
            let operation = legacy_binding(nonce, vm, Action::Clone)
                .record(db, published_at, Some(vm), None)?;
            db.execute(
                "INSERT INTO vm_instances(id,template,principal,expires_ms) VALUES(?1,?2,'alice',?3)",
                params![vm, template, published_at + 60_000],
            )?;
            let settled = settle_operation(
                db,
                operation.receipt.activity_id,
                published_at,
                Completion::Succeeded,
            )?;
            assert_eq!(settled, Status::Succeeded);
            Ok(operation)
        };
        let original = create(1, original_template, NOW)?;
        let status = |id, now| -> Result<OperationStatus> {
            Ok(operation_status(db, "alice", id, now)?.unwrap())
        };
        let before = status(original.id, NOW)?;
        // The original is claimed at equality with its expiry.
        let expiry = NOW + 60_000;
        for id in 1..=MAX_TOMBSTONES + 1 {
            let instance = [u8::try_from(id).unwrap(); 16];
            if instance != vm {
                db.execute(
                    "INSERT INTO vm_instances(id,template,principal,expires_ms,state) VALUES(?1,?2,'alice',?3,1)",
                    params![instance, original_template, expiry],
                )?;
            }
            let [claim] = expiry_claims(db, expiry)?.try_into().unwrap();
            assert_eq!(claim.vm, instance);
            record_expired(db, claim, expiry)?;
        }
        assert!(expired_status(db, "alice", vm)?.is_none());
        let reused_at = expiry + 1;
        let replacement = create(2, replacement_template, reused_at)?;
        assert_eq!(status(original.id, reused_at)?, before);
        assert_eq!(before.template, None);
        let replacement = status(replacement.id, reused_at)?;
        assert_ne!(replacement.id, original.id);
        assert_eq!(replacement.vm, Some(vm));
        assert_eq!(replacement.template, None);
        assert_eq!(replacement.state, Status::Succeeded);
        Ok(())
    }).unwrap();
}

#[test]
fn interrupted_operation_keeps_cleanup_proof_after_audit_pruning() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW).unwrap();
    let settled = store
        .transact(|db| {
            let vm = [1; 16];
            let operation = legacy_binding(1, vm, Action::Start).record(db, NOW, Some(vm), None)?;
            finish(
                db,
                operation.receipt.activity_id,
                Status::Interrupted,
                NOW,
                Some(true),
            )?;
            let before = operation_status(db, "alice", operation.id, NOW)?.unwrap();
            assert_eq!(before.cleanup, Some("confirmed"));
            for _ in 0..MAX_RECEIPTS {
                refusal(db, "alice", vm, Action::Start, NOW, Refusal::Busy)?;
            }
            assert_eq!(
                count(
                    db,
                    "SELECT count(*) FROM activity WHERE id=?1",
                    [operation.receipt.activity_id]
                )?,
                0
            );
            assert_eq!(
                operation_status(db, "alice", operation.id, NOW)?,
                Some(before)
            );
            Ok(operation)
        })
        .unwrap();
    drop(store);
    VmStore::open(dir.path(), NOW)
        .unwrap()
        .transact(|db| {
            let after = operation_status(db, "alice", settled.id, NOW)?.unwrap();
            assert_eq!(after.state, Status::Interrupted);
            assert_eq!(after.cleanup, Some("confirmed"));
            Ok(())
        })
        .unwrap();
}

#[test]
fn pruning_keeps_a_terminal_interrupted_stop_behind_a_full_cleanup_window() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            // A full audit window of cleanup-linked (tombstoned) receipts.
            for n in 0..MAX_RECEIPTS {
                let mut vm = [0xa0; 16];
                vm[15] = u8::try_from(n)?;
                db.execute(
                    "INSERT INTO activity(principal,vm,action,started_ms,status,finished_ms,
                            terminal_order,cleanup_confirmed,actor,vm_owner)
                         VALUES('arxd',?1,7,?2,1,?2,
                            (SELECT coalesce(max(terminal_order),0)+1 FROM activity),1,
                            'daemon','alice')",
                    params![vm, NOW],
                )?;
                db.execute(
                    "INSERT INTO vm_tombstones VALUES(?1,'alice',?2,?3)",
                    params![vm, db.last_insert_rowid(), NOW],
                )?;
            }
            let linked = "SELECT count(*) FROM activity a
                    JOIN vm_tombstones t ON t.activity_id=a.id WHERE a.status<>0";
            assert_eq!(count(db, linked, [])?, MAX_RECEIPTS);
            // The same transaction records a terminal interrupted stop; it
            // has the newest terminal order but no cleanup link.
            let vm = [0xb1; 16];
            let stop = legacy_binding(1, vm, Action::Stop).record_with_status(
                db,
                NOW,
                Some(vm),
                None,
                Status::Interrupted,
            )?;
            let id = stop.receipt.activity_id;
            let kept = |db: &Connection| {
                count(
                    db,
                    "SELECT count(*) FROM activity WHERE id=?1 AND status=?2",
                    params![id, Status::Interrupted.code()],
                )
            };
            assert_eq!(kept(db)?, 1);

            // Control: the ordinary prune drops it in its own transaction.
            db.execute_batch("SAVEPOINT ordinary_prune")?;
            prune(db)?;
            assert_eq!(kept(db)?, 0);
            db.execute_batch("ROLLBACK TO ordinary_prune; RELEASE ordinary_prune")?;

            prune_retaining(db, Some(id))?;
            assert_eq!(kept(db)?, 1);
            assert_eq!(count(db, linked, [])?, MAX_RECEIPTS);
            let status = operation_status(db, "alice", stop.id, NOW)?.unwrap();
            assert_eq!(status.state, Status::Interrupted);

            // A later transaction's prune applies the ordinary policy.
            prune(db)?;
            assert_eq!(kept(db)?, 0);
            assert_eq!(count(db, linked, [])?, MAX_RECEIPTS);
            Ok(())
        })
        .unwrap();
}

#[test]
fn reservation_refuses_an_operation_bound_to_another_recipe() {
    let dir = crate::service::application::tests::private_temp();
    let db = VmStore::open(dir.path(), 0).unwrap();
    db.transact(|db| {
        let request = BuildRequest {
            principal: "fixture",
            key: RequestId::parse("00000000000000000000000000000001").unwrap(),
            recipe: "fece98c2030f405fb6402fc92a79935d",
            digest: [9; 32],
            retained: crate::vm::DiskClaim::default(),
            transient: crate::vm::DiskClaim::default(),
        };
        for subject in [
            Subject::Recipe("e03a3012c18d20b8691490b580ab41e9", Some(request.digest)),
            Subject::Recipe(request.recipe, Some([8; 32])),
        ] {
            let binding = Binding {
                principal: request.principal,
                key: request.key,
                subject,
                action: 11,
            };
            let operation = binding.record(db, 0, None, None)?;
            assert!(reserve_build(db, request, operation, 8).is_err());
            assert_eq!(count(db, "SELECT count(*) FROM vm_build_intents", [])?, 0);
            db.execute("DELETE FROM vm_operations", [])?;
        }
        Ok(())
    })
    .unwrap();
}

#[test]
fn template_clone_receipt_keeps_its_bound_template_after_vm_id_reuse() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            let vm = [1; 16];
            let [bound, other]: [Id; 2] = [[2; 16], [3; 16]];
            for template in [bound, other] {
                db.execute(
                    "INSERT INTO vm_templates VALUES(?1,1,?2,zeroblob(32),zeroblob(32),40)",
                    params![template, [template[0]; 32]],
                )?;
            }
            let operation = Binding {
                principal: "alice",
                key: RequestId::parse("00000000000000000000000000000001").unwrap(),
                subject: Subject::Template(bound, [7; 32]),
                action: Action::Clone as i64,
            }
            .record(db, NOW, Some(vm), None)?;
            db.execute(
            "INSERT INTO vm_instances(id,template,principal,expires_ms) VALUES(?1,?2,'alice',?3)",
            params![vm, bound, NOW + 1],
        )?;
            settle_operation(
                db,
                operation.receipt.activity_id,
                NOW,
                Completion::Succeeded,
            )?;
            let receipt = operation_status(db, "alice", operation.id, NOW)?.unwrap();
            assert_eq!(receipt.template, Some(bound));
            assert_eq!(receipt.cleanup, Some("confirmed"));
            db.execute("DELETE FROM vm_disk_claims", [])?;
            db.execute("DELETE FROM vm_instances", [])?;
            db.execute(
            "INSERT INTO vm_instances(id,template,principal,expires_ms) VALUES(?1,?2,'alice',?3)",
            params![vm, other, NOW + 1],
        )?;
            assert_eq!(
                operation_status(db, "alice", operation.id, NOW)?,
                Some(receipt)
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn legacy_snapshot_5_6_keys_collide_with_typed_bindings_without_promotion() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            let template = [0x41; 16];
            let vm = [0x42; 16];
            let legacy_snap = [0x43; 16];
            db.execute(
                "INSERT INTO vm_templates VALUES(?1,1,zeroblob(32),zeroblob(32),zeroblob(32),1024)",
                [template],
            )?;
            db.execute(
                "INSERT INTO vm_instances(id,template,principal,expires_ms,state)
                     VALUES(?1,?2,'alice',?3,1)",
                params![vm, template, NOW + 60_000],
            )?;
            db.execute(
                "INSERT INTO vm_snapshots(vm,id,ready,dashboard_created_ms) VALUES(?1,?2,1,?3)",
                params![vm, legacy_snap, NOW],
            )?;
            let key5 = RequestId {
                key: [0x55; 16],
                issued_at_ms: NOW,
            };
            let key6 = RequestId {
                key: [0x56; 16],
                issued_at_ms: NOW,
            };
            let legacy5 = Binding {
                principal: "alice",
                key: key5,
                subject: Subject::Vm(vm),
                action: Action::Snapshot as i64,
            };
            let op5 = legacy5.record(db, NOW, Some(vm), None)?;
            db.execute(
                "INSERT INTO vm_disk_claims(activity_id,vm,snapshot,persistent,staging)
                     VALUES(?1,?2,?3,4096,0)",
                params![op5.receipt.activity_id, vm, legacy_snap],
            )?;
            finish(
                db,
                op5.receipt.activity_id,
                Status::Succeeded,
                NOW,
                Some(true),
            )?;
            let legacy6 = Binding {
                principal: "alice",
                key: key6,
                subject: Subject::Vm(vm),
                action: Action::Restore as i64,
            };
            let op6 = legacy6.record(db, NOW, Some(vm), None)?;
            finish(
                db,
                op6.receipt.activity_id,
                Status::Succeeded,
                NOW,
                Some(true),
            )?;

            let bytes_before = disk_bytes(db)?;
            let typed5 = Binding {
                principal: "alice",
                key: key5,
                subject: crate::vm::snapshot::Request::Create(None).binding(vm),
                action: Action::Snapshot as i64,
            };
            assert!(matches!(
                typed5.replay(db, NOW, false)?,
                Err(Refusal::KeyCollision)
            ));
            let typed6 = Binding {
                principal: "alice",
                key: key6,
                subject: crate::vm::snapshot::Request::Restore(legacy_snap).binding(vm),
                action: Action::Restore as i64,
            };
            assert!(matches!(
                typed6.replay(db, NOW, false)?,
                Err(Refusal::KeyCollision)
            ));
            assert!(
                snapshot::list(db, "alice", vm, None, 4)?
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(disk_bytes(db)?, bytes_before);
            Ok(())
        })
        .unwrap();
}

#[test]
fn recipe_removed_replays_but_cannot_bind_fresh_build() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            let recipe = "e03a3012c18d20b8691490b580ab41e9";
            let binding = Binding {
                principal: "alice",
                key: RequestId {
                    key: [2; 16],
                    issued_at_ms: NOW,
                },
                subject: Subject::Recipe(recipe, Some([4; 32])),
                action: BUILD_ACTION,
            };
            let operation = binding.record(db, NOW, None, None)?;
            let removed = Binding {
                subject: Subject::Recipe(recipe, None),
                ..binding
            };
            assert_eq!(
                removed.replay(db, NOW, false)?.unwrap().unwrap().operation,
                operation
            );
            let changed = Binding {
                subject: Subject::Recipe(recipe, Some([5; 32])),
                ..binding
            };
            assert!(matches!(
                changed.replay(db, NOW, false)?,
                Err(Refusal::KeyCollision)
            ));
            let other = Binding {
                subject: Subject::Recipe("other", None),
                ..binding
            };
            assert!(matches!(
                other.replay(db, NOW, false)?,
                Err(Refusal::KeyCollision)
            ));
            Ok(())
        })
        .unwrap();
    // Failed recording rolls back the audit insert as well as the receipt.
    assert!(
        store
            .transact(|db| Binding {
                principal: "alice",
                key: RequestId {
                    key: [3; 16],
                    issued_at_ms: NOW
                },
                subject: Subject::Recipe("removed", None),
                action: BUILD_ACTION,
            }
            .record(db, NOW, None, None))
            .is_err()
    );
    store
        .transact(|db| {
            assert_eq!(count(db, "SELECT count(*) FROM activity", [])?, 1);
            Ok(())
        })
        .unwrap();
}
