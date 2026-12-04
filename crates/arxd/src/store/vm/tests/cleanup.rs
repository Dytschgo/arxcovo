#[test]
fn static_compose_backup_targets_enroll_with_releases_or_roll_back_together() -> Result<()> {
    let (_dir, store, target, _) = backup_owner_fixture()?;
    let project = "owner-site";
    let release: crate::vm::compose::ReleaseInput = serde_json::from_value(serde_json::json!({
        "vm_id": hex::encode(target.vm),
        "release_id": hex::encode([42; 16]),
        "manifest": {
            "schema": arx_guest::compose::MANIFEST_SCHEMA,
            "project_id": project,
            "volumes": [{"name":"data", "uid":10001, "gid":10001}],
            "secrets": [],
            "services": [{
                "name":"web", "image":format!("example.invalid/app@sha256:{}", "a".repeat(64)),
                "platform":arx_guest::compose::PLATFORM,
                "uid":10001, "gid":10001, "read_only_rootfs":true,
                "http_port":8080, "health_path":"/health", "environment":[],
                "mounts":[{"volume":"data", "target":"/data", "read_only":false}],
                "secrets":[], "limits":{"cpu_millis":500,"memory_mib":512,"pids":64}
            }]
        }
    }))?;
    let releases = [release.enroll()?];
    let target = crate::vm::compose_backup::TargetEnrollment {
        vm: target.vm,
        project: project.into(),
        volume: "data".into(),
        database: "app.sqlite3".into(),
        max_bytes: 65536,
    };
    let wrong_volume = crate::vm::compose_backup::TargetEnrollment {
        volume: "absent".into(),
        ..target.clone()
    };
    assert!(compose::enroll_with_backup_targets(&store, &releases, &[wrong_volume]).is_err());
    assert_eq!(
        store.transact(|db| count(
            db,
            "SELECT count(*) FROM vm_compose_projects WHERE project=?1",
            [project]
        ))?,
        0
    );

    let conflict = crate::vm::compose_backup::TargetEnrollment {
        max_bytes: target.max_bytes + 1,
        ..target.clone()
    };
    assert!(
        compose::enroll_with_backup_targets(&store, &releases, &[target.clone(), conflict])
            .is_err()
    );
    assert_eq!(
        store.transact(|db| count(
            db,
            "SELECT count(*) FROM vm_compose_releases WHERE project=?1",
            [project]
        ))?,
        0
    );

    let targets = [target.clone(), target];
    assert_selected_backup_target_enrollment(&store, project, &releases, &targets)?;
    Ok(())
}

fn assert_selected_backup_target_enrollment(
    store: &VmStore,
    project: &str,
    releases: &[crate::vm::compose::Enrollment],
    targets: &[crate::vm::compose_backup::TargetEnrollment],
) -> Result<()> {
    let selected = crate::vm::qualification_record::DockerRecipe::identity([1; 32]);
    let enrollment = |recipe, verify: &dyn Fn() -> Result<()>| {
        compose::enroll_selected(store, releases, targets, recipe, verify)
    };
    // A legacy static row with the same digest alone is insufficient.
    assert!(enrollment(selected, &|| Ok(())).is_err());
    store.transact(|db| {
        let template: Id = db.query_row(
            "SELECT template FROM vm_static_instances WHERE id=?1",
            [targets[0].vm],
            |row| row.get(0),
        )?;
        db.execute(
            "INSERT INTO vm_templates VALUES(?1,1,?2,zeroblob(32),zeroblob(32),64)",
            params![template, selected.recipe_sha256],
        )?;
        db.execute(
            "INSERT INTO vm_build_intents
                  (id,recipe_id,recipe_digest,staging_bytes,template_id,health_verified,state)
                 VALUES(?1,?2,?3,0,?4,1,'sealed')",
            params![
                [9u8; 16],
                hex::encode(selected.recipe_id),
                selected.recipe_sha256,
                template
            ],
        )?;
        Ok(())
    })?;
    let wrong = crate::vm::qualification_record::DockerRecipe::identity([2; 32]);
    assert!(enrollment(wrong, &|| Ok(())).is_err());
    let checks = std::cell::Cell::new(0);
    assert!(
        enrollment(selected, &|| {
            checks.set(checks.get() + 1);
            ensure!(checks.get() == 1, "selection retired");
            Ok(())
        })
        .is_err()
    );
    assert_eq!(checks.get(), 2);
    store.transact(|db| {
        for table in [
            "vm_compose_projects",
            "vm_compose_releases",
            "vm_compose_backup_targets",
        ] {
            assert_eq!(
                count(
                    db,
                    &format!("SELECT count(*) FROM {table} WHERE project=?1"),
                    [project]
                )?,
                0
            );
        }
        Ok(())
    })?;
    enrollment(selected, &|| Ok(()))?;
    enrollment(selected, &|| Ok(()))?;
    assert_eq!(
        store.transact(|db| count(
            db,
            "SELECT count(*) FROM vm_compose_backup_targets WHERE project=?1 AND volume='data'
             AND database='app.sqlite3' AND max_bytes=65536",
            [project],
        ))?,
        1
    );
    Ok(())
}

fn static_fixture(db: &Connection, vm: Id, name: &str) -> Result<PairSlots> {
    use crate::vm::static_web::{StaticName, StaticProvenance};
    static_vm::reserve(
        db,
        vm,
        &StaticName::parse(name).unwrap(),
        "alice",
        [8; 16],
        StaticProvenance {
            source_generation: [9; 16],
            recipe_digest: [1; 32],
            disk_digest: [2; 32],
            vars_digest: [3; 32],
        },
        crate::vm::DiskClaim {
            images: 500,
            staging: 100,
            metadata: 0,
        },
    )
}

/// Commit a reserved static generation as if its copy had settled.
fn commit_static(db: &Connection, vm: Id, slots: PairSlots, state: i64) -> Result<()> {
    db.execute(
        "UPDATE vm_artifacts SET state='active',volume_id=zeroblob(8),directory_id=zeroblob(8),
                file_id=randomblob(16),content_digest=zeroblob(32),bytes=4 WHERE generation_id=?1",
        [slots.disk.generation],
    )?;
    db.execute(
        "UPDATE vm_generations SET active=1 WHERE id=?1",
        [slots.disk.generation],
    )?;
    db.execute(
        "UPDATE vm_static_instances SET state=?2,staging=0 WHERE id=?1",
        params![vm, state],
    )?;
    Ok(())
}

fn evidence(byte: u8) -> ArtifactEvidence {
    ArtifactEvidence {
        identity: FileIdentity {
            volume: 0,
            file: [byte; 16],
        },
        directory: [0xdd; 16],
        pin: crate::vm::paths::ArtifactPin {
            size: 4,
            sha256: [byte; 32],
        },
    }
}

#[test]
fn known_failure_causes_survive_without_release_proof() {
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            let status = |id| -> Result<OperationStatus> {
                Ok(operation_status(db, "alice", id, NOW)?.unwrap())
            };
            db.execute(
                "INSERT INTO vm_templates VALUES(?1,1,zeroblob(32),zeroblob(32),zeroblob(32),40)",
                [[2u8; 16]],
            )?;
            let vm = |byte: u8, state: i64| -> Result<Id> {
                let id = [byte; 16];
                db.execute(
                    "INSERT INTO vm_instances(id,template,principal,expires_ms,state)
                         VALUES(?1,?2,'alice',?3,?4)",
                    params![id, [2u8; 16], NOW + 60_000, state],
                )?;
                Ok(id)
            };
            // A boot whose release is unproven keeps its known cause.
            let boot = vm(1, 1)?;
            let start = legacy_binding(1, boot, Action::Start).record(db, NOW, Some(boot), None)?;
            let cause = Some(FailureReason::BootFailed);
            settle_with_script(db, start.receipt.activity_id, NOW, Completion::CleanupUnconfirmed, None, cause)?;
            let start = status(start.id)?;
            assert_eq!(start.state, Status::Interrupted);
            assert_eq!((start.failure, start.cleanup), (cause, Some("unconfirmed")));
            // A failed stop is a known dirty stop without release proof.
            let dirty = vm(2, 2)?;
            let stop = legacy_binding(2, dirty, Action::Stop).record(db, NOW, Some(dirty), None)?;
            settle_with_script(db, stop.receipt.activity_id, NOW, Completion::Failed, None, None)?;
            let stop = status(stop.id)?;
            assert_eq!(
                (stop.state, stop.failure, stop.cleanup),
                (Status::Failed, Some(FailureReason::DirtyStop), Some("unconfirmed"))
            );
            // A lost guest result: execution unknown, no script status.
            let lost = vm(3, 2)?;
            let script = legacy_binding(3, lost, Action::Script).record(db, NOW, Some(lost), None)?;
            let cause = Some(FailureReason::ExecutionUnknown);
            settle_with_script(db, script.receipt.activity_id, NOW, Completion::CleanupUnconfirmed, None, cause)?;
            let script = status(script.id)?;
            assert_eq!((script.failure, script.script), (cause, None));
            // A trustworthy guest response keeps its script status.
            let guest = vm(4, 2)?;
            let exited = legacy_binding(4, guest, Action::Script).record(db, NOW, Some(guest), None)?;
            settle_with_script(db, exited.receipt.activity_id, NOW, Completion::Failed,
                Some(ScriptResult::Exited(7)), None)?;
            let exited = status(exited.id)?;
            assert_eq!((exited.state, exited.script, exited.failure, exited.cleanup),
                (Status::Failed, Some(ScriptResult::Exited(7)), None, Some("confirmed")));
            // Without a known cause the unproven release stays the reason.
            let unknown = vm(5, 2)?;
            let stop = legacy_binding(5, unknown, Action::Stop).record(db, NOW, Some(unknown), None)?;
            settle_with_script(db, stop.receipt.activity_id, NOW, Completion::CleanupUnconfirmed, None, None)?;
            assert_eq!(status(stop.id)?.failure, Some(FailureReason::CleanupUnconfirmed));
            // A clone worker with no publishable pair reports its cause.
            let clone_vm = [6; 16];
            let clone = Binding {
                principal: "alice",
                key: RequestId::parse("00000000000000000000000000000006").unwrap(),
                subject: Subject::Template([2; 16], [6; 32]),
                action: 1,
            }
            .record(db, NOW, Some(clone_vm), None)?;
            db.execute(
                "INSERT INTO vm_instances(id,template,principal,expires_ms) VALUES(?1,?2,'alice',?3)",
                params![clone_vm, [2u8; 16], NOW + 60_000],
            )?;
            let pair = plan_clone(db, clone_vm)?;
            let settled = settle_clone(db, clone.receipt.activity_id, pair, None, true, NOW,
                Some(FailureReason::CloneFailed))?;
            assert_eq!(settled, Status::Interrupted);
            assert_eq!(status(clone.id)?.failure, Some(FailureReason::CloneFailed));
            // A staged build failure records the stage's cause.
            let request = BuildRequest {
                principal: "alice",
                key: RequestId::parse("00000000000000000000000000000007").unwrap(),
                recipe: "fece98c2030f405fb6402fc92a79935d",
                digest: [9; 32],
                retained: crate::vm::DiskClaim::default(),
                transient: crate::vm::DiskClaim::default(),
            };
            let build = Binding {
                principal: request.principal,
                key: request.key,
                subject: Subject::Recipe(request.recipe, Some(request.digest)),
                action: 11,
            }
            .record(db, NOW, None, None)?;
            let slots = reserve_build(db, request, build, 8)?;
            abandon_build_with(db, slots.id, build.receipt.activity_id, NOW,
                Some(FailureReason::InstallTimedOut))?;
            let build = status(build.id)?;
            assert_eq!((build.state, build.failure), (Status::Interrupted, Some(FailureReason::InstallTimedOut)));
            Ok(())
        })
        .unwrap();
}

#[rustfmt::skip] // Preserve the original assertion wrapping.
#[test]
fn static_recovery_settles_only_the_same_generation_after_release_proof() {
    let dir = private_temp();
    let vm = [7; 16];
    let store = VmStore::open(dir.path(), NOW).unwrap();
    let claim = store
        .transact(|db| {
            let slots = static_fixture(db, vm, "recovering-site")?;
            commit_static(db, vm, slots, 2)?;
            // A stop that failed to prove release keeps its cause and
            // fences the slot behind one daemon recovery receipt.
            let stop = legacy_binding(1, vm, Action::Stop).record(db, NOW, Some(vm), None)?;
            settle_with_script(
                db,
                stop.receipt.activity_id,
                NOW,
                Completion::CleanupUnconfirmed,
                None,
                Some(FailureReason::DirtyStop),
            )?;
            assert_eq!(
                operation_status(db, "alice", stop.id, NOW)?
                    .unwrap()
                    .failure,
                Some(FailureReason::DirtyStop)
            );
            assert_eq!(
                static_vm::owned_state(db, "alice", vm)?,
                Some(StaticState::Recovering)
            );
            assert!(static_vm::launch_busy(db)?);
            let [claim] = static_vm::recovery_claims(db)?.try_into().unwrap();
            assert_eq!((claim.vm, claim.generation), (vm, slots.disk.generation));
            assert_eq!(
                db.query_row(
                    "SELECT vm_owner,actor FROM activity WHERE id=?1",
                    [claim.activity_id],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                )?,
                ("alice".into(), "daemon".into())
            );
            // Ambiguous release keeps it recovering and records no proof.
            assert!(!static_vm::settle_recovery(db, claim, false, NOW)?);
            assert!(static_vm::recovering(db)?);
            assert_eq!(
                db.query_row(
                    "SELECT status,cleanup_confirmed FROM activity WHERE id=?1",
                    [claim.activity_id],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<bool>>(1)?))
                )?,
                (0, Some(false))
            );
            Ok(claim)
        })
        .unwrap();
    // Reopen: the pending receipt is reused, not duplicated.
    drop(store);
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            assert_eq!(static_vm::recovery_claims(db)?, [claim]);
            let stale = static_vm::StaticRecovery { generation: [0x55; 16], ..claim };
            assert!(!static_vm::settle_recovery(db, stale, true, NOW)?);
            assert!(static_vm::recovering(db)?);
            assert!(static_vm::settle_recovery(db, claim, true, NOW)?);
            assert_eq!(static_vm::owned_state(db, "alice", vm)?, Some(StaticState::Stopped));
            assert!(!static_vm::launch_busy(db)?);
            assert_eq!(
                db.query_row("SELECT status,cleanup_confirmed FROM activity WHERE id=?1",
                    [claim.activity_id], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<bool>>(1)?)))?,
                (Status::Succeeded.code(), Some(true))
            );
            // Settlement never touched the committed generation.
            assert_eq!(
                count(db, "SELECT count(*) FROM vm_artifacts WHERE generation_id=?1 AND state='active'",
                    [claim.generation])?,
                2
            );
            assert!(static_vm::active_pair(db, "alice", vm)?.is_some());
            assert!(static_vm::active_pair(db, "bob", vm)?.is_none());
            Ok(())
        })
        .unwrap();
    // A running static VM found at open enters recovery once.
    drop(store);
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            db.execute("UPDATE vm_static_instances SET state=2 WHERE id=?1", [vm])?;
            recover(db, NOW)?;
            recover(db, NOW)?;
            assert_eq!(
                static_vm::owned_state(db, "alice", vm)?,
                Some(StaticState::Recovering)
            );
            assert_eq!(
                count(
                    db,
                    "SELECT count(*) FROM activity WHERE vm=?1 AND action=10 AND status=0",
                    [vm]
                )?,
                1
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn native_static_recovery_keeps_committed_pair_volume_and_backup_across_reopen() -> Result<()> {
    let (dir, store, target, generation) = backup_owner_fixture()?;
    let vm = target.vm;
    let identity = |file| FileIdentity {
        volume: 0,
        file: [file; 16],
    };
    let scope = native::Scope {
        generation,
        production: identity(0xaa),
        workspace: identity(0xdd),
        lease: identity(0xcc),
    };
    store.transact(|db| {
        // Existing rows carry no implicit native writer protocol.
        assert!(static_vm::native::custody(db, "alice", vm, StaticState::Running)?.is_none());
        db.execute("UPDATE vm_static_instances SET state=1 WHERE id=?1", [vm])?;
        db.execute("UPDATE vm_artifacts SET directory_id=?2 WHERE generation_id=?1",
            params![generation, scope.workspace.file])?;
        static_vm::native::bind(db, scope)?;
        let before = static_vm::native::custody(db, "alice", vm, StaticState::Stopped)?;
        assert_eq!(before.unwrap().0, scope);
        assert!(static_vm::native::custody(db, "bob", vm, StaticState::Stopped)?.is_none());
        assert!(db.execute("UPDATE vm_static_custody SET lease=?1", [[0xbb_u8; 16]]).is_err());
        db.execute(
            "INSERT INTO vm_compose_backups
                 (id,operation_id,principal,vm,project,generation,boot,revision,volume,database,state,
                  host_staging_charge,guest_staging_charge,retained_charge,size_bytes,sha256,created_ms,settled_ms)
                 VALUES(?1,?2,'alice',?3,?4,?5,1,1,'data','app.sqlite3','settled',0,0,4,4,?6,?7,?7)",
            params![[1_u8; 16], [2_u8; 16], vm, target.project, generation, [3_u8; 32], NOW],
        )?;
        db.execute("UPDATE vm_static_instances SET state=2 WHERE id=?1", [vm])?;
        static_vm::native::runtime_lost(db, vm, NOW)?;
        Ok(())
    })?;
    drop(store);

    let store = VmStore::open(dir.path(), NOW)?;
    store.transact(|db| {
        let [claim] = static_vm::recovery_claims(db)?.try_into().unwrap();
        assert!(static_vm::native::recovery(db, static_vm::StaticRecovery {
            generation: [4; 16], ..claim
        })?.is_none());
        let held = static_vm::native::recovery(db, claim)?.unwrap();
        assert_eq!(held.0, scope);
        assert!(!static_vm::settle_recovery(db, claim, false, NOW)?);
        assert_eq!(static_vm::native::recovery(db, claim)?, Some(held));
        assert!(static_vm::settle_recovery(db, claim, true, NOW)?);
        assert_eq!(static_vm::native::custody(db, "alice", vm, StaticState::Stopped)?, Some(held));
        for table in ["vm_compose_volumes", "vm_compose_backups"] {
            assert_eq!(count(db, &format!("SELECT count(*) FROM {table} WHERE vm=?1"), [vm])?, 1);
        }
        assert_eq!(count(db, "SELECT count(*) FROM vm_compose_backups WHERE state='settled' AND size_bytes=4 AND sha256=?1", [[3_u8; 32]])?, 1);
        Ok(())
    })
}

#[test]
fn failed_static_copy_releases_only_a_proven_untouched_candidate() {
    use crate::vm::{CandidateSlot, CopyFailure};
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            let create = |byte: u8, name: &str| -> Result<(Id, PairSlots, OperationRef)> {
                let vm = [byte; 16];
                let operation = Binding {
                    principal: "alice",
                    key: RequestId::parse(&format!("{byte:032x}")).unwrap(),
                    subject: Subject::Template([8; 16], [byte; 32]),
                    action: 12,
                }
                .record(db, NOW, Some(vm), None)?;
                Ok((vm, static_fixture(db, vm, name)?, operation))
            };
            let settle = |(_, slots, operation): (Id, PairSlots, OperationRef), failure| {
                static_vm::settle_create(db, operation.receipt.activity_id, slots, Err(failure), NOW)
            };
            let base = disk_bytes(db)?;
            // Proven untouched: the name, the slot and both charges are free.
            let untouched = create(1, "reused-name")?;
            assert_eq!(disk_bytes(db)?, base.map(|bytes| bytes + 600));
            assert_eq!(settle(untouched, CopyFailure::untouched(FailureReason::Cancelled))?, Status::Failed);
            assert_eq!(disk_bytes(db)?, base);
            assert_eq!(static_vm::instance_count(db)?, 0);
            assert_eq!(count(db, "SELECT count(*) FROM vm_generations WHERE static_id IS NOT NULL", [])?, 0);
            let receipt = operation_status(db, "alice", untouched.2.id, NOW)?.unwrap();
            assert_eq!((receipt.failure, receipt.cleanup), (Some(FailureReason::Cancelled), Some("confirmed")));
            // The released name is reusable.
            let identified = create(2, "reused-name")?;
            // One identified leaf: retained, quarantined and charged.
            let failure = CopyFailure {
                reason: FailureReason::CloneFailed,
                slots: [CandidateSlot::Retained(evidence(0x21)), CandidateSlot::Absent],
            };
            assert_eq!(settle(identified, failure)?, Status::Failed);
            assert_eq!(disk_bytes(db)?, base.map(|bytes| bytes + 600));
            let mut stmt = db.prepare(
                "SELECT role,state,file_id IS NOT NULL FROM vm_artifacts WHERE generation_id=?1 ORDER BY role",
            )?;
            let rows = stmt
                .query_map([identified.1.disk.generation], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, bool>(2)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(rows, [
                ("static_disk".into(), "quarantined".into(), true),
                ("static_vars".into(), "quarantined".into(), false),
            ]);
            assert_eq!(static_vm::owned_state(db, "alice", identified.0)?, Some(StaticState::Failed));
            // Unknown effects, including a late worker, are never released.
            let unknown = create(3, "unknown-site")?;
            assert_eq!(settle(unknown, CopyFailure::unknown(FailureReason::CleanupUnconfirmed))?, Status::Failed);
            assert_eq!(static_vm::instance_count(db)?, 2);
            assert_eq!(
                operation_status(db, "alice", unknown.2.id, NOW)?.unwrap().cleanup,
                Some("unconfirmed")
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn tombstone_correlation_requires_the_attributed_expiry_receipt() {
    type Case<'a> = (u8, Id, &'a str, i64, &'a str, Option<bool>);
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            let receipt = |vm: Id, owner: &str, action: i64, actor: &str, proof: Option<bool>| -> Result<i64> {
                db.execute(
                    "INSERT INTO activity(principal,vm,action,started_ms,status,finished_ms,terminal_order,
                            cleanup_confirmed,actor,vm_owner)
                         VALUES(?1,?2,?3,?4,1,?4,(SELECT coalesce(max(terminal_order),0)+1 FROM activity),?5,?6,
                            CASE WHEN ?3 IN (7,10) THEN ?7 END)",
                    params![if actor == "daemon" { "arxd" } else { owner }, vm, action, NOW, proof, actor, owner],
                )?;
                Ok(db.last_insert_rowid())
            };
            let tombstone = |vm: Id, activity: i64| -> Result<()> {
                db.execute(
                    "INSERT INTO vm_tombstones VALUES(?1,'alice',?2,?3)",
                    params![vm, activity, NOW],
                )?;
                Ok(())
            };
            // Attributed receipts keep their correlation, including a
            // legacy receipt without proof. Mismatched VM, owner or
            // action yields no correlation and no label.
            let cases: [(Case, Option<Option<bool>>); 6] = [
                ((1, [1; 16], "alice", 7, "daemon", Some(true)), Some(Some(true))),
                ((2, [2; 16], "alice", 7, "daemon", Some(false)), Some(Some(false))),
                ((3, [3; 16], "alice", 7, "daemon", None), Some(None)),
                ((4, [0x44; 16], "alice", 7, "daemon", Some(true)), None),
                ((5, [5; 16], "bob", 7, "daemon", Some(true)), None),
                ((6, [6; 16], "alice", 3, "agent", Some(true)), None),
            ];
            for ((byte, receipt_vm, owner, action, actor, proof), expected) in cases {
                let vm = [byte; 16];
                let id = receipt(receipt_vm, owner, action, actor, proof)?;
                tombstone(vm, id)?;
                assert_eq!(
                    tombstone_proof(db, "alice", vm)?,
                    expected.map(|confirmed| (id, confirmed)),
                    "case {byte}"
                );
                assert!(tombstone_proof(db, "bob", vm)?.is_none());
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn test_cleanup_authority_cannot_resolve_a_static_generation() {
    use crate::vm::static_web::{StaticName, StaticProvenance};
    let dir = private_temp();
    let store = VmStore::open(dir.path(), NOW).unwrap();
    store
        .transact(|db| {
            let vm = [7; 16];
            let template = [8; 16];
            let slots = static_vm::reserve(
                db,
                vm,
                &StaticName::parse("private-site").unwrap(),
                "alice",
                template,
                StaticProvenance {
                    source_generation: [9; 16],
                    recipe_digest: [1; 32],
                    disk_digest: [2; 32],
                    vars_digest: [3; 32],
                },
                crate::vm::DiskClaim {
                    images: 500,
                    staging: 100,
                    metadata: 0,
                },
            )?;
            for kind in [
                CleanupKind::Build(vm),
                CleanupKind::Expiry { vm, activity_id: 1 },
                CleanupKind::Staging { vm, activity_id: 1 },
                CleanupKind::Recovery { vm, activity_id: 1 },
            ] {
                assert!(cleanup_work(db, kind)?.is_none());
            }
            assert!(cleanup_kinds(db)?.is_empty());
            assert_eq!(disk_bytes(db)?, Some(600));
            assert_eq!(
                count(
                    db,
                    "SELECT count(*) FROM vm_artifacts WHERE generation_id=?1
                AND role IN ('static_disk','static_vars')",
                    [slots.disk.generation]
                )?,
                2
            );
            Ok(())
        })
        .unwrap();
}
