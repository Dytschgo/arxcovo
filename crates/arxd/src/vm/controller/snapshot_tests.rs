use super::super::{
    reaper::fixture::FixtureCustody,
    runtime::{
        StopDisposition,
        publication::{Publication, SnapshotRoute},
    },
    snapshot::Request as SnapshotRequest,
    static_web::StaticName,
};
use super::*;
use crate::service::application::tests::private_temp;
use std::fs;

mod clone_cleanup;

const NOW: i64 = 1_800_000_000_000;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const OWNER: &str = "alice";
const SNAPSHOT_DELETE_ACTION: i64 = 18;
const RECIPE_ID: &str = "e03a3012c18d20b8691490b580ab41e9";
const MEDIA: &[u8] = b"arxcovo-fixture-media";

#[derive(Clone)]
struct TestClock(Arc<Mutex<ClockReading>>);

impl TestClock {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(ClockReading {
            utc_ms: NOW,
            monotonic: Instant::now(),
        })))
    }

    fn set_utc(&self, utc_ms: i64) {
        self.0.lock().unwrap().utc_ms = utc_ms;
    }

    fn set_monotonic(&self, monotonic: Instant) {
        self.0.lock().unwrap().monotonic = monotonic;
    }
}

impl Clock for TestClock {
    fn now(&self) -> ClockReading {
        *self.0.lock().unwrap()
    }
}

fn req_key(utc_ms: i64, number: u8) -> RequestId {
    RequestId::parse(&format!("{utc_ms:016x}{number:016x}")).unwrap()
}

fn host_with_free(free_bytes: u64) -> HostObservation {
    HostObservation {
        owner_idle: Some(true),
        logical_cpus: Some(8),
        available_ram: Some(64 * GIB),
        capacity: Some(Capacity {
            free_bytes,
            managed_bytes: 0,
        }),
    }
}

fn host() -> HostObservation {
    host_with_free(400 * GIB)
}

fn resources() -> Resources {
    Resources {
        vcpus: 1,
        guest_ram: 512 * MIB,
        overhead_ram: 128 * MIB,
    }
}

fn disk_claim() -> DiskClaim {
    DiskClaim {
        staging: 0,
        images: MIB,
        metadata: 4096,
    }
}

struct SnapshotFixture {
    ctl: VmController<TestClock>,
    clock: TestClock,
    custody: FixtureCustody,
    root: tempfile::TempDir,
}

impl SnapshotFixture {
    fn new() -> Self {
        let root = private_temp();
        let clock = TestClock::new();
        let ctl = VmController::open(root.path(), VmPolicy::default(), clock.clone()).unwrap();
        let custody = FixtureCustody::open(root.path()).unwrap();
        Self {
            ctl,
            clock,
            custody,
            root,
        }
    }

    fn build_template(&self, number: u8) -> (Id, PairSlots, [ArtifactEvidence; 2], [u8; 32]) {
        let digest = [number; 32];
        let spec = BuildRequest {
            principal: OWNER,
            key: req_key(NOW, number),
            recipe: RECIPE_ID,
            digest,
            retained: disk_claim(),
            transient: disk_claim(),
        };
        let BuildAdmission::Fresh(slots, worker, _) = self
            .ctl
            .admit_build(spec, host(), resources(), |_, _| unreachable!())
            .unwrap()
            .unwrap()
        else {
            panic!("fresh build required");
        };
        let entries = [
            slots.pair.disk,
            slots.pair.vars,
            slots.seed,
            slots.verification.disk,
            slots.verification.vars,
        ];
        let staged = entries.map(|slot| self.custody.stage(slot, MEDIA).unwrap());
        let evidence: Vec<_> = entries
            .into_iter()
            .zip(staged)
            .flat_map(|(slot, proof)| [(slot, None), (slot, Some(proof))])
            .collect();
        self.ctl
            .build_evidence(&worker, slots.id, &evidence)
            .unwrap();
        for slot in &entries[2..] {
            fs::remove_file(self.custody.path(slot.role, slot.key)).unwrap();
        }
        let pair = [staged[0], staged[1]];
        assert_eq!(
            self.ctl.finish_build(&worker, *slots, spec, pair).unwrap(),
            Status::Succeeded
        );
        (slots.id, slots.pair, pair, digest)
    }

    fn clone_test_vm(
        &self,
        golden: &(Id, PairSlots, [ArtifactEvidence; 2], [u8; 32]),
        number: u8,
    ) -> Id {
        let (template, pair, proof, _) = *golden;
        let request = Request {
            principal: OWNER,
            request_id: req_key(NOW, number),
            vm: [0; 16],
            disk: disk_claim(),
            operation: Operation::Clone {
                template,
                lease_seconds: Some(600),
            },
        };
        let CloneAdmission::Fresh(vm, slots, worker, _) = self
            .ctl
            .admit_linked_clone(request, host(), resources(), pair, proof)
            .unwrap()
            .unwrap()
        else {
            panic!("fresh clone required");
        };
        let files = [slots.disk, slots.vars].map(|slot| self.custody.stage(slot, MEDIA).unwrap());
        assert_eq!(
            self.ctl
                .finish_linked_clone(&worker, slots, Some(files))
                .unwrap(),
            Status::Succeeded
        );
        vm
    }

    fn create_static_vm(
        &self,
        golden: &(Id, PairSlots, [ArtifactEvidence; 2], [u8; 32]),
        name: &str,
        number: u8,
    ) -> Id {
        let (template, pair, proof, digest) = *golden;
        let parsed = StaticName::parse(name).unwrap();
        let binding = store::Binding {
            principal: OWNER,
            key: req_key(NOW, number),
            subject: Subject::Template(template, digest),
            action: 12,
        };
        let (vm, slots, worker, _) = self
            .ctl
            .admit_static(
                &binding,
                &parsed,
                template,
                (pair, proof),
                (digest, None),
                disk_claim(),
                host(),
                resources(),
            )
            .unwrap()
            .unwrap();
        let files = [slots.disk, slots.vars].map(|slot| self.custody.stage(slot, MEDIA).unwrap());
        assert_eq!(
            self.ctl.finish_static(&worker, slots, Ok(files)).unwrap(),
            Status::Succeeded
        );
        vm
    }

    fn bound_static_route(&self, vm: Id) -> SnapshotRoute {
        let (generation, epoch) = self.ctl.active_release_epoch(vm, true).unwrap().unwrap();
        let mut route = Publication::default().snapshot_route(vm).unwrap();
        route.bind_origin_release(generation, epoch);
        route
    }

    fn stage_pair(
        &self,
        work: &store::snapshot::Work,
        worker: &PendingOperation,
    ) -> [ArtifactEvidence; 2] {
        let slots = work.candidate.unwrap();
        [slots.disk, slots.vars].map(|slot| {
            self.ctl.snapshot_leaf_begin(worker, work, slot).unwrap();
            let evidence = self.custody.stage(slot, MEDIA).unwrap();
            self.ctl
                .snapshot_leaf_identity(worker, work, slot, evidence.identity, evidence.directory)
                .unwrap();
            self.ctl
                .snapshot_leaf_complete(worker, work, slot, evidence)
                .unwrap();
            evidence
        })
    }

    fn admit_create(
        &self,
        vm: Id,
        number: u8,
        route: Option<&SnapshotRoute>,
    ) -> Result<(store::snapshot::Work, PendingOperation, OperationRef), Refusal> {
        self.ctl
            .admit_snapshot(
                OWNER,
                req_key(NOW, number),
                vm,
                Action::Snapshot as i64,
                &SnapshotRequest::Create(None),
                route,
                host(),
                resources(),
            )
            .unwrap()
    }

    fn insert_compose_backups(&self, static_vm: Id, settled: Id, cleaned: Id) {
        let (generation, _) = self
            .ctl
            .active_release_epoch(static_vm, true)
            .unwrap()
            .unwrap();
        self.ctl
            .store
            .transact(|db| {
                db.execute(
                    "INSERT INTO vm_compose_projects(vm, project) VALUES(?1, 'blog')",
                    [static_vm],
                )?;
                db.execute(
                    "INSERT INTO vm_compose_backups(
                        id, operation_id, principal, vm, project, generation, boot, revision,
                        volume, database, state, host_staging_charge, guest_staging_charge,
                        retained_charge, size_bytes, sha256, created_ms, settled_ms
                     ) VALUES(?1, ?2, ?3, ?4, 'blog', ?5, 1, 1, 'data', 'app.db', 'settled',
                              0, 0, 4096, 4096, ?6, ?7, ?7)",
                    params![
                        settled,
                        [0xB1u8; 16],
                        OWNER,
                        static_vm,
                        generation,
                        [0xCCu8; 32],
                        NOW
                    ],
                )?;
                db.execute(
                    "INSERT INTO vm_compose_backups(
                        id, operation_id, principal, vm, project, generation, boot, revision,
                        volume, database, state, host_staging_charge, guest_staging_charge,
                        retained_charge, created_ms
                     ) VALUES(?1, ?2, ?3, ?4, 'blog', ?5, 1, 1, 'data', 'app.db', 'cleaned',
                              0, 0, 0, ?6)",
                    params![cleaned, [0xB2u8; 16], OWNER, static_vm, generation, NOW],
                )?;
                Ok(())
            })
            .unwrap();
    }

    fn artifact_row(&self, slot: ArtifactSlot) -> (String, Option<Vec<u8>>, Option<u64>) {
        self.ctl
            .store
            .read_only(|db| {
                Ok(db.query_row(
                    "SELECT state, file_id, bytes FROM vm_artifacts
                     WHERE generation_id=?1 AND role=?2 AND object_key=?3",
                    params![slot.generation, slot.role, slot.key],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?)
            })
            .unwrap()
    }
}

#[test]
fn foreground_snapshot_precheck_distinguishes_test_static_and_owned_compose_backup() {
    let fx = SnapshotFixture::new();
    let golden = fx.build_template(1);
    let test_vm = fx.clone_test_vm(&golden, 2);
    let static_vm = fx.create_static_vm(&golden, "site-precheck", 3);

    assert_eq!(
        fx.ctl
            .foreground_snapshot_precheck(OWNER, test_vm, &SnapshotRequest::Create(None))
            .unwrap(),
        Ok(false)
    );
    assert_eq!(
        fx.ctl
            .foreground_snapshot_precheck(OWNER, static_vm, &SnapshotRequest::Create(None))
            .unwrap(),
        Ok(true)
    );

    let settled_backup: Id = [0xA1; 16];
    let cleaned_backup: Id = [0xA2; 16];
    fx.insert_compose_backups(static_vm, settled_backup, cleaned_backup);

    assert_eq!(
        fx.ctl
            .foreground_snapshot_precheck(
                OWNER,
                static_vm,
                &SnapshotRequest::Delete(settled_backup)
            )
            .unwrap(),
        Err(store::snapshot::Refused::Plain(
            Refusal::StaticBackupDeleteForbidden
        ))
    );
    assert_eq!(
        fx.ctl
            .foreground_snapshot_precheck(
                "bob",
                static_vm,
                &SnapshotRequest::Delete(settled_backup)
            )
            .unwrap(),
        Err(store::snapshot::Refused::Plain(Refusal::NotFound))
    );
    assert_eq!(
        fx.ctl
            .foreground_snapshot_precheck(
                OWNER,
                static_vm,
                &SnapshotRequest::Delete(cleaned_backup)
            )
            .unwrap(),
        Err(store::snapshot::Refused::Plain(Refusal::NotFound))
    );
    assert_eq!(
        fx.ctl
            .foreground_snapshot_precheck(OWNER, static_vm, &SnapshotRequest::Delete([0xEE; 16]))
            .unwrap(),
        Err(store::snapshot::Refused::Plain(Refusal::NotFound))
    );
}

#[test]
fn active_release_epoch_and_foreground_snapshot_list_reflect_committed_state() {
    let fx = SnapshotFixture::new();
    let golden = fx.build_template(10);
    let test_vm = fx.clone_test_vm(&golden, 11);
    let static_vm = fx.create_static_vm(&golden, "site-epoch", 12);

    let (generation, epoch) = fx
        .ctl
        .active_release_epoch(static_vm, true)
        .unwrap()
        .expect("stopped static VM must expose its active release epoch");
    assert_ne!(generation, [0; 16]);
    assert_ne!(epoch, [0; 16]);
    assert_eq!(fx.ctl.active_release_epoch([0xDD; 16], true).unwrap(), None);

    let (work, worker, op) = fx
        .ctl
        .admit_snapshot(
            OWNER,
            req_key(NOW, 13),
            test_vm,
            Action::Snapshot as i64,
            &SnapshotRequest::Create(None),
            None,
            host(),
            resources(),
        )
        .unwrap()
        .unwrap();
    let proof = fx.stage_pair(&work, &worker);
    fx.ctl
        .finish_snapshot_copy(&worker, &work, proof, None, host(), resources())
        .unwrap();
    assert_eq!(
        fx.ctl
            .operation_status(OWNER, op.id)
            .unwrap()
            .unwrap()
            .state,
        Status::Succeeded
    );

    let points = fx
        .ctl
        .foreground_snapshot_list(OWNER, test_vm, None, 4)
        .unwrap()
        .unwrap();
    assert_eq!(points.len(), 1);
    assert_eq!(points[0].id, work.target);
    assert_eq!(
        fx.ctl
            .foreground_snapshot_list("bob", test_vm, None, 4)
            .unwrap()
            .err(),
        Some(Refusal::NotFound)
    );
}

#[test]
fn admit_snapshot_enforces_static_route_and_quiescence_fences() {
    let fx = SnapshotFixture::new();
    let golden = fx.build_template(20);
    let test_vm = fx.clone_test_vm(&golden, 21);
    let static_vm = fx.create_static_vm(&golden, "site-route", 22);
    let other_static = fx.create_static_vm(&golden, "site-route-other", 23);

    // TEST snapshots never require a publication route.
    let (test_work, test_worker, _) = fx.admit_create(test_vm, 24, None).unwrap();
    fx.ctl
        .fail_snapshot_copy(
            &test_worker,
            &test_work,
            [store::snapshot::StagedLeaf::Untouched; 2],
        )
        .unwrap();

    // Missing route, route bound to another VM, and route lacking origin-release
    // proof must all be refused with SnapshotPublishNotQuiesced.
    assert!(matches!(
        fx.admit_create(static_vm, 25, None),
        Err(Refusal::SnapshotPublishNotQuiesced)
    ));

    let wrong_vm_route = fx.bound_static_route(other_static);
    assert!(matches!(
        fx.admit_create(static_vm, 26, Some(&wrong_vm_route)),
        Err(Refusal::SnapshotPublishNotQuiesced)
    ));
    drop(wrong_vm_route);

    let unbound_route = Publication::default().snapshot_route(static_vm).unwrap();
    assert!(matches!(
        fx.admit_create(static_vm, 27, Some(&unbound_route)),
        Err(Refusal::SnapshotPublishNotQuiesced)
    ));
    drop(unbound_route);

    let valid_route = fx.bound_static_route(static_vm);
    let (static_work, static_worker, _) =
        fx.admit_create(static_vm, 28, Some(&valid_route)).unwrap();
    assert!(static_worker.admitted.is_none());
    let proof = fx.stage_pair(&static_work, &static_worker);
    fx.ctl
        .finish_snapshot_copy(
            &static_worker,
            &static_work,
            proof,
            Some(&valid_route),
            host(),
            resources(),
        )
        .unwrap();
}

#[test]
fn admit_snapshot_enforces_custody_shutdown_and_failed_clone_fences() {
    let fx = SnapshotFixture::new();
    let golden = fx.build_template(30);
    let test_vm = fx.clone_test_vm(&golden, 31);

    // 1. Custody-uncertain gate alone refuses with Shutdown.
    fx.ctl.gate.lock().unwrap().custody_uncertain = true;
    assert!(matches!(
        fx.ctl
            .admit_snapshot(
                OWNER,
                req_key(NOW, 32),
                test_vm,
                Action::Snapshot as i64,
                &SnapshotRequest::Create(None),
                None,
                host(),
                resources(),
            )
            .unwrap(),
        Err(Refusal::Shutdown)
    ));
    fx.ctl.gate.lock().unwrap().custody_uncertain = false;

    // 2. Failed clone cleanup alone (with custody_uncertain == false) refuses with Shutdown.
    let (template, pair, proof, _) = golden;
    let CloneAdmission::Fresh(failed_vm, _, _, _) = fx
        .ctl
        .admit_linked_clone(
            Request {
                principal: OWNER,
                request_id: req_key(NOW, 33),
                vm: [0; 16],
                disk: disk_claim(),
                operation: Operation::Clone {
                    template,
                    lease_seconds: Some(600),
                },
            },
            host(),
            resources(),
            pair,
            proof,
        )
        .unwrap()
        .unwrap()
    else {
        panic!("fresh clone required");
    };
    fx.ctl
        .store
        .transact(|db| {
            db.execute(
                "UPDATE vm_instances SET state=4, cleanup_route='staging' WHERE id=?1",
                [failed_vm],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(matches!(
        fx.ctl
            .admit_snapshot(
                OWNER,
                req_key(NOW, 34),
                test_vm,
                Action::Snapshot as i64,
                &SnapshotRequest::Create(None),
                None,
                host(),
                resources(),
            )
            .unwrap(),
        Err(Refusal::Shutdown)
    ));
}

#[test]
fn admit_snapshot_enforces_pending_cap_and_clean_release() {
    let fx = SnapshotFixture::new();
    let golden = fx.build_template(35);
    let test_vm = fx.clone_test_vm(&golden, 36);

    // Pending operations at MAX_CALLER_PENDING refuse with PendingFull.
    let mut pending_ops = Vec::new();
    fx.ctl
        .store
        .transact(|db| {
            for offset in 0..store::MAX_CALLER_PENDING {
                let idx = u8::try_from(40 + offset).unwrap();
                let dummy_vm = [idx; 16];
                let op = store::Binding {
                    principal: "other",
                    key: req_key(NOW, idx),
                    subject: Subject::Vm(dummy_vm),
                    action: Action::Start as i64,
                }
                .record(db, NOW, Some(dummy_vm), None)?;
                pending_ops.push(op.receipt.activity_id);
            }
            Ok(())
        })
        .unwrap();
    assert!(matches!(
        fx.ctl
            .admit_snapshot(
                OWNER,
                req_key(NOW, 55),
                test_vm,
                Action::Snapshot as i64,
                &SnapshotRequest::Create(None),
                None,
                host(),
                resources(),
            )
            .unwrap(),
        Err(Refusal::PendingFull)
    ));
    fx.ctl
        .store
        .transact(|db| {
            for activity in pending_ops {
                store::finish(db, activity, Status::Succeeded, NOW, Some(true))?;
            }
            Ok(())
        })
        .unwrap();

    // Dirty active release refuses Create with SnapshotOfflineRequired.
    fx.ctl
        .store
        .transact(|db| {
            let active = store::snapshot::active(db, test_vm, false)?.unwrap();
            let dirty_epoch = [0x9A; 16];
            store::snapshot::invalidate_release(db, test_vm, dirty_epoch)?;
            store::snapshot::prove_stop(
                db,
                test_vm,
                dirty_epoch,
                active.pair,
                StopDisposition::DirtyRelease,
            )
        })
        .unwrap();
    assert!(matches!(
        fx.ctl
            .admit_snapshot(
                OWNER,
                req_key(NOW, 56),
                test_vm,
                Action::Snapshot as i64,
                &SnapshotRequest::Create(None),
                None,
                host(),
                resources(),
            )
            .unwrap(),
        Err(Refusal::SnapshotOfflineRequired)
    ));
}

#[test]
fn admit_snapshot_reserves_restore_growth_and_sets_worker_deadline() {
    let fx = SnapshotFixture::new();
    let golden = fx.build_template(60);
    let test_vm = fx.clone_test_vm(&golden, 61);

    let t0 = fx.clock.now().monotonic;
    let create_key = req_key(NOW, 63);
    let (create_work, create_worker, create_op) = fx
        .ctl
        .admit_snapshot(
            OWNER,
            create_key,
            test_vm,
            Action::Snapshot as i64,
            &SnapshotRequest::Create(None),
            None,
            host(),
            resources(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        create_work.claim,
        DiskClaim {
            images: create_work.source.1[0].pin.size + create_work.source.1[1].pin.size,
            metadata: 4096,
            staging: 65536,
        }
    );
    assert_eq!(create_worker.deadline().duration_since(t0).as_secs(), 900);
    assert_ne!(create_worker.activity_id(), 0);
    assert_eq!(create_worker.activity_id(), create_op.receipt.activity_id);
    let admitted = create_worker
        .admitted
        .as_deref()
        .expect("TEST snapshot create must carry native effect authority");
    assert_eq!(
        *admitted,
        Admitted {
            principal: OWNER.to_owned(),
            request: create_key,
            action: Action::Snapshot as i64,
            operation: create_op.id,
            effect: AdmittedEffect::Snapshot,
            build: None,
        }
    );

    let proof = fx.stage_pair(&create_work, &create_worker);
    fx.ctl
        .finish_snapshot_copy(
            &create_worker,
            &create_work,
            proof,
            None,
            host(),
            resources(),
        )
        .unwrap();

    // Restore adds exactly 1 MiB (1 << 20) of qcow2 growth to the disk reservation
    // and carries native effect authority for TEST VMs.
    let (restore_work, restore_worker, restore_op) = fx
        .ctl
        .admit_snapshot(
            OWNER,
            req_key(NOW, 64),
            test_vm,
            Action::Restore as i64,
            &SnapshotRequest::Restore(create_work.target),
            None,
            host(),
            resources(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        restore_work.claim,
        DiskClaim {
            images: create_work.claim.images + MIB,
            ..create_work.claim
        }
    );
    assert_eq!(
        restore_worker
            .admitted
            .as_deref()
            .map(|a| (a.action, a.operation)),
        Some((Action::Restore as i64, restore_op.id))
    );
}

#[test]
fn admit_snapshot_scopes_native_effect_authority_to_test_copies() {
    let fx = SnapshotFixture::new();
    let golden = fx.build_template(65);
    let delete_vm = fx.clone_test_vm(&golden, 66);
    let static_vm = fx.create_static_vm(&golden, "site-auth", 67);

    // TEST snapshot deletion needs no copy space and carries no native copy authority (I22).
    let (del_src, del_src_worker, _) = fx
        .ctl
        .admit_snapshot(
            OWNER,
            req_key(NOW, 68),
            delete_vm,
            Action::Snapshot as i64,
            &SnapshotRequest::Create(None),
            None,
            host(),
            resources(),
        )
        .unwrap()
        .unwrap();
    let del_proof = fx.stage_pair(&del_src, &del_src_worker);
    fx.ctl
        .finish_snapshot_copy(
            &del_src_worker,
            &del_src,
            del_proof,
            None,
            host(),
            resources(),
        )
        .unwrap();
    let (delete_work, delete_worker, _) = fx
        .ctl
        .admit_snapshot(
            OWNER,
            req_key(NOW, 69),
            delete_vm,
            SNAPSHOT_DELETE_ACTION,
            &SnapshotRequest::Delete(del_src.target),
            None,
            host_with_free(0),
            resources(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(delete_work.claim, DiskClaim::default());
    assert!(delete_worker.admitted.is_none());

    // Static snapshot create (action 5) must NOT carry TEST native authority (I22).
    let route = fx.bound_static_route(static_vm);
    let (_, static_worker, _) = fx
        .ctl
        .admit_snapshot(
            OWNER,
            req_key(NOW, 70),
            static_vm,
            Action::Snapshot as i64,
            &SnapshotRequest::Create(None),
            Some(&route),
            host(),
            resources(),
        )
        .unwrap()
        .unwrap();
    assert!(static_worker.admitted.is_none());
}

#[test]
fn snapshot_worker_guards_check_token_and_checkpoint_reserves() {
    let fx = SnapshotFixture::new();
    let golden = fx.build_template(80);
    let test_vm = fx.clone_test_vm(&golden, 81);
    let other_vm = fx.clone_test_vm(&golden, 82);

    let (work, worker, _) = fx
        .ctl
        .admit_snapshot(
            OWNER,
            req_key(NOW, 83),
            test_vm,
            Action::Snapshot as i64,
            &SnapshotRequest::Create(None),
            None,
            host(),
            resources(),
        )
        .unwrap()
        .unwrap();
    let (_, other_worker, _) = fx
        .ctl
        .admit_snapshot(
            OWNER,
            req_key(NOW, 84),
            other_vm,
            Action::Snapshot as i64,
            &SnapshotRequest::Create(None),
            None,
            host(),
            resources(),
        )
        .unwrap()
        .unwrap();

    // check_snapshot_worker rejects forged binding, mismatched activity, and expired deadline.
    let forged = PendingOperation::for_test(work.activity, worker.deadline());
    assert!(
        fx.ctl
            .snapshot_checkpoint(&forged, &work, host(), resources())
            .is_err()
    );
    assert!(
        fx.ctl
            .snapshot_checkpoint(&other_worker, &work, host(), resources())
            .is_err()
    );
    let orig_mono = fx.clock.now().monotonic;
    fx.clock.set_monotonic(worker.deadline());
    assert!(
        fx.ctl
            .snapshot_checkpoint(&worker, &work, host(), resources())
            .is_err()
    );
    fx.clock.set_monotonic(orig_mono);

    // snapshot_checkpoint rejects owner busy, disk floor violation, expired lease, and stale release.
    fx.ctl
        .snapshot_checkpoint(&worker, &work, host(), resources())
        .unwrap();
    let busy_host = HostObservation {
        owner_idle: Some(false),
        ..host()
    };
    assert!(
        fx.ctl
            .snapshot_checkpoint(&worker, &work, busy_host, resources())
            .is_err()
    );
    assert!(
        fx.ctl
            .snapshot_checkpoint(&worker, &work, host_with_free(0), resources())
            .is_err()
    );
    fx.clock.set_utc(NOW + 1_000_000);
    assert!(
        fx.ctl
            .snapshot_checkpoint(&worker, &work, host(), resources())
            .is_err()
    );
    fx.clock.set_utc(NOW);
    fx.ctl
        .store
        .transact(|db| store::snapshot::invalidate_release(db, test_vm, [0x99; 16]))
        .unwrap();
    assert!(
        fx.ctl
            .snapshot_checkpoint(&worker, &work, host(), resources())
            .is_err()
    );
}

#[test]
fn snapshot_worker_persists_leaves_and_commits_copy() {
    let fx = SnapshotFixture::new();
    let golden = fx.build_template(90);
    let test_vm = fx.clone_test_vm(&golden, 91);
    let (work, worker, op) = fx.admit_create(test_vm, 93, None).unwrap();

    // Leaf transitions persist planned -> created -> identity -> identified in SQLite.
    let slots = work.candidate.unwrap();
    assert_eq!(fx.artifact_row(slots.disk), ("planned".into(), None, None));
    fx.ctl
        .snapshot_leaf_begin(&worker, &work, slots.disk)
        .unwrap();
    assert_eq!(fx.artifact_row(slots.disk), ("created".into(), None, None));

    let disk_ev = fx.custody.stage(slots.disk, MEDIA).unwrap();
    fx.ctl
        .snapshot_leaf_identity(
            &worker,
            &work,
            slots.disk,
            disk_ev.identity,
            disk_ev.directory,
        )
        .unwrap();
    assert_eq!(
        fx.artifact_row(slots.disk),
        ("created".into(), Some(disk_ev.identity.file.to_vec()), None)
    );
    fx.ctl
        .snapshot_leaf_complete(&worker, &work, slots.disk, disk_ev)
        .unwrap();
    assert_eq!(
        fx.artifact_row(slots.disk),
        (
            "identified".into(),
            Some(disk_ev.identity.file.to_vec()),
            Some(disk_ev.pin.size)
        )
    );

    fx.ctl
        .snapshot_leaf_begin(&worker, &work, slots.vars)
        .unwrap();
    let vars_ev = fx.custody.stage(slots.vars, MEDIA).unwrap();
    fx.ctl
        .snapshot_leaf_identity(
            &worker,
            &work,
            slots.vars,
            vars_ev.identity,
            vars_ev.directory,
        )
        .unwrap();
    fx.ctl
        .snapshot_leaf_complete(&worker, &work, slots.vars, vars_ev)
        .unwrap();

    // finish_snapshot_copy refuses reserve violations without committing, then commits cleanly.
    let busy_host = HostObservation {
        owner_idle: Some(false),
        ..host()
    };
    assert!(
        fx.ctl
            .finish_snapshot_copy(
                &worker,
                &work,
                [disk_ev, vars_ev],
                None,
                busy_host,
                resources(),
            )
            .is_err()
    );
    assert!(
        fx.ctl
            .foreground_snapshot_list(OWNER, test_vm, None, 4)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    fx.ctl
        .finish_snapshot_copy(
            &worker,
            &work,
            [disk_ev, vars_ev],
            None,
            host(),
            resources(),
        )
        .unwrap();
    assert_eq!(
        fx.ctl
            .operation_status(OWNER, op.id)
            .unwrap()
            .unwrap()
            .state,
        Status::Succeeded
    );
    assert_eq!(
        fx.ctl
            .foreground_snapshot_list(OWNER, test_vm, None, 4)
            .unwrap()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn snapshot_worker_fails_copy_and_guards_mismatch() {
    let fx = SnapshotFixture::new();
    let golden = fx.build_template(95);
    let test_vm = fx.clone_test_vm(&golden, 96);
    let other_vm = fx.clone_test_vm(&golden, 97);

    let (_, worker, _) = fx.admit_create(test_vm, 98, None).unwrap();
    let (other_work, other_worker, other_op) = fx.admit_create(other_vm, 99, None).unwrap();

    assert!(
        fx.ctl
            .fail_snapshot_copy(
                &worker,
                &other_work,
                [store::snapshot::StagedLeaf::Untouched; 2],
            )
            .is_err()
    );
    fx.ctl
        .fail_snapshot_copy(
            &other_worker,
            &other_work,
            [store::snapshot::StagedLeaf::Untouched; 2],
        )
        .unwrap();
    assert_eq!(
        fx.ctl
            .operation_status(OWNER, other_op.id)
            .unwrap()
            .unwrap()
            .state,
        Status::Failed
    );
    let abandoned = fx
        .ctl
        .store
        .read_only(|db| {
            store::count(
                db,
                "SELECT count(*) FROM vm_snapshot_work WHERE vm=?1 AND phase='abandoned'",
                [other_vm],
            )
        })
        .unwrap();
    assert_eq!(abandoned, 1);
}
