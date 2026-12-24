use super::*;
use crate::{
    store::vm::{VmStore, linux_committed::proof::CommittedClone},
    vm::{
        DEFAULT_LEASE_SECONDS, RETRY_WINDOW_MS,
        linux_storage::preparation::boot::{BootFiles, BootStorage},
        template::linux_prepare::{
            PinnedAsset, PreparedArtifact, PreparedClone, tests::stage_fixture_seed,
        },
    },
};

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
use crate::vm::linux_kvm_launch::native::{RecipeMedia, tests::RecipeFixture};

const LAUNCH_DISK: DiskClaim = DiskClaim {
    images: 32 * MIB,
    ..DISK
};

impl BootStorage for Guard<'_> {
    fn open_boot_files(
        &self,
        allocation: Allocation,
        scope: ClaimScope,
        root: &Path,
    ) -> Result<BootFiles> {
        self.check_released(allocation, scope)?;
        let path = slot_path(root, allocation.generation).map_err(|_| FIXTURE_REFUSED)?;
        let directory = |dir: &Path| open_directory(dir).map_err(|_| FIXTURE_REFUSED);
        let leaf = |role: PreparationLeaf| File::open(path.join(role.name()));
        Ok(BootFiles {
            root: directory(root)?,
            slot: directory(&path)?,
            seed: leaf(PreparationLeaf::Seed)?,
            vars: leaf(PreparationLeaf::Vars)?,
            disk: leaf(PreparationLeaf::Disk)?,
        })
    }

    fn open_restart_backing(
        &self,
        path: &Path,
        _: DirectoryIdentity,
        expected: ArtifactEvidence,
    ) -> Result<File> {
        let parent = open_directory(path.parent().unwrap()).map_err(|_| FIXTURE_REFUSED)?;
        let actual = artifact_evidence(path, &parent, expected.pin);
        let file = File::open(path)?;
        anyhow::ensure!(
            actual == expected && expected.pin.verify(&file, expected.pin.size)?,
            FIXTURE_REFUSED
        );
        Ok(file)
    }
}

struct Case<'a> {
    controller: &'a VmController<TestClock>,
    clock: &'a TestClock,
    custody: &'a Custody,
    workspace: &'a Workspace<'a>,
    writer: &'a StorageWriter<'a, Guard<'a>>,
    clone: &'a ReservedClone<'a, TestClock>,
    root: &'a Path,
    assets: &'a RunnerAssets,
    vm: Id,
}

impl Case<'_> {
    fn store(&self) -> &VmStore {
        self.controller.compose_store()
    }

    fn read(&self, principal: &str) -> Option<CommittedClone> {
        self.store()
            .read_only(|db| {
                CommittedClone::read(
                    db,
                    principal,
                    self.vm,
                    self.clone.slots.disk.generation,
                    self.clone.operation.id,
                    self.clock.now().utc_ms,
                )
            })
            .unwrap()
    }

    fn prepare(
        &self,
        session: &preparation::PreparationSession<'_, '_, Guard<'_>>,
    ) -> (PreparedClone, [ArtifactEvidence; 2], PreparedArtifact) {
        let enrollment = self.writer.enrollment;
        let path = enrollment.golden_disk_path(self.clone.golden_disk);
        let backing = PinnedAsset {
            root: enrollment.paths.golden,
            relative: path.strip_prefix(enrollment.paths.golden).unwrap(),
            pin: Some(enrollment.golden_pins[0]),
        };
        self.prepare_using(session, backing)
    }

    fn prepare_using(
        &self,
        session: &preparation::PreparationSession<'_, '_, Guard<'_>>,
        backing: PinnedAsset<'_>,
    ) -> (PreparedClone, [ArtifactEvidence; 2], PreparedArtifact) {
        let slot = TestSlot::create(self.root, session.key(), session).unwrap();
        let seed = stage_fixture_seed(&slot);
        let actual = slot
            .prepare_clone(backing, self.assets.vars_asset(), limits(), write_overlay)
            .unwrap();
        let parent = open_directory(seed.path.parent().unwrap()).unwrap();
        let pair = actual
            .pair()
            .map(|artifact| artifact_evidence(&artifact.path, &parent, artifact.pin));
        (actual, pair, seed)
    }

    fn open(&self, committed: &CommittedClone, anchor: &Path) -> Result<()> {
        self.writer
            .with_first_boot(self.controller, committed, anchor, |_, _, _| Ok(()))
    }
}

fn run_case(run: impl FnOnce(&Case<'_>)) {
    let state = private_temp();
    run_case_in(state.path(), LAUNCH_DISK, "slots", run);
}

fn run_case_in(state: &Path, disk: DiskClaim, anchor: &str, run: impl FnOnce(&Case<'_>)) {
    let data = private_temp();
    #[cfg(unix)]
    let scratch = data.path().canonicalize().unwrap();
    #[cfg(windows)]
    let scratch = data.path().to_owned();
    let root = &scratch.join(anchor);
    fs::create_dir(root).unwrap();
    let golden_root = &scratch.join("golden");
    fs::create_dir(golden_root).unwrap();

    let assets = RunnerAssets::new();
    let clock = controller_clock();
    let controller = VmController::open(state, VmPolicy::default(), clock.clone()).unwrap();
    let workspace = Workspace::new();
    let mut enrollment = workspace.enrollment();
    enrollment.paths.golden = golden_root;
    let (template, golden, proof) = seal_with_pair(&controller, |slots| {
        stage_golden(&assets, &enrollment, slots)
    });
    enrollment.golden_pins = proof.map(|artifact| artifact.pin);
    let custody = Custody {
        preparation_root: Some(root.to_owned()),
        ..Custody::default()
    };
    let store = controller.compose_store();
    let writer = StorageWriter::acquire(store, &enrollment, &workspace, &&custody).unwrap();
    let StorageAdmission::Fresh(clone) = writer
        .reserve_clone(
            &controller,
            Request {
                disk,
                ..clone_request(1, template)
            },
            HOST,
            RESOURCES,
            (golden, proof),
            CloneLayout::Prepared,
        )
        .unwrap()
        .unwrap()
    else {
        panic!("expected fresh linked clone");
    };
    let vm = store
        .read_only(|db| {
            Ok(db.query_row(
                "SELECT vm FROM vm_operations WHERE operation_id=?1",
                [clone.operation.id],
                |row| row.get(0),
            )?)
        })
        .unwrap();
    run(&Case {
        controller: &controller,
        clock: &clock,
        workspace: &workspace,
        custody: &custody,
        writer: &writer,
        clone: &clone,
        root,
        assets: &assets,
        vm,
    });
}

pub(super) fn stage_golden(
    assets: &RunnerAssets,
    enrollment: &Enrollment<'_>,
    slots: PairSlots,
) -> [ArtifactEvidence; 2] {
    let root = enrollment.paths.golden;
    let parent = open_directory(root).unwrap();
    [
        (
            assets.golden_asset(),
            enrollment.golden_disk_path(slots.disk.key),
        ),
        (
            assets.vars_asset(),
            root.join(format!("{}.vars", hex::encode(slots.vars.key))),
        ),
    ]
    .map(|(asset, dest)| {
        fs::copy(asset.root.join(asset.relative), &dest).unwrap();
        let pin = asset.pin.unwrap();
        assert!(pin.verify(File::open(&dest).unwrap(), pin.size).unwrap());
        artifact_evidence(&dest, &parent, pin)
    })
}

pub(super) fn artifact_evidence(path: &Path, parent: &File, pin: ArtifactPin) -> ArtifactEvidence {
    let id = identity(&File::open(path).unwrap()).unwrap();
    ArtifactEvidence {
        identity: FileIdentity {
            volume: id.volume,
            file: id.file,
        },
        directory: identity(parent).unwrap().file,
        pin,
    }
}

fn publish(
    case: &Case<'_>,
    session: &preparation::PreparationSession<'_, '_, Guard<'_>>,
) -> ([ArtifactEvidence; 2], PreparedArtifact) {
    let (media, pair, seed) = case.prepare(session);
    assert_eq!(
        case.clone
            .finish_preparation(case.writer, session, &media, pair, seed.pin)
            .unwrap(),
        Ok(())
    );
    (pair, seed)
}

#[test]
fn controller_preparation_reopens_the_real_slot_after_receipt_pruning() {
    run_case(|case| {
        let session = case.clone.begin_preparation(case.writer, NOW).unwrap();
        let (pair, seed) = publish(case, &session);
        let original = case.read(OWNER).unwrap();
        assert_eq!(original.pair, pair);
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            target_pointer_width = "64",
            any(target_env = "gnu", target_env = "musl")
        ))]
        let recipe = RecipeFixture::new(case.root.parent().unwrap());
        let reopen = |committed: &CommittedClone| {
            case.writer
                .with_first_boot(
                    case.controller,
                    committed,
                    case.root,
                    |files, golden, golden_path| {
                        assert_eq!(case.workspace.held_metadata_permits.get(), 1);
                        assert_eq!(golden.pin, case.assets.golden_asset().pin.unwrap());
                        assert_eq!(
                            golden_path,
                            case.writer
                                .enrollment
                                .golden_disk_path(case.clone.golden_disk)
                        );
                        assert!(seed.pin.verify(&files.seed, seed.pin.size)?);
                        for (proof, file) in pair.into_iter().zip([&files.disk, &files.vars]) {
                            assert!(proof.pin.verify(file, proof.pin.size)?);
                            assert_eq!(identity(file)?.file, proof.identity.file);
                            assert_eq!(identity(&files.slot)?.file, proof.directory);
                        }
                        #[cfg(all(
                            target_os = "linux",
                            target_arch = "x86_64",
                            target_pointer_width = "64",
                            any(target_env = "gnu", target_env = "musl")
                        ))]
                        {
                            let plan = recipe.prepare(RecipeMedia {
                                slot: seed.path.parent().unwrap(),
                                files,
                                golden_path,
                                golden,
                                image_budget: committed.disk.images,
                            })?;
                            check_recipe(&plan.argv, golden_path, &seed.path);
                        }
                        Ok(())
                    },
                )
                .unwrap();
        };
        reopen(&original);
        assert_eq!(case.workspace.held_metadata_permits.get(), 0);
        prune_receipts(case, &original);
        set_utc(case, NOW + RETRY_WINDOW_MS + 1);
        let reopened = case.read(OWNER).unwrap();
        assert_eq!(reopened, original);
        assert_eq!(reopened.disk, LAUNCH_DISK);
        assert!(reopened.disk.staging > 0);
        assert_eq!(
            case.store()
                .read_only(|db| reopened.boot_charge(db, case.clock.now().utc_ms))
                .unwrap(),
            LAUNCH_DISK.total().unwrap() + DISK.persistent().unwrap()
        );
        reopen(&reopened);
    });
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
fn check_recipe(argv: &[String], golden: &Path, seed: &Path) {
    assert!(argv.windows(2).any(|pair| pair == ["-accel", "kvm"]));
    let media = argv
        .windows(2)
        .filter(|pair| pair[0] == "-blockdev")
        .map(|pair| serde_json::from_str::<serde_json::Value>(&pair[1]).unwrap())
        .collect::<Vec<_>>();
    let disk = media
        .iter()
        .find(|item| item["node-name"] == "guestdisk")
        .unwrap();
    assert_eq!(disk["backing"], "golden");
    assert_eq!(
        disk["file"]["filename"],
        seed.with_file_name("disk.qcow2").to_str().unwrap()
    );
    for (node, path) in [("golden", golden), ("seed", seed)] {
        assert!(media.iter().any(|item| item["node-name"] == node
            && item["file"]["filename"] == path.to_str().unwrap()
            && item["read-only"] == true));
    }
}

fn prune_receipts(case: &Case<'_>, committed: &CommittedClone) {
    case.store().transact(|db| {
        db.execute(
            "DELETE FROM vm_operations WHERE status<>0 AND valid_through_ms<?1",
            [NOW + RETRY_WINDOW_MS + 1],
        )?;
        db.execute(
            "WITH RECURSIVE receipt(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM receipt WHERE n<128)
             INSERT INTO activity(vm,action,principal,started_ms,status,finished_ms,terminal_order,actor)
             SELECT ?1,3,?2,?3,1,?3,n+100,'agent' FROM receipt",
            params![case.vm, OWNER, NOW],
        )?;
        crate::store::vm::prune(db)?;
        assert_eq!(crate::store::vm::count(db, "SELECT count(*) FROM activity WHERE id=?1", [committed.activity])?, 0);
        assert_eq!(crate::store::vm::count(db, "SELECT count(*) FROM vm_operations WHERE operation_id=?1", [committed.operation])?, 0);
        Ok(())
    }).unwrap();
}

#[test]
fn boot_refuses_wrong_owner_provenance_parent_member_and_expired_lease() {
    run_case(|case| {
        let session = case.clone.begin_preparation(case.writer, NOW).unwrap();
        let (_, seed) = publish(case, &session);
        let original = case.read(OWNER).unwrap();
        assert!(case.read("another-owner").is_none());
        let mut wrong = original.clone();
        wrong.scope = [0x91; 16];
        assert!(case.open(&wrong, case.root).is_err());
        wrong.scope = original.scope;
        wrong.request = [0x92; 16];
        assert!(case.open(&wrong, case.root).is_err());
        let duplicate = private_temp();
        let wrong_slot = slot_path(duplicate.path(), session.key().generation).unwrap();
        fs::create_dir(&wrong_slot).unwrap();
        for role in [
            PreparationLeaf::Seed,
            PreparationLeaf::Vars,
            PreparationLeaf::Disk,
        ] {
            let leaf = role.name();
            fs::copy(seed.path.with_file_name(leaf), wrong_slot.join(leaf)).unwrap();
        }
        assert!(case.open(&original, duplicate.path()).is_err());

        let vars = seed.path.with_file_name(PreparationLeaf::Vars.name());
        let saved = vars.with_extension("original");
        fs::rename(&vars, &saved).unwrap();
        fs::copy(&saved, &vars).unwrap();
        assert!(case.open(&original, case.root).is_err());
        fs::remove_file(&vars).unwrap();
        fs::rename(&saved, &vars).unwrap();
        case.open(&original, case.root).unwrap();

        let checkpoint = replace_disk_incarnation(case, original.scope);
        assert!(case.open(&original, case.root).is_err());
        case.store()
            .transact(|db| {
                db.execute(
                    "UPDATE linux_test_preparation_v1 SET disk=?2 WHERE scope_id=?1",
                    params![original.scope, checkpoint],
                )?;
                Ok(())
            })
            .unwrap();

        set_utc(case, expiry() - 1);
        case.open(&original, case.root).unwrap();
        assert!(
            case.writer
                .with_first_boot(case.controller, &original, case.root, |_, _, _| {
                    set_utc(case, expiry());
                    Ok(())
                },)
                .is_err()
        );
        assert!(case.read(OWNER).is_none());
        assert!(case.open(&original, case.root).is_err());
    });
}

fn replace_disk_incarnation(case: &Case<'_>, scope: Id) -> Vec<u8> {
    case.store()
        .transact(|db| {
            let original: Vec<u8> = db.query_row(
                "SELECT disk FROM linux_test_preparation_v1 WHERE scope_id=?1",
                [scope],
                |row| row.get(0),
            )?;
            let mut stale = original.clone();
            stale[36] ^= 1;
            db.execute(
                "UPDATE linux_test_preparation_v1 SET disk=?2 WHERE scope_id=?1",
                params![scope, stale],
            )?;
            Ok(original)
        })
        .unwrap()
}

fn expiry() -> i64 {
    NOW + i64::try_from(DEFAULT_LEASE_SECONDS).unwrap() * 1000
}

fn set_utc(case: &Case<'_>, now: i64) {
    case.clock.0.lock().unwrap().utc_ms = now;
}

#[test]
fn release_of_the_current_boot_does_not_prove_the_next_boots_media() {
    run_case(|case| {
        let session = case.clone.begin_preparation(case.writer, NOW).unwrap();
        let (_, seed) = publish(case, &session);
        let committed = case.read(OWNER).unwrap();
        let vars = seed.path.with_file_name(PreparationLeaf::Vars.name());
        let original = fs::read(&vars).unwrap();
        fs::write(&vars, vec![0; original.len()]).unwrap();
        assert!(case.open(&committed, case.root).is_err());
        fs::write(&vars, &original).unwrap();
        case.open(&committed, case.root).unwrap();

        let boot = start_prepared(case.controller, &session, case.vm, 2);
        fs::write(&vars, vec![0; original.len()]).unwrap();
        assert!(case.open(&committed, case.root).is_err());
        let released = stop_owner(case.controller, case.vm, boot, 3);
        case.custody.released_boot.set(Some(boot));
        session.settle_boot_release(released).unwrap();
        assert_eq!(case.read(OWNER), Some(committed.clone()));
        assert!(case.open(&committed, case.root).is_err());

        fs::write(vars, original).unwrap();
        assert!(case.open(&committed, case.root).is_err());
        assert_eq!(
            case.writer.charged_bytes().unwrap(),
            case.clone.disk.total().unwrap()
        );
    });
}

#[test]
fn publication_checks_worker_and_deadline_equality_on_entry_and_after_verification() {
    run_case(|case| {
        let session = case.clone.begin_preparation(case.writer, NOW).unwrap();
        let (media, pair, seed) = case.prepare(&session);
        let worker = &case.clone.worker;
        let stale = PendingOperation::for_test(worker.activity_id(), worker.deadline());
        assert!(
            case.controller
                .with_linked_clone_effect(
                    &stale,
                    case.clone.operation.id,
                    case.clone.slots,
                    case.clone.disk,
                    |_, _, _| panic!("stale worker observed storage"),
                    |_| -> Result<()> { panic!("stale worker entered publication") },
                )
                .is_err()
        );
        let initial = case.clock.now();
        for expired in [
            ClockReading {
                monotonic: worker.deadline(),
                ..initial
            },
            ClockReading {
                utc_ms: expiry(),
                ..initial
            },
        ] {
            for on_entry in [true, false] {
                *case.clock.0.lock().unwrap() = if on_entry { expired } else { initial };
                *case.custody.after_pin.borrow_mut() = Some((case.clock.clone(), expired));
                assert_eq!(
                    case.clone
                        .finish_preparation(case.writer, &session, &media, pair, seed.pin)
                        .unwrap(),
                    Err(Refusal::Expired)
                );
                assert_eq!(case.custody.after_pin.borrow().is_some(), on_entry);
                let _unused = case.custody.after_pin.borrow_mut().take();
                assert_unpublished(case);
            }
        }
        *case.clock.0.lock().unwrap() = initial;
        assert_eq!(
            case.clone
                .finish_preparation(case.writer, &session, &media, pair, seed.pin)
                .unwrap(),
            Ok(())
        );
    });
}

#[test]
fn provenance_conflict_rolls_back_publication_and_keeps_the_charge() {
    run_case(|case| {
        let session = case.clone.begin_preparation(case.writer, NOW).unwrap();
        let (media, pair, seed) = case.prepare(&session);
        case.store()
            .transact(|db| {
                db.execute(
                    "INSERT INTO linux_test_clone_origin
                 SELECT a.generation,a.activity_id,?1,o.principal,o.request_key,a.scope_id,v.template,?2,
                        a.object_key,a.vars_key,c.persistent,c.staging,?3,?4,?5,?6,?7,?8,?9
                 FROM linux_test_allocation_v1 a
                 JOIN vm_instances v ON v.id=a.vm
                 JOIN vm_operations o ON o.operation_id=a.operation
                 JOIN vm_disk_claims c ON c.activity_id=a.activity_id",
                    params![
                        [0x71_u8; 16],
                        [0x72_u8; 16],
                        case.clone.disk.images,
                        pair[0].pin.size,
                        pair[1].pin.size,
                        pair[0].pin.sha256,
                        pair[1].pin.sha256,
                        seed.pin.size,
                        seed.pin.sha256,
                    ],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            case.clone
                .finish_preparation(case.writer, &session, &media, pair, seed.pin)
                .is_err()
        );
        assert_unpublished(case);
        case.store()
            .transact(|db| {
                db.execute("DELETE FROM linux_test_clone_origin", [])?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            case.clone
                .finish_preparation(case.writer, &session, &media, pair, seed.pin)
                .unwrap(),
            Ok(())
        );
        case.open(&case.read(OWNER).unwrap(), case.root).unwrap();
    });
}

fn assert_unpublished(case: &Case<'_>) {
    case.store()
        .read_only(|db| {
            assert_eq!(
                crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM linux_test_allocation_v1 a
             JOIN vm_generations g ON g.id=a.held_generation
             JOIN vm_operations o ON o.operation_id=a.operation
             WHERE a.operation=?1 AND a.state='preparing' AND g.active=0 AND o.status=0",
                    [case.clone.operation.id],
                )?,
                1
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(
        case.writer.charged_bytes().unwrap(),
        case.clone.disk.total().unwrap()
    );
}

#[test]
fn v19_upgrade_preserves_a_prepared_hold_without_inventing_launch_origin() {
    let state = private_temp();
    run_case_in(state.path(), LAUNCH_DISK, "slots", |case| {
        let session = case.clone.begin_preparation(case.writer, NOW).unwrap();
        let (_, pair, _) = case.prepare(&session);
        assert_eq!(
            case.clone
                .while_authorized(
                    case.writer.enrollment,
                    case.writer.held,
                    |_| Ok(0),
                    |db| { session.finish(db, case.clone.slots, pair, None, || Ok(NOW)) }
                )
                .unwrap(),
            Ok(())
        );
        case.store()
            .transact(|db| {
                db.execute_batch(crate::store::vm::linux_test::DROP_V26)?;
                db.execute_batch(crate::store::vm::linux_test::DROP_V25)?;
                db.execute_batch(crate::store::vm::linux_test::DROP_V24)?;
                db.execute_batch(crate::store::vm::linux_test::DROP_V23)?;
                db.execute_batch(crate::store::vm::installed_linux::DROP_V22)?;
                db.execute_batch(crate::store::vm::linux_committed::DROP_V20)?;
                db.execute_batch(
                    "ALTER TABLE linux_test_allocation_v1 DROP COLUMN flat_cleanup_owner",
                )?;
                db.pragma_update(None, "user_version", 19)?;
                Ok(())
            })
            .unwrap();
    });
    let store = VmStore::open(state.path(), NOW).unwrap();
    store
        .read_only(|db| {
            let (persistent, staging) = db.query_row(
                "SELECT c.persistent,c.staging FROM vm_disk_claims c
             JOIN linux_test_allocation_v1 a ON a.activity_id=c.activity_id
             JOIN vm_generations g ON g.id=a.held_generation
             WHERE a.state='prepared' AND a.recovering=0 AND g.active=1",
                [],
                |row| Ok((row.get::<_, u64>(0)?, row.get::<_, u64>(1)?)),
            )?;
            assert_eq!(
                (persistent, staging),
                (LAUNCH_DISK.persistent().unwrap(), LAUNCH_DISK.staging)
            );
            assert_eq!(
                crate::store::vm::count(db, "PRAGMA user_version", [])?,
                i64::from(VmStore::SCHEMA_VERSION)
            );
            assert_eq!(
                db.query_row(
                    "SELECT flat_cleanup_owner FROM linux_test_allocation_v1",
                    [],
                    |row| row.get::<_, Option<i64>>(0),
                )?,
                None
            );
            assert_eq!(
                crate::store::vm::count(db, "SELECT count(*) FROM linux_test_clone_origin", [])?,
                0
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn publication_refuses_an_overlay_with_an_unenrolled_backing() {
    run_case(|case| {
        let session = case.clone.begin_preparation(case.writer, NOW).unwrap();
        let (media, pair, seed) = case.prepare_using(&session, case.assets.golden_asset());
        assert_eq!(
            case.clone
                .finish_preparation(case.writer, &session, &media, pair, seed.pin)
                .unwrap(),
            Err(Refusal::CleanupUnconfirmed)
        );
        assert_unpublished(case);
        assert_eq!(
            case.store()
                .read_only(|db| {
                    crate::store::vm::count(db, "SELECT count(*) FROM linux_test_clone_origin", [])
                })
                .unwrap(),
            0
        );
    });
}

#[test]
fn publication_refuses_virtual_media_larger_than_the_retained_image_budget() {
    let state = private_temp();
    run_case_in(state.path(), DISK, "slots", |case| {
        let session = case.clone.begin_preparation(case.writer, NOW).unwrap();
        let (media, pair, seed) = case.prepare(&session);
        assert!(pair[0].pin.size + pair[1].pin.size <= DISK.images);
        assert_eq!(
            case.clone
                .finish_preparation(case.writer, &session, &media, pair, seed.pin)
                .unwrap(),
            Err(Refusal::Disk)
        );
        assert_unpublished(case);
        assert_eq!(
            case.store()
                .read_only(|db| {
                    crate::store::vm::count(db, "SELECT count(*) FROM linux_test_clone_origin", [])
                })
                .unwrap(),
            0
        );
    });
}

#[test]
fn publication_refuses_a_preparation_anchor_with_a_comma() {
    let state = private_temp();
    run_case_in(state.path(), LAUNCH_DISK, "arx,quota", |case| {
        let session = case.clone.begin_preparation(case.writer, NOW).unwrap();
        let (media, pair, seed) = case.prepare(&session);
        assert!(media.fits_first_boot(VmPolicy::default().disk_cap, LAUNCH_DISK.images));
        assert_eq!(
            case.clone
                .finish_preparation(case.writer, &session, &media, pair, seed.pin)
                .unwrap(),
            Err(Refusal::CleanupUnconfirmed)
        );
        assert_unpublished(case);
        assert_eq!(
            case.store()
                .read_only(|db| {
                    crate::store::vm::count(db, "SELECT count(*) FROM linux_test_clone_origin", [])
                })
                .unwrap(),
            0
        );
    });
}

#[test]
fn restart_rechecks_mutated_media_and_commits_one_new_boot_epoch() {
    use std::io::Write;

    run_case(|case| {
        let session = case.clone.begin_preparation(case.writer, NOW).unwrap();
        let (_, seed) = publish(case, &session);
        let committed = case.read(OWNER).unwrap();
        let first = start_prepared(case.controller, &session, case.vm, 2);
        let released = stop_owner(case.controller, case.vm, first, 3);
        assert!(session.settle_boot_release(released).is_err());

        let vars = seed.path.with_file_name(PreparationLeaf::Vars.name());
        let disk = seed.path.with_file_name(PreparationLeaf::Disk.name());
        let vars_mutated = vec![0x2a; fs::read(&vars).unwrap().len()];
        fs::write(&vars, &vars_mutated).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(&disk)
            .unwrap()
            .write_all(&[0x53; 512])
            .unwrap();

        let read_epoch = || {
            case.store()
                .read_only(|db| crate::store::vm::linux_test::current_boot(db, committed.scope))
                .unwrap()
                .unwrap()
        };
        let restart = |previous, next| {
            case.writer.checkpoint_restart(
                case.controller,
                &committed,
                case.root,
                previous,
                next,
                |files, _, _| {
                    assert_eq!(case.workspace.held_metadata_permits.get(), 1);
                    assert!(
                        !committed.pair[0]
                            .pin
                            .verify(&files.disk, committed.pair[0].pin.size)?
                    );
                    assert!(
                        !committed.pair[1]
                            .pin
                            .verify(&files.vars, committed.pair[1].pin.size)?
                    );
                    Ok(())
                },
            )
        };

        // A syntactically valid candidate cannot turn an unsettled stop into a new boot.
        let mut next = first.request;
        next.boot[0] ^= 1;
        assert!(restart(first, next).is_err());
        assert_eq!(read_epoch(), first);
        case.custody.released_boot.set(Some(first));
        session.settle_boot_release(released).unwrap();

        let pending = admit_run_action(case.controller, case.vm, Operation::Start, 4);
        let next = fixture_boot_request(case.controller, &pending, 4);
        assert!(session.register_boot(next).is_err());
        let mut stale = first;
        stale.request.worker[0] ^= 1;
        assert!(restart(stale, next).is_err());

        // Same bytes on a replacement inode cannot stand in for the retained VARS.
        let saved = vars.with_extension("original");
        fs::rename(&vars, &saved).unwrap();
        fs::copy(&saved, &vars).unwrap();
        assert!(restart(first, next).is_err());
        fs::remove_file(&vars).unwrap();
        fs::rename(saved, &vars).unwrap();

        // Change the backing name on the retained disk, keeping its inode and length.
        let disk_mutated = fs::read(&disk).unwrap();
        let backing = u64::from_be_bytes(disk_mutated[8..16].try_into().unwrap());
        let mut substituted = disk_mutated.clone();
        substituted[usize::try_from(backing).unwrap()] ^= 1;
        fs::write(&disk, substituted).unwrap();
        assert!(restart(first, next).is_err());
        fs::write(&disk, disk_mutated).unwrap();

        let (second, ()) = restart(first, next).unwrap();
        assert_eq!(second.epoch, first.epoch + 1);
        assert_ne!(second.request.boot, first.request.boot);
        assert_ne!(second.request.worker, first.request.worker);
        assert_ne!(second.request.transport, first.request.transport);
        assert_eq!(read_epoch(), second);
        assert!(restart(first, next).is_err());
        assert_eq!(
            case.controller
                .finish(&pending, Completion::Succeeded)
                .unwrap(),
            Status::Succeeded
        );
        let released = stop_owner(case.controller, case.vm, second, 5);
        case.custody.released_boot.set(Some(second));
        session.settle_boot_release(released).unwrap();
        assert_eq!(
            case.writer.charged_bytes().unwrap(),
            case.clone.disk.total().unwrap()
        );
    });
}

#[test]
fn restart_holds_metadata_permit_until_sqlite_publishes_the_next_epoch() {
    use crate::store::vm::linux_test::current_boot;
    use std::rc::Rc;

    run_case(|case| {
        let session = case.clone.begin_preparation(case.writer, NOW).unwrap();
        publish(case, &session);
        let committed = case.read(OWNER).unwrap();
        let first = start_prepared(case.controller, &session, case.vm, 2);
        let released = stop_owner(case.controller, case.vm, first, 3);
        case.custody.released_boot.set(Some(first));
        session.settle_boot_release(released).unwrap();
        let pending = admit_run_action(case.controller, case.vm, Operation::Start, 4);
        let next = fixture_boot_request(case.controller, &pending, 4);
        let reader = case
            .store()
            .read_only(|db| {
                Ok(rusqlite::Connection::open_with_flags(
                    db.path().unwrap(),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?)
            })
            .unwrap();
        let scope = committed.scope;
        assert_eq!(current_boot(&reader, scope).unwrap(), Some(first));
        let observed = Rc::new(Cell::new(None));
        let at_release = Rc::clone(&observed);
        *case.workspace.on_metadata_release.borrow_mut() = Some(Box::new(move || {
            // An independent connection can see the new epoch only after
            // the writer has committed. Observe exactly when the permit drops.
            at_release.set(current_boot(&reader, scope).unwrap());
        }));

        let (second, ()) = case
            .writer
            .checkpoint_restart(
                case.controller,
                &committed,
                case.root,
                first,
                next,
                |_, _, _| {
                    assert_eq!(case.workspace.held_metadata_permits.get(), 1);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(observed.get(), Some(second));
        assert_eq!(case.workspace.held_metadata_permits.get(), 0);
    });
}
