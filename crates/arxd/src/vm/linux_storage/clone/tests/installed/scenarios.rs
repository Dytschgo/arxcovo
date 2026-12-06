#![forbid(unsafe_code)]

use super::*;
use crate::store::vm::linux_committed::proof::CommittedClone;
use crate::vm::{
    linux_storage::preparation::boot::BootFiles,
    template::linux_prepare::{PinnedAsset, PreparedArtifact, tests::stage_fixture_seed},
};

const CHARGE: DiskClaim = DiskClaim {
    images: 32 * MIB,
    ..DISK
};

struct Case<'a> {
    fixture: &'a Fixture,
    controller: VmController<TestClock>,
    clock: TestClock,
    enrollment: Enrollment<'a>,
    template: Id,
    golden: PairSlots,
    proof: [ArtifactEvidence; 2],
    assets: RunnerAssets,
}

impl<'a> Case<'a> {
    fn new(fixture: &'a Fixture, paths: &'a [PathBuf; 3]) -> Self {
        let clock = controller_clock();
        let controller =
            VmController::open(fixture.state.path(), VmPolicy::default(), clock.clone()).unwrap();
        let assets = RunnerAssets::new();
        let mut enrollment = fixture.enrollment(paths);
        let (template, golden, proof) = seal_with_pair(&controller, |slots| {
            launch::stage_golden(&assets, &enrollment, slots)
        });
        enrollment.golden_pins = proof.map(|item| item.pin);
        Self {
            fixture,
            controller,
            clock,
            enrollment,
            template,
            golden,
            proof,
            assets,
        }
    }

    fn store(&self) -> &crate::store::vm::VmStore {
        self.controller.compose_store()
    }

    fn reserve(
        &self,
        writer: &StorageWriter<'_, NativeWriter<'_>>,
    ) -> Result<Result<StorageAdmission<'_, TestClock>, Refusal>> {
        writer.reserve_clone(
            &self.controller,
            Request {
                disk: CHARGE,
                ..clone_request(1, self.template)
            },
            HOST,
            RESOURCES,
            self.golden,
            self.proof,
        )
    }

    fn fresh(
        &self,
        writer: &StorageWriter<'_, NativeWriter<'_>>,
    ) -> Box<ReservedClone<'_, TestClock>> {
        match self.reserve(writer).unwrap().unwrap() {
            StorageAdmission::Fresh(clone) => clone,
            StorageAdmission::Existing(_) => panic!("fixture request already exists"),
        }
    }

    fn vm(&self) -> Id {
        self.store()
            .read_only(|db| {
                Ok(
                    db.query_row("SELECT vm FROM linux_test_allocation_v1", [], |row| {
                        row.get(0)
                    })?,
                )
            })
            .unwrap()
    }

    fn owner(&self, allocation: Allocation) -> ReleaseOwner {
        disposal_owner(
            &self.fixture.connect().unwrap(),
            allocation.operation,
            SCOPE,
        )
        .unwrap()
        .unwrap()
    }

    fn replace_owner(&self, old: ReleaseOwner, action: Action) -> i64 {
        self.store()
            .transact(|db| {
                let vm: Id =
                    db.query_row("SELECT vm FROM linux_test_allocation_v1", [], |row| {
                        row.get(0)
                    })?;
                let replacement = crate::store::vm::activity(db, "arxd", vm, action, NOW)?;
                db.execute(
                    "UPDATE vm_instances SET cleanup_id=?1 WHERE id=?2 AND cleanup_id=?3",
                    params![replacement, vm, old.activity],
                )?;
                Ok(replacement)
            })
            .unwrap()
    }

    fn restore_owner(&self, owner: ReleaseOwner, replacement: i64) {
        self.store()
            .transact(|db| {
                assert_eq!(
                    db.execute(
                        "UPDATE vm_instances SET cleanup_id=?1 WHERE cleanup_id=?2",
                        params![owner.activity, replacement]
                    )?,
                    1
                );
                Ok(())
            })
            .unwrap();
    }
}

fn run_case(run: impl FnOnce(&Case<'_>)) {
    let fixture = Fixture::new();
    let paths = ["work", "outer", "golden"].map(|part| fixture.data.path().join(part));
    run(&Case::new(&fixture, &paths));
}

#[test]
fn fresh_reservation_binds_the_original_epoch_and_refuses_foreign_effects() {
    run_case(|case| {
        let backend = case.fixture.custody(&case.enrollment, None);
        let mut writer =
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .unwrap();
        let before = writer.epoch();
        let fresh = case.fresh(&writer);
        let allocation = fresh.allocation();
        assert_eq!(case.fixture.bound_epoch.get(), Some(before));
        assert_eq!(fresh.epoch, before);
        let scope = writer.guard.select_scope(allocation).unwrap();
        let foreign = Allocation {
            vars: [0xfe; 16],
            ..allocation
        };
        assert!(writer.guard.bind_reservation(before, foreign).is_err());
        assert!(writer.guard.check_scope(foreign, scope).is_err());
        assert!(
            writer
                .plan(before, foreign, CHARGE.total().unwrap())
                .is_err()
        );
        fresh.allocate_disk(&mut writer, b"first write").unwrap();
        assert_eq!(writer.epoch(), before);
        let disk = flat_path(case, allocation);
        assert_eq!(fs::read(disk).unwrap(), b"first write");
    });
}

#[test]
fn live_observer_loss_and_unexpected_initial_charge_close_effects() {
    run_case(|case| {
        let backend = case.fixture.custody(&case.enrollment, None);
        case.fixture.hidden_bytes.set(512);
        assert!(
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .is_err()
        );
        case.fixture.hidden_bytes.set(0);
        let writer =
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .unwrap();
        case.fixture.hidden_bytes.set(512);
        assert!(matches!(
            case.reserve(&writer).unwrap(),
            Err(Refusal::DiskCeilingUnverified)
        ));
        assert!(writer.outstanding().unwrap().is_none());
        assert!(writer.check(writer.epoch()).is_err());
    });
    run_case(|case| {
        let backend = case.fixture.custody(&case.enrollment, None);
        let mut writer =
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .unwrap();
        let clone = case.fresh(&writer);
        let allocation = clone.allocation();
        writer
            .plan(clone.epoch, allocation, CHARGE.total().unwrap())
            .unwrap();
        let (file, identity) = clone
            .run_effect(&mut writer, 1, |writer, db| {
                writer.stage(db, clone.epoch, allocation)
            })
            .unwrap();
        writer.identify(clone.epoch, allocation, identity).unwrap();
        writer
            .intend_publish(clone.epoch, allocation, identity)
            .unwrap();
        case.fixture.observer_down.set(true);
        assert!(
            clone
                .run_effect(&mut writer, 0, |writer, db| {
                    writer.publish(db, clone.epoch, allocation, file, identity)
                })
                .is_err()
        );
        assert!(!flat_path(case, allocation).exists());
        case.fixture.observer_down.set(false);
        assert!(writer.check(writer.epoch()).is_err());
    });
    run_case(|case| {
        let backend = case.fixture.custody(&case.enrollment, None);
        let mut writer =
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .unwrap();
        let clone = case.fresh(&writer);
        let allocation = clone.allocation();
        writer
            .plan(clone.epoch, allocation, CHARGE.total().unwrap())
            .unwrap();
        let (file, identity) = clone
            .run_effect(&mut writer, 1, |writer, db| {
                writer.stage(db, clone.epoch, allocation)
            })
            .unwrap();
        writer.identify(clone.epoch, allocation, identity).unwrap();
        writer
            .intend_publish(clone.epoch, allocation, identity)
            .unwrap();
        clone
            .run_effect(&mut writer, 0, |writer, db| {
                writer.publish(db, clone.epoch, allocation, file, identity)
            })
            .unwrap();
        case.fixture.hidden_bytes.set(512);
        assert!(
            clone
                .run_effect(&mut writer, 0, |writer, db| writer.write(
                    db,
                    clone.epoch,
                    allocation,
                    identity,
                    b"forbidden"
                ))
                .is_err()
        );
        assert!(fs::read(flat_path(case, allocation)).unwrap().is_empty());
    });
}

#[test]
fn flat_cleanup_reuses_the_designated_owner_after_committed_intent() {
    run_case(|case| {
        let allocation;
        {
            let backend = case.fixture.custody(&case.enrollment, None);
            let mut writer =
                StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                    .unwrap();
            let clone = case.fresh(&writer);
            allocation = clone.allocation();
            clone.allocate_disk(&mut writer, b"recovery").unwrap();
            case.fixture.interrupt_unlink.set(true);
            assert!(writer.recover(allocation, NOW).is_err());
            assert!(flat_path(case, allocation).is_file());
        }
        let owner = case.owner(allocation);
        let intent = case
            .store()
            .read_only(|db| {
                Ok(db.query_row(
                    "SELECT flat_cleanup_owner,dispose_intent FROM linux_test_allocation_v1",
                    [],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?)),
                )?)
            })
            .unwrap();
        assert_eq!(intent, (owner.activity, true));
        let backend = case.fixture.custody(&case.enrollment, Some(allocation));
        let mut writer =
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .unwrap();
        let replacement = case.replace_owner(owner, Action::Recover);
        assert!(writer.recover(allocation, NOW).is_err());
        assert!(flat_path(case, allocation).is_file());
        assert_ne!(writer.charged_bytes().unwrap(), 0);
        case.restore_owner(owner, replacement);
        writer.recover(allocation, NOW).unwrap();
        assert!(!flat_path(case, allocation).exists());
        assert_eq!(writer.charged_bytes().unwrap(), 0);
        writer.recover(allocation, NOW).unwrap();
    });
}

#[test]
fn a_different_prior_boot_cannot_authorize_recovery_on_the_same_journal() {
    run_case(|case| {
        let allocation;
        {
            let backend = case.fixture.custody(&case.enrollment, None);
            let mut writer =
                StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                    .unwrap();
            let clone = case.fresh(&writer);
            allocation = clone.allocation();
            clone
                .allocate_disk(&mut writer, b"retained across boot")
                .unwrap();
        }
        let paths = ["work", "outer", "golden"].map(|part| case.fixture.data.path().join(part));
        case.fixture.enrollment_boot.set(BOOT_B);
        let mut current = case.fixture.enrollment(&paths);
        current.golden_pins = case.enrollment.golden_pins;
        assert_eq!(current.journal_binding(), case.enrollment.journal_binding());
        let backend = case.fixture.custody(&current, Some(allocation));
        assert!(StorageWriter::acquire(case.store(), &current, case.fixture, &&backend).is_err());
        assert!(
            StorageWriter::recover_previous_boot(
                case.store(),
                &current,
                case.fixture,
                &&backend,
                allocation,
                NOW
            )
            .is_err()
        );
        assert!(flat_path(case, allocation).is_file());
        case.fixture.prior_boot.set(BOOT);
        StorageWriter::recover_previous_boot(
            case.store(),
            &current,
            case.fixture,
            &&backend,
            allocation,
            NOW,
        )
        .unwrap();
        assert!(!flat_path(case, allocation).exists());
    });
}

fn flat_path(case: &Case<'_>, allocation: Allocation) -> PathBuf {
    case.fixture
        .anchor()
        .join(format!("{}.disk", hex::encode(allocation.key)))
}

type Session<'s, 'w> = preparation::PreparationSession<'s, 'w, NativeWriter<'w>>;

struct ObserveSeed<'a, 's, 'w> {
    anchor: &'a Path,
    session: &'a Session<'s, 'w>,
    mode: Cell<Option<u32>>,
}

impl PreparationJournal for ObserveSeed<'_, '_, '_> {
    fn checkpoint(&self, key: PreparationKey, change: Checkpoint) -> io::Result<()> {
        if matches!(change, Checkpoint::Leaf(PreparationLeaf::Seed, _)) {
            let seed = slot_path(self.anchor, key.generation)
                .unwrap()
                .join(PreparationLeaf::Seed.name());
            self.mode.set(Some(mode(&seed)));
        }
        self.session.checkpoint(key, change)
    }
}

impl PreparationEffects for ObserveSeed<'_, '_, '_> {
    fn effect(
        &self,
        key: PreparationKey,
        run: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        self.session.effect(key, run)
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().mode() & 0o7777
}

fn prepare(
    case: &Case<'_>,
    session: &Session<'_, '_>,
    golden_disk: Id,
) -> (PreparedClone, [ArtifactEvidence; 2], PreparedArtifact) {
    let anchor = case.fixture.anchor();
    let probe = ObserveSeed {
        anchor: &anchor,
        session,
        mode: Cell::new(None),
    };
    let slot = TestSlot::create(&anchor, session.key(), &probe).unwrap();
    let seed = stage_fixture_seed(&slot);
    assert_eq!(probe.mode.get(), Some(0o600));
    assert_eq!(mode(&seed.path), 0o400);
    let backing = case.enrollment.golden_disk_path(golden_disk);
    let media = slot
        .prepare_clone(
            PinnedAsset {
                root: case.enrollment.paths.golden,
                relative: backing.strip_prefix(case.enrollment.paths.golden).unwrap(),
                pin: Some(case.enrollment.golden_pins[0]),
            },
            case.assets.vars_asset(),
            limits(),
            write_overlay,
        )
        .unwrap();
    let parent = open_directory(seed.path.parent().unwrap()).unwrap();
    let pair = media
        .pair()
        .map(|artifact| launch::artifact_evidence(&artifact.path, &parent, artifact.pin));
    (media, pair, seed)
}

#[test]
fn exact_inode_boundary_completes_all_four_objects_and_resumes_prepared_disposal() {
    run_case(|case| {
        let allocation;
        let owner;
        let slot;
        {
            let backend = case.fixture.custody(&case.enrollment, None);
            let writer =
                StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                    .unwrap();
            let clone = case.fresh(&writer);
            allocation = clone.allocation();
            let session = clone.begin_preparation(&writer, NOW).unwrap();
            let (_, _, seed) = prepare(case, &session, clone.golden_disk);
            slot = seed.path.parent().unwrap().to_owned();
            assert_eq!(case.fixture.usage().unwrap().live_objects, 5);
            let edges = case.fixture.inode_edges.borrow();
            for edge in [(4100, 4), (4099, 3), (4098, 2), (4097, 1), (4096, 0)] {
                assert!(edges.contains(&edge), "missing edge {edge:?}");
            }
            assert!(
                edges
                    .iter()
                    .all(|&(free, remaining)| free - remaining == 4096)
            );
            let key = session.key();
            assert!(
                disposal_owner(
                    &case.fixture.connect().unwrap(),
                    allocation.operation,
                    SCOPE
                )
                .unwrap()
                .is_none()
            );
            let CleanupClaim::Released(mut cleanup) = session.claim_released(key).unwrap() else {
                panic!("the new owner must be committed before verification");
            };
            owner = case.owner(allocation);
            let step = DisposalProgress::Leaf(PreparationLeaf::Seed);
            cleanup.begin_disposal(step).unwrap();
            let replacement = case.replace_owner(owner, Action::Recover);
            assert!(
                cleanup
                    .disposal_effect(step, &mut || panic!("wrong cleanup owner unlinked"))
                    .is_err()
            );
            case.restore_owner(owner, replacement);
            // Simulate losing the writer after persisting intent but before unlink.
        }

        let backend = case.fixture.custody(&case.enrollment, Some(allocation));
        let writer =
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .unwrap();
        let session = preparation::PreparationSession::new(&writer, allocation, NOW);
        assert_eq!(case.owner(allocation), owner);
        assert!(slot.join(PreparationLeaf::Seed.name()).is_file());
        assert_eq!(
            recover_interrupted(&case.fixture.anchor(), session.key(), &session),
            InterruptedSlot::Cleared
        );
        assert!(!slot.exists());
        assert_eq!(writer.charged_bytes().unwrap(), 0);
        assert_eq!(case.fixture.usage().unwrap().live_objects, 1);
    });
}

#[test]
fn sealed_seed_runs_through_finish_boot_restart_and_cleanup() {
    run_case(|case| {
        let backend = case.fixture.custody(&case.enrollment, None);
        let writer =
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .unwrap();
        let clone = case.fresh(&writer);
        let session = clone.begin_preparation(&writer, NOW).unwrap();
        let (media, pair, seed) = prepare(case, &session, clone.golden_disk);
        fs::set_permissions(&seed.path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            clone
                .finish_preparation(&writer, &session, &media, pair, seed.pin)
                .unwrap(),
            Err(Refusal::CleanupUnconfirmed),
        );
        fs::set_permissions(&seed.path, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            clone
                .finish_preparation(&writer, &session, &media, pair, seed.pin)
                .unwrap(),
            Ok(())
        );
        let vm = case.vm();
        let committed = case
            .store()
            .read_only(|db| {
                CommittedClone::read(
                    db,
                    OWNER,
                    vm,
                    clone.slots.disk.generation,
                    clone.operation.id,
                    NOW,
                )
            })
            .unwrap()
            .unwrap();
        let anchor = case.fixture.anchor();
        let runtime = case.fixture.runtime();
        let first_recipe = |gid| {
            writer.with_first_boot(&case.controller, &committed, &anchor, |files, _, _| {
                writer
                    .guard
                    .with_runtime_recipe(UID, gid, &runtime, || check_seed(files, &seed))
            })
        };
        first_recipe(GID).unwrap();
        assert!(first_recipe(GID + 1).is_err());
        let alternate = runtime.with_extension("alternate");
        make_directory(&alternate, 0o700);
        assert!(
            writer
                .with_first_boot(&case.controller, &committed, &anchor, |_, _, _| {
                    writer
                        .guard
                        .with_runtime_recipe(UID, GID, &alternate, || -> Result<()> {
                            panic!("a different private runtime directory minted a recipe")
                        })
                })
                .is_err()
        );

        let saved = runtime.with_extension("saved");
        assert!(
            writer
                .with_first_boot(&case.controller, &committed, &anchor, |_, _, _| {
                    writer.guard.with_runtime_recipe(UID, GID, &runtime, || {
                        fs::rename(&runtime, &saved)?;
                        make_directory(&runtime, 0o700);
                        Ok(())
                    })
                })
                .is_err()
        );
        // Replacement invalidates the lease. Restore the held name and reacquire
        // the exact claim rather than reusing the invalidated guard.
        fs::remove_dir(&runtime).unwrap();
        fs::rename(&saved, &runtime).unwrap();
        let allocation = clone.allocation();
        drop(session);
        drop(writer);
        boot_restart_and_dispose(case, allocation, &committed, &seed);
    });
}

fn check_seed(files: &BootFiles, seed: &PreparedArtifact) -> Result<()> {
    assert_eq!(files.seed.metadata()?.mode() & 0o7777, 0o400);
    assert!(seed.pin.verify(&files.seed, seed.pin.size)?);
    Ok(())
}

fn boot_restart_and_dispose(
    case: &Case<'_>,
    allocation: Allocation,
    committed: &CommittedClone,
    seed: &PreparedArtifact,
) {
    let vm = case.vm();
    let anchor = case.fixture.anchor();
    let runtime = case.fixture.runtime();
    let backend = case.fixture.custody(&case.enrollment, Some(allocation));
    let writer =
        StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend).unwrap();
    let session = preparation::PreparationSession::new(&writer, allocation, NOW);
    fs::set_permissions(&seed.path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        writer
            .with_first_boot(
                &case.controller,
                committed,
                &anchor,
                |_, _, _| -> Result<()> { panic!("writable seed came through first boot") }
            )
            .is_err()
    );
    fs::set_permissions(&seed.path, fs::Permissions::from_mode(0o400)).unwrap();
    let running = admit_run_action(&case.controller, vm, Operation::Start, 2);
    let first = session
        .register_boot(fixture_boot_request(&case.controller, &running, 2))
        .unwrap();
    assert_eq!(
        case.controller
            .finish(&running, Completion::Succeeded)
            .unwrap(),
        Status::Succeeded
    );
    let stop = stop_owner(&case.controller, vm, first, 3);
    case.fixture.stopped.set(Some(stop));
    session.settle_boot_release(stop).unwrap();

    let running = admit_run_action(&case.controller, vm, Operation::Start, 4);
    let next = fixture_boot_request(&case.controller, &running, 4);
    let restart = || {
        writer.checkpoint_restart(
            &case.controller,
            committed,
            &anchor,
            first,
            next,
            |files, _, _| {
                writer
                    .guard
                    .with_runtime_recipe(UID, GID, &runtime, || check_seed(files, seed))
            },
        )
    };
    fs::set_permissions(&seed.path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(restart().is_err());
    fs::set_permissions(&seed.path, fs::Permissions::from_mode(0o400)).unwrap();
    let (second, ()) = restart().unwrap();
    assert_eq!(second.epoch, first.epoch + 1);
    assert_eq!(
        case.controller
            .finish(&running, Completion::Succeeded)
            .unwrap(),
        Status::Succeeded
    );
    let stop = stop_owner(&case.controller, vm, second, 5);
    case.fixture.stopped.set(Some(stop));
    session.settle_boot_release(stop).unwrap();

    let expired = lease_expires(&case.controller, vm);
    {
        let mut clock = case.clock.0.lock().unwrap();
        clock.utc_ms = expired;
    }
    case.store()
        .transact(|db| {
            assert_eq!(crate::store::vm::expiry_claims(db, expired)?.len(), 1);
            Ok(())
        })
        .unwrap();
    let cleanup = preparation::PreparationSession::new(&writer, allocation, expired);
    fs::set_permissions(&seed.path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        recover_interrupted(&anchor, cleanup.key(), &cleanup),
        InterruptedSlot::ChargedQuarantine,
    );
    assert!(seed.path.exists());
    fs::set_permissions(&seed.path, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(
        recover_interrupted(&anchor, cleanup.key(), &cleanup),
        InterruptedSlot::Cleared
    );
    assert!(!seed.path.exists());
    assert_eq!(writer.charged_bytes().unwrap(), 0);
}

fn lease_expires(controller: &VmController<TestClock>, vm: Id) -> i64 {
    controller
        .compose_store()
        .read_only(|db| {
            Ok(db.query_row(
                "SELECT expires_ms FROM vm_instances WHERE id=?1",
                [vm],
                |row| row.get(0),
            )?)
        })
        .unwrap()
}
