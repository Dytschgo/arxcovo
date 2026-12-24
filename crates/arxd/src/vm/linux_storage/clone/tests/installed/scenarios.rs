#![forbid(unsafe_code)]

use super::*;
use crate::store::vm::linux_committed::proof::CommittedClone;
use crate::vm::{
    linux_preparation::{DisposalProgress, ReleasedPreparation},
    linux_storage::preparation::boot::BootFiles,
    template::linux_prepare::{PinnedAsset, PreparedArtifact, tests::stage_fixture_seed},
};

#[path = "scenarios/interrupted_p1.rs"]
mod interrupted_p1;
#[path = "scenarios/restart_media.rs"]
mod restart_media;

#[test]
fn checkpointed_unlink_refuses_substitution_and_replays_after_a_lost_reply() {
    use crate::vm::{
        linux_preparation::PreparationLeaf,
        linux_storage::{
            native::effects::prepare_create::{Preparation, SeedIo},
            preparation::PreparationPhase,
        },
    };

    for phase in [PreparationPhase::InProgress, PreparationPhase::Complete] {
        run_case(|case| {
            let backend = case.fixture.custody(&case.enrollment, None);
            let writer =
                StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                    .unwrap();
            let clone = case.fresh(&writer, CloneLayout::Prepared);
            let allocation = clone.allocation();
            let scope = writer.guard.select_scope(allocation).unwrap();
            let prepare = Preparation {
                writer: &writer.guard,
                allocation,
                scope,
            };
            let root = prepare.root().unwrap();
            let slot = prepare.create_slot(root).unwrap();
            let input = case.fixture.data.path().join("seed-input");
            fs::write(&input, b"seed").unwrap();
            let source = File::open(input).unwrap();
            let pin = ArtifactPin {
                size: 4,
                sha256: crate::vm::qualification_record::digest(b"seed"),
            };
            let digest =
                hex::decode("e4bbb11d98143e5b137419c1b42c2e19ae15dc7b4871d4ca12c06833ab633678")
                    .unwrap()
                    .try_into()
                    .unwrap();
            let create = |pin, io| {
                prepare.create_leaf(
                    &[root, slot],
                    PreparationLeaf::Seed,
                    &source,
                    pin,
                    Instant::now() + std::time::Duration::from_secs(3),
                    Some(io),
                )
            };
            let path = case
                .fixture
                .anchor()
                .join(format!("prepare-{}", hex::encode(allocation.generation)));
            let leaf = path.join("cidata.iso");
            for (expected, io) in [
                (pin, SeedIo::EnableFailure),
                (pin, SeedIo::Measurement(None)),
                (pin, SeedIo::Measurement(Some([42; 32]))),
                (
                    ArtifactPin {
                        sha256: [42; 32],
                        ..pin
                    },
                    SeedIo::Measurement(Some(digest)),
                ),
            ] {
                assert!(create(expected, io).is_err());
                assert!(!leaf.exists(), "failed seal left an uncheckpointed seed");
                assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
            }
            let seed = create(pin, SeedIo::Measurement(Some(digest))).unwrap();
            let stat = leaf.metadata().unwrap();
            assert_eq!(stat.mode() & 0o7777, 0o400);
            assert_eq!(stat.nlink(), 1);
            assert!(pin.verify(File::open(&leaf).unwrap(), 4).unwrap());
            let staged = case.fixture.data.path().join("saved-original");
            fs::rename(&leaf, &staged).unwrap();
            fs::write(&leaf, b"replacement").unwrap();
            fs::set_permissions(&leaf, fs::Permissions::from_mode(0o400)).unwrap();
            let members = [root, slot, seed];
            let remove = || {
                writer
                    .guard
                    .remove_checkpoint(allocation, scope, seed.0, &members, phase)
            };
            assert!(remove().is_err());
            assert_eq!(fs::read(&leaf).unwrap(), b"replacement");

            // The first retry sees the original still present. The next
            // retry sees its absence after the same durable checkpoint.
            fs::remove_file(&leaf).unwrap();
            fs::rename(staged, &leaf).unwrap();
            remove().unwrap();
            assert!(!leaf.exists());
            remove().unwrap();
            assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
        });
    }
}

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
        nonce: u8,
        layout: CloneLayout,
    ) -> Result<Result<StorageAdmission<'_, TestClock>, Refusal>> {
        writer.reserve_clone(
            &self.controller,
            Request {
                disk: CHARGE,
                ..clone_request(nonce, self.template)
            },
            HOST,
            RESOURCES,
            (self.golden, self.proof),
            layout,
        )
    }

    fn fresh(
        &self,
        writer: &StorageWriter<'_, NativeWriter<'_>>,
        layout: CloneLayout,
    ) -> Box<ReservedClone<'_, TestClock>> {
        match self.reserve(writer, 1, layout).unwrap().unwrap() {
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
        let fresh = case.fresh(&writer, CloneLayout::Flat);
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
fn nonempty_initial_charge_refuses_admission() {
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
            case.reserve(&writer, 1, CloneLayout::Flat).unwrap(),
            Err(Refusal::UnknownHost)
        ));
        assert!(writer.outstanding().unwrap().is_none());
        assert!(writer.check(writer.epoch()).is_err());
    });
}

#[test]
fn observer_loss_prevents_publish() {
    run_case(|case| {
        let backend = case.fixture.custody(&case.enrollment, None);
        let mut writer =
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .unwrap();
        let clone = case.fresh(&writer, CloneLayout::Flat);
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
}

#[test]
fn unexpected_charge_prevents_write() {
    run_case(|case| {
        let backend = case.fixture.custody(&case.enrollment, None);
        let mut writer =
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .unwrap();
        let clone = case.fresh(&writer, CloneLayout::Flat);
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
            let clone = case.fresh(&writer, CloneLayout::Flat);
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
            let clone = case.fresh(&writer, CloneLayout::Flat);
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
            let clone = case.fresh(&writer, CloneLayout::Prepared);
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
            let record = cleanup.record();
            let survivors: Vec<_> = record
                .slot
                .into_iter()
                .chain(record.leaves.into_iter().flatten())
                .collect();
            cleanup.begin_disposal(step, &survivors).unwrap();
            let replacement = case.replace_owner(owner, Action::Recover);
            assert!(
                cleanup
                    .disposal_effect(step, &survivors, &mut || panic!(
                        "wrong cleanup owner unlinked"
                    ))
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
        let clone = case.fresh(&writer, CloneLayout::Prepared);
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

/// The real launch reserves the registered boot's permission; this fixture never launches.
fn spend_start_permit(case: &Case<'_>, boot: BootEpoch) {
    case.store()
        .transact(|db| {
            crate::store::vm::linux_test::start_permit::settle_for_fixture(
                db,
                boot.request.boot,
                true,
            )
        })
        .unwrap();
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
    spend_start_permit(case, first);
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
    spend_start_permit(case, second);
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

#[test]
fn post_commit_bind_failure_settles_and_releases_the_reservation() {
    for failure in [
        BindFailure::Refused,
        BindFailure::ObserverLost,
        BindFailure::CatalogReader,
    ] {
        run_case(|case| {
            let initial_charge = ledger_bytes(&case.controller);
            let before = case.fixture.custody(&case.enrollment, None);
            let writer =
                StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&before)
                    .unwrap();
            case.fixture.bind_failure.set(Some(failure));
            let failed = case.reserve(&writer, 1, CloneLayout::Prepared);
            let attempted = case.fixture.bind_attempt.get().unwrap();
            if matches!(failure, BindFailure::CatalogReader) {
                let Err(error) = failed else {
                    panic!("active catalog reader should block cleanup commit");
                };
                assert_eq!(
                    error
                        .downcast_ref::<rusqlite::Error>()
                        .and_then(rusqlite::Error::sqlite_error_code),
                    Some(rusqlite::ErrorCode::DatabaseBusy),
                    "{error:#}"
                );
                assert_eq!(
                    ledger_bytes(&case.controller),
                    initial_charge + CHARGE.total().unwrap()
                );
                let status = case
                    .controller
                    .operation_status(OWNER, attempted.operation)
                    .unwrap()
                    .unwrap();
                assert_eq!(status.state, Status::Pending);
                assert_eq!(status.cleanup, None);
                drop(case.fixture.catalog_reader.take().unwrap());
            } else {
                assert!(failed.is_err());
            }
            let StorageAdmission::Existing(replay) = case
                .reserve(&writer, 1, CloneLayout::Prepared)
                .unwrap()
                .unwrap()
            else {
                panic!("bind failure did not leave a receipt");
            };
            assert_eq!(replay.id, attempted.operation);
            assert_eq!(replay.receipt.activity_id, attempted.activity);
            assert_eq!(replay.receipt.status, Status::Failed);
            let status = case
                .controller
                .operation_status(OWNER, replay.id)
                .unwrap()
                .unwrap();
            assert_eq!(status.cleanup, Some("confirmed"));
            assert_eq!(status.failure, Some(crate::vm::FailureReason::CloneFailed));
            assert_eq!(ledger_bytes(&case.controller), initial_charge);
            assert!(writer.outstanding().unwrap().is_none());
            assert_eq!(fs::read_dir(case.fixture.anchor()).unwrap().count(), 0);
            drop(writer);

            case.fixture.observer_down.set(false);
            let after = case.fixture.custody(&case.enrollment, None);
            let writer =
                StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&after)
                    .unwrap();
            assert!(matches!(
                case.reserve(&writer, 2, CloneLayout::Prepared)
                    .unwrap()
                    .unwrap(),
                StorageAdmission::Fresh(_)
            ));
            assert_eq!(
                ledger_bytes(&case.controller),
                initial_charge + CHARGE.total().unwrap()
            );
        });
    }
}

#[test]
fn preparation_refuses_insufficient_group_bytes_with_ample_filesystem_space() {
    check_preparation_headroom(CHARGE.total().unwrap() - 1, 4);
}

#[test]
fn preparation_refuses_insufficient_group_inodes_with_ample_filesystem_space() {
    check_preparation_headroom(CHARGE.total().unwrap(), 3);
}

fn check_preparation_headroom(bytes: u64, objects: u64) {
    run_case(|case| {
        let initial_charge = ledger_bytes(&case.controller);
        case.fixture.claim_headroom.set(Some((bytes, objects)));
        let backend = case.fixture.custody(&case.enrollment, None);
        let writer =
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .unwrap();
        assert!(matches!(
            case.reserve(&writer, 1, CloneLayout::Prepared).unwrap(),
            Err(Refusal::UnknownHost)
        ));
        assert!(case.fixture.inode_edges.borrow().contains(&(4100, 4)));
        assert!(case.fixture.bind_attempt.get().is_none());
        assert!(writer.outstanding().unwrap().is_none());
        assert_eq!(ledger_bytes(&case.controller), initial_charge);
        assert_eq!(fs::read_dir(case.fixture.anchor()).unwrap().count(), 0);
    });
}

#[test]
fn flat_admission_and_creation_fit_exact_group_headroom() {
    run_case(|case| {
        case.fixture
            .claim_headroom
            .set(Some((CHARGE.total().unwrap(), 1)));
        let backend = case.fixture.custody(&case.enrollment, None);
        let mut writer =
            StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                .unwrap();
        let clone = case.fresh(&writer, CloneLayout::Flat);
        clone.allocate_disk(&mut writer, b"one object").unwrap();
        assert!(flat_path(case, clone.allocation()).is_file());
    });
}

#[test]
fn unexplained_quota_bytes_preserve_flat_media_before_and_after_intent() {
    for resumed in [false, true] {
        run_case(|case| {
            let allocation;
            let path;
            {
                let backend = case.fixture.custody(&case.enrollment, None);
                let mut writer =
                    StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                        .unwrap();
                let clone = case.fresh(&writer, CloneLayout::Flat);
                allocation = clone.allocation();
                path = flat_path(case, allocation);
                clone.allocate_disk(&mut writer, b"flat survivor").unwrap();
                if resumed {
                    case.fixture.interrupt_unlink.set(true);
                    assert!(writer.recover(allocation, NOW).is_err());
                }
            }
            let backend = case.fixture.custody(&case.enrollment, Some(allocation));
            let mut writer =
                StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                    .unwrap();
            case.fixture.hidden_bytes.set(512);
            assert!(writer.recover(allocation, NOW).is_err());
            assert_eq!(fs::read(&path).unwrap(), b"flat survivor");
            let intent: bool = case
                .store()
                .read_only(|db| {
                    Ok(db.query_row(
                        "SELECT dispose_intent FROM linux_test_allocation_v1",
                        [],
                        |row| row.get(0),
                    )?)
                })
                .unwrap();
            assert_eq!(intent, resumed);
            assert_eq!(writer.charged_bytes().unwrap(), CHARGE.total().unwrap());
            case.fixture.hidden_bytes.set(0);
            writer.recover(allocation, NOW).unwrap();
            assert!(!path.exists());
        });
    }
}

#[test]
fn unexplained_quota_bytes_preserve_prepared_media_before_and_after_intent() {
    for resumed in [false, true] {
        run_case(|case| {
            let allocation;
            let slot;
            {
                let backend = case.fixture.custody(&case.enrollment, None);
                let writer =
                    StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                        .unwrap();
                let clone = case.fresh(&writer, CloneLayout::Prepared);
                allocation = clone.allocation();
                let session = clone.begin_preparation(&writer, NOW).unwrap();
                let (_, _, seed) = prepare(case, &session, clone.golden_disk);
                slot = seed.path.parent().unwrap().to_owned();
                if resumed {
                    let CleanupClaim::Released(mut cleanup) =
                        session.claim_released(session.key()).unwrap()
                    else {
                        panic!("expected a released preparation");
                    };
                    let record = cleanup.record();
                    let survivors: Vec<_> = record
                        .slot
                        .into_iter()
                        .chain(record.leaves.into_iter().flatten())
                        .collect();
                    cleanup
                        .begin_disposal(DisposalProgress::Leaf(PreparationLeaf::Seed), &survivors)
                        .unwrap();
                }
            }
            let backend = case.fixture.custody(&case.enrollment, Some(allocation));
            {
                let writer =
                    StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                        .unwrap();
                let session = preparation::PreparationSession::new(&writer, allocation, NOW);
                case.fixture.hidden_bytes.set(512);
                assert_eq!(
                    recover_interrupted(&case.fixture.anchor(), session.key(), &session),
                    InterruptedSlot::ChargedQuarantine
                );
                for role in [
                    PreparationLeaf::Seed,
                    PreparationLeaf::Vars,
                    PreparationLeaf::Disk,
                ] {
                    assert!(slot.join(role.name()).is_file());
                }
                let progress: u8 = case
                    .store()
                    .read_only(|db| {
                        Ok(db.query_row(
                            "SELECT progress FROM linux_test_preparation_v1",
                            [],
                            |row| row.get(0),
                        )?)
                    })
                    .unwrap();
                assert_eq!(progress, u8::from(resumed));
                assert_eq!(writer.charged_bytes().unwrap(), CHARGE.total().unwrap());
            }
            case.fixture.hidden_bytes.set(0);
            let writer =
                StorageWriter::acquire(case.store(), &case.enrollment, case.fixture, &&backend)
                    .unwrap();
            let session = preparation::PreparationSession::new(&writer, allocation, NOW);
            assert_eq!(
                recover_interrupted(&case.fixture.anchor(), session.key(), &session),
                InterruptedSlot::Cleared
            );
            assert!(!slot.exists());
        });
    }
}
