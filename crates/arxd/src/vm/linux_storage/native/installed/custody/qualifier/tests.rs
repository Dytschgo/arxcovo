//! The production qualifier custody and writer grants.
//!
//! Both refuse before P1. A journal permit needs the held directory and the current writer of
//! this P1 incarnation. Turnover, withdrawal, a stale store row and a retired custody all
//! refuse. Every qualifier here goes through the production constructor
//! (`InstalledStorageCustody::qualifier` and `CustodyQualifier::hold`) over real held files.
//! Only the fs-verity measurement is replaced, because hosted CI file systems lack it. The
//! cases cover positive qualification, stale-writer refusal, interrupted recovery, release,
//! budget drift and asset substitution.
#![forbid(unsafe_code)]

use super::{
    super::{
        Bound, Call, WriterGrantCell,
        helper::WriterHealth,
        session::{PublishedWriter, WriterBinding},
    },
    *,
};
use crate::{
    service::application::tests::private_temp,
    store::vm::VmStore,
    vm::{
        linux_installed::WriterGrants,
        linux_storage::{clone::writer::WriterEpoch, native::directory_identity},
        linux_test_admission::native::{
            StorageWriterGrant,
            tests::{NOW_MS, seed_writer},
        },
    },
};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    os::unix::fs::FileExt,
    sync::{Arc, Mutex, OnceLock, mpsc},
};

const JOURNAL: [u8; 32] = [0x11; 32];
const BOOT: [u8; 16] = [0x12; 16];
const QEMU: &str = "qemu-system-x86_64";
const BIOS: &str = "bios.bin";
const QEMU_BYTES: &[u8] = b"\x7fELF fixture qemu-system-x86_64 image";
const BIOS_BYTES: &[u8] = b"fixture SeaBIOS firmware";
const GENERATION: u64 = 7;

fn binding(seed: u8, number: i64) -> WriterBinding {
    WriterBinding {
        identity: [seed; 32],
        epoch: WriterEpoch {
            binding: [seed ^ 0x5a; 32],
            number,
        },
        journal: JOURNAL,
        boot: BOOT,
    }
}

fn live() -> WriterHealth {
    WriterHealth::of_pid(rustix::process::getpid()).unwrap()
}

/// The fixture's fs-verity stand-in: a domain-separated digest of the bytes.
fn verity_of(bytes: &[u8]) -> [u8; 32] {
    Sha256::new_with_prefix(b"arxcovo-test-verity\0")
        .chain_update(bytes)
        .finalize()
        .into()
}

/// Measures the held descriptor's bytes positionally, leaving its offset untouched.
fn fake_verity(file: &File) -> Option<[u8; 32]> {
    let len = usize::try_from(file.metadata().ok()?.len()).ok()?;
    let mut bytes = vec![0; len];
    file.read_exact_at(&mut bytes, 0).ok()?;
    Some(verity_of(&bytes))
}

/// A file system without fs-verity.
fn unmeasurable(_: &File) -> Option<[u8; 32]> {
    None
}

fn leaf(name: &str, bytes: &[u8]) -> AssetLeaf {
    (
        name.to_owned(),
        ArtifactPin {
            size: u64::try_from(bytes.len()).unwrap(),
            sha256: Sha256::digest(bytes).into(),
        },
        verity_of(bytes),
    )
}

/// Stage pins naming the fixture anchor `root`, with the reviewed budget.
fn pins(root: &Path) -> QualifierPins {
    let anchor = File::open(root).unwrap();
    let id = directory_identity(anchor.as_fd()).unwrap();
    QualifierPins {
        test_measure: Some(fake_verity),
        asset_root: DirectoryPins {
            path: root.to_path_buf(),
            identity: (id.mount, id.device, id.inode),
        },
        qemu: leaf(QEMU, QEMU_BYTES),
        seabios: leaf(BIOS, BIOS_BYTES),
        enrollment_generation: GENERATION,
        budget: derived_budget().unwrap(),
    }
}

/// The planned identity of the fixture file `name` holding `bytes`.
fn planned(root: &Path, name: &str, bytes: &[u8]) -> Asset {
    let st = rustix::fs::stat(root.join(name)).unwrap();
    Asset {
        file: FileKey {
            device: st.st_dev,
            inode: st.st_ino,
        },
        size: u64::try_from(bytes.len()).unwrap(),
        sha256: Sha256::digest(bytes).into(),
        verity_sha256: verity_of(bytes),
    }
}

fn decode(bytes: &[u8]) -> Plan {
    serde_json::from_slice(bytes).unwrap()
}

/// Every production qualifier effect refuses.
fn refuses_all(qualifier: &dyn QualifierCustody, directory: &Path, case: &str) {
    assert!(
        qualifier.journal_permit(directory).is_err(),
        "{case}: permit"
    );
    assert!(qualifier.writer_permit().is_err(), "{case}: writer");
    assert!(qualifier.plan().is_err(), "{case}: plan");
    assert!(qualifier.held_seabios().is_err(), "{case}: SeaBIOS");
}

struct Fx {
    _state: tempfile::TempDir,
    directory: tempfile::TempDir,
    assets: tempfile::TempDir,
    store: Arc<VmStore>,
    writer: PublishedWriter,
    custody: Arc<InstalledStorageCustody>,
}

impl Fx {
    /// A custody bound at P1 to writer `binding(1, 1)`, whose store row matches, and a held
    /// asset anchor with distinct QEMU and SeaBIOS files.
    fn bound() -> Self {
        let state = private_temp();
        let store = Arc::new(VmStore::open(state.path(), NOW_MS).unwrap());
        let first = binding(1, 1);
        seed_writer(&store, first.epoch.number, first.epoch.binding);
        let writer = PublishedWriter::bootstrapped(first, live()).unwrap();
        let (requests, _) = mpsc::sync_channel::<Call>(1);
        let bound = OnceLock::new();
        let _ = bound.set(Bound {
            writer: writer.clone(),
            store: Arc::clone(&store),
            requests,
        });
        let custody = Arc::new(InstalledStorageCustody {
            grant_requests: std::sync::atomic::AtomicUsize::default(),
            pending: Mutex::new(None),
            bound,
            descriptors: std::sync::Weak::new(),
            endpoint: [0; 32],
        });
        let assets = private_temp();
        std::fs::write(assets.path().join(QEMU), QEMU_BYTES).unwrap();
        std::fs::write(assets.path().join(BIOS), BIOS_BYTES).unwrap();
        Self {
            _state: state,
            directory: private_temp(),
            assets,
            store,
            writer,
            custody,
        }
    }

    fn pins(&self) -> QualifierPins {
        pins(self.assets.path())
    }

    fn qualifier(&self) -> Arc<dyn QualifierCustody> {
        self.custody
            .qualifier(self.directory.path(), self.pins())
            .unwrap()
    }

    fn hold(&self, writer: [u8; 32], pins: QualifierPins) -> Result<CustodyQualifier> {
        CustodyQualifier::hold(
            Arc::downgrade(&self.custody),
            self.directory.path(),
            writer,
            pins,
        )
    }
}

fn unbound() -> InstalledStorageCustody {
    InstalledStorageCustody {
        grant_requests: std::sync::atomic::AtomicUsize::default(),
        pending: Mutex::new(None),
        bound: OnceLock::new(),
        descriptors: std::sync::Weak::new(),
        endpoint: [0; 32],
    }
}

#[test]
fn qualifier_and_writer_grants_refuse_before_p1() {
    let custody = Arc::new(unbound());
    let fx = Fx::bound();
    assert!(custody.qualifier(fx.directory.path(), fx.pins()).is_err());
    assert!(custody.writer_grants().is_err());
}

#[test]
fn the_derived_budget_is_the_reviewed_paused_argv_plus_the_fixed_overhead() {
    assert_eq!(
        derived_budget(),
        Some(QualifierBudget {
            charge_bytes: 512 << 20,
            pids: 64,
            memory: (256 << 20) + QUALIFIER_OVERHEAD_BYTES,
            swap: 0,
        })
    );
}

/// Positive qualification through the production constructor. The plan binds the held QEMU
/// and SeaBIOS inodes, their pins, the enrollment generation and the derived budget. The
/// worker's own admission predicate accepts it, and it is fresh on every call.
#[test]
fn the_production_qualifier_plans_the_held_assets_into_a_valid_plan() {
    let fx = Fx::bound();
    let qualifier = fx.qualifier();
    qualifier.journal_permit(fx.directory.path()).unwrap();
    qualifier.writer_permit().unwrap();
    let root = fx.assets.path();
    let budget = derived_budget().unwrap();
    let first = decode(&qualifier.plan().unwrap());
    let second = decode(&qualifier.plan().unwrap());
    for plan in [&first, &second] {
        assert!(plan.valid(), "the supervisor admits the production plan");
        assert_eq!(plan.qemu, planned(root, QEMU, QEMU_BYTES));
        assert_eq!(plan.bios, planned(root, BIOS, BIOS_BYTES));
        assert_ne!(plan.qemu.file, plan.bios.file);
        assert_eq!(plan.charge, budget.charge_bytes);
        assert_eq!(
            plan.limits,
            Limits {
                pids: budget.pids,
                memory: budget.memory,
                swap: budget.swap,
            }
        );
        assert_eq!(
            (
                plan.runtime_generation,
                plan.firmware_generation,
                plan.worker_generation
            ),
            (GENERATION, GENERATION, GENERATION)
        );
        assert_eq!(plan.policy_sha256, QUALIFIER_POLICY_SHA256);
    }
    assert_ne!(first.attempt, second.attempt, "fresh attempt");
    assert_ne!(first.claim, second.claim, "fresh claim");
    assert_ne!(first.challenge, second.challenge, "fresh challenge");

    // X06 `Media` role 7: a fresh read-only descriptor of the planned SeaBIOS inode at
    // offset zero, with the enrollment generation.
    let (mut bios, generation) = qualifier.held_seabios().unwrap();
    assert_eq!(generation, GENERATION);
    let st = rustix::fs::fstat(&bios).unwrap();
    assert_eq!(
        FileKey {
            device: st.st_dev,
            inode: st.st_ino,
        },
        first.bios.file
    );
    let access = rustix::fs::fcntl_getfl(&bios).unwrap() & OFlags::ACCMODE;
    assert_eq!(access, OFlags::RDONLY);
    let mut bytes = Vec::new();
    bios.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, BIOS_BYTES);
}

/// Stale-writer refusal: a store row that names another writer, a turnover the store does not
/// name and another P1 incarnation all refuse every effect. Once the store row follows again,
/// the same qualifier plans again without being rebuilt.
#[test]
fn a_stale_writer_refuses_every_production_qualifier_effect() {
    let fx = Fx::bound();
    let qualifier = fx.qualifier();
    let directory = fx.directory.path();
    qualifier.plan().unwrap();

    seed_writer(&fx.store, 2, [0x77; 32]);
    refuses_all(&*qualifier, directory, "store names another writer");
    let first = binding(1, 1);
    seed_writer(&fx.store, first.epoch.number, first.epoch.binding);
    qualifier.plan().unwrap();

    fx.writer.turn_over(Some((binding(2, 2), live()))).unwrap();
    refuses_all(&*qualifier, directory, "unrecorded turnover");
    seed_writer(&fx.store, 2, binding(2, 2).epoch.binding);
    assert!(decode(&qualifier.plan().unwrap()).valid());

    let foreign = fx.hold([9; 32], fx.pins()).unwrap();
    refuses_all(&foreign, directory, "another P1 writer incarnation");
}

/// Interrupted recovery. P1 recovery-only activation withdraws the writer, and the store may
/// advance before a successor is published. Every effect refuses until the successor that the
/// store names is current. Then the same held assets plan again with fresh tokens.
#[test]
fn an_interrupted_recovery_refuses_until_its_successor_writer_is_current() {
    let fx = Fx::bound();
    let qualifier = fx.qualifier();
    let directory = fx.directory.path();
    let before = decode(&qualifier.plan().unwrap());

    fx.writer.turn_over(None).unwrap();
    refuses_all(&*qualifier, directory, "writer withdrawn for recovery");
    let successor = binding(2, 2);
    seed_writer(&fx.store, 2, successor.epoch.binding);
    refuses_all(&*qualifier, directory, "store advanced, no successor yet");
    fx.writer.turn_over(Some((binding(3, 3), live()))).unwrap();
    refuses_all(
        &*qualifier,
        directory,
        "a successor the store does not name",
    );

    fx.writer.turn_over(Some((successor, live()))).unwrap();
    qualifier.journal_permit(directory).unwrap();
    qualifier.writer_permit().unwrap();
    let after = decode(&qualifier.plan().unwrap());
    assert!(after.valid());
    assert_eq!((after.qemu, after.bios), (before.qemu, before.bios));
    assert_ne!(
        after.attempt, before.attempt,
        "no attempt survives the interruption"
    );
    assert_ne!(after.claim, before.claim);
    assert_ne!(after.challenge, before.challenge);
}

/// Open descriptors of this process that resolve to `path`.
fn holders(path: &Path) -> usize {
    let target = path.canonicalize().unwrap();
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter(|link| *link == target)
        .count()
}

/// Release: a released custody refuses every effect of a qualifier built on it. Dropping the
/// qualifier closes its held asset descriptors. A fresh production qualifier over a live
/// custody holds the same assets again.
#[test]
fn a_released_custody_refuses_and_dropping_the_qualifier_releases_its_assets() {
    let fx = Fx::bound();
    let qemu = fx.assets.path().join(QEMU);
    assert_eq!(holders(&qemu), 0);
    let qualifier = fx.hold([1; 32], fx.pins()).unwrap();
    qualifier.plan().unwrap();
    assert_eq!(holders(&qemu), 1, "the qualifier holds QEMU");

    let retired = CustodyQualifier::hold(
        std::sync::Weak::new(),
        fx.directory.path(),
        [1; 32],
        fx.pins(),
    )
    .unwrap();
    refuses_all(&retired, fx.directory.path(), "retired custody");
    drop(retired);

    let directory = fx.directory.path().to_path_buf();
    let released = fx.hold([1; 32], fx.pins()).unwrap();
    released.plan().unwrap();
    drop(qualifier);
    assert_eq!(
        holders(&qemu),
        1,
        "only the second qualifier still holds QEMU"
    );
    // Release the custody incarnation: its last strong reference goes away.
    drop(fx.custody);
    refuses_all(&released, &directory, "released custody");
    drop(released);
    assert_eq!(
        holders(&qemu),
        0,
        "the released qualifier closed its held QEMU"
    );
}

/// A staged budget that differs from the one derived from the reviewed argv refuses before
/// any asset is held. Charge, memory, swap and tasks are each checked.
#[test]
fn a_staged_budget_that_differs_from_the_reviewed_argv_refuses() {
    let fx = Fx::bound();
    let derived = derived_budget().unwrap();
    for (case, budget) in [
        (
            "charge above",
            QualifierBudget {
                charge_bytes: derived.charge_bytes + 4096,
                ..derived
            },
        ),
        (
            "charge below",
            QualifierBudget {
                charge_bytes: derived.charge_bytes - 1,
                ..derived
            },
        ),
        (
            "memory",
            QualifierBudget {
                memory: derived.memory + 4096,
                charge_bytes: derived.charge_bytes + 4096,
                ..derived
            },
        ),
        (
            "swap",
            QualifierBudget {
                swap: 4096,
                charge_bytes: derived.charge_bytes + 4096,
                ..derived
            },
        ),
        (
            "pids",
            QualifierBudget {
                pids: derived.pids + 1,
                ..derived
            },
        ),
        (
            "zero",
            QualifierBudget {
                charge_bytes: 0,
                pids: 0,
                memory: 0,
                swap: 0,
            },
        ),
    ] {
        let mut pins = fx.pins();
        pins.budget = budget;
        let error = fx
            .custody
            .qualifier(fx.directory.path(), pins)
            .err()
            .unwrap_or_else(|| panic!("{case}: a drifted budget must refuse"));
        assert!(
            format!("{error:#}").contains("differs from the reviewed"),
            "{case}: {error:#}"
        );
    }
    fx.qualifier().plan().unwrap();
}

/// Any unverified pin refuses at construction. A leaf substituted after construction refuses
/// every plan until the held inode is named again.
#[test]
fn mismatched_or_substituted_assets_refuse() {
    let fx = Fx::bound();
    let root = fx.assets.path();
    let cases: [(&str, fn(&mut QualifierPins)); 10] = [
        ("full digest", |p| p.qemu.1.sha256[0] ^= 1),
        ("size", |p| p.seabios.1.size += 1),
        ("fs-verity", |p| p.seabios.2[0] ^= 1),
        ("unmeasurable", |p| p.test_measure = Some(unmeasurable)),
        ("anchor identity", |p| p.asset_root.identity.2 += 1),
        ("relative anchor", |p| p.asset_root.path = "assets".into()),
        ("nested leaf", |p| p.qemu.0 = format!("sub/{QEMU}")),
        ("absent leaf", |p| p.seabios.0 = "absent.bin".into()),
        ("one file for both roles", |p| p.seabios = p.qemu.clone()),
        ("zero generation", |p| p.enrollment_generation = 0),
    ];
    for (case, edit) in cases {
        let mut pins = fx.pins();
        edit(&mut pins);
        assert!(fx.hold([1; 32], pins).is_err(), "{case}");
    }

    std::os::unix::fs::symlink(root.join(BIOS), root.join("link.bin")).unwrap();
    let mut pins = fx.pins();
    pins.seabios.0 = "link.bin".into();
    assert!(fx.hold([1; 32], pins).is_err(), "symlinked leaf");
    std::fs::hard_link(root.join(BIOS), root.join("second.bin")).unwrap();
    assert!(fx.hold([1; 32], fx.pins()).is_err(), "a second link");
    std::fs::remove_file(root.join("second.bin")).unwrap();

    let qualifier = fx.qualifier();
    let held = root.join("held");
    std::fs::rename(root.join(QEMU), &held).unwrap();
    std::fs::write(root.join(QEMU), QEMU_BYTES).unwrap();
    assert!(qualifier.plan().is_err(), "same bytes, new inode");
    assert!(qualifier.held_seabios().is_err(), "same bytes, new inode");
    std::fs::remove_file(root.join(QEMU)).unwrap();
    std::fs::rename(&held, root.join(QEMU)).unwrap();
    assert!(decode(&qualifier.plan().unwrap()).valid());
}

#[test]
fn writer_grants_follow_turnover_without_a_rebuild() {
    let fx = Fx::bound();
    let cell: Arc<WriterGrantCell> = fx.custody.writer_grants().unwrap();
    let grant = |seed: u8, epoch| StorageWriterGrant {
        binding: [seed ^ 0x5a; 32],
        epoch,
    };
    assert_eq!(cell.current(), Ok(grant(1, 1)));
    fx.writer.turn_over(Some((binding(2, 2), live()))).unwrap();
    assert_eq!(cell.current(), Ok(grant(2, 2)));
    fx.writer.turn_over(None).unwrap();
    assert!(cell.current().is_err());
}

#[test]
fn the_permit_needs_the_held_directory_and_the_current_p1_writer() {
    let fx = Fx::bound();
    let qualifier = fx.qualifier();
    qualifier.journal_permit(fx.directory.path()).unwrap();

    let other = private_temp();
    assert!(
        qualifier.journal_permit(other.path()).is_err(),
        "another directory"
    );

    // Turnover to a session the store does not name is stale; once the store row follows,
    // the same qualifier permits again without being rebuilt.
    let second = binding(2, 2);
    fx.writer.turn_over(Some((second, live()))).unwrap();
    assert!(
        qualifier.journal_permit(fx.directory.path()).is_err(),
        "stale"
    );
    seed_writer(&fx.store, second.epoch.number, second.epoch.binding);
    qualifier.journal_permit(fx.directory.path()).unwrap();

    fx.writer.turn_over(None).unwrap();
    assert!(
        qualifier.journal_permit(fx.directory.path()).is_err(),
        "withdrawn writer"
    );
}

#[test]
fn a_substituted_directory_refuses() {
    let fx = Fx::bound();
    let qualifier = fx.qualifier();
    let path = fx.directory.path().to_path_buf();
    let moved = path.with_extension("held");
    std::fs::rename(&path, &moved).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(
        qualifier.journal_permit(&path).is_err(),
        "same name, new inode"
    );
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&moved, &path).unwrap();
    qualifier.journal_permit(&path).unwrap();
}

impl InstalledStorageCustody {
    pub(in crate::vm) fn ledger_fixture(store: Arc<VmStore>, epoch: Option<u8>) -> Self {
        let custody = unbound();
        if let Some(seed) = epoch {
            let writer = PublishedWriter::bootstrapped(binding(seed, 1), live()).unwrap();
            let (requests, _) = mpsc::sync_channel(1);
            assert!(
                custody
                    .bound
                    .set(Bound {
                        writer,
                        store,
                        requests
                    })
                    .is_ok()
            );
        }
        custody
    }
}

impl InstalledStorageCustody {
    /// The `guest_fixture` writer's stand-in measurement: a digest of exactly the
    /// identifiers that crossed the link, so a caller can prove what it sent.
    pub(in crate::vm) fn fixture_seed_measurement(
        generation: crate::vm::Id,
        seed: crate::vm::paths::FileIdentity,
        size: u64,
    ) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"ARX-B08B-FIXTURE");
        digest.update(generation);
        digest.update(seed.volume.to_le_bytes());
        digest.update(seed.file);
        digest.update(size.to_le_bytes());
        digest.finalize().into()
    }

    // Only the helper side of the installed queue is replaced. Each request
    // increments its counter before replying so withdrawals are observable.
    pub(in crate::vm) fn guest_fixture(
        store: Arc<VmStore>,
        files: [std::fs::File; 3],
        calls: Arc<[std::sync::atomic::AtomicUsize; 2]>,
    ) -> Self {
        use super::super::Request;
        use std::sync::atomic::Ordering;
        let custody = unbound();
        let writer = PublishedWriter::bootstrapped(binding(10, 1), live()).unwrap();
        let (requests, queue) = mpsc::sync_channel::<Call>(1);
        assert!(
            custody
                .bound
                .set(Bound {
                    writer,
                    store,
                    requests
                })
                .is_ok()
        );
        std::thread::spawn(move || {
            while let Ok(call) = queue.recv() {
                match call.request {
                    Request::Birth(_, _, _, begin, done) => {
                        if begin.send(()).is_err() {
                            continue;
                        }
                        calls[0].fetch_add(1, Ordering::SeqCst);
                        done.send(Ok(files.each_ref().map(|f| f.try_clone().unwrap())))
                            .unwrap();
                    }
                    Request::MeasureSeed(committed, _, _, effect, begin, done) => {
                        use super::super::helper::effect_wire::Effect;
                        if begin.send(()).is_err() {
                            continue;
                        }
                        let Effect::MeasureSeed {
                            generation,
                            volume,
                            file,
                            size,
                        } = effect
                        else {
                            panic!("unexpected measurement effect");
                        };
                        // The fixture refuses a generation or size that is not the
                        // committed clone's, as the real writer does.
                        let reply = (generation == committed.slots.disk.generation
                            && size == committed.seed.size)
                            .then(|| {
                                Self::fixture_seed_measurement(
                                    generation,
                                    crate::vm::paths::FileIdentity { volume, file },
                                    size,
                                )
                            })
                            .ok_or_else(|| anyhow::anyhow!("unrecorded seed"));
                        done.send(reply).unwrap();
                    }
                    Request::Dispose(_, _, begin, done) => {
                        if begin.send(()).is_ok() {
                            calls[1].fetch_add(1, Ordering::SeqCst);
                            done.send(Ok((true, true))).unwrap();
                        }
                    }
                    _ => panic!("unexpected guest worker request"),
                }
            }
        });
        custody
    }
}
