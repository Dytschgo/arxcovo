//! The production qualifier custody and writer grants.
//!
//! Both refuse before P1. A journal permit needs the held directory and the current writer of
//! this P1 incarnation. Turnover, withdrawal, a stale store row and a retired custody all
//! refuse. Every qualifier here goes through the production constructor
//! (`InstalledStorageCustody::qualifier_with_anchor` and `CustodyQualifier::hold`) over real
//! held files, with the fixture's held asset anchor standing in for P0's. Only the fs-verity
//! measurement is replaced, because hosted CI file systems lack it. The cases cover positive
//! qualification, stale-writer refusal, interrupted recovery, release, budget drift, the held
//! anchor's pin and asset substitution. ADR 0100 X06 adds the bootstrap leaf and the closure
//! check at hold (contracts 0 and 1), the turnover guard (contract 3), the Option B asset
//! answer and the durable anchor decisions (contracts 0 and 4).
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
        linux_installed::{WriterGrants, record_proven_teardown},
        linux_kvm_worker::{DirectoryKey, Owner},
        linux_storage::{clone::writer::WriterEpoch, native::directory_identity},
        linux_test_admission::native::{
            StorageWriterGrant,
            tests::{NOW_MS, seed_writer},
        },
        qemu_distribution::test_linux_distribution,
    },
};
use sha2::{Digest, Sha256};
use std::{
    os::unix::fs::FileExt,
    sync::{Arc, Mutex, OnceLock, mpsc},
    time::{Duration, Instant},
};

const JOURNAL: [u8; 32] = [0x11; 32];
const BOOT: [u8; 16] = [0x12; 16];
const QEMU: &str = "qemu-system-x86_64";
const BIOS: &str = "bios.bin";
const QEMU_BYTES: &[u8] = b"\x7fELF fixture qemu-system-x86_64 image";
const BIOS_BYTES: &[u8] = b"fixture SeaBIOS firmware";
const BOOTSTRAP: &str = "arx-linux-test-bootstrap";
const BOOTSTRAP_BYTES: &[u8] = b"\x7fELF fixture static bootstrap image";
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
        bootstrap: leaf(BOOTSTRAP, BOOTSTRAP_BYTES),
        qualifier_closure: Sha256::digest(QEMU_BYTES).into(),
        distribution: test_linux_distribution(),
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

fn decode(active: ActivePlan) -> Plan {
    serde_json::from_slice(&active.json).unwrap()
}

/// Writes the three fixture assets into `root`.
fn write_assets(root: &Path) {
    std::fs::write(root.join(QEMU), QEMU_BYTES).unwrap();
    std::fs::write(root.join(BIOS), BIOS_BYTES).unwrap();
    std::fs::write(root.join(BOOTSTRAP), BOOTSTRAP_BYTES).unwrap();
}

/// Every production qualifier effect refuses.
fn refuses_all(qualifier: &dyn QualifierCustody, directory: &Path, case: &str) {
    assert!(
        qualifier.journal_permit(directory).is_err(),
        "{case}: permit"
    );
    assert!(qualifier.plan().is_err(), "{case}: plan");
}

struct Fx {
    state: tempfile::TempDir,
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
        write_assets(assets.path());
        Self {
            state,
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

    /// The fixture's stand-in for P0's held asset anchor descriptor.
    fn anchor(&self) -> OwnedFd {
        File::open(self.assets.path()).unwrap().into()
    }

    fn qualifier(&self) -> Arc<dyn QualifierCustody> {
        self.custody
            .qualifier_with_anchor(self.directory.path(), self.anchor(), self.pins())
            .unwrap()
            .0
    }

    fn hold(&self, writer: [u8; 32], pins: QualifierPins) -> Result<CustodyQualifier> {
        self.hold_beneath(writer, self.anchor(), pins)
    }

    fn hold_beneath(
        &self,
        writer: [u8; 32],
        anchor: OwnedFd,
        pins: QualifierPins,
    ) -> Result<CustodyQualifier> {
        CustodyQualifier::hold(
            Arc::downgrade(&self.custody),
            self.directory.path(),
            writer,
            anchor,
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

/// Writer grants refuse before P1. The qualifier also refuses before P0, because it holds the
/// assets only beneath a duplicate of P0's held anchor.
#[test]
fn qualifier_and_writer_grants_refuse_before_p0_and_p1() {
    let custody = Arc::new(unbound());
    let fx = Fx::bound();
    let directory = fx.directory.path();
    assert!(custody.qualifier(directory, fx.pins()).is_err());
    assert!(
        custody
            .qualifier_with_anchor(directory, fx.anchor(), fx.pins())
            .is_err(),
        "before P1"
    );
    assert!(custody.writer_grants().is_err());
    assert!(
        fx.custody.qualifier(directory, fx.pins()).is_err(),
        "a P1 custody without P0's held anchor"
    );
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
    let root = fx.assets.path();
    let budget = derived_budget().unwrap();
    let first = decode(qualifier.plan().unwrap());
    let second = decode(qualifier.plan().unwrap());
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
    assert!(decode(qualifier.plan().unwrap()).valid());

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
    let before = decode(qualifier.plan().unwrap());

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
    let after = decode(qualifier.plan().unwrap());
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
        fx.anchor(),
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
            .qualifier_with_anchor(fx.directory.path(), fx.anchor(), pins)
            .err()
            .unwrap_or_else(|| panic!("{case}: a drifted budget must refuse"));
        assert!(
            format!("{error:#}").contains("differs from the reviewed"),
            "{case}: {error:#}"
        );
    }
    fx.qualifier().plan().unwrap();
}

/// One edit that makes otherwise valid stage pins unverifiable.
type PinEdit = fn(&mut QualifierPins);

/// Any unverified pin refuses at construction.
#[test]
fn mismatched_or_substituted_assets_refuse() {
    let fx = Fx::bound();
    let root = fx.assets.path();
    let cases: [(&str, PinEdit); 14] = [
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
        ("bootstrap digest", |p| p.bootstrap.1.sha256[0] ^= 1),
        ("bootstrap fs-verity", |p| p.bootstrap.2[0] ^= 1),
        ("absent bootstrap", |p| p.bootstrap.0 = "absent".into()),
        ("bootstrap is QEMU", |p| p.bootstrap = p.qemu.clone()),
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
    fx.qualifier().plan().unwrap();
}

/// Regression (R1 P1): `arxd` reopens the pinned anchor path in its own private mount
/// namespace, where `STATX_MNT_ID_UNIQUE` differs from the stage pin. The named path is
/// accepted on the pinned device and inode alone. The held descriptor must carry the full pin.
#[test]
fn a_differing_local_mount_id_on_the_pinned_device_and_inode_is_accepted() {
    let pin = DirectoryIdentity {
        mount: 41,
        device: (8, 1),
        inode: 1234,
    };
    let other = |edit: fn(&mut DirectoryIdentity)| {
        let mut identity = pin;
        edit(&mut identity);
        identity
    };
    assert!(accepted(pin, pin, pin), "one namespace");
    assert!(
        accepted(pin, pin, other(|i| i.mount = 99)),
        "arxd's own mount namespace"
    );
    assert!(
        !accepted(pin, other(|i| i.mount = 99), pin),
        "a held descriptor on another mount"
    );
    for (case, named) in [
        ("another inode", other(|i| i.inode += 1)),
        ("another device", other(|i| i.device.1 += 1)),
    ] {
        assert!(!accepted(pin, pin, named), "named {case}");
        assert!(!accepted(pin, named, named), "held {case}");
    }
}

/// Regression (R1 P1): the full pin, mount included, is checked on the held anchor
/// descriptor. A held descriptor whose mount ID differs from the pin refuses, though the
/// named path still matches by device and inode. A held descriptor of another directory with
/// the same assets refuses too.
#[test]
fn a_held_anchor_without_the_full_pin_refuses() {
    let fx = Fx::bound();
    let mut pins = fx.pins();
    pins.asset_root.identity.0 ^= 1;
    assert!(fx.hold([1; 32], pins).is_err(), "held mount differs");

    let other = private_temp();
    write_assets(other.path());
    let foreign: OwnedFd = File::open(other.path()).unwrap().into();
    assert!(
        fx.hold_beneath([1; 32], foreign, fx.pins()).is_err(),
        "another directory held"
    );
    fx.qualifier().plan().unwrap();
}

/// Regression (R1 P1): a local anchor directory or leaf substituted after construction refuses
/// every plan, and a substituted local anchor refuses construction, until the held directory
/// and inodes are named again.
#[test]
fn a_substituted_local_anchor_or_leaf_refuses() {
    let fx = Fx::bound();
    let root = fx.assets.path().to_path_buf();
    let qualifier = fx.qualifier();
    let pins = fx.pins();
    let original = fx.anchor();

    let moved = root.with_extension("held");
    std::fs::rename(&root, &moved).unwrap();
    std::fs::create_dir(&root).unwrap();
    write_assets(&root);
    assert!(qualifier.plan().is_err(), "substituted local anchor");
    assert!(
        fx.hold_beneath([1; 32], original, pins).is_err(),
        "held anchor no longer named"
    );
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::rename(&moved, &root).unwrap();
    assert!(decode(qualifier.plan().unwrap()).valid());

    let held = root.join("held");
    std::fs::rename(root.join(QEMU), &held).unwrap();
    std::fs::write(root.join(QEMU), QEMU_BYTES).unwrap();
    assert!(qualifier.plan().is_err(), "same bytes, new inode");
    std::fs::remove_file(root.join(QEMU)).unwrap();
    std::fs::rename(&held, root.join(QEMU)).unwrap();
    assert!(decode(qualifier.plan().unwrap()).valid());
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
    /// Counts and refuses every probe that reaches the custody's request queue.
    pub(crate) fn counting_probe_fixture(probes: Arc<std::sync::atomic::AtomicUsize>) -> Self {
        let state = private_temp();
        let store = Arc::new(VmStore::open(state.path(), NOW_MS).unwrap());
        let custody = unbound();
        let writer = PublishedWriter::bootstrapped(binding(1, 1), live()).unwrap();
        let (requests, queue) = mpsc::sync_channel::<Call>(1);
        let bound = Bound {
            writer,
            store,
            requests,
        };
        assert!(custody.bound.set(bound).is_ok());
        std::thread::spawn(move || {
            let _state = state;
            while let Ok(call) = queue.recv() {
                if let super::super::Request::Qualify(_, done) = call.request {
                    probes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let _ = done.send(Err(UNCONFIRMED.into()));
                }
            }
        });
        custody
    }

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

// ---- ADR 0100 X06 contracts 0, 1, 3 and 4 ----

fn scope() -> Scope {
    Scope {
        host: [2; 16],
        boot: [3; 16],
        policy_generation: 1,
        unit: "arxcovo.service".into(),
        invocation: [4; 16],
        delegation: "system.slice/arxcovo.service".into(),
        parent: DirectoryKey {
            mount: 5,
            device: 6,
            inode: 7,
        },
        cgroup_namespace: 31,
        pid_namespace: 50,
        owner_provenance: Some([0x44; 32]),
        owner: Owner {
            uid: 1000,
            gid: 1000,
        },
    }
}

/// The live actor peer of these cases; its generation is above `i64::MAX`.
fn peer() -> Peer {
    Peer {
        registration: [0x61; 16],
        generation: 1 << 63,
    }
}

fn step(peer: Option<Peer>, holds_none: bool, open_replay: bool) -> AnchorRoute {
    AnchorRoute::Step {
        peer,
        holds_none,
        open_replay,
    }
}

impl Fx {
    fn outstanding(&self) -> Option<[u8; 16]> {
        self.custody.qualifier_anchor_outstanding().unwrap()
    }

    fn row(&self, attempt: AttemptId) -> Option<QualifierAnchor> {
        self.store
            .read_only(|db| anchors::get(db, attempt.0))
            .unwrap()
    }
}

/// An active plan, kept active while the returned holder lives.
fn activate(qualifier: &CustodyQualifier) -> (ActivePlan, Plan) {
    let active = qualifier.plan().unwrap();
    let plan = serde_json::from_slice(&active.json).unwrap();
    (active, plan)
}

/// Contract 1: hold refuses unless the staged QEMU closure equals the QEMU pin.
#[test]
fn a_qemu_closure_that_differs_from_the_qemu_pin_refuses_at_hold() {
    let fx = Fx::bound();
    let mut pins = fx.pins();
    pins.qualifier_closure[0] ^= 1;
    let error = fx
        .custody
        .qualifier_with_anchor(fx.directory.path(), fx.anchor(), pins)
        .err()
        .expect("a closure mismatch refuses at P3");
    assert!(format!("{error:#}").contains("closure"), "{error:#}");
    let mut pins = fx.pins();
    pins.qualifier_closure = Sha256::digest(BIOS_BYTES).into();
    assert!(fx.hold([1; 32], pins).is_err(), "the SeaBIOS digest");
    fx.qualifier().plan().unwrap();
}

fn anchor_cutoff() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[test]
fn expiry_while_waiting_for_immediate_refuses_issue_and_prior_boot_release() {
    use std::sync::atomic::{AtomicBool, Ordering};

    // The busy handler proves that the writer check passed and BEGIN EXCLUSIVE is blocked.
    static WAITING: AtomicBool = AtomicBool::new(false);
    let fx = Fx::bound();
    let qualifier = fx.hold([1; 32], fx.pins()).unwrap();
    let (_active, plan) = activate(&qualifier);
    let original = scope();
    let mut current = original.clone();
    current.boot = [0x30; 16];
    let mut blocker = rusqlite::Connection::open(fx.state.path().join("activity.sqlite3")).unwrap();
    fx.store
        .read_only(|db| {
            db.busy_handler(Some(|count| {
                WAITING.store(true, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(1));
                count < 2000
            }))?;
            Ok(())
        })
        .unwrap();
    for release in [false, true] {
        if release {
            qualifier
                .qualifier_assets(plan.attempt, &original, peer(), anchor_cutoff())
                .unwrap();
        }
        let before = fx.row(plan.attempt);
        assert_eq!(before.is_some(), release);
        let held = blocker
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        WAITING.store(false, Ordering::SeqCst);
        let cutoff = Instant::now() + Duration::from_millis(200);
        std::thread::scope(|threads| {
            let request = threads.spawn(|| {
                if release {
                    qualifier.release_anchors(
                        &original,
                        &current,
                        &plan,
                        step(None, false, true),
                        cutoff,
                    )
                } else {
                    qualifier
                        .qualifier_assets(plan.attempt, &original, peer(), cutoff)
                        .map(drop)
                }
            });
            while !WAITING.load(Ordering::SeqCst) {
                assert!(!request.is_finished() && Instant::now() < cutoff);
                std::thread::yield_now();
            }
            std::thread::sleep(cutoff.saturating_duration_since(Instant::now()));
            held.rollback().unwrap();
            let error = request.join().unwrap().unwrap_err();
            assert_eq!(error.to_string(), "qualifier anchor cutoff elapsed");
        });
        assert_eq!(fx.row(plan.attempt), before);
    }
}

thread_local! {
    static BUSY_SIGNAL: std::cell::RefCell<Option<mpsc::SyncSender<Instant>>> =
        const { std::cell::RefCell::new(None) };
}

fn signal_busy(retries: i32) -> bool {
    BUSY_SIGNAL.with(|slot| {
        if let Some(tx) = slot.borrow_mut().take() {
            let _ = tx.send(Instant::now());
        }
    });
    if retries >= 200 {
        return false;
    }
    std::thread::sleep(Duration::from_millis(5));
    true
}

struct BusySignalGuard<'a>(&'a VmStore);

impl<'a> BusySignalGuard<'a> {
    fn install(store: &'a VmStore, tx: mpsc::SyncSender<Instant>) -> Self {
        BUSY_SIGNAL.with(|slot| *slot.borrow_mut() = Some(tx));
        store.set_test_busy_handler(Some(signal_busy)).unwrap();
        Self(store)
    }
}

impl Drop for BusySignalGuard<'_> {
    fn drop(&mut self) {
        BUSY_SIGNAL.with(|slot| {
            drop(slot.borrow_mut().take());
        });
        let _ = self.0.set_test_busy_handler(None);
    }
}

#[test]
fn shared_reader_past_cutoff_prevents_issue_and_prior_boot_release() {
    let fx = Fx::bound();
    let qualifier = fx.hold([1; 32], fx.pins()).unwrap();
    let (_active, plan) = activate(&qualifier);
    let original = scope();
    let mut current = original.clone();
    current.boot = [0x30; 16];
    let mut reader = rusqlite::Connection::open(fx.state.path().join("activity.sqlite3")).unwrap();
    for release in [false, true] {
        if release {
            qualifier
                .qualifier_assets(plan.attempt, &original, peer(), anchor_cutoff())
                .unwrap();
        }
        let before = fx.row(plan.attempt);
        assert_eq!(before.is_some(), release);
        std::thread::scope(|threads| {
            let (locked, acquired) = mpsc::sync_channel(0);
            let (cutoff_tx, cutoff_rx) = mpsc::sync_channel(1);
            let (busy_tx, busy_rx) = mpsc::sync_channel(1);
            let connection = &mut reader;
            let attempt = plan.attempt.0;
            let blocker = threads.spawn(move || {
                let held = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)
                    .unwrap();
                // The SELECT takes SHARED, which permits BEGIN IMMEDIATE but blocks COMMIT and BEGIN EXCLUSIVE.
                assert_eq!(anchors::get(&held, attempt).unwrap().is_some(), release);
                locked.send(()).unwrap();
                let cutoff: Instant = cutoff_rx.recv().unwrap();
                let busy_at = busy_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("writer must hit SQLite lock contention before cutoff");
                assert!(
                    busy_at < cutoff,
                    "writer hit SQLite lock contention after cutoff"
                );
                let sleep_for = cutoff
                    .saturating_duration_since(Instant::now())
                    .saturating_add(Duration::from_millis(20));
                std::thread::sleep(sleep_for);
                held.rollback().unwrap();
            });
            acquired.recv().unwrap();
            let cutoff = Instant::now() + Duration::from_millis(120);
            cutoff_tx.send(cutoff).unwrap();
            let result = {
                let _busy = BusySignalGuard::install(&fx.store, busy_tx);
                if release {
                    qualifier.release_anchors(
                        &original,
                        &current,
                        &plan,
                        step(None, false, true),
                        cutoff,
                    )
                } else {
                    qualifier
                        .qualifier_assets(plan.attempt, &original, peer(), cutoff)
                        .map(drop)
                }
            };
            blocker.join().unwrap();
            assert_eq!(
                result.unwrap_err().to_string(),
                "qualifier anchor cutoff elapsed"
            );
        });
        assert_eq!(fx.row(plan.attempt), before);
    }
}

/// Contract 0: one answer for the active plan's attempt. The body names the held bootstrap's
/// pin, the QEMU closure, the generation and the distribution; exactly three fresh open file
/// descriptions of the held inodes ride with it, in the fixed order. The `issued` row commits
/// first and carries the issuance evidence; the same attempt is never answered twice.
#[test]
fn the_asset_answer_serves_the_active_plan_with_three_fresh_descriptions() {
    let fx = Fx::bound();
    let qualifier = fx.hold([1; 32], fx.pins()).unwrap();
    let (_active, plan) = activate(&qualifier);
    let (body, rights) = qualifier
        .qualifier_assets(plan.attempt, &scope(), peer(), anchor_cutoff())
        .unwrap();
    let reply: AssetReply = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        reply,
        AssetReply {
            attempt: plan.attempt,
            bootstrap_closure: Sha256::digest(BOOTSTRAP_BYTES).into(),
            qemu_closure: Sha256::digest(QEMU_BYTES).into(),
            enrollment_generation: GENERATION,
            distribution: test_linux_distribution().pin().distribution.to_owned(),
            bootstrap_length: u64::try_from(BOOTSTRAP_BYTES.len()).unwrap(),
            bootstrap_verity_sha256: verity_of(BOOTSTRAP_BYTES),
        }
    );
    assert_eq!(rights.len(), 3, "exactly three descriptors");
    let root = fx.assets.path();
    for (fd, name) in rights.iter().zip([QEMU, BIOS, BOOTSTRAP]) {
        let (held, named) = (
            fstat(fd).unwrap(),
            rustix::fs::stat(root.join(name)).unwrap(),
        );
        assert_eq!(
            (held.st_dev, held.st_ino),
            (named.st_dev, named.st_ino),
            "{name}"
        );
    }
    // A fresh open file description: moving its offset leaves the held one alone.
    let mut sent = File::from(rights.into_iter().next().unwrap());
    sent.seek(SeekFrom::End(0)).unwrap();
    assert_eq!((&qualifier.assets.qemu.file).stream_position().unwrap(), 0);

    let row = fx.row(plan.attempt).unwrap();
    let held = |asset: &HeldAsset| (asset.asset.file.device, asset.asset.file.inode);
    assert_eq!(
        (row.host, row.boot, row.invocation),
        (scope().host, scope().boot, scope().invocation)
    );
    assert_eq!((row.claim, row.challenge), (plan.claim, plan.challenge));
    assert_eq!(row.worker_generation, GENERATION);
    assert_eq!(
        (row.qemu, row.bios, row.bootstrap),
        (
            held(&qualifier.assets.qemu),
            held(&qualifier.assets.bios),
            held(&qualifier.assets.bootstrap)
        )
    );
    assert_eq!(
        (row.peer_registration, row.peer_generation),
        (peer().registration, peer().generation),
        "2^63 survives issuance"
    );
    let writer = binding(1, 1);
    assert_eq!(
        (row.writer_journal, row.writer_binding, row.writer_epoch),
        (writer.journal, writer.epoch.binding, 1)
    );
    assert_eq!(row.released_boot, None);
    assert_eq!(fx.outstanding(), Some(plan.attempt.0));
    assert!(
        qualifier
            .qualifier_assets(plan.attempt, &scope(), peer(), anchor_cutoff())
            .is_err(),
        "never a second answer"
    );
}

/// Contract 0 refusals, each with no row and no descriptor: no active plan, a plan no longer
/// held active, another attempt, held assets that differ from the plan's pins, a generation
/// that differs from the enrollment generation and an invalid scope.
#[test]
fn the_asset_answer_refuses_without_the_active_plan_or_on_any_mismatch() {
    let fx = Fx::bound();
    let qualifier = fx.hold([1; 32], fx.pins()).unwrap();
    let ask = |attempt| qualifier.qualifier_assets(attempt, &scope(), peer(), anchor_cutoff());
    assert!(ask(AttemptId([9; 16])).is_err(), "no active plan");

    let (active, plan) = activate(&qualifier);
    assert!(ask(AttemptId([9; 16])).is_err(), "another attempt");
    drop(active);
    assert!(ask(plan.attempt).is_err(), "the run returned");

    type PlanEdit = fn(&mut Plan);
    let edits: [(&str, PlanEdit); 5] = [
        ("QEMU inode", |p| p.qemu.file.inode += 1),
        ("SeaBIOS device", |p| p.bios.file.device ^= 1),
        ("runtime generation", |p| p.runtime_generation += 1),
        ("firmware generation", |p| p.firmware_generation += 1),
        ("worker generation", |p| p.worker_generation += 1),
    ];
    for (case, edit) in edits {
        let holder = Arc::new(());
        let mut edited = plan.clone();
        edit(&mut edited);
        *qualifier.active.lock().unwrap() = Some((edited, Arc::downgrade(&holder)));
        assert!(ask(plan.attempt).is_err(), "{case}");
    }

    let (_active, plan) = activate(&qualifier);
    let mut invalid = scope();
    invalid.invocation = [0; 16];
    assert!(
        qualifier
            .qualifier_assets(plan.attempt, &invalid, peer(), anchor_cutoff())
            .is_err(),
        "invalid scope"
    );
    let root = fx.assets.path();
    let held = root.join("held");
    std::fs::rename(root.join(BOOTSTRAP), &held).unwrap();
    std::fs::write(root.join(BOOTSTRAP), BOOTSTRAP_BYTES).unwrap();
    assert!(ask(plan.attempt).is_err(), "a substituted bootstrap");
    std::fs::remove_file(root.join(BOOTSTRAP)).unwrap();
    std::fs::rename(&held, root.join(BOOTSTRAP)).unwrap();
    assert_eq!(fx.outstanding(), None, "no refusal issued a row");
    ask(plan.attempt).unwrap();
}

/// Contract 3: the guard takes the shared side and binds the run's writer. A turnover in
/// progress or done refuses `GateClosed`, and the writer permit refuses under a guard whose
/// binding is no longer published.
#[test]
fn the_turnover_guard_binds_the_run_writer_and_refuses_after_turnover() {
    let fx = Fx::bound();
    let qualifier = fx.qualifier();
    let gate_closed = |result: Result<QualifierTurnoverGuard>| {
        result
            .err()
            .is_some_and(|error| error.downcast_ref::<GateClosed>().is_some())
    };
    let guard = qualifier.turnover_guard(None).unwrap();
    let run = guard.binding();
    assert_eq!(run.boot(), BOOT);
    qualifier.writer_permit(&guard).unwrap();
    let again = qualifier.turnover_guard(Some(run)).unwrap();
    assert!(
        fx.writer
            .turn(Instant::now() + Duration::from_millis(50))
            .is_err(),
        "held guards time the turnover out"
    );
    drop((guard, again));

    let exclusive = fx
        .writer
        .turn(Instant::now() + Duration::from_secs(5))
        .unwrap();
    assert!(gate_closed(qualifier.turnover_guard(Some(run))), "turning");
    drop(exclusive);

    let held = qualifier.turnover_guard(Some(run)).unwrap();
    let successor = binding(2, 2);
    fx.writer.turn_over(Some((successor, live()))).unwrap();
    seed_writer(&fx.store, 2, successor.epoch.binding);
    let refused = qualifier.writer_permit(&held).err().unwrap();
    assert!(
        refused.downcast_ref::<GateClosed>().is_some(),
        "{refused:#}"
    );
    drop(held);
    assert!(
        gate_closed(qualifier.turnover_guard(Some(run))),
        "turned over"
    );
    assert_ne!(qualifier.turnover_guard(None).unwrap().binding(), run);
}

/// Contract 4 absence, case by case, for an `issued` row.
#[test]
fn durable_absence_holds_only_in_the_listed_cases() {
    let current = scope();
    let issued = QualifierAnchor {
        attempt: [1; 16],
        host: current.host,
        boot: current.boot,
        invocation: current.invocation,
        claim: [5; 16],
        challenge: [6; 16],
        worker_generation: 7,
        qemu: (1, 2),
        bios: (1, 3),
        bootstrap: (1, 4),
        peer_registration: peer().registration,
        peer_generation: peer().generation,
        writer_journal: [8; 32],
        writer_binding: [9; 32],
        writer_epoch: 1,
        released_boot: None,
    };
    let other = Peer {
        registration: [0x62; 16],
        generation: 3,
    };
    let terminal = AnchorRoute::Terminal;
    let cases = [
        // Same boot, the live peer: only once it holds none.
        (
            "live peer holding none",
            step(Some(peer()), true, false),
            false,
            false,
            true,
        ),
        (
            "live peer still holding",
            step(Some(peer()), false, false),
            false,
            false,
            false,
        ),
        (
            "another peer",
            step(Some(other), true, false),
            false,
            false,
            false,
        ),
        ("no peer", step(None, true, false), false, false, false),
        (
            "proven teardown",
            step(None, false, false),
            true,
            false,
            true,
        ),
        (
            "same invocation with exit",
            step(None, false, false),
            false,
            true,
            false,
        ),
        ("same-boot terminal", terminal, true, true, false),
    ];
    for (case, route, proven, exit, want) in cases {
        assert_eq!(
            absent(&issued, &current, route, proven, exit),
            want,
            "{case}"
        );
    }
    let predecessor = QualifierAnchor {
        invocation: [0x40; 16],
        ..issued.clone()
    };
    for route in [step(None, false, false), terminal] {
        assert!(absent(&predecessor, &current, route, false, true));
        assert!(
            !absent(&predecessor, &current, route, false, false),
            "no verified exit"
        );
    }
    let prior = QualifierAnchor {
        boot: [0x30; 16],
        ..issued.clone()
    };
    assert!(
        absent(&prior, &current, step(None, false, true), false, false),
        "P3 step 2"
    );
    assert!(
        absent(&prior, &current, terminal, false, false),
        "P3 terminal settlement"
    );
    assert!(
        !absent(
            &prior,
            &current,
            step(Some(peer()), true, false),
            true,
            true
        ),
        "any other new-boot request"
    );
    let released = QualifierAnchor {
        released_boot: Some(current.boot),
        ..prior
    };
    for route in [step(None, false, false), terminal] {
        assert!(
            absent(&released, &current, route, false, false),
            "idempotent"
        );
    }
}

/// Contract 4 decisions through the production custody: a row needs its journal identity and
/// an absence case; reconcile writes nothing; release marks the row once and is idempotent.
#[test]
fn reconcile_and_release_require_the_journal_identity_and_an_absence_case() {
    let fx = Fx::bound();
    let qualifier = fx.hold([1; 32], fx.pins()).unwrap();
    let (_active, plan) = activate(&qualifier);
    let original = scope();
    let none = |route| qualifier.reconcile_anchors(&original, &original, &plan, route);
    // No row: nothing was issued.
    none(step(None, false, false)).unwrap();
    qualifier
        .qualifier_assets(plan.attempt, &original, peer(), anchor_cutoff())
        .unwrap();

    let refused = [
        ("still holding", step(Some(peer()), false, false)),
        ("another peer", step(None, true, false)),
        ("same-boot terminal", AnchorRoute::Terminal),
    ];
    for (case, route) in refused {
        assert!(none(route).is_err(), "reconcile {case}");
        assert!(
            qualifier
                .release_anchors(&original, &original, &plan, route, anchor_cutoff())
                .is_err(),
            "release {case}"
        );
    }
    let live = step(Some(peer()), true, false);
    let mut claim = plan.clone();
    claim.claim[0] ^= 1;
    assert!(
        qualifier
            .reconcile_anchors(&original, &original, &claim, live)
            .is_err(),
        "journal plan differs"
    );
    let mut moved = original.clone();
    moved.invocation[0] ^= 1;
    assert!(
        qualifier
            .reconcile_anchors(&moved, &original, &plan, live)
            .is_err(),
        "journal scope differs"
    );
    let mut host = original.clone();
    host.host[0] ^= 1;
    assert!(
        qualifier
            .reconcile_anchors(&original, &host, &plan, live)
            .is_err(),
        "another host"
    );
    assert_eq!(fx.outstanding(), Some(plan.attempt.0), "no refusal wrote");

    none(live).unwrap();
    assert_eq!(
        fx.outstanding(),
        Some(plan.attempt.0),
        "reconcile writes nothing"
    );
    qualifier
        .release_anchors(&original, &original, &plan, live, anchor_cutoff())
        .unwrap();
    assert_eq!(fx.outstanding(), None);
    assert_eq!(
        fx.row(plan.attempt).unwrap().released_boot,
        Some(original.boot)
    );
    for route in [step(None, false, false), AnchorRoute::Terminal] {
        qualifier
            .release_anchors(&original, &original, &plan, route, anchor_cutoff())
            .unwrap();
    }
}

/// Contract 4 case (b): a proven teardown of the row's peer in this invocation is absence.
#[test]
fn a_proven_teardown_of_the_row_peer_is_absence() {
    let fx = Fx::bound();
    let qualifier = fx.hold([1; 32], fx.pins()).unwrap();
    let (_active, plan) = activate(&qualifier);
    let torn = Peer {
        registration: [0xb7; 16],
        generation: u64::MAX - 1,
    };
    qualifier
        .qualifier_assets(plan.attempt, &scope(), torn, anchor_cutoff())
        .unwrap();
    assert_eq!(fx.row(plan.attempt).unwrap().peer_generation, u64::MAX - 1);
    let later = step(None, false, false);
    assert!(
        qualifier
            .release_anchors(&scope(), &scope(), &plan, later, anchor_cutoff())
            .is_err(),
        "registration loss alone proves nothing"
    );
    record_proven_teardown(torn.registration, torn.generation);
    qualifier
        .release_anchors(&scope(), &scope(), &plan, later, anchor_cutoff())
        .unwrap();
    assert_eq!(fx.outstanding(), None);
}

/// Contract 4 new boot: only P3 step 2's open replay or the P3 terminal settlement decides a
/// prior boot's row; housekeeping (P3 step 4) and any other request refuse. A same-boot
/// crash-cut row stays `issued` without a verified predecessor exit.
#[test]
fn a_prior_boot_row_is_released_only_by_the_open_replay_or_the_terminal_settlement() {
    let fx = Fx::bound();
    let qualifier = fx.hold([1; 32], fx.pins()).unwrap();
    let mut rebooted = scope();
    rebooted.boot = [0x30; 16];
    let mut predecessor = scope();
    predecessor.invocation = [0x40; 16];

    for settle in [step(None, false, true), AnchorRoute::Terminal] {
        let (_active, plan) = activate(&qualifier);
        qualifier
            .qualifier_assets(plan.attempt, &scope(), peer(), anchor_cutoff())
            .unwrap();
        for refused in [step(None, false, false), step(Some(peer()), true, false)] {
            assert!(
                qualifier
                    .release_anchors(&scope(), &rebooted, &plan, refused, anchor_cutoff())
                    .is_err(),
                "a new-boot request outside step 2 or the settlement"
            );
        }
        assert!(
            qualifier
                .release_anchors(
                    &scope(),
                    &predecessor,
                    &plan,
                    AnchorRoute::Terminal,
                    anchor_cutoff(),
                )
                .is_err(),
            "same-boot crash cut without a verified predecessor exit"
        );
        assert_eq!(fx.outstanding(), Some(plan.attempt.0));
        qualifier
            .release_anchors(&scope(), &rebooted, &plan, settle, anchor_cutoff())
            .unwrap();
        assert_eq!(
            fx.row(plan.attempt).unwrap().released_boot,
            Some(rebooted.boot)
        );
        assert_eq!(fx.outstanding(), None);
    }
}

impl InstalledStorageCustody {
    /// Queue a real exclusive successor behind the final recovery reader.
    pub(crate) fn queue_qualifier_successor(&self) -> std::thread::JoinHandle<()> {
        let bound = self.bound.get().unwrap();
        let writer = bound.writer.clone();
        let store = Arc::clone(&bound.store);
        let by = anchor_cutoff();
        let task = std::thread::spawn(move || {
            let _exclusive = writer.turn(by).unwrap();
            let next = binding(2, 2);
            seed_writer(&store, 2, next.epoch.binding);
            writer.turn_over(Some((next, live()))).unwrap();
        });
        while bound.writer.qualifier_shared().is_ok() {
            assert!(Instant::now() < by);
            std::thread::yield_now();
        }
        task
    }

    pub(crate) fn with_qualifier(
        predecessor: Option<([u8; 16], std::process::ExitStatus)>,
        test: impl FnOnce(
            &Path,
            crate::vm::linux_installed::QualifierHandle,
            &Self,
            &VmStore,
            &(dyn Fn(bool) + Sync),
        ),
    ) {
        let fx = Fx::bound();
        let mut held = fx.hold([1; 32], fx.pins()).unwrap();
        if let Some((invocation, status)) = predecessor {
            assert!(status.success());
            held.verified_exit = Some(invocation);
        }
        // Distinct nonzero offsets expose a duplicate of any held file
        // description in the authenticated three-rights test.
        let held = Arc::new(held);
        let originals = [
            &held.assets.qemu.file,
            &held.assets.bios.file,
            &held.assets.bootstrap.file,
        ];
        for (mut file, offset) in originals.into_iter().zip(1_u64..) {
            file.seek(SeekFrom::Start(offset)).unwrap();
        }
        let writer = fx.writer.clone();
        let publish = |available: bool| {
            writer
                .turn_over(available.then(|| (binding(1, 1), live())))
                .unwrap();
        };
        test(
            fx.directory.path(),
            crate::vm::linux_installed::QualifierHandle(held.clone()),
            &fx.custody,
            &fx.store,
            &publish,
        );
        for (mut file, offset) in originals.into_iter().zip(1_u64..) {
            assert_eq!(file.stream_position().unwrap(), offset);
        }
    }

    pub(crate) fn bad_closure_fixture() -> Result<crate::vm::linux_installed::QualifierHandle> {
        let fx = Fx::bound();
        let mut pins = fx.pins();
        pins.qualifier_closure[0] ^= 1;
        fx.custody
            .qualifier_with_anchor(fx.directory.path(), fx.anchor(), pins)
    }
}
