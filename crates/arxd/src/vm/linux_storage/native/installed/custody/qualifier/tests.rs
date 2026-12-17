//! The production qualifier custody and writer grants: both refuse before P1; a journal
//! permit needs the held directory and the current writer of this P1 incarnation (turnover,
//! withdrawal, a stale store row and a retired custody all refuse); plans are fresh per call
//! and refuse without held assets.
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
        linux_kvm_worker::FileKey,
        linux_storage::clone::writer::WriterEpoch,
        linux_test_admission::native::{
            StorageWriterGrant,
            tests::{NOW_MS, seed_writer},
        },
    },
};
use std::sync::{Arc, Mutex, OnceLock, mpsc};

const JOURNAL: [u8; 32] = [0x11; 32];
const BOOT: [u8; 16] = [0x12; 16];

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

struct Fx {
    _state: tempfile::TempDir,
    directory: tempfile::TempDir,
    store: Arc<VmStore>,
    writer: PublishedWriter,
    custody: Arc<InstalledStorageCustody>,
}

impl Fx {
    /// A custody bound at P1 to writer `binding(1, 1)`, whose store row matches.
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
        Self {
            _state: state,
            directory: private_temp(),
            store,
            writer,
            custody,
        }
    }

    fn qualifier(&self) -> Arc<dyn QualifierCustody> {
        self.custody.qualifier(self.directory.path()).unwrap()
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
    let dir = private_temp();
    assert!(custody.qualifier(dir.path()).is_err());
    assert!(custody.writer_grants().is_err());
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
fn a_substituted_directory_or_another_incarnation_refuses() {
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

    let foreign = CustodyQualifier::hold(Arc::downgrade(&fx.custody), &path, [9; 32]).unwrap();
    assert!(
        foreign.journal_permit(&path).is_err(),
        "another P1 writer incarnation"
    );
    let retired = CustodyQualifier::hold(std::sync::Weak::new(), &path, [1; 32]).unwrap();
    assert!(retired.journal_permit(&path).is_err(), "retired custody");
}

fn asset(device: u64, inode: u64, tag: u8) -> Asset {
    Asset {
        file: FileKey { device, inode },
        size: 4096,
        sha256: [tag; 32],
        verity_sha256: [tag ^ 1; 32],
    }
}

fn held() -> HeldPlanInputs {
    HeldPlanInputs {
        qemu: asset(1, 2, 3),
        bios: asset(1, 4, 5),
        runtime_generation: 6,
        firmware_generation: 7,
        worker_generation: 8,
        charge: 1 << 30,
        limits: Limits {
            pids: 64,
            memory: 512 << 20,
            swap: 0,
        },
    }
}

#[test]
fn plans_are_fresh_per_call_and_refuse_without_held_assets() {
    let fx = Fx::bound();
    let production = fx.qualifier();
    assert!(
        production.plan().is_err(),
        "no held assets in production custody"
    );

    let path = fx.directory.path();
    let qualifier =
        CustodyQualifier::with_assets(Arc::downgrade(&fx.custody), path, [1; 32], Some(held()))
            .unwrap();
    let first: Plan = serde_json::from_slice(&qualifier.plan().unwrap()).unwrap();
    let second: Plan = serde_json::from_slice(&qualifier.plan().unwrap()).unwrap();
    for plan in [&first, &second] {
        assert_eq!((plan.qemu, plan.bios), (held().qemu, held().bios));
        assert_eq!(plan.limits, held().limits);
        assert_eq!(plan.charge, 1 << 30);
        assert_eq!(
            (
                plan.runtime_generation,
                plan.firmware_generation,
                plan.worker_generation
            ),
            (6, 7, 8)
        );
        assert_eq!(plan.policy_sha256, QUALIFIER_POLICY_SHA256);
        assert!(plan.attempt.0 != [0; 16] && plan.claim != [0; 16] && plan.challenge != [0; 16]);
    }
    assert_ne!(first.attempt, second.attempt, "fresh attempt");
    assert_ne!(first.claim, second.claim, "fresh claim");
    assert_ne!(first.challenge, second.challenge, "fresh challenge");

    fx.writer.turn_over(None).unwrap();
    assert!(
        qualifier.plan().is_err(),
        "no plan without the current writer"
    );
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
        use sha2::{Digest, Sha256};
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
