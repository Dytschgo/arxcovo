//! Real paired request sockets, issuer fixture and `SQLite` ledger. Only external
//! producers, media and the two independently closable gates are doubles.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    mcp::vm::linux_test_run::OfflineTestVm,
    service::{
        application::tests::private_temp,
        linux_test_installed::{
            ActorSession, InstalledTestRuntime, IntakeBinding, protocol::Scope,
            runtime::ReplyLifecycle,
        },
    },
    store::vm::VmStore,
    vm::{
        ClockReading, Id, VmPolicy,
        linux_installed::{ActorRpc, JournalServer, LeafRegistry, ServiceLedger},
        linux_storage::native::guest::with_offline_fixture,
        linux_test_admission::{
            Cpus, HeldImmutable, HostSample, Idle, Stamp, StorageGrowth, StorageSample, VerityRole,
            native::{
                AttemptTransition, CgroupRootCandidate, ChildProbe, GuestJournal, GuestMedia,
                GuestMediaSource, GuestWatchdog, LocalGuestJournal, ReserveAttempt,
                StorageWriterGrant,
                tests::{
                    INSTALLATION, NOW_MS, WRITER_BINDING_1, sample_reserve, seed_origin,
                    seed_writer,
                },
            },
            network::{GuestNetwork, Listener, NetworkReceipt},
            owner_custody::transfer_tests::{Fx, fixture},
        },
        paths::FileIdentity,
        qemu_distribution::{ARCH_LINUX_X86_64_KVM, EnrolledLinuxDistribution},
    },
};
use std::{
    ffi::CString,
    fs::File,
    io::Read,
    os::unix::net::UnixStream,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

fn id(file: &File) -> FileIdentity {
    let stat = rustix::fs::fstat(file).unwrap();
    FileIdentity {
        volume: stat.st_dev,
        file: u128::from(stat.st_ino).to_le_bytes(),
    }
}

struct Media {
    files: Vec<File>,
    disposals: AtomicUsize,
}
impl Media {
    fn new(b: &mut Binding, golden: bool) -> Self {
        let files: Vec<_> = (0..7)
            .map(|index| {
                let tmp = tempfile::NamedTempFile::new().unwrap();
                if matches!(index, 3 | 4) {
                    tmp.reopen().unwrap()
                } else {
                    File::open(tmp.path()).unwrap()
                }
            })
            .collect();
        b.assets.qemu.held = id(&files[0]);
        b.assets.code.held = id(&files[1]);
        b.assets.seed.held = id(&files[2]);
        b.assets.disk = id(&files[3]);
        b.assets.vars = id(&files[4]);
        if golden {
            b.assets.golden.as_mut().unwrap().held = id(&files[5]);
        } else {
            b.assets.golden = None;
            b.plan.golden = None;
        }
        Self {
            files,
            disposals: AtomicUsize::new(0),
        }
    }
    fn file(&self, index: usize) -> File {
        self.files[index].try_clone().unwrap()
    }
}

impl GuestMediaSource for Media {
    fn held_immutable(&self, b: &Binding, role: VerityRole) -> Result<(HeldImmutable, File)> {
        let (slot, a) = match role {
            VerityRole::Executable => (0, &b.assets.qemu),
            VerityRole::UefiCode => (1, &b.assets.code),
        };
        Ok((
            HeldImmutable {
                identity: a.held,
                anchor: a.anchor,
                readonly_regular: true,
                measured_verity: a.verity,
            },
            self.file(slot),
        ))
    }
    fn birth_media(&self, b: &Binding) -> Result<GuestMedia> {
        Ok(GuestMedia {
            qemu: self.file(0).into(),
            code: self.file(1).into(),
            seed: self.file(2).into(),
            disk: self.file(3).into(),
            vars: self.file(4).into(),
            golden: b.assets.golden.as_ref().map(|_| self.file(5).into()),
        })
    }
    fn launcher(&self, _: &Binding) -> Result<(File, Vec<CString>)> {
        Ok((
            self.file(6),
            vec![c"launcher".to_owned(), c"--guest".to_owned()],
        ))
    }
    fn dispose(&self, _: &OfflineTestVm) -> Result<bool> {
        panic!("disposal must go through the storage owner")
    }
}
impl media::DisposalCustody for Media {
    fn dispose(&self, offline: &OfflineTestVm, _: Instant) -> Result<bool> {
        self.disposals.fetch_add(1, Ordering::SeqCst);
        let mut result = Err(Refusal::Storage);
        with_offline_fixture(|storage, claim, now| {
            result = storage
                .dispose_offline(*offline, claim, now)
                .map(|release| release.vm() == offline.vm())
                .map_err(|_| Refusal::Storage);
        });
        result
    }
}

struct Records {
    binding: Binding,
    req: ReserveAttempt,
    media: Arc<Media>,
}
impl GuestProducers for Records {
    fn subject(&self, boot: &BootIdentity) -> Result<(Owner, BootSubject, VmPolicy)> {
        require(self.req.query.boot == *boot)?;
        Ok((
            self.binding.owner,
            self.binding.subject,
            VmPolicy::default(),
        ))
    }
    fn query(&self, owner: Owner, subject: &BootSubject) -> Result<ReplayQuery> {
        require((owner, *subject) == (self.binding.owner, self.binding.subject))?;
        Ok(self.req.query.clone())
    }
    fn binding(&self, q: &ReplayQuery) -> Result<Binding> {
        require(*q == self.req.query)?;
        Ok(self.binding.clone())
    }
    fn reservation(&self, _: &Binding) -> Result<ReserveAttempt> {
        Ok(self.req.clone())
    }
    fn host(&self, _: &Binding) -> Result<HostSample> {
        let cpus = Cpus::parse(b"0-3,6")?;
        Ok(HostSample {
            possible_cpus: cpus.clone(),
            online: cpus.clone(),
            owner_eligible: cpus,
            child_affinity: None,
            mem_available_kib: 1234,
            page_size: 4096,
            outstanding_host_bytes: 0,
            materialized_host_bytes: 0,
            accounting: vec![],
        })
    }
    fn idle(&self, b: &Binding) -> Result<Idle> {
        let t = b.validity.issued;
        Ok(Idle {
            owner: b.owner,
            boot: b.hierarchy.boot,
            source: b.activity_source,
            continuous_from: t.monotonic,
            source_capture: Stamp {
                monotonic: t.monotonic,
                utc_ms: Some(t.utc_ms),
            },
        })
    }
    fn storage(&self, _: &Binding) -> Result<StorageSample> {
        let growth = StorageGrowth {
            bytes: 8000,
            inodes: 10,
        };
        Ok(StorageSample {
            workspace: growth,
            outer: growth,
            pending: growth,
        })
    }
    fn network(&self, b: &Binding) -> Result<NetworkReceipt> {
        Ok(NetworkReceipt {
            subject: b.network,
            issued: b.validity.issued,
            expires: b.validity.lease,
            challenge: [7; 16],
            completed_challenge: [7; 16],
            witnesses: [Listener {
                positive_control: true,
                tcp_accepts: 0,
                udp_receipts: 0,
                settled: true,
            }; 4],
            guest: GuestNetwork::RestrictedDhcp,
        })
    }
    fn media(&self) -> Result<Arc<dyn GuestMediaSource>> {
        Ok(self.media.clone())
    }
    fn distribution(&self, _: &Binding) -> Result<EnrolledLinuxDistribution> {
        Ok(crate::vm::qemu_distribution::test_linux_distribution())
    }
    fn clock(&self) -> Result<ClockReading> {
        panic!("actor only")
    }
    fn child(&self, _: &Binding, _: Id) -> Result<ChildProbe> {
        panic!("actor only")
    }
    fn watchdog(&self, _: &Binding) -> Result<Arc<dyn GuestWatchdog>> {
        panic!("actor only")
    }
    fn cgroup_root(&self, _: &Binding) -> Result<CgroupRootCandidate> {
        panic!("actor only")
    }
    fn writer(&self) -> Result<StorageWriterGrant> {
        panic!("only the P3 writer cell")
    }
}

#[derive(Default)]
struct Gate(Mutex<bool>);
impl Gate {
    fn close(&self) {
        *self.0.lock().unwrap() = true;
    }
}
impl LiveAuthorization for Gate {
    fn authorize(&self, until: Instant, apply: &mut dyn FnMut()) -> bool {
        let closed = self.0.lock().unwrap();
        if *closed || Instant::now() >= until {
            return false;
        }
        apply();
        true
    }
}

struct Rig {
    fx: Fx,
    server: GuestJournalServer,
    records: Arc<Records>,
    release: Arc<Gate>,
    generation: Arc<Gate>,
    store: Arc<VmStore>,
    _dir: tempfile::TempDir,
}

impl Rig {
    fn new(golden: bool) -> Self {
        let fx = fixture();
        let mut binding = fx.binding.clone();
        let auth = LedgerAuthority {
            scope: binding.owner_scope,
            storage_writer: StorageWriterGrant {
                binding: WRITER_BINDING_1,
                epoch: 1,
            },
        };
        let dir = private_temp();
        let store = Arc::new(VmStore::open(dir.path(), NOW_MS).unwrap());
        seed_writer(&store, 1, WRITER_BINDING_1);
        let mut req = sample_reserve(1, &auth);
        seed_origin(&store, &mut req, 1);
        binding.subject = req.query.subject;
        req.leaf = binding.hierarchy.scopes().last().unwrap().directory;
        let media = Arc::new(Media::new(&mut binding, golden));
        let records = Arc::new(Records {
            binding,
            req,
            media,
        });
        let generation = Arc::new(Gate::default());
        let release = Arc::new(Gate::default());
        let local = Arc::new(LocalGuestJournal::new(store.clone()).unwrap());
        let mut ledger = ServiceLedger::authorized(local, Box::new(auth), generation.clone());
        ledger.sources = Sources {
            selected: None,
            records: records.clone(),
            release: Some(release.clone()),
            disposal: Some(records.media.clone()),
        };
        let server = GuestJournalServer::new(
            ledger,
            Arc::new(LeafRegistry::new(std::process::id())),
            [4; 16],
            [3; 16],
        );
        Self {
            fx,
            server,
            records,
            release,
            generation,
            store,
            _dir: dir,
        }
    }

    fn start(&self) -> GuestCall {
        GuestCall::Start {
            boot: self.records.req.query.boot,
            grant: vec![],
            budget_ms: 5000,
        }
    }

    fn exercise(
        &self,
        server: &dyn JournalServer,
        call: &GuestCall,
        check: impl FnOnce(&RecordsProxy),
    ) {
        // An explicit delegated parent, so the proxy may request a Binding.
        let workloads = tempfile::tempdir().unwrap();
        let parent = File::open(workloads.path()).unwrap();
        self.exercise_with(server, call, Some(parent), check);
    }

    fn exercise_with(
        &self,
        server: &dyn JournalServer,
        call: &GuestCall,
        workloads: Option<std::fs::File>,
        check: impl FnOnce(&RecordsProxy),
    ) {
        let (service, channel) = ActorSession::records_fixture(INSTALLATION);
        let boot = self.records.req.query.boot;
        let (operation, transaction) = match call {
            GuestCall::Dispose { offline, .. } => (offline.vm().vm_id, offline.vm().claim),
            _ => (boot.vm.vm_id, boot.boot_id),
        };
        let scope = Scope {
            transaction,
            operation,
            attempt: 1,
            writer_generation: 1,
            expected_revision: 1,
        };
        std::thread::scope(|threads| {
            let service_call = threads.spawn(|| {
                service.call(
                    call.verb(),
                    scope,
                    serde_json::to_vec(call).unwrap(),
                    Duration::from_secs(15),
                    Some(server),
                )
            });
            let outer = channel.next_request().unwrap().unwrap();
            let mut proxy = RecordsProxy::new(channel.clone(), self.fx.issuer.clone());
            if let Some(parent) = workloads {
                proxy = proxy.with_workloads(parent);
            }
            check(&proxy);
            channel.reply(&outer, Verb::Status, vec![]).unwrap();
            assert_eq!(
                service_call.join().unwrap().unwrap(),
                (Verb::Status, vec![])
            );
        });
    }
}

/// B09: the actor makes the selected boot's `actor/workloads/<hex boot_id>` leaf before its
/// first Binding request reaches the service, reuses it on a retry, and a name it cannot use
/// refuses the binding before anything is sent.
#[test]
fn binding_makes_the_selected_boot_leaf_before_the_first_request() {
    let rig = Rig::new(false);
    let r = &rig.records;
    let boot = r.req.query.boot;
    let root = tempfile::tempdir().unwrap();
    let parent = root.path().join("workloads");
    std::fs::create_dir(&parent).unwrap();
    let leaf = parent.join(hex::encode(boot.boot_id));
    let held = std::fs::File::open(&parent).unwrap();
    rig.exercise_with(&rig.server, &rig.start(), Some(held), |proxy| {
        assert!(!leaf.exists());
        let b = proxy.binding(&r.req.query).unwrap();
        assert_eq!(b, r.binding);
        assert!(std::fs::symlink_metadata(&leaf).unwrap().is_dir());
        assert_eq!(proxy.binding(&r.req.query).unwrap(), r.binding);
        assert!(leaf.is_dir());
    });
    std::fs::remove_dir(&leaf).unwrap();
    std::fs::write(&leaf, b"not a cgroup").unwrap();
    let held = std::fs::File::open(&parent).unwrap();
    rig.exercise_with(&rig.server, &rig.start(), Some(held), |proxy| {
        assert_eq!(proxy.binding(&r.req.query).err(), Some(Refusal::Hierarchy));
        assert!(leaf.is_file());
    });
}

/// Forwards to an accepting server and counts the Binding requests that reach it.
struct CountBindings<'a>(&'a dyn JournalServer, AtomicUsize);
impl JournalServer for CountBindings<'_> {
    fn serve(&self, scope: &Scope, cutoff: Instant, body: &[u8], fds: Vec<OwnedFd>) -> Vec<u8> {
        self.0.serve(scope, cutoff, body, fds)
    }
    fn evidence(
        &self,
        outer: &Frame,
        request: &Frame,
        cutoff: Instant,
        deliver: &mut dyn FnMut(Vec<u8>, Vec<OwnedFd>),
    ) {
        if request.body.first() == Some(&(Kind::Binding as u8)) {
            self.1.fetch_add(1, Ordering::SeqCst);
        }
        self.0.evidence(outer, request, cutoff, deliver);
    }
}

/// Without the actor's held delegated parent, `binding` refuses before any Binding request is
/// sent, even to a server that would accept it; the same server answers once a parent is held.
#[test]
fn binding_without_the_delegated_parent_sends_nothing() {
    let rig = Rig::new(false);
    let r = &rig.records;
    let counted = CountBindings(&rig.server, AtomicUsize::new(0));
    rig.exercise_with(&counted, &rig.start(), None, |proxy| {
        assert_eq!(proxy.binding(&r.req.query).err(), Some(Refusal::Hierarchy));
        assert_eq!(proxy.binding(&r.req.query).err(), Some(Refusal::Hierarchy));
    });
    assert_eq!(counted.1.load(Ordering::SeqCst), 0);
    rig.exercise(&counted, &rig.start(), |proxy| {
        assert_eq!(proxy.binding(&r.req.query).unwrap(), r.binding);
    });
    assert_eq!(counted.1.load(Ordering::SeqCst), 1);
}

#[test]
fn every_record_and_media_role_round_trips_before_and_after_reservation() {
    for golden in [false, true] {
        let rig = Rig::new(golden);
        let r = &rig.records;
        let boot = r.req.query.boot;
        rig.exercise(&rig.server, &rig.start(), |proxy| {
            let (owner, subject, policy) = proxy.subject(&boot).unwrap();
            assert_eq!(policy.ram_reserve, VmPolicy::default().ram_reserve);
            let q = proxy.query(owner, &subject).unwrap();
            assert_eq!(q, r.req.query);
            let b = proxy.binding(&q).unwrap();
            assert_eq!(b, r.binding);
            assert_eq!(b.owner_scope, rig.fx.issuer.scope().unwrap());
            assert_eq!(proxy.reservation(&b).unwrap(), r.req);
            let ledger = &rig.server.ledger;
            let auth = ledger.auth().unwrap();
            assert_eq!(proxy.writer().unwrap(), auth.storage_writer);
            let row = ledger.journal.reserve(&r.req, &auth).unwrap();
            ledger
                .journal
                .transition(
                    (INSTALLATION, row.operation_id(), row.revision),
                    &auth,
                    AttemptTransition::LeafConfigured,
                )
                .unwrap();
            assert_eq!(proxy.host(&b).unwrap().mem_available_kib, 1234);
            assert_eq!(
                proxy.idle(&b).unwrap().continuous_from,
                b.validity.issued.monotonic
            );
            assert_eq!(proxy.storage(&b).unwrap().workspace.inodes, 10);
            assert_eq!(proxy.network(&b).unwrap().subject, b.network);
            assert_eq!(proxy.distribution(&b).unwrap().pin(), ARCH_LINUX_X86_64_KVM);
            for role in [VerityRole::Executable, VerityRole::UefiCode] {
                let (held, fd) = proxy.held_immutable(&b, role).unwrap();
                assert_eq!(held.identity, id(&fd));
            }
            let m = proxy.birth_media(&b).unwrap();
            assert_eq!(m.golden.is_some(), golden);
            assert_eq!(id(&File::from(m.disk)), b.assets.disk);
            let (file, argv) = proxy.launcher(&b).unwrap();
            assert_eq!(id(&file), id(&r.media.files[6]));
            assert_eq!(argv[1].as_c_str(), c"--guest");

            let mut changed = b.clone();
            changed.recipe.digest[0] ^= 1;
            assert!(proxy.host(&changed).is_err());
            assert!(proxy.launcher(&changed).is_err());
            let mut wrong = Body::tagged(if golden { 3 } else { 6 });
            digest(&b).unwrap().put(&mut wrong).unwrap();
            let response = proxy
                .channel
                .nested(
                    (Verb::Media, Verb::MediaReply),
                    None,
                    wrong.finish(),
                    &[],
                    0,
                )
                .unwrap();
            assert!(response.0.is_empty());
            rig.store
                .transact(|db| {
                    db.execute(
                        "UPDATE linux_test_guest_attempt_v1 SET revision=revision+1",
                        [],
                    )?;
                    Ok(())
                })
                .unwrap();
            assert!(proxy.subject(&boot).is_err());
            assert!(proxy.query(owner, &subject).is_err());
            assert!(proxy.host(&b).is_err());
            assert!(proxy.birth_media(&b).is_err());
        });
    }
}

#[test]
fn only_exact_disposal_under_both_live_fences_reaches_storage() {
    let rig = Rig::new(true);
    let vm = crate::mcp::vm::linux_test_run::OwnedTestVm {
        owner: [0x14; 16],
        vm_id: [0x21; 16],
        generation: [0x31; 16],
        claim: [0x41; 16],
    };
    let offline = OfflineTestVm::unstarted(vm);
    let call = GuestCall::Dispose {
        offline,
        budget_ms: 5000,
    };
    rig.exercise(&rig.server, &rig.start(), |proxy| {
        assert!(proxy.dispose(&offline).is_err());
    });
    rig.exercise(&rig.server, &call, |proxy| {
        let mut wrong = vm;
        wrong.generation[0] ^= 1;
        assert!(proxy.dispose(&OfflineTestVm::unstarted(wrong)).is_err());
        assert!(proxy.dispose(&offline).unwrap());
        rig.release.close();
        assert!(proxy.dispose(&offline).is_err());
    });
    rig.exercise(&rig.server, &rig.start(), |proxy| {
        assert!(proxy.launcher(&rig.records.binding).is_err());
        assert!(proxy.birth_media(&rig.records.binding).is_err());
    });
    assert_eq!(rig.records.media.disposals.load(Ordering::SeqCst), 1);
    let rig = Rig::new(false);
    rig.generation.close();
    rig.exercise(&rig.server, &call, |proxy| {
        assert!(proxy.dispose(&offline).is_err());
    });
    assert_eq!(rig.records.media.disposals.load(Ordering::SeqCst), 0);
}

#[test]
fn epoch_turnover_refuses_all_nested_evidence_and_disposal() {
    let rig = Rig::new(true);
    let boot = rig.records.req.query.boot;
    rig.exercise(&rig.server, &rig.start(), |proxy| {
        assert!(proxy.writer().is_ok());
        seed_writer(&rig.store, 2, WRITER_BINDING_1);
        assert!(proxy.writer().is_err());
        assert!(proxy.subject(&boot).is_err());
        assert!(proxy.birth_media(&rig.records.binding).is_err());
    });
    let offline = OfflineTestVm::unstarted(boot.vm);
    rig.exercise(
        &rig.server,
        &GuestCall::Dispose {
            offline,
            budget_ms: 5000,
        },
        |proxy| assert!(proxy.dispose(&offline).is_err()),
    );
    assert_eq!(rig.records.media.disposals.load(Ordering::SeqCst), 0);
}
struct Forged(Mutex<Option<Answer>>);
impl JournalServer for Forged {
    fn serve(&self, _: &Scope, _: Instant, _: &[u8], _: Vec<OwnedFd>) -> Vec<u8> {
        panic!("unexpected Journal")
    }
    fn evidence(
        &self,
        _: &Frame,
        _: &Frame,
        _: Instant,
        deliver: &mut dyn FnMut(Vec<u8>, Vec<OwnedFd>),
    ) {
        let (body, fds) = self.0.lock().unwrap().take().unwrap();
        deliver(body, fds);
    }
}

#[test]
fn wrong_count_discards_every_right_before_interpreting_a_reply() {
    let rig = Rig::new(true);
    let b = &rig.records.binding;
    for (tag, count) in [(0, 1), (1, 6), (2, 2), (3, 6), (4, 2), (5, 1), (6, 5)] {
        let mut rights = Vec::new();
        let mut peers = Vec::new();
        for _ in 0..count {
            let (fd, peer) = UnixStream::pair().unwrap();
            peer.set_nonblocking(true).unwrap();
            rights.push(fd.into());
            peers.push(peer);
        }
        let server = Forged(Mutex::new(Some((vec![tag, 1], rights))));
        rig.exercise(&server, &rig.start(), |proxy| match tag {
            0 => assert!(proxy.writer().is_err()),
            1 => assert!(proxy.held_immutable(b, VerityRole::Executable).is_err()),
            2 => assert!(proxy.held_immutable(b, VerityRole::UefiCode).is_err()),
            3 => {
                let mut plain = b.clone();
                plain.assets.golden = None;
                assert!(proxy.birth_media(&plain).is_err());
            }
            4 => assert!(proxy.launcher(b).is_err()),
            5 => assert!(
                proxy
                    .dispose(&OfflineTestVm::unstarted(rig.records.req.query.boot.vm))
                    .is_err()
            ),
            6 => assert!(proxy.birth_media(b).is_err()),
            _ => unreachable!(),
        });
        assert!(server.0.lock().unwrap().is_none());
        for mut peer in peers {
            assert_eq!(peer.read(&mut [0]).unwrap(), 0, "role {tag}");
        }
    }
}

#[test]
fn wrong_launcher_manifest_drops_the_received_open_description() {
    use rustix::fs::{FlockOperation::NonBlockingLockExclusive, flock};
    let rig = Rig::new(false);
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let file = File::open(tmp.path()).unwrap();
    flock(&file, NonBlockingLockExclusive).unwrap();
    assert!(flock(tmp.as_file(), NonBlockingLockExclusive).is_err());
    let mut forged = Body::tagged(4);
    vec![c"launcher".to_owned()].put(&mut forged).unwrap();
    id(&rig.records.media.files[6]).put(&mut forged).unwrap();
    let server = Forged(Mutex::new(Some((forged.finish(), vec![file.into()]))));
    rig.exercise(&server, &rig.start(), |proxy| {
        assert!(proxy.launcher(&rig.records.binding).is_err());
    });
    flock(tmp.as_file(), NonBlockingLockExclusive).unwrap();
}

#[test]
fn forged_binding_digest_cannot_substitute_another_scope() {
    let rig = Rig::new(false);
    let r = &rig.records;
    let mut out = Body::tagged(3);
    values::binding_reply(&r.binding, &mut out).unwrap();
    let mut reply = out.finish();
    assert!(
        values::binding(
            &reply[1..],
            &crate::vm::linux_test_admission::native::tests::make_authority(1, WRITER_BINDING_1)
                .scope
        )
        .is_err()
    );
    reply[1] ^= 1;
    let server = Forged(Mutex::new(Some((reply, vec![]))));
    rig.exercise(&server, &rig.start(), |proxy| {
        assert!(proxy.binding(&r.req.query).is_err());
    });
}

#[test]
fn malformed_inputs_and_unavailable_producers_refuse_without_desynchronizing() {
    let mut rig = Rig::new(false);
    let r = &rig.records;
    let mut b = r.binding.clone();
    b.plan.disk = "a".repeat(MAX_BODY);
    assert!(digest(&b).is_err());
    assert!(exact::<Vec<String>>(&[255, 255]).is_err());
    assert!(exact::<bool>(&[2]).is_err());
    assert!(exact::<CString>(&[1, 0, 0]).is_err());
    assert!(exact::<[u8; MAX_BODY]>(&[0; MAX_BODY + 1]).is_err());
    rig.exercise(&rig.server, &rig.start(), |proxy| {
        for (verbs, bad) in [
            ((Verb::Produce, Verb::ProduceReply), vec![]),
            ((Verb::Produce, Verb::ProduceReply), vec![11]),
            ((Verb::Produce, Verb::ProduceReply), vec![5, 0]),
            ((Verb::Produce, Verb::ProduceReply), vec![1, 0]),
            ((Verb::Media, Verb::MediaReply), vec![7]),
            ((Verb::Media, Verb::MediaReply), vec![6; 32]),
        ] {
            let answer = proxy.channel.nested(verbs, None, bad, &[], 0).unwrap();
            assert!(answer.0.is_empty());
        }
        assert!(proxy.writer().is_ok());
    });
    rig.server.ledger.sources = Sources::default();
    rig.exercise(&rig.server, &rig.start(), |proxy| {
        assert!(proxy.subject(&r.req.query.boot).is_err());
        assert!(proxy.birth_media(&r.binding).is_err());
    });
}

#[test]
fn inbound_rights_on_produce_or_media_abort_the_session_and_are_closed() {
    use crate::vm::linux_installed::send_frame;
    use std::os::fd::AsFd;
    let rig = Rig::new(false);
    let boot = rig.records.req.query.boot;
    for verb in [Verb::Produce, Verb::Media] {
        let (service, channel) = ActorSession::records_fixture(INSTALLATION);
        let scope = Scope {
            transaction: boot.boot_id,
            operation: boot.vm.vm_id,
            attempt: 1,
            writer_generation: 1,
            expected_revision: 1,
        };
        let (right, mut peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        std::thread::scope(|threads| {
            let call = threads.spawn(|| {
                service.call(
                    Verb::GuestStart,
                    scope,
                    serde_json::to_vec(&rig.start()).unwrap(),
                    Duration::from_secs(5),
                    Some(&rig.server),
                )
            });
            let outer = channel.next_request().unwrap().unwrap();
            let mut lane = channel.io();
            let frame = lane
                .session
                .next(verb, scope, outer.deadline_mono_ms, vec![5])
                .unwrap();
            send_frame(&lane.stream, &frame, &[right.as_fd()]).unwrap();
            drop(right);
            assert!(call.join().unwrap().is_err());
            assert!(!service.alive());
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        });
    }
}

#[test]
fn a_matching_manifest_does_not_authorize_a_socket_directory_or_writable_launcher() {
    let rig = Rig::new(false);
    let dir = private_temp();
    let (socket, _peer) = UnixStream::pair().unwrap();
    for file in [
        File::from(OwnedFd::from(socket)),
        File::open(dir.path()).unwrap(),
        tempfile::tempfile().unwrap(),
    ] {
        let mut forged = Body::tagged(4);
        vec![c"launcher".to_owned()].put(&mut forged).unwrap();
        id(&file).put(&mut forged).unwrap();
        let server = Forged(Mutex::new(Some((forged.finish(), vec![file.into()]))));
        rig.exercise(&server, &rig.start(), |proxy| {
            assert!(proxy.launcher(&rig.records.binding).is_err());
        });
    }
}

/// Substitute the runtime's real held release for the media fixture's independent gate.
struct RuntimeRelease {
    runtime: Arc<InstalledTestRuntime>,
    peer: IntakeBinding,
    digest: [u8; 32],
}

impl LiveAuthorization for RuntimeRelease {
    fn authorize(&self, until: Instant, apply: &mut dyn FnMut()) -> bool {
        let reply = ReplyLifecycle::new(tokio_util::sync::CancellationToken::new());
        let Ok(_held) = self
            .runtime
            .hold_live_release_for(&self.peer, self.digest, &reply, None)
        else {
            return false;
        };
        if Instant::now() >= until {
            return false;
        }
        apply();
        true
    }
}

impl InstalledTestRuntime {
    pub(crate) fn assert_records_fenced(self: &Arc<Self>, peer: &IntakeBinding, digest: [u8; 32]) {
        let mut rig = Rig::new(true);
        rig.server.ledger.sources.release = Some(Arc::new(RuntimeRelease {
            runtime: self.clone(),
            peer: peer.clone_for_dispatch(),
            digest,
        }));
        let r = &rig.records;
        let q = &r.req.query;
        let b = &r.binding;
        let changes = || rig.store.read_only(|db| Ok(db.total_changes())).unwrap();
        let before = changes();
        rig.exercise(&rig.server, &rig.start(), |proxy| {
            // Withdrawal also seals read-only records, even with a live generation.
            assert!(proxy.writer().is_err());
            assert!(proxy.reservation(b).is_err());
            assert!(proxy.storage(b).is_err());
            for role in [VerityRole::Executable, VerityRole::UefiCode] {
                assert!(proxy.held_immutable(b, role).is_err());
            }
            assert!(proxy.birth_media(b).is_err());
            assert!(proxy.launcher(b).is_err());
            rig.generation.close();
            assert!(proxy.subject(&q.boot).is_err());
            assert!(proxy.query(q.owner, &q.subject).is_err());
            assert!(proxy.binding(q).is_err());
            assert!(proxy.reservation(b).is_err());
            assert!(proxy.writer().is_err());
            assert!(proxy.host(b).is_err());
            assert!(proxy.idle(b).is_err());
            assert!(proxy.storage(b).is_err());
            assert!(proxy.network(b).is_err());
            assert!(proxy.distribution(b).is_err());
        });
        assert_eq!(changes(), before);

        // Keep generation independently live so only release can refuse disposal.
        let mut disposal = Rig::new(false);
        disposal.server.ledger.sources.release = rig.server.ledger.sources.release.clone();
        disposal.exercise(&disposal.server, &disposal.start(), |proxy| {
            assert!(proxy.birth_media(&disposal.records.binding).is_err());
        });
        let offline = OfflineTestVm::unstarted(disposal.records.req.query.boot.vm);
        let call = GuestCall::Dispose {
            offline,
            budget_ms: 5000,
        };
        disposal.exercise(&disposal.server, &call, |proxy| {
            assert!(proxy.dispose(&offline).is_err())
        });
        assert_eq!(disposal.records.media.disposals.load(Ordering::SeqCst), 0);
    }
}
