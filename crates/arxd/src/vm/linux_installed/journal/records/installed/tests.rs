//! Runs in the accepted-peer subprocess. Real enrollment, installed controller,
//! Start intent, P3, producer, binding codec, media manifest and custody queue.
//! The external measurement, observer and storage worker are test doubles.
#![forbid(unsafe_code)]

use super::super::{
    Body, Frame, GuestCall, GuestJournalServer, Kind, Verb, Wire, digest, media, values,
};
use super::*;
use crate::{
    service::linux_test_installed::{
        ActorSession,
        clock::{ClockDomain, ClockSource, KernelClock, RawSample},
        protocol,
    },
    store::vm::installed_linux::StorageWriterCustody,
    vm::{
        installed_linux_tests::Setup,
        linux_installed::{LeafRegistry, ServiceLedger},
        linux_test_admission::{
            Cpus, Stamp, StorageGrowth, TimePair, native::GuestJournal, network::Listener,
            owner_custody::transfer_tests::fixture,
        },
        qemu_distribution::test_linux_distribution,
    },
};
use std::{
    fs,
    os::{
        fd::AsFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::{Duration, Instant},
};

const NOW: u64 = 1_760_000_000_000;
struct Clock;
impl ClockSource for Clock {
    fn domain(&self) -> std::io::Result<ClockDomain> {
        Ok(ClockDomain {
            boot: [1; 16],
            time_namespace: [2; 16],
        })
    }
    fn read(&self) -> std::io::Result<RawSample> {
        Ok(RawSample {
            utc_ms: NOW,
            ..KernelClock.read()?
        })
    }
}

pub(super) fn directory(path: &Path) -> DirectoryPins {
    let dir = File::open(path).unwrap();
    let st =
        crate::unix_ffi::storage::statx(dir.as_fd(), libc::STATX_MNT_ID_UNIQUE | libc::STATX_INO)
            .unwrap();
    DirectoryPins {
        path: path.to_owned(),
        identity: (
            st.stx_mnt_id,
            (st.stx_dev_major, st.stx_dev_minor),
            st.stx_ino,
        ),
    }
}

fn setup(session: &ActorSession) -> Setup {
    Setup::open_for(
        &session.enrolled().unwrap().1,
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    )
    .unwrap()
}

impl GuestInputs {
    pub(in crate::vm) fn for_peer(session: &ActorSession, path: &Path) -> Self {
        Self::inputs(&setup(session), path)
    }
    fn inputs(setup: &Setup, path: &Path) -> Self {
        let (_, pins) = setup.request([1; 16], 3).golden;
        let assets = ["qemu", "code", "launcher"].map(|name| {
            fs::write(path.join(name), [42]).unwrap();
            (
                name.to_owned(),
                ArtifactPin {
                    size: 1,
                    sha256: [4; 32],
                },
                [7; 32],
            )
        });
        Self {
            export: None,
            scope: setup.scope.clone(),
            clock: Arc::new(PairedClock::open(Box::new(Clock)).unwrap()),
            profile: GuestProfile {
                test_measure: Some(|_| Some([7; 32])),
                state: directory(path),
                stage: [6; 32],
                asset_root: directory(path),
                assets,
                argv: vec!["launcher".into()],
                golden: directory(path),
                golden_pins: pins.map(|p| p.pin),
                workspace: path.into(),
                runtime: Some(path.into()),
                mounts: (1, 2),
                distribution: test_linux_distribution(),
                recipe: [3; 32],
                network: [4; 32],
                closure: [5; 32],
                workload: (2, 2 << 30, 256 << 20),
            },
            directories: [0, 1, 2]
                .map(|_| std::os::fd::OwnedFd::from(File::open(path).unwrap()))
                .into(),
        }
    }
}

fn identity(file: &File) -> FileIdentity {
    let stat = file.metadata().unwrap();
    FileIdentity {
        volume: stat.dev(),
        file: u128::from(stat.ino()).to_le_bytes(),
    }
}

fn publish(setup: &Setup, path: &Path) -> (BootIdentity, BootEpoch, [File; 3]) {
    let vm = [0x31; 16];
    let disk = tempfile::tempfile().unwrap();
    let vars = tempfile::tempfile().unwrap();
    fs::write(path.join("seed"), [0; 4096]).unwrap();
    let seed = File::open(path.join("seed")).unwrap();
    let writer = StorageWriterCustody {
        journal: [0x11; 32],
        boot_id: [0x12; 16],
        binding: [0x50; 32],
    };
    setup
        .publish_with_members(vm, [0x32; 16], 11, writer, |m| {
            let volume = identity(&disk).volume;
            m.root.volume = volume;
            m.slot.volume = volume;
            m.seed_member.volume = volume;
            m.disk_member.volume = volume;
            m.vars_member.volume = volume;
            m.seed_member.file = identity(&seed).file;
            m.disk_member.file = identity(&disk).file;
            m.vars_member.file = identity(&vars).file;
            m.evidence[0].identity = identity(&disk);
            m.evidence[1].identity = identity(&vars);
        })
        .unwrap();
    let (slots, proof) = setup.request(vm, 11).golden;
    let golden = File::create(path.join(format!("{}.disk", hex::encode(slots.disk.key)))).unwrap();
    golden.set_len(proof[0].pin.size).unwrap();
    let id = identity(&golden);
    setup
        .ctrl
        .share_native_store()
        .transact(|db| {
            db.execute(
                "UPDATE vm_artifacts SET volume_id=?1,file_id=?2
             WHERE generation_id=?3 AND role='disk'",
                rusqlite::params![
                    id.volume.to_be_bytes(),
                    id.file,
                    setup.scope.golden_generation
                ],
            )?;
            Ok(())
        })
        .unwrap();
    let plan = setup.admit_run(Action::Start, vm, 12).unwrap();
    let boot = BootIdentity {
        vm: plan.owned_vm,
        boot_id: [0x33; 16],
    };
    let intent = setup.rec_first(&plan, boot.boot_id).unwrap();
    (boot, intent.tentative, [disk, vars, seed])
}

fn observations(
    path: &Path,
    ledger: &ServiceLedger,
    q: &ReplayQuery,
    boot: BootEpoch,
    issued_at: Instant,
    sampled: Instant,
    available: u64,
) {
    let auth = ledger.auth().unwrap();
    let id = auth.scope.identity();
    let mut h = fixture().binding.hierarchy;
    h.boot = id.boot;
    h.namespace = id.cgroup_namespace;
    let cpus = Cpus::parse(b"0-3").unwrap();
    let peak = Peak {
        vcpus: 2,
        cpus: cpus.clone(),
        guest_bytes: 2 << 30,
        leaf_overhead: Some(128 << 20),
        external_overhead: Some(128 << 20),
        tasks: 30,
        disk_bytes: (2 << 30) + (192 << 20),
        inodes: 10,
    };
    let issued = TimePair {
        monotonic: issued_at,
        utc_ms: i64::try_from(NOW).unwrap(),
    };
    let end = TimePair {
        monotonic: issued.monotonic + Duration::from_secs(20),
        utc_ms: issued.utc_ms + 20_000,
    };
    let validity = Validity {
        issued,
        operation: end,
        claim: end,
        phase: end,
        lease: end,
    };
    let host = HostSample {
        possible_cpus: cpus.clone(),
        online: cpus.clone(),
        owner_eligible: cpus,
        child_affinity: None,
        mem_available_kib: available,
        page_size: 4096,
        outstanding_host_bytes: 0,
        materialized_host_bytes: 0,
        accounting: vec![],
    };
    let growth = StorageGrowth {
        bytes: 8000,
        inodes: 10,
    };
    let storage = StorageSample {
        workspace: growth,
        outer: growth,
        pending: growth,
    };
    let endpoints = EndpointBinding {
        monitor: [9; 16],
        guest: [8; 16],
    };
    let report = format!("ARXNET4 {} 1111 1 FTLFSSLSS\n", hex::encode([1; 16]));
    let network = super::issue_probe_receipt(
        NetworkSubject {
            host_boot: id.boot,
            stack: [4; 32],
            recipe: [3; 32],
        },
        issued,
        [1; 16],
        report.as_bytes(),
        [Listener {
            positive_control: true,
            tcp_accepts: 0,
            udp_receipts: 0,
            settled: true,
        }; 4],
    )
    .unwrap();
    // A current observation with no continuous idle interval must still refuse.
    let idle = Idle {
        owner: q.owner,
        boot: id.boot,
        source: [2; 16],
        continuous_from: issued.monotonic,
        source_capture: Stamp {
            monotonic: sampled,
            utc_ms: Some(issued.utc_ms),
        },
    };
    let facts = facts::Facts {
        stage: [6; 32],
        scope: id,
        writer: auth.storage_writer,
        query: q.clone(),
        boot,
        hierarchy: h,
        peak,
        validity,
        endpoints,
        source: [2; 16],
        seed: [7; 32],
    };
    let mut packet = facts.packet(id.service.id).unwrap();
    let decode = |packet: &[u8]| facts::Facts::decode(packet, id.service.id, id.boot, [6; 32]);
    let echoed = decode(&packet).unwrap();
    for offset in [0, 1, 17, 33] {
        packet[offset] ^= 1;
        assert!(decode(&packet).is_err());
        packet[offset] ^= 1;
    }
    packet.push(0);
    assert!(decode(&packet).is_err());
    let bytes = echoed.record(&host, storage, idle, network).unwrap();
    let path = path.join("guest");
    fs::create_dir_all(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let file = path.join("observation.tmp");
    fs::write(&file, bytes).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
    fs::rename(file, path.join("linux-test-guest.v1")).unwrap();
}

#[derive(Default)]
struct Gate(AtomicBool);
impl LiveAuthorization for Gate {
    fn authorize(&self, until: Instant, apply: &mut dyn FnMut()) -> bool {
        if self.0.load(Ordering::SeqCst) || Instant::now() >= until {
            return false;
        }
        apply();
        true
    }
}

fn serve(
    server: &GuestJournalServer,
    call: &GuestCall,
    verb: Verb,
    body: Vec<u8>,
) -> Option<usize> {
    let (operation, transaction) = match call {
        GuestCall::Start { boot, .. } => (boot.vm.vm_id, boot.boot_id),
        GuestCall::Dispose { offline, .. } => (offline.vm().vm_id, offline.vm().claim),
        _ => unreachable!(),
    };
    let frame = Frame {
        verb: call.verb(),
        sequence: 1,
        binding: protocol::Binding {
            installation: [1; 16],
            challenge: [2; 16],
            boot: [3; 16],
            invocation: [4; 16],
        },
        scope: protocol::Scope {
            operation,
            transaction,
            attempt: 1,
            writer_generation: 1,
            expected_revision: 1,
        },
        deadline_mono_ms: NOW + 5000,
        body: serde_json::to_vec(call).unwrap(),
    };
    let nested = Frame {
        verb,
        body,
        sequence: 2,
        ..frame.clone()
    };
    let mut answer = None;
    server.serve_records(
        &frame,
        &nested,
        Instant::now() + Duration::from_secs(5),
        &mut |reply, files| {
            assert_eq!(reply[0], nested.body[0]);
            assert!(answer.replace(files.len()).is_none());
        },
    );
    answer
}

impl ServiceLedger {
    pub(in crate::vm) fn exercise_installed(session: &ActorSession) {
        let setup = setup(session);
        let directory = crate::service::application::tests::private_temp();
        let path = directory.path();
        let (boot, epoch, files) = publish(&setup, path);
        let store = setup.ctrl.share_native_store();
        let calls = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
        let custody = Arc::new(InstalledStorageCustody::guest_fixture(
            store.clone(),
            files,
            calls.clone(),
        ));
        let live = Arc::new(Gate::default());
        let release = Arc::new(Gate::default());
        let ledger = Self::attested(
            session,
            store.clone(),
            &custody,
            live.clone(),
            release.clone(),
            GuestInputs::inputs(&setup, path),
        )
        .unwrap();
        let records = &ledger.sources.records;
        let (owner, subject, _) = records.subject(&boot).unwrap();
        let q = records.query(owner, &subject).unwrap();
        assert!(records.binding(&q).is_err());
        let first = Instant::now() - Duration::from_millis(100);
        let publish =
            |sampled, available| observations(path, &ledger, &q, epoch, first, sampled, available);
        publish(first, 1234);
        let binding = records.binding(&q).unwrap();
        ledger
            .sources
            .selected
            .as_ref()
            .unwrap()
            .exercise_seed_measurement(&q);
        assert_eq!(records.host(&binding).unwrap().mem_available_kib, 1234);
        let next = Instant::now();
        publish(next, 5678);
        assert_eq!(records.host(&binding).unwrap().mem_available_kib, 5678);
        publish(first, 1234);
        assert!(records.storage(&binding).is_err());
        assert!(records.host(&binding).is_err());
        publish(next, 5678);
        let mut crossed = records.reservation(&binding).unwrap();
        ledger.sources.verify_reservation(&crossed).unwrap();
        crossed.charge.tasks += 1;
        assert!(ledger.sources.verify_reservation(&crossed).is_err());
        let server = GuestJournalServer::new(
            ledger,
            Arc::new(LeafRegistry::new(std::process::id())),
            [4; 16],
            [3; 16],
        );
        let start = GuestCall::Start {
            boot,
            grant: vec![],
            budget_ms: 5000,
        };
        let mut subject_key = Body::tagged(Kind::Subject as u8);
        boot.put(&mut subject_key).unwrap();
        let subject_key = subject_key.finish();
        let mut query = Body::tagged(Kind::Query as u8);
        (owner, subject).put(&mut query).unwrap();
        assert_eq!(
            serve(&server, &start, Verb::Produce, query.finish()),
            Some(0)
        );
        let mut key = vec![Kind::Binding as u8];
        key.extend(values::query_key(&q).unwrap());
        assert_eq!(serve(&server, &start, Verb::Produce, key), Some(0));
        let hash = digest(&binding).unwrap();
        for kind in [
            Kind::Reservation,
            Kind::Host,
            Kind::Storage,
            Kind::Distribution,
            Kind::Idle,
            Kind::Network,
        ] {
            let mut body = Body::tagged(kind as u8);
            (subject, hash).put(&mut body).unwrap();
            let expected = (!matches!(kind, Kind::Idle)).then_some(0);
            assert_eq!(
                serve(&server, &start, Verb::Produce, body.finish()),
                expected
            );
        }
        let mut media_key = Body::tagged(media::Role::Golden as u8);
        hash.put(&mut media_key).unwrap();
        let media_key = media_key.finish();
        assert_eq!(serve(&server, &start, Verb::Media, media_key.clone()), None);
        let ledger = &server.ledger;
        let req = ledger.sources.records.reservation(&binding).unwrap();
        let mut crossed = req.clone();
        crossed.query.boot.vm.claim = req.prep_operation;
        assert!(
            ledger
                .journal
                .reserve(&crossed, &ledger.auth().unwrap())
                .is_err()
        );
        ledger
            .journal
            .reserve(&req, &ledger.auth().unwrap())
            .unwrap();
        let offline = OfflineTestVm::unstarted(boot.vm);
        let dispose = GuestCall::Dispose {
            offline,
            budget_ms: 5000,
        };
        let check = |allowed: bool| {
            assert_eq!(
                serve(&server, &start, Verb::Produce, subject_key.clone()),
                allowed.then_some(0)
            );
            assert_eq!(
                serve(&server, &start, Verb::Media, media_key.clone()),
                allowed.then_some(6)
            );
            assert_eq!(
                serve(
                    &server,
                    &dispose,
                    Verb::Media,
                    media::offline_key(&offline).unwrap()
                ),
                allowed.then_some(0)
            );
        };
        check(true);
        let changes = || store.read_only(|db| Ok(db.total_changes())).unwrap();
        let before = changes();
        for gate in [live, release] {
            gate.0.store(true, Ordering::SeqCst);
            check(false);
            assert_eq!(changes(), before);
            assert_eq!(calls.each_ref().map(|c| c.load(Ordering::SeqCst)), [1, 1]);
            gate.0.store(false, Ordering::SeqCst);
        }
        fs::remove_file(path.join("guest/linux-test-guest.v1")).unwrap();
        assert_eq!(serve(&server, &start, Verb::Media, media_key), None);
    }
}
