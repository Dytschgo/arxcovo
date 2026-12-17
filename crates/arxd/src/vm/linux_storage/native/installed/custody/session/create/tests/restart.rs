//! Installed clone publication, released run, custody queue and authenticated FD transfer.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    service::{
        application::tests::private_temp,
        linux_test_installed::clock::{ClockDomain, ClockSource, RawSample},
    },
    store::vm::{
        installed_linux::{
            OutboxKind, OutboxState, PreparationMember, RestartMediaProof, StorageWriterCustody,
        },
        linux_committed::proof::CommittedClone,
    },
    vm::{
        Action,
        installed_linux_tests::{fixture_storage, settle},
        linux_storage::native::{
            directory_identity,
            installed::custody::{Bound, InstalledStorageCustody},
        },
        linux_test_admission::{
            Disposition,
            native::tests::{close_unlaunched, make_authority, sample_reserve},
        },
        paths::FileIdentity,
        template::linux_prepare::recovery::identity,
    },
};
use std::{
    io,
    os::{fd::AsFd, unix::fs::OpenOptionsExt},
    sync::mpsc,
    thread,
};

struct Clock(u64);
impl ClockSource for Clock {
    fn domain(&self) -> io::Result<ClockDomain> {
        KernelClock.domain()
    }
    fn read(&self) -> io::Result<RawSample> {
        Ok(RawSample {
            utc_ms: self.0,
            ..KernelClock.read()?
        })
    }
}

fn member(file: &File, tag: u8) -> Result<PreparationMember> {
    let id = identity(file)?;
    let time = id.created.duration_since(UNIX_EPOCH)?;
    Ok(PreparationMember {
        volume: id.volume,
        file: id.file,
        created_secs: time.as_secs(),
        created_nanos: time.subsec_nanos(),
        incarnation: [tag; 16],
    })
}

fn publish(
    setup: &Setup,
    request: &InstalledCreateRequest,
    session: &Session,
    files: &[File; 2],
    parent: &File,
    seed: &File,
    pins: [ArtifactPin; 3],
) -> Result<CommittedClone> {
    let ctrl = &setup.ctrl;
    let sc = &setup.scope;
    let binding = session.binding;
    let scope = session.target.scope;
    let storage = fixture_storage(
        StorageWriterCustody {
            journal: binding.journal,
            boot_id: binding.boot,
            binding: binding.epoch.binding,
        },
        scope.id,
        scope.anchor[0],
        scope.gid,
    );
    let InstalledCreateAdmission::Fresh(plan) = ctrl
        .installed_admit_create(sc, request, &storage, |_| Ok(()))?
        .unwrap()
    else {
        panic!("expected fresh clone")
    };
    let slot = member(parent, 62)?;
    let disk_member = member(&files[0], 65)?;
    let vars_member = member(&files[1], 64)?;
    let evidence = |m: PreparationMember, pin| ArtifactEvidence {
        identity: FileIdentity {
            volume: m.volume,
            file: m.file,
        },
        directory: slot.file,
        pin,
    };
    let proof = PreparedCloneCustody {
        evidence: [
            evidence(disk_member, pins[2]),
            evidence(vars_member, pins[1]),
        ],
        seed: pins[0],
        root: PreparationMember {
            file: [61; 16],
            incarnation: scope.anchor,
            ..slot
        },
        slot,
        seed_member: member(seed, 63)?,
        disk_member,
        vars_member,
    };
    let (_, committed) = ctrl
        .installed_publish_create_guarded(sc, &plan, &proof, &storage, |_| Ok(()))?
        .unwrap();
    ctrl.installed_mark_enrolling(committed.vm)?;
    ctrl.installed_mark_outbox(
        sc,
        &setup.outbox(committed.operation)?,
        OutboxState::Settled,
    )?;
    Ok(committed)
}

fn release(setup: &Setup, session: &Session, committed: &CommittedClone) -> Result<()> {
    let ctrl = &setup.ctrl;
    let vm = committed.vm;
    let store = ctrl.share_native_store();
    let ledger = GuestLedger::open_private(&store).unwrap();
    let start = setup.admit_run(Action::Start, vm, 81)?;
    let boot = [77; 16];
    let prior = ctrl
        .installed_record_boot_epoch(
            &setup.scope,
            &start,
            boot,
            |_, _| anyhow::bail!("unexpected restart"),
            |_| Ok(()),
        )?
        .unwrap()
        .tentative;
    let auth = make_authority(1, session.binding.epoch.binding);
    let mut req = sample_reserve(2, &auth);
    req.prep_operation = committed.operation;
    req.run_epoch = prior;
    req.query.principal.clone_from(&setup.scope.principal);
    req.query.boot.boot_id = boot;
    req.query.boot.vm = start.owned_vm;
    req.query.subject.vm = vm;
    req.query.subject.generation = committed.slots.disk.generation;
    req.query.subject.operation = start.operation.id;
    let attempt = ledger.reserve(&req, &auth).unwrap();
    close_unlaunched(&ledger, &auth, attempt, Some(Disposition::Released));
    ctrl.installed_settle_run(settle(vm, &start, OutboxKind::Start, Some(boot)))?;
    let stop = setup.admit_run(Action::Stop, vm, 82)?;
    ctrl.installed_settle_run(settle(vm, &stop, OutboxKind::Stop, Some(boot)))?;
    Ok(())
}

fn refusals(
    facade: &InstalledStorageCustody,
    store: &Arc<VmStore>,
    committed: &CommittedClone,
) -> Result<()> {
    for epoch in [None, Some(1)] {
        let offline = InstalledStorageCustody::ledger_fixture(store.clone(), epoch);
        assert!(offline.open_restart_media(committed).is_err());
    }
    let fenced = InstalledStorageCustody::ledger_fixture(store.clone(), Some(1));
    fenced.bound.get().unwrap().writer.fence();
    assert!(fenced.open_restart_media(committed).is_err());
    for i in 0..7 {
        let mut wrong = committed.clone();
        match i {
            0 => wrong.vm[0] ^= 1,
            1 => wrong.scope[0] ^= 1,
            2 => wrong.slots.disk.key[0] ^= 1,
            3 => wrong.slots.vars.generation[0] ^= 1,
            4 => wrong.activity += 1,
            5 => wrong.pair[1].pin.sha256[0] ^= 1,
            _ => wrong.slots.disk.generation[0] ^= 1,
        }
        assert!(facade.open_restart_media(&wrong).is_err());
    }
    for (table, change, restore) in [
        ("allocation", "recovering=1", "recovering=0"),
        ("allocation", "state='preparing'", "state='prepared'"),
        (
            "allocation",
            "state='settled',held_generation=NULL",
            "state='prepared',held_generation=generation",
        ),
        ("preparation", "cleanup_owner=1", "cleanup_owner=NULL"),
        ("preparation", "progress=1", "progress=0"),
        ("writer", "epoch=2", "epoch=1"),
        (
            "guest_attempt",
            "phase=12,active_slot=1",
            "phase=13,active_slot=NULL",
        ),
    ] {
        let update = |set| {
            store.transact(|db| {
                assert_eq!(
                    db.execute(&format!("UPDATE linux_test_{table}_v1 SET {set}"), [])?,
                    1
                );
                Ok(())
            })
        };
        update(change)?;
        assert!(facade.open_restart_media(committed).is_err(), "{change}");
        update(restore)?;
    }
    Ok(())
}

fn prepared(
    setup: &Setup,
    request: &InstalledCreateRequest,
    inputs: &Inputs,
    dir: &std::path::Path,
) -> Result<(Session, CommittedClone, [File; 2])> {
    let store = setup.ctrl.share_native_store();
    let parent = File::open(dir)?;
    let copy = |name: &str, input: &OwnedFd| -> Result<File> {
        let mut file = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(dir.join(name))?;
        io::copy(&mut File::from(input.try_clone()?), &mut file)?;
        Ok(file)
    };
    let files = [
        copy("disk", &inputs.files[2])?,
        copy("vars", &inputs.files[1])?,
    ];
    let mut a = assignment();
    let stat = fs::fstat(&files[0])?;
    a.enrollment.workspace = directory_identity(parent.as_fd()).map_err(|_| UNCONFIRMED)?;
    a.enrollment.owner = stat.st_uid;
    a.enrollment.primary_gid = stat.st_gid + 1;
    a.scope.gid = stat.st_gid;
    a.scope.baseline_objects = 8;
    a.scope.baseline_bytes = 1024;
    a.limits.objects = 12;
    a.limits.bytes = 4 << 30;
    let epoch = WriterEpoch {
        binding: a.enrollment.binding,
        number: 1,
    };
    let mut session = Session {
        target: Target {
            scope: a.scope,
            allocation: None,
        },
        binding: WriterBinding {
            identity: epoch_digest(epoch),
            epoch,
            journal: a.enrollment.journal,
            boot: a.enrollment.boot,
        },
        activation: Activation {
            epoch: 1,
            lease: [50; 16],
            generation: 1,
            previous_boot: None,
            cleanup: None,
        },
    };
    let seed = copy("seed", &inputs.files[0])?;
    fs::fchmod(&seed, fs::Mode::RUSR)?;
    let committed = publish(
        setup,
        request,
        &session,
        &files,
        &parent,
        &seed,
        inputs.pins,
    )?;
    session.target = store
        .read_only(|db| super::super::super::held_target(db, session.binding.journal))?
        .unwrap();
    a.allocation = session.target.allocation;
    let mut grant = candidate(a, 50, 1);
    grant.facts.live_inodes = a.scope.baseline_objects;
    grant.facts.peak.charged_bytes = request.disk.total().unwrap();
    SupervisorJournal(&store).grant(StorageTx::open(), &a, grant)?;
    release(setup, &session, &committed)?;
    Ok((session, committed, files))
}

#[test]
fn released_clone_reopens_through_the_queue_without_holding_sqlite() -> Result<()> {
    let setup = Setup::open()?;
    let store = setup.ctrl.share_native_store();
    let request = setup.request([51; 16], 52);
    let mut fixture_host = Fixture::new();
    let enrollment = &mut fixture_host.enrollment;
    enrollment.golden_pins = request.golden.1.map(|item| item.pin);
    let inputs = media(
        enrollment.golden_pins,
        enrollment
            .golden_disk_path(request.golden.0.disk.key)
            .to_str()
            .unwrap(),
    )?;
    let dir = private_temp();
    let (session, committed, files) = prepared(&setup, &request, &inputs, dir.path())?;
    let target = session.target;
    let clock = PairedClock::open(Box::new(Clock(request.request_id.issued_at_ms.try_into()?)))?;
    let (link, helper) = fixture::pair(target.scope, session.activation);
    let published = PublishedWriter::bootstrapped(session.binding, link.health())?;
    let facade = InstalledStorageCustody::ledger_fixture(store.clone(), None);
    let (requests, queue) = mpsc::sync_channel(1);
    assert!(
        facade
            .bound
            .set(Bound {
                writer: published.clone(),
                store: store.clone(),
                requests
            })
            .is_ok()
    );
    let manager = Manager {
        scope: target.scope,
        store: store.clone(),
        inputs: Cell::default(),
        binds: Cell::default(),
        refuse_bind: false,
    };
    let custody = Custody {
        probe: ClaimScope {
            id: [71; 16],
            anchor: [72; 16],
            ..assignment().scope
        },
        owner: fs::fstat(&files[0])?.st_uid,
        store: &store,
        enrollment,
        manager: &manager,
        slot: SessionSlot::default(),
        published: &published,
        installed: Some((&setup.scope, &clock)),
    };
    let mut snapshot = custody.restart_snapshot(&session, &committed, deadline())?;
    snapshot.check_files(&committed, &files)?;
    snapshot.grant.pin.assignment.scope.gid += 1;
    assert!(snapshot.check_files(&committed, &files).is_err());
    snapshot.grant.pin.assignment.scope.gid -= 1;
    assert!(
        snapshot
            .check_files(&committed, &[files[1].try_clone()?, files[0].try_clone()?])
            .is_err()
    );
    fs::fchmod(&files[0], fs::Mode::RUSR)?;
    assert!(snapshot.check_files(&committed, &files).is_err());
    fs::fchmod(&files[0], fs::Mode::RUSR | fs::Mode::WUSR)?;
    files[1].set_len(1)?;
    assert!(snapshot.check_files(&committed, &files).is_err());
    files[1].set_len(committed.pair[1].pin.size)?;
    // Scoped threads may borrow only what outlives the scope.
    let seed = identity(&File::open(dir.path().join("seed"))?)?;
    let seed = FileIdentity {
        volume: seed.volume,
        file: seed.file,
    };
    thread::scope(|threads| -> Result<()> {
        let mut custody = custody;
        let peer = threads.spawn(|| {
            helper.serve_restart(deadline(), |work| {
                let mut media = vec![files[0].try_clone()?, files[1].try_clone()?];
                match work.effect {
                    Effect::RestartMedia { .. } => assert!(work.owner.is_some()),
                    Effect::BirthMedia { .. } => {
                        assert!(work.owner.is_none());
                        media.push(File::open(dir.path().join("seed"))?);
                    }
                    // Identifiers only: no media is ever returned for a measurement.
                    Effect::MeasureSeed { generation, .. } => {
                        assert!(work.owner.is_none());
                        assert_eq!(generation, work.allocation.generation);
                        media.clear();
                    }
                    _ => panic!("unexpected helper effect"),
                }
                assert_eq!(Some(work.allocation), target.allocation);
                assert_eq!(work.prepared.unwrap().members.len(), 5);
                assert!(store.storage_admission().is_err());
                store.transact(|_| Ok(()))?;
                Ok(media)
            })
        });
        fixture::connect(&link, session.activation, deadline())?;
        custody.slot.select(
            &store,
            session.target,
            WriterLink::check,
            |_| Ok(()),
            || Ok(link),
        )?;
        let client = threads.spawn(|| restart(&setup, facade, &committed, seed));
        custody.serve_requests(session, None, &queue)?;
        custody
            .slot
            .retire(|link| manager.drain(link, deadline()))?;
        client.join().unwrap()?;
        peer.join().unwrap()
    })
}

fn restart(
    setup: &Setup,
    facade: InstalledStorageCustody,
    committed: &CommittedClone,
    seed: FileIdentity,
) -> Result<()> {
    let store = setup.ctrl.share_native_store();
    refusals(&facade, &store, committed)?;
    let plan = setup.admit_run(Action::Start, committed.vm, 83)?;
    let intent = setup
        .ctrl
        .installed_record_boot_epoch(
            &setup.scope,
            &plan,
            [78; 16],
            |current, prior| {
                assert_eq!(current, committed);
                let (disk, vars) = facade.open_restart_media(current)?;
                RestartMediaProof::hold(current, prior, disk, vars)
            },
            |_| {
                assert!(store.storage_admission().is_err());
                Ok(())
            },
        )?
        .unwrap();
    assert_eq!(intent.tentative.epoch, 2);
    let generation = committed.slots.disk.generation;
    let size = committed.seed.size;
    let measure = |generation, seed, size| {
        facade.measure_seed(
            committed.clone(),
            intent.tentative,
            generation,
            seed,
            size,
            deadline(),
        )
    };
    let expected = InstalledStorageCustody::fixture_seed_measurement(generation, seed, size);
    let changes = || store.read_only(|db| Ok(db.total_changes()));
    // ADR 0101 B08-B: a pre-reserve export measures through the writer link.
    let before = changes()?;
    assert_eq!(measure(generation, seed, size)?, expected);
    assert_eq!(measure(generation, seed, size)?, expected);
    // Unrecorded identifiers refuse before any writer record and never fence it.
    let mut other = generation;
    other[0] ^= 1;
    let mut inode = seed;
    inode.file[0] ^= 1;
    let device = FileIdentity {
        volume: seed.volume ^ 1,
        ..seed
    };
    // Malformed identifiers: a zero device, or an inode wider than a u64 st_ino.
    let zero_device = FileIdentity { volume: 0, ..seed };
    let mut wide = seed;
    wide.file[8] = 1;
    for (generation, seed, size) in [
        (other, seed, size),
        (generation, inode, size),
        (generation, device, size),
        (generation, seed, size + 1),
        (generation, zero_device, size),
        (generation, wide, size),
        ([0; 16], seed, size),
    ] {
        assert!(measure(generation, seed, size).is_err());
    }
    let mut stale = intent.tentative;
    stale.epoch += 1;
    assert!(
        facade
            .measure_seed(committed.clone(), stale, generation, seed, size, deadline())
            .is_err()
    );
    assert_eq!(measure(generation, seed, size)?, expected);
    assert_eq!(changes()?, before, "a seed measurement changed the store");
    let birth = || facade.guest_files(committed.clone(), intent.tentative, deadline());
    assert!(birth().is_err(), "missing guest reservation");
    let binding = facade.bound.get().unwrap().writer.get()?;
    let auth = make_authority(binding.epoch.number, binding.epoch.binding);
    let mut req = sample_reserve(3, &auth);
    req.prep_operation = committed.operation;
    req.run_epoch = intent.tentative;
    req.query.principal.clone_from(&setup.scope.principal);
    req.query.boot.boot_id = intent.tentative.request.boot;
    req.query.boot.vm = plan.owned_vm;
    req.query.subject.vm = committed.vm;
    req.query.subject.generation = committed.slots.disk.generation;
    req.query.subject.operation = plan.operation.id;
    let ledger = GuestLedger::open_private(&store).unwrap();
    let attempt = ledger.reserve(&req, &auth).unwrap();
    // The same read-only request is valid once the attempt row exists.
    assert_eq!(measure(generation, seed, size)?, expected);
    let [disk, vars, seed] = birth()?;
    assert_eq!(identity(&disk)?.file, committed.pair[0].identity.file);
    assert_eq!(identity(&vars)?.file, committed.pair[1].identity.file);
    assert_eq!(
        fs::fcntl_getfl(&seed)? & fs::OFlags::ACCMODE,
        fs::OFlags::RDONLY
    );
    assert!(committed.seed.verify(&seed, 64 << 20)?);
    drop((disk, vars, seed));
    close_unlaunched(&ledger, &auth, attempt, Some(Disposition::Released));
    assert!(birth().is_err(), "retired guest reservation");
    assert!(store.storage_admission().is_ok());
    store.read_only(|db| {
        assert_eq!(count(db, "SELECT count(*) FROM linux_test_allocation_v1 a JOIN vm_disk_claims c
            ON c.activity_id=a.activity_id WHERE a.state='prepared' AND a.held_generation=?1 AND c.persistent+c.staging=?2",
            params![committed.slots.disk.generation, committed.disk.total()])?, 1);
        Ok(())
    })
}
