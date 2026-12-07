//! Unit tests for the scoped Linux guest storage boundary.
#![forbid(unsafe_code)]

use std::{
    fs::{self, File},
    io::{Read, Seek, Write},
    os::unix::fs::{PermissionsExt, symlink},
    time::Instant,
};

use rusqlite::params;
use sha2::Digest;

use super::{
    GuestDisposalClaim, GuestStorageError as E, epoch_digest, installed_producer_unavailable,
    reopen_guest_media, resolve_committed_clone, validate_disposal_claim,
};
use crate::{
    mcp::vm::linux_test_run::{
        BootIdentity, OfflineTestVm, OwnedTestVm, ReleaseDisposition, ReleaseEvidence,
        ReleaseReceipt, StorageRelease,
    },
    service::application::tests::private_temp,
    store::vm::linux_committed::proof,
    vm::{
        ArtifactEvidence, BuildAdmission, BuildRequest, Capacity, Clock, ClockReading,
        CloneAdmission, DiskClaim, HostObservation, Id, Operation, PairSlots, Request, RequestId,
        Resources, Status, VmController, VmPolicy,
        linux_preparation::PreparationLeaf,
        linux_storage::{clone::writer::WriterEpoch, preparation::boot::BootFiles},
        paths::{ArtifactPin, FileIdentity},
        template::linux_prepare::recovery::identity,
    },
};

const MIB: u64 = 1024 * 1024;
const NOW: i64 = 1_700_000_000_000;
const OWNER: &str = "owner-principal";
const CHARGE: DiskClaim = DiskClaim {
    images: 32 * MIB,
    metadata: 8 * MIB,
    staging: 16 * MIB,
};
const HOST: HostObservation = HostObservation {
    owner_idle: Some(true),
    logical_cpus: Some(8),
    available_ram: Some(32 * 1024 * MIB),
    capacity: Some(Capacity {
        managed_bytes: 0,
        free_bytes: 100 * 1024 * MIB,
    }),
};
const RES: Resources = Resources {
    vcpus: 1,
    guest_ram: 512 * MIB,
    overhead_ram: 128 * MIB,
};

#[derive(Clone)]
struct TestClock(i64, Instant);
impl Clock for TestClock {
    fn now(&self) -> ClockReading {
        ClockReading {
            utc_ms: self.0,
            monotonic: self.1,
        }
    }
}

fn open_slot_boot_files(root: &std::path::Path, slot: &std::path::Path) -> BootFiles {
    let f = |leaf: PreparationLeaf| File::open(slot.join(leaf.name())).unwrap();
    BootFiles {
        root: File::open(root).unwrap(),
        slot: File::open(slot).unwrap(),
        seed: f(PreparationLeaf::Seed),
        vars: f(PreparationLeaf::Vars),
        disk: f(PreparationLeaf::Disk),
    }
}

#[test]
fn reopen_guest_media_enforces_ro_seed_rw_vars_disk_persistence_and_drift() {
    let dir = private_temp();
    let slot = dir.path().join("slot");
    fs::create_dir(&slot).unwrap();
    let seed = slot.join(PreparationLeaf::Seed.name());
    let vars = slot.join(PreparationLeaf::Vars.name());
    let disk = slot.join(PreparationLeaf::Disk.name());
    let chmod =
        |p: &std::path::Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    for (p, body, mode) in [
        (&seed, b"seed-immutable" as &[u8], 0o400),
        (&vars, b"vars-initial-000", 0o600),
        (&disk, b"disk-initial-000", 0o600),
    ] {
        fs::write(p, body).unwrap();
        chmod(p, mode);
    }

    let media = reopen_guest_media(&open_slot_boot_files(dir.path(), &slot)).unwrap();
    assert!(media.revalidate().is_ok() && media.identities().len() == 4);
    assert!(
        media
            .files()
            .0
            .try_clone()
            .unwrap()
            .write_all(b"x")
            .is_err()
    );
    for (f, data) in [
        (media.files().1, b"vars-mutated-111" as &[u8]),
        (media.files().2, b"disk-mutated-222"),
    ] {
        let mut h = f.try_clone().unwrap();
        h.rewind().unwrap();
        h.write_all(data).unwrap();
    }
    drop(media);

    let restarted = reopen_guest_media(&open_slot_boot_files(dir.path(), &slot)).unwrap();
    for (f, exp) in [
        (restarted.files().1, b"vars-mutated-111" as &[u8]),
        (restarted.files().2, b"disk-mutated-222"),
    ] {
        let (mut buf, mut h) = ([0u8; 16], f.try_clone().unwrap());
        h.rewind().unwrap();
        h.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, exp);
    }

    chmod(&seed, 0o600);
    assert_eq!(restarted.revalidate(), Err(E::CustodyRefused));
    let reopened = reopen_guest_media(&open_slot_boot_files(dir.path(), &slot));
    assert_eq!(reopened.err(), Some(E::CustodyRefused));
    chmod(&seed, 0o400);
    chmod(&vars, 0o400);
    assert_eq!(restarted.revalidate(), Err(E::CustodyRefused));
    chmod(&vars, 0o600);

    let link = dir.path().join("hardlink");
    fs::hard_link(&disk, &link).unwrap();
    assert_eq!(restarted.revalidate(), Err(E::CustodyRefused));
    fs::remove_file(&link).unwrap();
    assert!(restarted.revalidate().is_ok());

    fs::remove_file(&vars).unwrap();
    fs::write(&vars, b"vars-swapped-999").unwrap();
    chmod(&vars, 0o600);
    assert_eq!(restarted.revalidate(), Err(E::CustodyRefused));
    fs::remove_file(&vars).unwrap();
    symlink(&disk, &vars).unwrap();
    assert_eq!(restarted.revalidate(), Err(E::CustodyRefused));
}

#[test]
fn resolve_committed_clone_accepts_disposable_and_rejects_static_foreign_and_expired() {
    let state = private_temp();
    let c = VmController::open(
        state.path(),
        VmPolicy::default(),
        TestClock(NOW, Instant::now()),
    )
    .unwrap();
    let store = c.compose_store();
    let dir = private_temp();
    let slot_dir = File::open(dir.path()).unwrap();
    let (tid, golden_slots, golden_proof) = seal_template(&c, &slot_dir, dir.path());

    let req_id = RequestId::parse(&format!("{NOW:016x}{:016x}", 1u8)).unwrap();
    let op = Operation::Clone {
        template: tid,
        lease_seconds: Some(600),
    };
    let req = Request {
        principal: OWNER,
        request_id: req_id,
        vm: [0; 16],
        operation: op,
        disk: CHARGE,
    };
    let CloneAdmission::Fresh(vm_id, clone_slots, pending, op_ref) = c
        .admit_linked_clone(req, HOST, RES, golden_slots, golden_proof)
        .unwrap()
        .unwrap()
    else {
        panic!("expected fresh clone admission");
    };
    let pair = make_pair_evidence(&slot_dir, dir.path(), "c", b"clone-disk", b"clone-vars");
    c.finish_linked_clone(&pending, clone_slots, Some(pair))
        .unwrap();
    let (static_vm, static_gen) = ([0x77; 16], [0x78; 16]);
    attach_origin(
        store,
        &slot_dir,
        (vm_id, tid, op_ref.id, req_id.key, pending.activity_id()),
        &(golden_slots.disk.generation, clone_slots, pair),
        (static_vm, static_gen),
    );

    let owned = OwnedTestVm {
        owner: [0x22; 16],
        vm_id,
        generation: clone_slots.disk.generation,
        claim: op_ref.id,
    };
    let resolved = resolve_committed_clone(store, OWNER, owned, NOW).unwrap();
    assert_eq!(resolved.vm(), owned);
    let expected_claim = GuestDisposalClaim {
        vm: owned,
        activity: pending.activity_id(),
        disk_key: clone_slots.disk.key,
        vars_key: clone_slots.vars.key,
    };
    assert_eq!(resolved.disposal_claim(), expected_claim);

    let (mut bad_s, mut bad_g, mut bad_c, mut bad_o) = (owned, owned, owned, owned);
    (bad_s.vm_id, bad_s.generation) = (static_vm, static_gen);
    (bad_g.generation, bad_c.claim, bad_o.owner) = ([0xee; 16], [0xdd; 16], [0; 16]);
    for (p, v, ts) in [
        (OWNER, bad_s, NOW),
        ("other-principal", owned, NOW),
        ("", owned, NOW),
        (OWNER, bad_g, NOW),
        (OWNER, bad_c, NOW),
        (OWNER, bad_o, NOW),
        (OWNER, owned, NOW + 600_000),
        (OWNER, owned, -1),
    ] {
        assert_eq!(
            resolve_committed_clone(store, p, v, ts),
            Err(E::CloneRejected)
        );
    }
}

fn attach_origin(
    store: &crate::store::vm::VmStore,
    slot_dir: &File,
    ids: (Id, Id, Id, Id, i64),
    media: &(Id, PairSlots, [ArtifactEvidence; 2]),
    static_ids: (Id, Id),
) {
    let slot_id = identity(slot_dir).unwrap();
    let scope_id: Id = [0x31; 16];
    let enc = |vol: u64, file: Id| [&vol.to_le_bytes()[..], &file[..], &[0xaa; 28][..]].concat();
    let (vm_id, tid, op_id, req_key, act) = ids;
    let &(golden_gen, slots, pair) = media;
    store
        .transact(|db| {
            let (sv, sf) = (slot_id.volume, slot_id.file);
            let p0 = enc(pair[0].identity.volume, pair[0].identity.file);
            let p1 = enc(pair[1].identity.volume, pair[1].identity.file);
            db.execute("INSERT INTO linux_test_writer_v1 (singleton,journal,boot_id,binding,epoch) VALUES (1,?1,?2,?3,1)", params![[0x11u8; 32], [0x12u8; 16], [0x13u8; 32]])?;
            db.execute("INSERT INTO linux_test_scope_v1 (id,gid,anchor,baseline_objects,baseline_bytes) VALUES (?1,1002,?2,1,4096)", params![scope_id, [0x14u8; 16]])?;
            db.execute("INSERT INTO linux_test_allocation_v1 (singleton,operation,vm,activity_id,generation,held_generation,object_key,vars_key,scope_id,principal,state,recovering,dispose_intent,writer_epoch,charged_bytes) VALUES (1,?1,?2,?3,?4,?4,?5,?6,?7,?8,'prepared',0,0,1,?9)", params![op_id, vm_id, act, slots.disk.generation, slots.disk.key, slots.vars.key, scope_id, OWNER, CHARGE.total().unwrap()])?;
            db.execute("INSERT INTO linux_test_preparation_v1 (scope_id,root,slot,seed,vars,disk,progress) VALUES (?1,?2,?3,?4,?5,?6,0)", params![scope_id, enc(sv, [0x11; 16]), enc(sv, sf), enc(sv, [0x22; 16]), p1, p0])?;
            proof::publish(db, op_id, act, req_key, golden_gen, CHARGE, ArtifactPin { size: 16, sha256: [0x66; 32] })?;
            db.execute("INSERT INTO vm_static_instances (id,name,principal,template,state,vcpus,ram_bytes,disk_bytes,created_ms) VALUES (?1,'prod-static',?2,?3,1,2,1024,2048,?4)", params![static_ids.0, OWNER, tid, NOW])?;
            db.execute("INSERT INTO vm_generations (id,static_id,generation,active) VALUES (?1,?2,1,1)", params![static_ids.1, static_ids.0])?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn disposal_claim_validation_epoch_digest_and_unavailable_producer() {
    assert_eq!(installed_producer_unavailable(), E::Unavailable);
    let ep = |b, number| {
        epoch_digest(WriterEpoch {
            binding: [b; 32],
            number,
        })
    };
    let d1 = ep(0x11, 1);
    assert!(d1 != [0; 32] && d1 == ep(0x11, 1) && d1 != ep(0x11, 2) && d1 != ep(0x22, 1));
    let vm = OwnedTestVm {
        owner: [0x10; 16],
        vm_id: [0x20; 16],
        generation: [0x30; 16],
        claim: [0x40; 16],
    };
    let mut other = vm;
    other.vm_id = [0x99; 16];
    let claim = GuestDisposalClaim {
        vm,
        activity: 7,
        disk_key: [0x50; 16],
        vars_key: [0x60; 16],
    };
    let mk_r = |t, disposition| {
        let ev = ReleaseEvidence::verified(
            BootIdentity {
                vm: t,
                boot_id: [0x70; 16],
            },
            true,
            true,
        )
        .unwrap();
        ReleaseReceipt {
            evidence: ev,
            disposition,
        }
    };
    let offline = OfflineTestVm::fixture(vm, mk_r(vm, ReleaseDisposition::Graceful));
    assert_eq!(validate_disposal_claim(offline, claim, false), Ok(vm));
    let mut foreign = claim;
    foreign.vm = other;
    assert_eq!(
        validate_disposal_claim(offline, foreign, false),
        Err(E::CloneRejected)
    );
    let bad = OfflineTestVm::fixture(vm, mk_r(other, ReleaseDisposition::Forced));
    assert_eq!(
        validate_disposal_claim(bad, claim, false),
        Err(E::CloneRejected)
    );
    assert!(StorageRelease::verified(vm, true, true).is_some());
    assert!(StorageRelease::verified(vm, true, false).is_none());
    assert!(StorageRelease::verified(vm, false, true).is_none());
}

fn seal_template(
    c: &VmController<TestClock>,
    dir_file: &File,
    dir: &std::path::Path,
) -> (Id, PairSlots, [ArtifactEvidence; 2]) {
    let build = BuildRequest {
        principal: OWNER,
        key: RequestId::parse(&format!("{NOW:016x}{:016x}", 0u8)).unwrap(),
        recipe: "e03a3012c18d20b8691490b580ab41e9",
        digest: [10; 32],
        retained: DiskClaim {
            staging: 0,
            ..CHARGE
        },
        transient: CHARGE,
    };
    let BuildAdmission::Fresh(slots, worker, _) = c
        .admit_build(build, HOST, RES, |_, _| unreachable!())
        .unwrap()
        .unwrap()
    else {
        panic!("expected fresh build");
    };
    let pair = make_pair_evidence(dir_file, dir, "g", b"golden-disk", b"golden-vars");
    let extra = [3u8, 4, 5].map(|t| ArtifactEvidence {
        identity: FileIdentity {
            volume: 1,
            file: [t; 16],
        },
        directory: [6; 16],
        pin: ArtifactPin {
            size: 1,
            sha256: [t; 32],
        },
    });
    let staged = [
        slots.pair.disk,
        slots.pair.vars,
        slots.seed,
        slots.verification.disk,
        slots.verification.vars,
    ];
    let entries: Vec<_> = staged
        .into_iter()
        .zip([pair[0], pair[1], extra[0], extra[1], extra[2]])
        .flat_map(|(s, p)| [(s, None), (s, Some(p))])
        .collect();
    c.build_evidence(&worker, slots.id, &entries).unwrap();
    assert_eq!(
        c.finish_build(&worker, *slots, build, pair).unwrap(),
        Status::Succeeded
    );
    (slots.id, slots.pair, pair)
}

fn make_pair_evidence(
    dir_file: &File,
    dir: &std::path::Path,
    prefix: &str,
    disk: &[u8],
    vars: &[u8],
) -> [ArtifactEvidence; 2] {
    let dir_id = identity(dir_file).unwrap().file;
    [(disk, "d"), (vars, "v")].map(|(b, tag)| {
        let p = dir.join(format!("{prefix}-{tag}.bin"));
        fs::write(&p, b).unwrap();
        let id = identity(&File::open(&p).unwrap()).unwrap();
        let pin = ArtifactPin {
            size: u64::try_from(b.len()).unwrap(),
            sha256: sha2::Sha256::digest(b).into(),
        };
        ArtifactEvidence {
            identity: FileIdentity {
                volume: id.volume,
                file: id.file,
            },
            directory: dir_id,
            pin,
        }
    })
}
