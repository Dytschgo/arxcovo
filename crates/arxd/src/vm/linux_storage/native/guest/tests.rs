//! Unit tests for the scoped Linux guest storage boundary.
#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::{cell::Cell, path::Path, time::Instant};

use rusqlite::params;
use sha2::Digest;

use super::{
    GuestDisposalClaim, GuestMediaFiles, GuestStorage, GuestStorageError as E, StorageBackend, cu,
    epoch_digest, installed_producer_unavailable, reopen_guest_media, resolve_committed_clone,
};
use crate::mcp::vm::linux_test_run as ltr;
use crate::service::application::tests::private_temp;
use crate::store::vm::{VmStore, finish, linux_committed::proof::CommittedClone, linux_test as lt};
use crate::vm::linux_kvm_launch::{TestBoot, native as kln};
use crate::vm::linux_storage::{clone::writer::WriterEpoch, preparation::boot::BootFiles};
use crate::vm::paths::FileIdentity;
use crate::vm::template::linux_prepare as lp;
use crate::vm::{Action, ArtifactEvidence, Clock, ClockReading, Id, Status};
use crate::vm::{VmController, VmPolicy};
use lp::recovery::InterruptedSlot as IS;
use lp::tests::{VIRTUAL, pin, qcow};

const NOW: i64 = 1_700_000_000_000;
const OWNER: &str = "owner-principal";
const SCOPE_ID: Id = [0x31; 16];
const ENROLLED: Id = [0x14; 16];
const KVM_OWNER: crate::vm::linux_kvm_paused::Owner = crate::vm::linux_kvm_paused::Owner {
    uid: 1000,
    gid: 1001,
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
pub(super) struct TestStorageBackend<'a>(
    pub(super) &'a VmStore,
    pub(super) Cell<WriterEpoch>,
    ArtifactEvidence,
    Cell<u8>,
    kln::tests::RecipeFixture<'a>,
);
impl TestStorageBackend<'_> {
    pub(super) fn plan_boot(
        &self,
        now: i64,
        cm: &CommittedClone,
        anchor: &Path,
        sn: &str,
        prior: Option<lt::BootEpoch>,
        req: lt::BootRequest,
    ) -> Result<(lt::BootEpoch, (GuestMediaFiles, kln::PreparedTest)), E> {
        if self.3.get() & 1 != 0 {
            return Err(E::CustodyRefused);
        }
        let slot = lp::slot_path(anchor, cm.slots.disk.generation).map_err(cu)?;
        let files = open_slot_files(anchor, &slot);
        let gp = anchor.join("golden.qcow2");
        let rm = kln::RecipeMedia {
            slot: &slot,
            files: &files,
            golden_path: &gp,
            golden: self.2,
            image_budget: cm.disk.images,
        };
        self.0
            .transact(|db| {
                let med = reopen_guest_media(&files, anchor, sn, None)
                    .map_err(|_| anyhow::anyhow!("m"))?;
                let bt = if let Some(prev) = prior {
                    cm.restart_charge(db, prev, now)?;
                    lt::record_restart(db, cm.operation, cm.scope, prev, req)?
                } else {
                    cm.boot_charge(db, now)?;
                    lt::record_boot(db, cm.operation, cm.scope, req)?
                };
                Ok((bt, (med, self.4.prepare(rm)?)))
            })
            .map_err(cu)
    }
    pub(super) fn settle(&self, op: Id, ow: lt::ReleaseOwner, now: i64) -> Result<(), E> {
        if self.3.get() & 1 != 0 {
            return Err(E::CustodyRefused);
        }
        self.0
            .transact(|db| lt::release_boot(db, op, SCOPE_ID, ow, now))
            .map_err(cu)
    }
    pub(super) fn recover(&self, anc: &Path, cl: GuestDisposalClaim, now: i64) -> IS {
        let slot = lp::slot_path(anc, cl.vm.generation).unwrap();
        let op = cl.vm.claim;
        let res: anyhow::Result<IS> = self.0.transact(|db| {
            let Some(o) = lt::designate_disposal(db, op, SCOPE_ID, now)? else {
                return Ok(IS::Unattributed);
            };
            lt::pin_disposal_release(db, op, SCOPE_ID, o)?;
            let ua = "UPDATE linux_test_allocation_v1 SET recovering=1 WHERE operation=?1";
            let up = "UPDATE linux_test_preparation_v1 SET progress=?2 WHERE scope_id=?1";
            db.execute(ua, [op])?;
            if self.3.get() & 2 != 0 {
                self.3.set(self.3.get() & !2);
                db.execute(up, params![SCOPE_ID, 1i64])?;
                let _ = fs::remove_file(slot.join("cidata.iso"));
                return Ok(IS::ChargedQuarantine);
            }
            let _ = fs::remove_dir_all(&slot);
            db.execute(up, params![SCOPE_ID, 4i64])?;
            lt::settle_released(db, op, o, now)?;
            Ok(IS::Cleared)
        });
        res.unwrap_or(IS::ChargedQuarantine)
    }
}
fn chmod(p: &Path, m: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
}
fn open_slot_files(root: &Path, slot: &Path) -> BootFiles {
    let f = |n| File::open(slot.join(n)).unwrap();
    BootFiles {
        root: File::open(root).unwrap(),
        slot: File::open(slot).unwrap(),
        seed: f("cidata.iso"),
        vars: f("vars.fd"),
        disk: f("disk.qcow2"),
    }
}
fn create_slot_files(slot: &Path) {
    fs::create_dir_all(slot).unwrap();
    for (n, b, m) in [
        ("cidata.iso", &b"seed-immutable-0"[..], 0o400),
        ("vars.fd", &b"vars-initial-000"[..], 0o600),
        ("disk.qcow2", &b"disk-initial-000"[..], 0o600),
    ] {
        let p = slot.join(n);
        fs::write(&p, b).unwrap();
        chmod(&p, m);
    }
}
#[test]
fn reopen_guest_media_enforces_owner_whole_slot_replacement_and_leaf_drift() {
    let dir = private_temp();
    let sn = "prepare-0102030405060708090a0b0c0d0e0f10";
    let slot = dir.path().join(sn);
    create_slot_files(&slot);
    let bf = open_slot_files(dir.path(), &slot);
    let bad = reopen_guest_media(&bf, dir.path(), sn, Some((999_999, 999_999)));
    assert_eq!(bad.err(), Some(E::CustodyRefused));
    let mut m = reopen_guest_media(&bf, dir.path(), sn, None).unwrap();
    assert!(m.revalidate().is_ok() && m.identities().len() == 4);
    assert!(m.files().0.try_clone().unwrap().write_all(b"x").is_err());
    let orig = m.leaf_owner;
    m.leaf_owner = (orig.0.wrapping_add(1), orig.1);
    assert_eq!(m.revalidate(), Err(E::CustodyRefused));
    m.leaf_owner = orig;
    let bak = dir.path().join("slot.orig");
    fs::rename(&slot, &bak).unwrap();
    create_slot_files(&slot);
    assert_eq!(m.revalidate(), Err(E::CustodyRefused));
    fs::remove_dir_all(&slot).unwrap();
    fs::rename(&bak, &slot).unwrap();
    assert!(m.revalidate().is_ok());
    let p = |n| slot.join(n);
    chmod(&p("cidata.iso"), 0o600);
    assert_eq!(m.revalidate(), Err(E::CustodyRefused));
    chmod(&p("cidata.iso"), 0o400);
    let link = dir.path().join("hardlink");
    fs::hard_link(p("disk.qcow2"), &link).unwrap();
    assert_eq!(m.revalidate(), Err(E::CustodyRefused));
    fs::remove_file(&link).unwrap();
    fs::remove_file(p("vars.fd")).unwrap();
    fs::write(p("vars.fd"), b"vars-swapped-999").unwrap();
    chmod(&p("vars.fd"), 0o600);
    assert_eq!(m.revalidate(), Err(E::CustodyRefused));
    fs::remove_file(p("vars.fd")).unwrap();
    symlink(p("disk.qcow2"), p("vars.fd")).unwrap();
    assert_eq!(m.revalidate(), Err(E::CustodyRefused));
}
type Seeded = (ltr::OwnedTestVm, GuestDisposalClaim, ArtifactEvidence);
fn seed_clone(store: &VmStore, anchor: &Path, salt: u8) -> Seeded {
    let mk = |x| [x + salt; 16];
    let (tid, vid, gid, op, dk, vk) = (mk(0x10), mk(0x20), mk(0x30), mk(0x40), mk(0x50), mk(0x60));
    let slot = lp::slot_path(anchor, gid).unwrap();
    create_slot_files(&slot);
    let gp = anchor.join("golden.qcow2");
    fs::write(&gp, qcow(VIRTUAL, None)).unwrap();
    fs::write(slot.join("disk.qcow2"), qcow(VIRTUAL, gp.to_str())).unwrap();
    let fid = |pt: &Path| {
        let obj = lp::recovery::identity(&File::open(pt).unwrap()).unwrap();
        FileIdentity {
            volume: obj.volume,
            file: obj.file,
        }
    };
    let (rid, sid) = (fid(anchor), fid(&slot));
    let lm = |nm: &str| -> (FileIdentity, i64, [u8; 32]) {
        let pt = slot.join(nm);
        let bytes = fs::read(&pt).unwrap();
        let len = i64::try_from(bytes.len()).unwrap();
        (fid(&pt), len, sha2::Sha256::digest(&bytes).into())
    };
    let (sm, vm, dm) = (lm("cidata.iso"), lm("vars.fd"), lm("disk.qcow2"));
    let enc = |f: FileIdentity| [&f.volume.to_le_bytes()[..], &f.file[..], &[0xaa; 28]].concat();
    let act = store.transact(|db| {
        db.execute("INSERT OR IGNORE INTO vm_templates (id,guest,recipe_digest,disk_digest,vars_digest,bytes) VALUES (?1,1,?2,?3,?4,4096)", params![tid, [salt; 32], dm.2, vm.2])?;
        db.execute("INSERT INTO vm_instances (id,template,principal,expires_ms,state) VALUES (?1,?2,?3,?4,1)", params![vid, tid, OWNER, NOW + 600_000])?;
        db.execute("INSERT INTO vm_generations (id,vm_id,generation,active) VALUES (?1,?2,1,1)", params![gid, vid])?;
        let act = crate::store::vm::activity(db, OWNER, vid, Action::Clone, NOW)?;
        finish(db, act, Status::Succeeded, NOW, Some(true))?;
        db.execute("INSERT INTO vm_disk_claims (activity_id,vm,snapshot,persistent,staging) VALUES (?1,?2,NULL,67108864,1024)", params![act, vid])?;
        db.execute("INSERT INTO vm_operations (principal,request_key,operation_id,vm,action,activity_id,valid_through_ms,status,binding_kind,subject_id,request_digest) VALUES (?1,?2,?3,?4,1,?5,?6,1,'template',?7,?8)", params![OWNER, [0xa0 + salt; 16], op, vid, act, NOW + 60_000, tid, [0x5au8; 32]])?;
        for (rl, ky, md) in [("disk", dk, dm), ("vars", vk, vm)] {
            let qr = "INSERT INTO vm_artifacts (generation_id,role,object_key,state,volume_id,directory_id,file_id,content_digest,bytes) VALUES (?1,?2,?3,'active',?4,?5,?6,?7,?8)";
            db.execute(qr, params![gid, rl, ky, md.0.volume.to_be_bytes(), sid.file, md.0.file, md.2, md.1])?;
        }
        db.execute("INSERT OR IGNORE INTO linux_test_writer_v1 (singleton,journal,boot_id,binding,epoch) VALUES (1,?1,?2,?3,1)", params![[0x11u8; 32], [0x12u8; 16], [0x13u8; 32]])?;
        db.execute("INSERT OR IGNORE INTO linux_test_scope_v1 (id,journal,gid,anchor,baseline_objects,baseline_bytes) VALUES (?1,?2,1002,?3,1,4096)", params![SCOPE_ID, [0x11u8; 32], ENROLLED])?;
        let qa = "INSERT OR REPLACE INTO linux_test_allocation_v1 (singleton,operation,vm,activity_id,generation,held_generation,object_key,vars_key,scope_id,principal,state,recovering,dispose_intent,writer_epoch) VALUES (1,?1,?2,?3,?4,?4,?5,?6,?7,?8,'prepared',0,0,1)";
        db.execute(qa, params![op, vid, act, gid, dk, vk, SCOPE_ID, OWNER])?;
        let qp = "INSERT OR REPLACE INTO linux_test_preparation_v1 (scope_id,root,slot,seed,vars,disk,progress) VALUES (?1,?2,?3,?4,?5,?6,0)";
        db.execute(qp, params![SCOPE_ID, enc(rid), enc(sid), enc(sm.0), enc(vm.0), enc(dm.0)])?;
        let qo = "INSERT INTO linux_test_clone_origin (generation,activity_id,operation,principal,request_key,scope_id,template,golden,disk_key,vars_key,persistent,staging,images,disk_size,vars_size,disk_pin,vars_pin,seed_size,seed_pin) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,67108864,1024,33554432,?11,?12,?13,?14,?15,?16)";
        db.execute(qo, params![gid, act, op, OWNER, [0xa0 + salt; 16], SCOPE_ID, tid, [0x98u8; 16], dk, vk, dm.1, vm.1, dm.2, vm.2, sm.1, sm.2])?;
        Ok(act)
    }).unwrap();
    let ow = ltr::OwnedTestVm {
        owner: ENROLLED,
        vm_id: vid,
        generation: gid,
        claim: op,
    };
    let cl = GuestDisposalClaim {
        vm: ow,
        activity: act,
        disk_key: dk,
        vars_key: vk,
    };
    let gev = ArtifactEvidence {
        identity: fid(&gp),
        directory: rid.file,
        pin: pin(&fs::read(&gp).unwrap()),
    };
    (ow, cl, gev)
}
fn seed_op(store: &VmStore, vid: Id, s: u8, k: Action, st: i64) -> (i64, lt::BootRequest) {
    let (op, boot) = ([0x60 + s; 16], [0x50 + s; 16]);
    let is_user = matches!(k, Action::Start | Action::Stop);
    let actor = if is_user { OWNER } else { "arxd" };
    let act = store.transact(|db| {
        let a = crate::store::vm::activity(db, actor, vid, k, NOW + i64::from(s))?;
        if st != 0 {
            let rt = (st == 4).then_some("lease");
            let q = "UPDATE vm_instances SET state=?2,cleanup_id=CASE WHEN ?2>=3 THEN ?3 ELSE cleanup_id END,cleanup_route=?4 WHERE id=?1";
            db.execute(q, params![vid, st, a, rt])?;
        }
        if is_user {
            let ac = if matches!(k, Action::Start) { 3 } else { 4 };
            let q = "INSERT INTO vm_operations (principal,request_key,operation_id,vm,action,activity_id,valid_through_ms,status,binding_kind,subject_id) VALUES (?1,?2,?3,?4,?5,?6,?7,0,'vm',?4)";
            db.execute(q, params![OWNER, [0x70 + s; 16], op, vid, ac, a, NOW + 60_000])?;
        }
        Ok(a)
    }).unwrap();
    let req = lt::BootRequest {
        operation: op,
        activity: act,
        boot,
        worker: [0x80 + s; 16],
        transport: [0x90 + s; 16],
    };
    (act, req)
}
fn off(vm: ltr::OwnedTestVm, boot_id: Id, d: ltr::ReleaseDisposition) -> ltr::OfflineTestVm {
    let bi = ltr::BootIdentity { vm, boot_id };
    let ev = ltr::ReleaseEvidence::verified(bi, true, true).unwrap();
    let r = ltr::ReleaseReceipt {
        evidence: ev,
        disposition: d,
    };
    ltr::OfflineTestVm::fixture(vm, r)
}
fn no_rcpt(vm: ltr::OwnedTestVm) -> ltr::OfflineTestVm {
    serde_json::from_value(serde_json::json!({"vm": vm, "release": null})).unwrap()
}
fn boot_fixture<'a>(
    anchor: &'a Path,
    kvm: &'a crate::vm::linux_kvm::KvmDeviceEvidence,
) -> kln::BootInputs<'a> {
    let pin = pin(&[1]);
    let boot = TestBoot {
        image: "",
        code: "",
        vars: "",
        disk: "",
        golden: None,
        seed: "",
        runtime_dir: "",
        ram_mib: 512,
        vcpus: 1,
    };
    kln::BootInputs {
        anchor,
        owner: KVM_OWNER,
        kvm,
        boot,
        pins: kln::AssetPins {
            image: pin,
            code: pin,
        },
    }
}
#[test]
fn guest_storage_boot_release_restart_and_interrupted_disposal() {
    use ltr::ReleaseDisposition as RD;
    assert_eq!(installed_producer_unavailable(), E::Unavailable);
    let we = |number| WriterEpoch {
        binding: [0x11; 32],
        number,
    };
    assert!(epoch_digest(we(1)) != [0; 32] && epoch_digest(we(1)) != epoch_digest(we(2)));
    let (state, anchor) = (private_temp(), private_temp());
    let clk = TestClock(NOW, Instant::now());
    let ctrl = VmController::open(state.path(), VmPolicy::default(), clk).unwrap();
    let ctrl = &*Box::leak(Box::new(ctrl)); // One VmStore handle: it flocks the state dir.
    let store = ctrl.compose_store();
    let (owned, claim, golden) = seed_clone(store, anchor.path(), 1);
    let res = resolve_committed_clone(store, OWNER, ENROLLED, owned, NOW).unwrap();
    let mut bad_o = owned;
    bad_o.owner = [0x99; 16];
    for (pr, eo, vm, ts) in [
        (OWNER, [0x99; 16], bad_o, NOW),
        (OWNER, ENROLLED, bad_o, NOW),
        ("other", ENROLLED, owned, NOW),
        (OWNER, ENROLLED, owned, NOW + 600_000),
    ] {
        let rc = resolve_committed_clone(store, pr, eo, vm, ts);
        assert_eq!(rc, Err(E::CloneRejected));
    }
    let fx = kln::tests::RecipeFixture::new(Box::<Path>::leak(anchor.path().into()));
    let backend = TestStorageBackend(store, Cell::new(we(1)), golden, Cell::new(2), fx);
    let st = GuestStorage {
        backend: StorageBackend::Test(&backend),
        anchor_root: anchor.path(),
    };
    let kvm = crate::vm::linux_kvm::KvmDeviceEvidence::fixture(KVM_OWNER, Instant::now());
    let inp = boot_fixture(anchor.path(), &kvm);
    let plan = |pr, rq| st.plan_boot(ctrl, &res, &inp, pr, rq);
    let op = |vm, sl, ac, sx| seed_op(store, vm, sl, ac, sx);
    let ep = |epoch, request| lt::BootEpoch { epoch, request };
    // The real launch reserves the registered boot's permission; this fixture never launches.
    let launched = |rq: lt::BootRequest| {
        store
            .transact(|db| lt::start_permit::settle_for_fixture(db, rq.boot, true))
            .unwrap();
    };
    let settle = |activity, route, bt, ts| {
        let ro = lt::ReleaseOwner {
            activity,
            route,
            boot: Some(bt),
        };
        st.settle_boot_release(&res, ro, ts).unwrap();
    };
    let (a1, req1) = op(owned.vm_id, 1, Action::Start, 0);
    let first = plan(None, req1).unwrap();
    assert_eq!(first.boot.epoch, 1);
    let mut v1 = first.media.files().1.try_clone().unwrap();
    v1.write_all(b"vars-after-boot1").unwrap();
    drop(first);
    let ep1 = ep(1, req1);
    assert_eq!(plan(Some(ep1), req1).err(), Some(E::CustodyRefused));
    launched(req1);
    // `pending_vm` admits one pending lifecycle activity per VM: finish the Start.
    let started = store.transact(|db| finish(db, a1, Status::Succeeded, NOW, Some(true)));
    started.unwrap();
    let (stop1, _) = op(owned.vm_id, 5, Action::Stop, 2);
    settle(stop1, lt::ReleaseRoute::Stop, ep1, NOW + 10);
    let (_, req2) = op(owned.vm_id, 2, Action::Start, 0);
    backend.3.set(3);
    assert_eq!(plan(Some(ep1), req2).err(), Some(E::CustodyRefused));
    backend.3.set(2);
    let second = plan(Some(ep1), req2).unwrap();
    assert_eq!(second.boot.epoch, 2);
    let mut buf = [0u8; 16];
    let mut v2 = second.media.files().1.try_clone().unwrap();
    v2.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"vars-after-boot1");
    drop(second);
    launched(req2);
    let (rec, _) = op(owned.vm_id, 15, Action::Recover, 3);
    settle(rec, lt::ReleaseRoute::Recovery, ep(2, req2), NOW + 20);
    op(owned.vm_id, 25, Action::Expire, 4);
    let disp = |of, ts| st.dispose_offline(of, claim, ts);
    let sr = |vm| Ok(ltr::StorageRelease::verified(vm, true, true).unwrap());
    let (b1, b2) = (req1.boot, req2.boot);
    for (of, err) in [
        (off(owned, b1, RD::Recovered), E::CloneRejected),
        (no_rcpt(owned), E::CloneRejected),
        (off(owned, b2, RD::Graceful), E::CustodyRefused),
    ] {
        assert_eq!(disp(of, NOW + 30), Err(err));
    }
    let exact = off(owned, b2, RD::Recovered);
    assert_eq!(disp(exact, NOW + 30), Err(E::Quarantined));
    assert_eq!(disp(exact, NOW + 31), sr(owned));
    let (ns_vm, ns_cl, _) = seed_clone(store, anchor.path(), 2);
    let dq = "DELETE FROM linux_test_run_v1 WHERE scope_id=?1";
    let _: usize = store
        .transact(|db| db.execute(dq, [SCOPE_ID]).map_err(Into::into))
        .unwrap();
    op(ns_vm.vm_id, 35, Action::Expire, 4);
    let d2 = |of| st.dispose_offline(of, ns_cl, NOW + 40);
    let f2 = off(ns_vm, [0xee; 16], RD::Recovered);
    assert_eq!(d2(f2), Err(E::CloneRejected));
    assert_eq!(d2(no_rcpt(ns_vm)), sr(ns_vm));
}

/// A never-started, expired clone for the nested disposal route. The real
/// `GuestStorage` validates the claim and commits through this test writer.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm) fn with_offline_fixture(
    apply: impl FnOnce(&GuestStorage<'_, '_>, GuestDisposalClaim, i64),
) {
    let (state, anchor) = (private_temp(), private_temp());
    let store = VmStore::open(state.path(), NOW).unwrap();
    let (owned, claim, golden) = seed_clone(&store, anchor.path(), 1);
    seed_op(&store, owned.vm_id, 35, Action::Expire, 4);
    let epoch = WriterEpoch {
        binding: [0x13; 32],
        number: 1,
    };
    let backend = TestStorageBackend(
        &store,
        Cell::new(epoch),
        golden,
        Cell::new(0),
        kln::tests::RecipeFixture::new(anchor.path()),
    );
    let storage = GuestStorage {
        backend: StorageBackend::Test(&backend),
        anchor_root: anchor.path(),
    };
    apply(&storage, claim, NOW + 40);
}
