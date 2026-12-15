//! Scoped Linux guest storage boundary over the installed writer authority.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), allow(dead_code))]

use std::{
    fs::File,
    os::fd::AsFd,
    path::{Component, Path, PathBuf},
};

use rusqlite::{Connection, OptionalExtension, params};
use rustix::fs::{self as rfs, Mode, OFlags};
use sha2::{Digest, Sha256};

use super::effects::NativeWriter;
use crate::mcp::vm::linux_test_run::{
    OfflineTestVm, OwnedTestVm, ReleaseDisposition, StorageRelease,
};
use crate::store::vm::{VmStore, linux_committed::proof::CommittedClone, linux_test as lt};
use crate::vm::linux_kvm_launch::native::{BootInputs, PreparedTest, RecipeMedia};
use crate::vm::linux_preparation::PreparationLeaf as Leaf;
use crate::vm::linux_storage::clone::writer::{Allocation, StorageWriter, WriterEpoch};
use crate::vm::linux_storage::preparation::{PreparationSession, boot::BootFiles};
use crate::vm::template::linux_prepare::recovery::{InterruptedSlot, recover_interrupted};
use crate::vm::{Clock, Id, VmController, paths::FileIdentity, template::linux_prepare::slot_path};

#[cfg(test)]
mod tests;

#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(in crate::vm) use tests::with_offline_fixture;
const INC_STATX: u32 = libc::STATX_INO | libc::STATX_BTIME | libc::STATX_MNT_ID_UNIQUE;
const ROLES: [(Leaf, u32); 3] = [
    (Leaf::Seed, 0o400),
    (Leaf::Vars, 0o600),
    (Leaf::Disk, 0o600),
];
type Result<T> = std::result::Result<T, GuestStorageError>;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) enum GuestStorageError {
    Unavailable,
    CloneRejected,
    CustodyRefused,
    Quarantined,
}
use GuestStorageError as E;
fn cu<T>(_: T) -> E {
    E::CustodyRefused
}
fn open_dir<Fd: AsFd, P: rustix::path::Arg>(dir: Fd, name: P) -> Result<File> {
    let fl = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(File::from(
        rfs::openat(dir, name, fl, Mode::empty()).map_err(cu)?,
    ))
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm) struct ResolvedClone {
    owner: OwnedTestVm,
    committed: CommittedClone,
}
impl ResolvedClone {
    pub(in crate::vm) const fn vm(&self) -> OwnedTestVm {
        self.owner
    }
    pub(in crate::vm) const fn disposal_claim(&self) -> GuestDisposalClaim {
        GuestDisposalClaim {
            vm: self.owner,
            activity: self.committed.activity,
            disk_key: self.committed.slots.disk.key,
            vars_key: self.committed.slots.vars.key,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) struct GuestDisposalClaim {
    pub(in crate::vm) vm: OwnedTestVm,
    pub(in crate::vm) activity: i64,
    pub(in crate::vm) disk_key: Id,
    pub(in crate::vm) vars_key: Id,
}
impl GuestDisposalClaim {
    const fn allocation(self) -> Allocation {
        Allocation {
            operation: self.vm.claim,
            activity: self.activity,
            generation: self.vm.generation,
            key: self.disk_key,
            vars: self.vars_key,
        }
    }
}
pub(in crate::vm) struct GuestMediaFiles {
    anchor_path: PathBuf,
    root: (File, FileIdentity, u64, (u32, u32)),
    slot_name: String,
    slot: (File, FileIdentity, Id, (u32, u32)),
    leaf_owner: (u32, u32),
    leaves: [(File, FileIdentity, Id); 3],
}
impl GuestMediaFiles {
    pub(in crate::vm) const fn files(&self) -> (&File, &File, &File) {
        (&self.leaves[0].0, &self.leaves[1].0, &self.leaves[2].0)
    }
    pub(in crate::vm) const fn identities(&self) -> [FileIdentity; 4] {
        let [a, b, c] = &self.leaves;
        [self.slot.1, a.1, b.1, c.1]
    }
    pub(in crate::vm) fn revalidate(&self) -> Result<()> {
        let res = resolve_dir_nofollow(&self.anchor_path)?;
        let n_slot = open_dir(&res, &self.slot_name)?;
        let m = self.root.2;
        let re = (self.root.1, m, self.root.3);
        let se = (self.slot.1, m, self.slot.3);
        for (d, exp, inc) in [
            (&res, re, None),
            (&self.root.0, re, None),
            (&n_slot, se, Some(self.slot.2)),
            (&self.slot.0, se, Some(self.slot.2)),
        ] {
            if inspect_dir(d)? != exp || inc.is_some_and(|i| media_inc(d, m).ok() != Some(i)) {
                return Err(E::CustodyRefused);
            }
        }
        let fl = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        for ((role, mode), (held, id, inc)) in ROLES.into_iter().zip(&self.leaves) {
            let named =
                File::from(rfs::openat(&n_slot, role.name(), fl, Mode::empty()).map_err(cu)?);
            for f in [held, &named] {
                let st = rfs::fstat(f).map_err(cu)?;
                let ok = is_reg(&st, mode)
                    && file_id(&st) == *id
                    && (st.st_uid, st.st_gid) == self.leaf_owner
                    && media_inc(f, m)? == *inc;
                if !ok {
                    return Err(E::CustodyRefused);
                }
            }
        }
        Ok(())
    }
}
pub(in crate::vm) struct PreparedGuestBoot {
    pub(in crate::vm) boot: lt::BootEpoch,
    pub(in crate::vm) recipe: PreparedTest,
    pub(in crate::vm) media: GuestMediaFiles,
}
pub(in crate::vm) fn resolve_committed_clone(
    store: &VmStore,
    principal: &str,
    enrolled_owner: Id,
    vm: OwnedTestVm,
    now: i64,
) -> Result<ResolvedClone> {
    let bad = principal.is_empty()
        || enrolled_owner == [0; 16]
        || vm.owner != enrolled_owner
        || [vm.owner, vm.vm_id, vm.generation, vm.claim].contains(&[0; 16]);
    if bad {
        return Err(E::CloneRejected);
    }
    let committed = store
        .read_only(|db| {
            let (id, g, op) = (vm.vm_id, vm.generation, vm.claim);
            let Some(f) = CommittedClone::read(db, principal, id, g, op, now)? else {
                return Ok(None);
            };
            let q = "SELECT count(*) FROM linux_test_scope_v1 WHERE id=?1 AND anchor=?2";
            let n: i64 = db.query_row(q, params![f.scope, enrolled_owner], |r| r.get(0))?;
            Ok((n == 1).then_some(f))
        })
        .map_err(|_| E::CloneRejected)?
        .ok_or(E::CloneRejected)?;
    Ok(ResolvedClone {
        owner: vm,
        committed,
    })
}
pub(in crate::vm) const fn installed_producer_unavailable() -> GuestStorageError {
    E::Unavailable
}
#[derive(Clone, Copy)]
enum StorageBackend<'a, 'w> {
    Native(&'w StorageWriter<'a, NativeWriter<'a>>),
    #[cfg(test)]
    Test(&'w tests::TestStorageBackend<'a>),
}
pub(in crate::vm) struct GuestStorage<'a, 'w> {
    backend: StorageBackend<'a, 'w>,
    anchor_root: &'a Path,
}
impl<'a, 'w> GuestStorage<'a, 'w> {
    pub(in crate::vm::linux_storage) const fn from_writer(
        writer: &'w StorageWriter<'a, NativeWriter<'a>>,
        anchor: &'a Path,
    ) -> Self {
        Self {
            backend: StorageBackend::Native(writer),
            anchor_root: anchor,
        }
    }
    pub(in crate::vm) fn writer_epoch_digest(&self) -> [u8; 32] {
        let ep = match self.backend {
            StorageBackend::Native(w) => w.epoch(),
            #[cfg(test)]
            StorageBackend::Test(t) => t.1.get(),
        };
        epoch_digest(ep)
    }
    pub(in crate::vm) fn plan_boot(
        &self,
        ctrl: &VmController<impl Clock>,
        clone: &ResolvedClone,
        inputs: &BootInputs<'_>,
        prior: Option<lt::BootEpoch>,
        req: lt::BootRequest,
    ) -> Result<PreparedGuestBoot> {
        if inputs.anchor != self.anchor_root {
            return Err(E::CustodyRefused);
        }
        let (policy, clock) = ctrl.linux_test_context();
        let (cm, anc, now) = (&clone.committed, self.anchor_root, clock.now().utc_ms);
        let gen_id = cm.slots.disk.generation;
        let slot = slot_path(anc, gen_id).map_err(cu)?;
        let sn = format!("prepare-{}", hex::encode(gen_id));
        let (boot, (media, recipe)) = match self.backend {
            StorageBackend::Native(wr) => {
                let run = |bf: &BootFiles, golden, gp: &Path| {
                    let rt = Path::new(inputs.boot.runtime_dir);
                    let (uid, gid) = (inputs.owner.uid, inputs.owner.gid);
                    let err = |_| anyhow::anyhow!("media");
                    wr.guard.with_runtime_recipe(uid, gid, rt, || {
                        let med = reopen_guest_media(bf, anc, &sn, None).map_err(err)?;
                        let rm = RecipeMedia {
                            slot: &slot,
                            files: bf,
                            golden_path: gp,
                            golden,
                            image_budget: cm.disk.images,
                        };
                        let rec = inputs.prepare(policy, rm)?;
                        med.revalidate().map_err(err)?;
                        Ok((med, rec))
                    })
                };
                match prior {
                    None => {
                        let out = wr.with_first_boot(ctrl, cm, anc, run).map_err(cu)?;
                        let al = clone.disposal_claim().allocation();
                        let sess = PreparationSession::new(wr, al, now);
                        (sess.register_boot(req).map_err(cu)?, out)
                    }
                    Some(prev) => {
                        let out = wr.checkpoint_restart(ctrl, cm, anc, prev, req, run);
                        out.map_err(cu)?
                    }
                }
            }
            #[cfg(test)]
            StorageBackend::Test(tb) => tb.plan_boot(now, cm, anc, &sn, prior, req)?,
        };
        media.revalidate()?;
        Ok(PreparedGuestBoot {
            boot,
            recipe,
            media,
        })
    }
    pub(in crate::vm) fn settle_boot_release(
        &self,
        clone: &ResolvedClone,
        owner: lt::ReleaseOwner,
        now: i64,
    ) -> Result<()> {
        if owner.boot.is_none() {
            return Err(E::CustodyRefused);
        }
        let alloc = clone.disposal_claim().allocation();
        match self.backend {
            StorageBackend::Native(w) => {
                let s = PreparationSession::new(w, alloc, now);
                s.settle_boot_release(owner).map_err(cu)
            }
            #[cfg(test)]
            StorageBackend::Test(t) => t.settle(alloc.operation, owner, now),
        }
    }
    pub(in crate::vm) fn dispose_offline(
        &self,
        offline: OfflineTestVm,
        claim: GuestDisposalClaim,
        now: i64,
    ) -> Result<StorageRelease> {
        let vm = offline.vm();
        if claim.vm != vm || [vm.owner, vm.vm_id, vm.generation, vm.claim].contains(&[0; 16]) {
            return Err(E::CloneRejected);
        }
        let chk = |s: &VmStore| {
            s.read_only(|db| Ok(check_disposal_in_db(db, offline, claim)))
                .map_err(cu)?
        };
        let out = match self.backend {
            StorageBackend::Native(w) => {
                chk(w.store)?;
                let s = PreparationSession::new(w, claim.allocation(), now);
                recover_interrupted(self.anchor_root, s.key(), &s)
            }
            #[cfg(test)]
            StorageBackend::Test(t) => {
                chk(t.0)?;
                t.recover(self.anchor_root, claim, now)
            }
        };
        (out == InterruptedSlot::Cleared)
            .then(|| StorageRelease::verified(vm, true, true))
            .flatten()
            .ok_or(E::Quarantined)
    }
}
fn check_disposal_in_db(
    db: &Connection,
    offline: OfflineTestVm,
    cl: GuestDisposalClaim,
) -> Result<()> {
    let vm = offline.vm();
    let (op, id, gen_id, own) = (vm.claim, vm.vm_id, vm.generation, vm.owner);
    let prm = params![op, id, gen_id, cl.activity, cl.disk_key, cl.vars_key, own];
    let done = "SELECT count(*) FROM linux_test_disposal_v1 d JOIN linux_test_scope_v1 s ON s.id=d.scope_id WHERE d.operation=?1 AND d.vm=?2 AND d.generation=?3 AND d.activity_id=?4 AND d.object_key=?5 AND d.vars_key=?6 AND s.anchor=?7";
    if db
        .query_row(done, prm, |r| r.get::<_, i64>(0))
        .map_err(cu)?
        == 1
    {
        return Ok(());
    }
    let alloc = "SELECT a.scope_id, a.state, v.cleanup_route FROM linux_test_allocation_v1 a JOIN linux_test_scope_v1 s ON s.id=a.scope_id JOIN vm_instances v ON v.id=a.vm WHERE a.operation=?1 AND a.vm=?2 AND a.generation=?3 AND a.activity_id=?4 AND a.object_key=?5 AND a.vars_key=?6 AND s.anchor=?7 AND a.held_generation IS NOT NULL AND v.state=4 AND v.cleanup_id IS NOT NULL";
    let row: Option<(Id, String, Option<String>)> = db
        .query_row(alloc, prm, |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()
        .map_err(cu)?;
    let Some((scope_id, state, route)) = row else {
        return Err(E::CloneRejected);
    };
    let rq = "SELECT r.boot, r.release_owner, act.action FROM linux_test_run_v1 r LEFT JOIN activity act ON act.id=r.release_owner WHERE r.scope_id=?1";
    let run: Option<(Id, Option<i64>, Option<i64>)> = db
        .query_row(rq, [scope_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()
        .map_err(cu)?;
    match (run, offline.release()) {
        (Some((boot, rel_o, rel_a)), Some(rcpt)) => {
            if rcpt.evidence.boot().vm != vm || rcpt.evidence.boot().boot_id != boot {
                return Err(E::CloneRejected);
            }
            let lease = state == "prepared" && route.as_deref() == Some("lease");
            let ok = match rcpt.disposition {
                ReleaseDisposition::Graceful => rel_o.is_some() && rel_a == Some(4),
                ReleaseDisposition::Forced => matches!(rel_a, Some(4 | 7 | 10)) || lease,
                ReleaseDisposition::Recovered => matches!(rel_a, Some(7 | 10)) || lease,
            };
            ok.then_some(()).ok_or(E::CustodyRefused)
        }
        (None, None) => {
            let chk = "SELECT count(*) FROM sqlite_schema WHERE name='linux_test_guest_attempt_v1'";
            let q2 = "SELECT count(*) FROM linux_test_guest_attempt_v1 WHERE vm_id=?1 AND generation=?2 AND (active_slot IS NOT NULL OR phase>=3)";
            let has = db.query_row(chk, [], |r| r.get::<_, i64>(0)).map_err(cu)? == 1;
            let cnt = |db: &Connection| {
                db.query_row(q2, params![id, gen_id], |r| r.get::<_, i64>(0))
                    .map_err(cu)
            };
            if has && cnt(db)? != 0 {
                return Err(E::CustodyRefused);
            }
            Ok(())
        }
        _ => Err(E::CloneRejected),
    }
}
fn reopen_guest_media(
    files: &BootFiles,
    anchor: &Path,
    slot_name: &str,
    exp_own: Option<(u32, u32)>,
) -> Result<GuestMediaFiles> {
    let ((r_id, mnt, r_own), (s_id, _, s_own)) =
        (inspect_dir(&files.root)?, inspect_dir(&files.slot)?);
    let st = rfs::fstat(&files.seed).map_err(cu)?;
    let own = exp_own.unwrap_or((st.st_uid, st.st_gid));
    if !is_reg(&st, 0o400) || (st.st_uid, st.st_gid) != own || s_own != own {
        return Err(E::CustodyRefused);
    }
    let root = files.root.try_clone().map_err(cu)?;
    let slot = files.slot.try_clone().map_err(cu)?;
    let sf = files.seed.try_clone().map_err(cu)?;
    let seed = (sf, file_id(&st), media_inc(&files.seed, mnt)?);
    let rw = |ro: &File, role: Leaf| -> Result<(File, FileIdentity, Id)> {
        let exp = rfs::fstat(ro).map_err(cu)?;
        if !is_reg(&exp, 0o600) || (exp.st_uid, exp.st_gid) != own {
            return Err(E::CustodyRefused);
        }
        let fl = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let file = File::from(rfs::openat(&slot, role.name(), fl, Mode::empty()).map_err(cu)?);
        let act = rfs::fstat(&file).map_err(cu)?;
        let same = (act.st_dev, act.st_ino) == (exp.st_dev, exp.st_ino);
        if !is_reg(&act, 0o600) || !same || (act.st_uid, act.st_gid) != own {
            return Err(E::CustodyRefused);
        }
        Ok((file, file_id(&act), media_inc(ro, mnt)?))
    };
    let (v, d) = (rw(&files.vars, Leaf::Vars)?, rw(&files.disk, Leaf::Disk)?);
    let media = GuestMediaFiles {
        anchor_path: anchor.to_path_buf(),
        root: (root, r_id, mnt, r_own),
        slot_name: slot_name.to_owned(),
        slot: (slot, s_id, media_inc(&files.slot, mnt)?, s_own),
        leaf_owner: own,
        leaves: [seed, v, d],
    };
    media.revalidate()?;
    Ok(media)
}
fn resolve_dir_nofollow(path: &Path) -> Result<File> {
    let mut comps = path.components();
    if comps.next() != Some(Component::RootDir) {
        return Err(E::CustodyRefused);
    }
    comps.try_fold(open_dir(rfs::CWD, "/")?, |cur, c| match c {
        Component::Normal(n) => open_dir(&cur, n),
        _ => Err(E::CustodyRefused),
    })
}
fn inspect_dir(dir: &File) -> Result<(FileIdentity, u64, (u32, u32))> {
    let st = rfs::fstat(dir).map_err(cu)?;
    let stx = crate::unix_ffi::storage::statx(dir.as_fd(), INC_STATX).map_err(cu)?;
    let ok = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        && stx.stx_mask & libc::STATX_MNT_ID_UNIQUE != 0
        && stx.stx_mnt_id != 0;
    ok.then_some((file_id(&st), stx.stx_mnt_id, (st.st_uid, st.st_gid)))
        .ok_or(E::CustodyRefused)
}
fn media_inc(file: &File, mnt: u64) -> Result<Id> {
    let s = crate::unix_ffi::storage::statx(file.as_fd(), INC_STATX).map_err(cu)?;
    if s.stx_mask & INC_STATX != INC_STATX || s.stx_mnt_id != mnt || s.stx_ino == 0 {
        return Err(E::CustodyRefused);
    }
    let h = Sha256::new()
        .chain_update(b"arxcovo.linux.guest.media_incarnation.v1\0")
        .chain_update(s.stx_mnt_id.to_le_bytes())
        .chain_update(s.stx_ino.to_le_bytes())
        .chain_update(s.stx_btime.tv_sec.to_le_bytes())
        .chain_update(s.stx_btime.tv_nsec.to_le_bytes())
        .finalize();
    h[..16].try_into().map_err(cu)
}
pub(in crate::vm::linux_storage) fn epoch_digest(ep: WriterEpoch) -> [u8; 32] {
    let d = Sha256::new().chain_update(b"arxcovo.linux.guest.writer_epoch.v1");
    d.chain_update(ep.binding)
        .chain_update(ep.number.to_le_bytes())
        .finalize()
        .into()
}
fn file_id(s: &rfs::Stat) -> FileIdentity {
    FileIdentity {
        volume: s.st_dev,
        file: u128::from(s.st_ino).to_le_bytes(),
    }
}
const fn is_reg(s: &rfs::Stat, mode: u32) -> bool {
    (s.st_mode & libc::S_IFMT) == libc::S_IFREG && s.st_nlink == 1 && (s.st_mode & 0o7777) == mode
}
