//! The actor requests only service records. Clock, cgroups, child and watchdog
//! have no wire representation.
//!
//! Before its first Binding request the actor makes the selected boot's attempt leaf,
//! `actor/workloads/<hex boot_id>`, beneath its own held delegated parent. After handover that
//! parent is the installing owner's `0711` directory, so only the actor (as the owner) can
//! create it; the supervisor never creates or removes anything in the delegated space and only
//! walks to the leaf with search-only, no-symlink, same-mount hops. The leaf's identity is then
//! reserved and journaled; the empty leaf is removed after durable settlement.
#![forbid(unsafe_code)]

use super::{
    Binding, BootIdentity, BootSubject, Kind, Owner, Refusal, ReplayQuery, Result, Verb,
    codec::{Body, Wire, exact, require},
    digest, values,
};
use crate::vm::{
    Id, VmPolicy,
    linux_installed::{ActorChannel, ServiceProfile, kernel::ActorCgroup},
    linux_test_admission::{
        HostSample, Idle, StorageSample,
        native::{ReserveAttempt, StorageWriterGrant},
        network::NetworkReceipt,
        owner_custody::InstalledIssuer,
    },
    qemu_distribution::EnrolledLinuxDistribution,
};
use rustix::{
    fs::{self, AtFlags, FileType, Mode},
    io::Errno,
};
use std::{fs::File, sync::Arc};

pub(in crate::vm::linux_installed) struct RecordsProxy {
    pub(super) channel: ActorChannel,
    issuer: Arc<InstalledIssuer>,
    /// The actor's held delegated parent (`…/<unit>.service/actor/workloads`). Without it
    /// `binding` refuses before any request reaches the service.
    workloads: Option<File>,
}

/// Makes, or reuses on a retry of the same boot, the selected boot's attempt leaf
/// `<hex boot_id>` beneath the held delegated parent. A name that is not a directory on the
/// parent's file system and owned by this actor refuses; nothing is ever replaced.
pub(super) fn boot_leaf(parent: &File, boot: Id) -> rustix::io::Result<()> {
    if boot == [0; 16] {
        return Err(Errno::INVAL);
    }
    let name = hex::encode(boot);
    match fs::mkdirat(parent, name.as_str(), Mode::RWXU) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(error) => return Err(error),
    }
    let held = fs::fstat(parent)?;
    let leaf = fs::statat(parent, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
    let ours = FileType::from_raw_mode(leaf.st_mode) == FileType::Directory
        && leaf.st_dev == held.st_dev
        && leaf.st_ino != held.st_ino
        && leaf.st_uid == rustix::process::geteuid().as_raw();
    ours.then_some(()).ok_or(Errno::NOTDIR)
}

impl RecordsProxy {
    pub(in crate::vm::linux_installed) fn new(
        channel: ActorChannel,
        issuer: Arc<InstalledIssuer>,
    ) -> Self {
        // Outside the installed actor's `actor/process` leaf there is no delegated parent.
        let workloads = ActorCgroup::open()
            .ok()
            .and_then(|cgroup| cgroup.parent().try_clone().ok());
        Self {
            channel,
            issuer,
            workloads,
        }
    }

    #[cfg(test)]
    pub(super) fn with_workloads(mut self, parent: File) -> Self {
        self.workloads = Some(parent);
        self
    }

    fn produce(&self, kind: Kind, args: &impl Wire) -> Result<Vec<u8>> {
        let mut out = Body::tagged(kind as u8);
        args.put(&mut out)?;
        self.exchange(kind, out)
    }

    fn exchange(&self, kind: Kind, out: Body) -> Result<Vec<u8>> {
        let (reply, _) = self
            .channel
            .nested(
                (Verb::Produce, Verb::ProduceReply),
                None,
                out.finish(),
                &[],
                0,
            )
            .map_err(|_| Refusal::GateClosed)?;
        require(reply.first() == Some(&(kind as u8)))?;
        Ok(reply)
    }

    fn bound<T: Wire>(&self, kind: Kind, b: &Binding) -> Result<T> {
        exact(&self.produce(kind, &(b.subject, digest(b)?))?[1..])
    }

    pub(in crate::vm::linux_installed) fn subject(
        &self,
        boot: &BootIdentity,
    ) -> Result<(Owner, BootSubject, VmPolicy)> {
        let ((owner, subject), policy): ((Owner, BootSubject), VmPolicy) =
            exact(&self.produce(Kind::Subject, boot)?[1..])?;
        require(subject.vm == boot.vm.vm_id && subject.generation == boot.vm.generation)?;
        Ok((owner, subject, policy))
    }

    pub(in crate::vm::linux_installed) fn query(
        &self,
        owner: Owner,
        subject: &BootSubject,
    ) -> Result<ReplayQuery> {
        let q: ReplayQuery = exact(&self.produce(Kind::Query, &(owner, *subject))?[1..])?;
        q.validate()?;
        require(q.owner == owner && q.subject == *subject)?;
        Ok(q)
    }

    pub(in crate::vm::linux_installed) fn binding(&self, q: &ReplayQuery) -> Result<Binding> {
        // The service's first export walk needs the selected boot's leaf to exist, and only the
        // actor's own checked leaf may satisfy it: without the held parent nothing is sent.
        let parent = self.workloads.as_ref().ok_or(Refusal::Hierarchy)?;
        boot_leaf(parent, q.boot.boot_id).map_err(|_| Refusal::Hierarchy)?;
        let mut out = Body::tagged(Kind::Binding as u8);
        out.bytes(&values::query_key(q)?)?;
        let reply = self.exchange(Kind::Binding, out)?;
        let b = values::binding(&reply[1..], &self.issuer.scope()?)?;
        require(b.owner == q.owner && b.subject == q.subject)?;
        Ok(b)
    }

    pub(in crate::vm::linux_installed) fn reservation(
        &self,
        b: &Binding,
    ) -> Result<ReserveAttempt> {
        let r: ReserveAttempt = self.bound(Kind::Reservation, b)?;
        r.query.validate()?;
        require(r.query.owner == b.owner && r.query.subject == b.subject)?;
        Ok(r)
    }

    pub(in crate::vm::linux_installed) fn writer(&self) -> Result<StorageWriterGrant> {
        exact(&self.produce(Kind::Writer, &[0u8; 0])?[1..])
    }
    pub(in crate::vm::linux_installed) fn host(&self, b: &Binding) -> Result<HostSample> {
        self.bound(Kind::Host, b)
    }
    pub(in crate::vm::linux_installed) fn idle(&self, b: &Binding) -> Result<Idle> {
        self.bound(Kind::Idle, b)
    }
    pub(in crate::vm::linux_installed) fn storage(&self, b: &Binding) -> Result<StorageSample> {
        self.bound(Kind::Storage, b)
    }
    pub(in crate::vm::linux_installed) fn network(&self, b: &Binding) -> Result<NetworkReceipt> {
        self.bound(Kind::Network, b)
    }
    pub(in crate::vm::linux_installed) fn distribution(
        &self,
        b: &Binding,
    ) -> Result<EnrolledLinuxDistribution> {
        let name: String = self.bound(Kind::Distribution, b)?;
        EnrolledLinuxDistribution::from_service_profile(&ServiceProfile(name))
            .ok_or(Refusal::Binding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    #[test]
    fn boot_leaf_is_made_once_reused_and_never_replaced() {
        let root = tempfile::tempdir().unwrap();
        let parent_path = root.path().join("workloads");
        std::fs::create_dir(&parent_path).unwrap();
        let parent = File::open(&parent_path).unwrap();
        let boot = [0xab; 16];
        let leaf = parent_path.join(hex::encode(boot));
        boot_leaf(&parent, boot).unwrap();
        let made = std::fs::symlink_metadata(&leaf).unwrap();
        assert!(made.is_dir());
        assert_eq!(made.permissions().mode() & 0o077, 0);
        // A retry for the same boot reuses the same directory.
        boot_leaf(&parent, boot).unwrap();
        assert_eq!(std::fs::symlink_metadata(&leaf).unwrap().ino(), made.ino());
        // The parent's other children are never touched.
        let other = parent_path.join(hex::encode([0xcd; 16]));
        std::fs::create_dir(&other).unwrap();
        boot_leaf(&parent, [0xef; 16]).unwrap();
        assert!(other.is_dir() && leaf.is_dir());
        assert_eq!(boot_leaf(&parent, [0; 16]), Err(Errno::INVAL));
        // A file or a symlink at the leaf name refuses and stays as it was.
        let file = [0x11; 16];
        std::fs::write(parent_path.join(hex::encode(file)), b"x").unwrap();
        assert!(boot_leaf(&parent, file).is_err());
        assert!(parent_path.join(hex::encode(file)).is_file());
        let linked = [0x22; 16];
        symlink(&other, parent_path.join(hex::encode(linked))).unwrap();
        assert!(boot_leaf(&parent, linked).is_err());
        assert!(
            std::fs::symlink_metadata(parent_path.join(hex::encode(linked)))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn boot_leaf_refuses_a_parent_the_actor_cannot_write() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let parent_path = root.path().join("workloads");
        std::fs::create_dir(&parent_path).unwrap();
        let parent = File::open(&parent_path).unwrap();
        std::fs::set_permissions(&parent_path, std::fs::Permissions::from_mode(0o511)).unwrap();
        assert_eq!(boot_leaf(&parent, [0x33; 16]), Err(Errno::ACCESS));
        std::fs::set_permissions(&parent_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}
