//! Bounded, read-only observation and asset reads under stage-pinned directories.
//! No actor message can nominate a file, directory, owner, or boot.
#![forbid(unsafe_code)]

use super::super::codec::read;
use super::*;
use crate::vm::linux_test_admission::owner_custody::ScopeIdentity;
use rustix::fs::{self, FileType, Mode, OFlags, ResolveFlags};
use std::{
    io::Read,
    os::fd::AsFd,
    time::{Duration, Instant},
};

const LIMIT: usize = 4096;
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

fn directory(pin: &DirectoryPins) -> Result<File> {
    require(pin.path.is_absolute())?;
    let root = File::from(
        fs::openat2(
            fs::CWD,
            &pin.path,
            READ | OFlags::DIRECTORY,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(|_| BAD)?,
    );
    let mask = libc::STATX_INO | libc::STATX_MNT_ID_UNIQUE;
    let st = crate::unix_ffi::storage::statx(root.as_fd(), mask).map_err(|_| BAD)?;
    require(
        st.stx_mask & mask == mask
            && pin.identity
                == (
                    st.stx_mnt_id,
                    (st.stx_dev_major, st.stx_dev_minor),
                    st.stx_ino,
                ),
    )?;
    Ok(root)
}

fn leaf(dir: &File, name: &str) -> Result<File> {
    require(!name.contains('/') && !matches!(name, "" | "." | ".."))?;
    let flags = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV;
    let open = |mode| {
        fs::openat2(dir, name, mode, Mode::empty(), flags)
            .map(File::from)
            .map_err(|_| BAD)
    };
    let pin = open(OFlags::PATH | OFlags::CLOEXEC)?;
    let stat = fs::fstat(&pin).map_err(|_| BAD)?;
    require(FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile && stat.st_nlink == 1)?;
    let file = open(READ)?;
    let held = fs::fstat(&file).map_err(|_| BAD)?;
    require((held.st_dev, held.st_ino, held.st_nlink) == (stat.st_dev, stat.st_ino, 1))?;
    Ok(file)
}

impl GuestProfile {
    pub(super) fn measure(&self, file: &File) -> Option<[u8; 32]> {
        #[cfg(test)]
        if let Some(measure) = self.test_measure {
            return measure(file);
        }
        crate::vm::measure_verity(file)
    }

    fn immutable(
        &self,
        dir: &DirectoryPins,
        name: &str,
        pin: ArtifactPin,
        expected: Option<[u8; 32]>,
    ) -> Result<(File, ImmutableAsset)> {
        let file = leaf(&directory(dir)?, name)?;
        let stat = fs::fstat(&file).map_err(|_| BAD)?;
        let held = FileIdentity {
            volume: stat.st_dev,
            file: u128::from(stat.st_ino).to_le_bytes(),
        };
        let verity = self.measure(&file).ok_or(Refusal::Assets)?;
        require(
            verity != [0; 32]
                && expected.is_none_or(|v| v == verity)
                && u64::try_from(stat.st_size).ok() == Some(pin.size),
        )?;
        Ok((
            file,
            ImmutableAsset {
                held,
                anchor: held,
                pin,
                verity,
            },
        ))
    }
    pub(super) fn asset(&self, role: usize) -> Result<(File, ImmutableAsset)> {
        let (leaf, pin, verity) = self.assets.get(role).ok_or(BAD)?;
        let (file, asset) = self.immutable(&self.asset_root, leaf, *pin, Some(*verity))?;
        // The actor hashes QEMU and CODE at its own fence. The launcher
        // is consumed directly, so verify the complete pinned image here.
        if role == 2 {
            require(pin.verify(&file, 512 << 20).map_err(|_| BAD)?)?;
        }
        Ok((file, asset))
    }
    pub(super) fn golden(&self, run: &Run) -> Result<(File, ImmutableAsset)> {
        let name = format!("{}.disk", hex::encode(run.golden.0));
        let held = self.immutable(&self.golden, &name, self.golden_pins[0], None)?;
        require(held.1.held == run.golden.1)?;
        Ok(held)
    }
}

pub(super) struct Observed {
    pub(super) sampled: Instant,
    pub(super) hierarchy: Hierarchy,
    pub(super) peak: Peak,
    pub(super) validity: Validity,
    pub(super) endpoints: EndpointBinding,
    pub(super) activity_source: Id,
    pub(super) seed_verity: [u8; 32],
    pub(super) host: HostSample,
    pub(super) storage: StorageSample,
    pub(super) idle: Option<Idle>,
    pub(super) network: Option<NetworkReceipt>,
}

fn custody(file: &File, mode: u32, uid: u32, gid: u32) -> Result<()> {
    let st = fs::fstat(file).map_err(|_| BAD)?;
    require(st.st_uid == uid && st.st_gid == gid && st.st_mode & 0o7777 == mode)?;
    for key in ["system.posix_acl_access", "system.posix_acl_default"] {
        require(fs::fgetxattr_query(file, key) == Err(rustix::io::Errno::NODATA))?;
    }
    Ok(())
}

fn guest(root: &File, uid: u32, gid: u32) -> Result<File> {
    let dir = File::from(
        fs::openat2(
            root,
            "guest",
            READ | OFlags::DIRECTORY,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )
        .map_err(|_| BAD)?,
    );
    custody(&dir, 0o700, uid, gid)?;
    Ok(dir)
}

fn read_observation(state: &DirectoryPins) -> Result<Vec<u8>> {
    let root = directory(state)?;
    let parent = fs::fstat(&root).map_err(|_| BAD)?;
    #[cfg(test)]
    let (uid, gid) = (
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    );
    #[cfg(not(test))]
    let (uid, gid) = (0, 0);
    require(parent.st_uid == uid && parent.st_mode & 0o022 == 0)?;
    let dir = guest(&root, uid, gid)?;
    let held = fs::fstat(&dir).map_err(|_| BAD)?;
    let file = leaf(&dir, "linux-test-guest.v1")?;
    custody(&file, 0o400, uid, gid)?;
    let stat = fs::fstat(&file).map_err(|_| BAD)?;
    require((1..=4096).contains(&stat.st_size))?;
    let mut bytes = Vec::new();
    (&file)
        .take(u64::try_from(LIMIT + 1).map_err(|_| BAD)?)
        .read_to_end(&mut bytes)
        .map_err(|_| BAD)?;
    let after = fs::fstat(&file).map_err(|_| BAD)?;
    let reopened = guest(&directory(state)?, uid, gid)?;
    let current = fs::fstat(&reopened).map_err(|_| BAD)?;
    require((held.st_dev, held.st_ino) == (current.st_dev, current.st_ino))?;
    let named = fs::fstat(leaf(&reopened, "linux-test-guest.v1")?).map_err(|_| BAD)?;
    require(
        bytes.len() <= LIMIT
            && i64::try_from(bytes.len()).ok() == Some(stat.st_size)
            && (stat.st_ctime, stat.st_ctime_nsec, stat.st_size)
                == (after.st_ctime, after.st_ctime_nsec, after.st_size)
            && (named.st_dev, named.st_ino, named.st_nlink) == (stat.st_dev, stat.st_ino, 1),
    )?;
    Ok(bytes)
}

pub(super) fn fresh(sampled: Instant, now: Instant) -> bool {
    now.checked_duration_since(sampled)
        .is_some_and(|age| age < Duration::from_secs(5))
}

impl Installed {
    /// Live observer data cannot be inferred from a policy hash, free RAM
    /// or the lack of a guest. Missing or stale observations refuse.
    pub(super) fn observe(&self, run: &Run) -> Result<Observed> {
        let p = &self.inputs.profile;
        #[cfg(not(test))]
        require(rustix::process::getuid().as_raw() != self.scope.identity().owner.uid)?;
        let bytes = read_observation(&p.state)?;
        let writer = self.grants.current()?;
        let mut data = bytes.as_slice();
        require(
            read::<u8>(&mut data)? == 1
                && read::<[u8; 32]>(&mut data)? == p.stage
                && read::<ScopeIdentity>(&mut data)? == self.scope.identity()
                && read::<StorageWriterGrant>(&mut data)? == writer
                && read::<ReplayQuery>(&mut data)? == run.query
                && read::<BootEpoch>(&mut data)? == run.boot,
        )?;
        let sampled: Instant = read(&mut data)?;
        let facts = Observed {
            sampled,
            hierarchy: read(&mut data)?,
            peak: read(&mut data)?,
            validity: read(&mut data)?,
            endpoints: read(&mut data)?,
            activity_source: read(&mut data)?,
            seed_verity: read(&mut data)?,
            host: read(&mut data)?,
            storage: read(&mut data)?,
            idle: read(&mut data)?,
            network: read(&mut data)?,
        };
        let now = self.now()?;
        let peak = &facts.peak;
        require(
            data.is_empty()
                && fresh(sampled, now.monotonic)
                && facts.validity.issued.monotonic <= sampled
                && facts.validity.issued.utc_ms <= now.utc_ms
                && facts.validity.claim.utc_ms <= run.expires
                && [
                    facts.validity.operation,
                    facts.validity.claim,
                    facts.validity.phase,
                    facts.validity.lease,
                ]
                .iter()
                .all(|t| t.utc_ms > now.utc_ms && t.monotonic > now.monotonic)
                && facts.hierarchy.boot == self.scope.identity().boot
                && facts.hierarchy.namespace == self.scope.identity().cgroup_namespace
                && facts.seed_verity != [0; 32]
                && facts.activity_source != [0; 16]
                && peak.vcpus == p.workload.0
                && peak.guest_bytes == p.workload.1
                && peak
                    .leaf_overhead
                    .zip(peak.external_overhead)
                    .and_then(|(a, b)| a.checked_add(b))
                    == Some(p.workload.2)
                && Some(peak.disk_bytes) == run.clone.disk.total(),
        )?;
        if let Some(export) = &self.inputs.export {
            export.verify(run, &facts, writer)?;
        }
        // The actor reads Idle before Host and Storage. No subsequent read,
        // including a replacement between those RPCs, may predate that bound.
        let mut last = self.last_capture.lock().map_err(|_| BAD)?;
        require(last.is_none_or(|previous| sampled >= previous))?;
        *last = Some(sampled);
        Ok(facts)
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::codec::{Body, Wire, exact};
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn same_mount_confined_replacement() {
        let temp = crate::service::application::tests::private_temp();
        let path = if std::env::var_os("ARX_DISPOSABLE_SYSTEMD_READER").is_some() {
            std::path::Path::new("/var/lib/arxcovo")
        } else {
            let guest = temp.path().join("guest");
            std::fs::create_dir(&guest).unwrap();
            std::fs::set_permissions(&guest, std::fs::Permissions::from_mode(0o700)).unwrap();
            let file = guest.join("linux-test-guest.v1");
            std::fs::write(&file, b"confined").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).unwrap();
            temp.path()
        };
        let state = super::super::tests::directory(path);
        assert_eq!(read_observation(&state).unwrap(), b"confined");
    }

    #[test]
    fn atomic_refresh_replaces_expired_observation_and_rejects_bad_leaves() {
        let dir = crate::service::application::tests::private_temp();
        let state = super::super::tests::directory(dir.path());
        let guest = dir.path().join("guest");
        let leaf = guest.join("linux-test-guest.v1");
        let next = guest.join("next");
        let old = dir.path().join("linux-test-guest.v1");
        std::fs::write(&old, [1]).unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(read_observation(&state).is_err());
        symlink(dir.path(), &guest).unwrap();
        assert!(read_observation(&state).is_err());
        std::fs::remove_file(&guest).unwrap();
        std::fs::create_dir(&guest).unwrap();
        let mode =
            |n| std::fs::set_permissions(&guest, std::fs::Permissions::from_mode(n)).unwrap();
        mode(0o700);
        let held = File::open(&guest).unwrap();
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        assert!(custody(&held, 0o700, uid ^ 1, gid).is_err());
        assert!(custody(&held, 0o700, uid, gid ^ 1).is_err());
        let replace = |bytes: &[u8]| {
            std::fs::write(&next, bytes).unwrap();
            std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o400)).unwrap();
            std::fs::rename(&next, &leaf).unwrap();
        };
        let encode = |sampled: Instant| {
            let mut body = Body::tagged(1);
            sampled.put(&mut body).unwrap();
            body.finish()
        };
        let read_at = |now| -> Result<Instant> {
            let bytes = read_observation(&state)?;
            let (version, sampled) = exact::<(u8, Instant)>(&bytes)?;
            require(version == 1 && fresh(sampled, now))?;
            Ok(sampled)
        };
        let start = Instant::now();
        let later = start + Duration::from_secs(5);
        replace(&[0; 4097]);
        assert!(read_observation(&state).is_err());
        replace(&encode(start));
        let acl = crate::service::linux_test_installed::record_acl(uid ^ 1);
        fs::fsetxattr(
            &held,
            "system.posix_acl_default",
            &acl,
            fs::XattrFlags::empty(),
        )
        .unwrap();
        assert!(read_observation(&state).is_err());
        fs::fremovexattr(&held, "system.posix_acl_default").unwrap();
        mode(0o750);
        assert!(read_observation(&state).is_err());
        mode(0o700);
        std::fs::hard_link(&leaf, &next).unwrap();
        assert!(read_observation(&state).is_err());
        std::fs::remove_file(&next).unwrap();
        assert_eq!(read_at(start).unwrap(), start);
        assert!(read_at(later).is_err());
        replace(&encode(later));
        assert_eq!(read_at(later).unwrap(), later);
        replace(&encode(start));
        assert!(read_at(later).is_err());
        replace(&[1, 2]);
        assert!(read_at(later).is_err());
        let other = dir.path().join("other");
        std::fs::write(&other, encode(later)).unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o400)).unwrap();
        symlink(other, &next).unwrap();
        std::fs::rename(next, leaf).unwrap();
        assert!(read_at(later).is_err());
    }
}
