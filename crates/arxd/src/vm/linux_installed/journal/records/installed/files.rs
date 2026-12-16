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

fn read_observation(state: &DirectoryPins) -> Result<Vec<u8>> {
    let root = directory(state)?;
    let parent = fs::fstat(&root).map_err(|_| BAD)?;
    let file = leaf(&root, "linux-test-guest.v1")?;
    let stat = fs::fstat(&file).map_err(|_| BAD)?;
    let uid = rustix::process::getuid().as_raw();
    require(
        parent.st_uid == uid
            && parent.st_mode & 0o022 == 0
            && stat.st_uid == uid
            && stat.st_mode & 0o7777 == 0o400
            && stat.st_size > 0,
    )?;
    let mut bytes = Vec::new();
    (&file)
        .take(u64::try_from(LIMIT + 1).map_err(|_| BAD)?)
        .read_to_end(&mut bytes)
        .map_err(|_| BAD)?;
    let after = fs::fstat(&file).map_err(|_| BAD)?;
    let named =
        fs::statat(&root, "linux-test-guest.v1", fs::AtFlags::SYMLINK_NOFOLLOW).map_err(|_| BAD)?;
    require(
        bytes.len() <= LIMIT
            && i64::try_from(bytes.len()).ok() == Some(stat.st_size)
            && (stat.st_ctime, stat.st_ctime_nsec, stat.st_size)
                == (after.st_ctime, after.st_ctime_nsec, after.st_size)
            && (named.st_dev, named.st_ino, named.st_nlink) == (stat.st_dev, stat.st_ino, 1),
    )?;
    Ok(bytes)
}

fn fresh(sampled: Instant, now: Instant) -> bool {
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
        let mut data = bytes.as_slice();
        require(
            read::<u8>(&mut data)? == 1
                && read::<[u8; 32]>(&mut data)? == p.stage
                && read::<ScopeIdentity>(&mut data)? == self.scope.identity()
                && read::<StorageWriterGrant>(&mut data)? == self.grants.current()?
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
    fn atomic_refresh_replaces_expired_observation_and_rejects_bad_leaves() {
        let dir = crate::service::application::tests::private_temp();
        let state = super::super::tests::directory(dir.path());
        let leaf = dir.path().join("linux-test-guest.v1");
        let next = dir.path().join("next");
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
        replace(&encode(start));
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
