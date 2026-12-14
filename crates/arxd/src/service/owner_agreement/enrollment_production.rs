//! ADR 0101 D2-2 production enrollment. Live at `d2-2`, for both roles.
//!
//! Both `arxd` and `arx-lookup` compute the same [`Epoch`], the only pin on
//! the wire, and the same two local launch pins from protected, root-owned
//! inputs. The release manifest bytes and the compiled `arx-lookup` digest
//! are parameters, so tests and the D2-2 switch pass already verified inputs.
//!
//! `arxd` at `0x1c1` holds neither `CAP_SYS_PTRACE` nor `CAP_PERFMON`, so it
//! cannot read another UID's `/proc/<pid>/exe`. The lookup's enrolled image
//! is therefore its unit definition plus the root-owned on-disk binary
//! digest, bound to the release manifest. Every measured input is opened by
//! a no-follow walk over accepted local filesystems through `0:0` parents
//! without set-ID, sticky or group/other write bits, and keeps a metadata
//! stamp (including its unique mount ID) that custody rechecks at every
//! observation and once more after the exchange. The lookup also rechecks
//! that its own running image is still the enrolled binary.
//!
//! Exec continuity (owner 2026-12-14, Option 1A): the lookup cannot re-exec
//! once sealed (`supervisor_seccomp`), and `arxd` requires the seal's live
//! `/proc/<pid>/status` evidence on every manager sample.
#![forbid(unsafe_code)]

use super::manager_production::{UnitFacts, lookup_locked};
use super::{Digest, Epoch, FileId, Id, Missing, Ns, Observation, Role, Unit};
use sha2::{Digest as _, Sha256};

/// The fixed installed `arx-lookup` image.
pub(super) const LOOKUP_BINARY: &str = "/usr/local/libexec/arxcovo/arx-lookup";
/// The root-owned release manifest (D2-2 release pins).
pub(super) const MANIFEST: &str = "/usr/local/libexec/arxcovo/release.sha256";
/// The lookup identity policy, installed with the lookup unit.
pub(super) const SYSUSERS: &str = crate::service::owner_plan::LOOKUP_SYSUSERS_PATH;
/// The host dispatch policy. Both roles hash it into the policy pin.
pub(super) const NSSWITCH: &str = "/etc/nsswitch.conf";
/// The installed account locks. Read by root `arxd` only.
pub(super) const SHADOW: &str = "/etc/shadow";

const MANIFEST_BYTES: usize = 512;
const TEXT_BYTES: usize = 64 << 10;
const IMAGE_BYTES: u64 = 256 << 20;

pub(super) fn require(ok: bool) -> Observation<()> {
    ok.then_some(()).ok_or(Missing)
}

/// Length-prefixed SHA-256 over every part, so no two part lists collide.
pub(super) fn hash(parts: &[&[u8]]) -> Digest {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part.len().to_le_bytes());
        digest.update(part);
    }
    digest.finalize().into()
}

/// `definition = H(id, unit, drop-ins)`, drop-ins in their exact order.
pub(super) fn definition(id: &str, unit: &[u8], drop_ins: &[(&str, &[u8])]) -> Digest {
    let mut parts: Vec<&[u8]> = vec![b"unit", id.as_bytes(), unit];
    for (path, bytes) in drop_ins {
        parts.push(path.as_bytes());
        parts.push(bytes);
    }
    hash(&parts)
}

/// Metadata of one opened, protected input. Any change after enrollment,
/// including a rename over the name (new inode or ctime), refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Meta {
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) mode: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) nlink: u64,
    pub(super) size: u64,
    pub(super) modified: (i64, i64),
    pub(super) changed: (i64, i64),
    /// `STATX_MNT_ID_UNIQUE`: a bind mount over the name changes it.
    pub(super) mount: u64,
}

impl Meta {
    pub(super) fn id(self) -> FileId {
        FileId {
            dev: self.dev,
            ino: self.ino,
        }
    }

    /// `0:0`, single-link, not group or other writable, no set-ID or sticky
    /// bit, on a known mount.
    fn protected(self) -> bool {
        self.uid == 0
            && self.gid == 0
            && self.mode & 0o7022 == 0
            && self.nlink == 1
            && self.dev != 0
            && self.ino != 0
            && self.mount != 0
    }

    /// `/etc/shadow`: root-owned and private to root and its group, which
    /// may read but never write it (Ubuntu `0640 root:shadow`, Arch `0600`).
    fn secret(self) -> bool {
        self.uid == 0
            && self.mode & 0o7027 == 0
            && self.nlink == 1
            && self.dev != 0
            && self.ino != 0
            && self.mount != 0
    }
}

/// Host observations the production adapters need. Every path is a fixed
/// constant of this tree. The trusted implementation is [`HostDisk`].
pub(super) trait Disk {
    /// Read a protected regular file to EOF without following any link.
    fn read(&mut self, path: &str, limit: usize) -> Observation<(Vec<u8>, Meta)>;
    /// SHA-256 of a protected regular file without following any link,
    /// refusing once the monotonic clock reaches `until`.
    fn digest(&mut self, path: &str, until: Ns) -> Observation<(Digest, Meta)>;
    /// `/etc/shadow`, root-owned and not group writable.
    fn shadow(&mut self) -> Observation<Vec<u8>>;
    /// Metadata of the same protected name, without reading it.
    fn meta(&mut self, path: &str) -> Observation<Meta>;
    /// `/proc/sys/kernel/random/boot_id`.
    fn boot(&mut self) -> Observation<Id>;
    /// Whether nothing exists at the name. Any other error refuses.
    fn absent(&mut self, path: &str) -> Observation<bool>;
    /// The running image of this process.
    fn own_image(&mut self) -> Observation<FileId>;
    /// `/proc/<pid>/status` of a live task, bounded.
    fn status(&mut self, pid: u32) -> Observation<Vec<u8>>;
}

/// What the release generation enrolls. Manifest bytes and the compiled
/// lookup digest are inputs that the caller has already verified.
pub(super) struct Expected<'a> {
    pub(super) manifest: &'a [u8],
    pub(super) lookup_digest: Digest,
    pub(super) candidate: UnitFacts<'a>,
    pub(super) service: UnitFacts<'a>,
    pub(super) sysusers: &'a [u8],
}

/// One `<64 hex>  <name>` line per release image, in this order only.
const RELEASE_IMAGES: [&str; 3] = ["arxcovo-b1", "arx-lookup", "arxd"];

/// Strict release manifest: exactly three `sha256sum` lines, basenames only.
pub(super) fn manifest_digests(bytes: &[u8]) -> Observation<[Digest; 3]> {
    require(!bytes.is_empty() && bytes.len() <= MANIFEST_BYTES && bytes.ends_with(b"\n"))?;
    let text = std::str::from_utf8(bytes).map_err(|_| Missing)?;
    let lines: Vec<&str> = text[..text.len() - 1].split('\n').collect();
    require(lines.len() == RELEASE_IMAGES.len())?;
    let mut digests = [[0; 32]; 3];
    for ((line, name), digest) in lines.iter().zip(RELEASE_IMAGES).zip(&mut digests) {
        let (hex_digest, rest) = line.split_at_checked(64).ok_or(Missing)?;
        require(
            rest.strip_prefix("  ") == Some(name)
                && hex_digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        )?;
        hex::decode_to_slice(hex_digest, digest).map_err(|_| Missing)?;
        require(*digest != [0; 32])?;
    }
    Ok(digests)
}

/// The three digests and the epoch, as both roles measure them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Measured {
    pub(super) epoch: Epoch,
    pub(super) policy: Digest,
    pub(super) candidate_launch: Digest,
    pub(super) service_launch: Digest,
}

/// `policy = H(nsswitch bytes, passwd, group)`.
pub(super) fn policy(nsswitch: &[u8], passwd: &[u8], group: &[u8]) -> Digest {
    hash(&[b"policy", nsswitch, passwd, group])
}

/// The production enrollment of one process. Holds every measured name and
/// its stamp for the rechecks.
pub(super) struct Enrolled<D> {
    disk: D,
    role: Role,
    /// The enrolled on-disk lookup image.
    image: FileId,
    measured: Measured,
    nsswitch: Vec<u8>,
    stamps: Vec<(String, Meta)>,
    units: [Unit; 2],
}

fn unit_bytes<D: Disk>(
    disk: &mut D,
    facts: &UnitFacts<'_>,
    stamps: &mut Vec<(String, Meta)>,
) -> Observation<Unit> {
    let (unit, meta) = disk.read(facts.fragment, TEXT_BYTES)?;
    require(unit == facts.unit)?;
    stamps.push((facts.fragment.to_owned(), meta));
    for (path, expected) in facts.drop_ins {
        let (bytes, meta) = disk.read(path, TEXT_BYTES)?;
        require(bytes == *expected)?;
        stamps.push(((*path).to_owned(), meta));
    }
    Ok(Unit {
        object: facts.object.to_owned(),
        id: facts.id.to_owned(),
        definition: facts.definition(),
    })
}

fn before(until: Ns) -> Observation<()> {
    require(now()? < until)
}

impl<D: Disk> Enrolled<D> {
    /// Measure every pin in a fixed order against the held account bytes,
    /// refusing once `until` passes. The dispatch policy must be inside the
    /// closed allowlist before anything binds or signals readiness. `arxd`
    /// also requires the installed lock of the lookup account; `arx-lookup`
    /// requires that its own running image is the measured on-disk binary.
    pub(super) fn enroll(
        mut disk: D,
        role: Role,
        expected: &Expected<'_>,
        (passwd, group): (&[u8], &[u8]),
        until: Ns,
    ) -> Observation<Self> {
        before(until)?;
        let boot = disk.boot()?;
        let mut stamps = Vec::new();
        let (manifest, meta) = disk.read(MANIFEST, MANIFEST_BYTES)?;
        require(manifest == expected.manifest)?;
        stamps.push((MANIFEST.to_owned(), meta));
        let [_, listed_lookup, arxd] = manifest_digests(&manifest)?;
        before(until)?;
        let (lookup, meta) = disk.digest(LOOKUP_BINARY, until)?;
        require(lookup == expected.lookup_digest && lookup == listed_lookup)?;
        let image = meta.id();
        if role == Role::Service {
            require(disk.own_image()? == image)?;
        }
        stamps.push((LOOKUP_BINARY.to_owned(), meta));
        before(until)?;
        let candidate = unit_bytes(&mut disk, &expected.candidate, &mut stamps)?;
        let service = unit_bytes(&mut disk, &expected.service, &mut stamps)?;
        let (sysusers, meta) = disk.read(SYSUSERS, TEXT_BYTES)?;
        require(sysusers == expected.sysusers)?;
        stamps.push((SYSUSERS.to_owned(), meta));
        before(until)?;
        let (nsswitch, meta) = disk.read(NSSWITCH, TEXT_BYTES)?;
        require(super::qualification_production::allowed(&nsswitch).is_ok())?;
        stamps.push((NSSWITCH.to_owned(), meta));
        if role == Role::Candidate {
            // Root `arxd` reads the installed lock; the lookup itself cannot.
            lookup_locked(&disk.shadow()?)?;
        }
        before(until)?;
        let release: Digest = Sha256::digest(&manifest).into();
        let measured = Measured {
            epoch: Epoch { boot, release },
            policy: policy(&nsswitch, passwd, group),
            candidate_launch: hash(&[b"candidate", &release, &arxd, &candidate.definition]),
            service_launch: hash(&[b"lookup", &release, &lookup, &service.definition, &sysusers]),
        };
        Ok(Self {
            disk,
            role,
            image,
            measured,
            nsswitch,
            stamps,
            units: [candidate, service],
        })
    }

    pub(super) fn measured(&self) -> Measured {
        self.measured
    }

    /// The enrolled `arxd.service` and `arx-lookup.service` units.
    pub(super) fn units(&self) -> [Unit; 2] {
        self.units.clone()
    }

    pub(super) fn nsswitch(&self) -> &[u8] {
        &self.nsswitch
    }

    /// The same boot and unchanged metadata for every enrolled input. This
    /// bounds the swap-after-verify window to the interval between rechecks.
    pub(super) fn recheck(&mut self, until: Ns) -> Observation<()> {
        before(until)?;
        require(self.disk.boot()? == self.measured.epoch.boot)?;
        if self.role == Role::Service {
            require(self.disk.own_image()? == self.image)?;
        }
        for (path, meta) in &self.stamps {
            require(self.disk.meta(path)? == *meta)?;
        }
        before(until)
    }

    /// Re-measure the epoch and pins against the currently held account
    /// bytes. The policy pin is recomputed, so changed bytes refuse.
    pub(super) fn measure(
        &mut self,
        passwd: &[u8],
        group: &[u8],
        until: Ns,
    ) -> Observation<Measured> {
        self.recheck(until)?;
        Ok(Measured {
            policy: policy(&self.nsswitch, passwd, group),
            ..self.measured
        })
    }
}

/// The monotonic clock of the native transport.
pub(super) fn now() -> Observation<Ns> {
    super::Clock::now(&mut super::native_transport::Monotonic)
}

/// The trusted host implementation of [`Disk`].
#[derive(Clone, Copy)]
pub(super) struct HostDisk;

mod host {
    use super::{Digest, FileId, Id, Meta, Missing, Ns, Observation, now, require};
    use crate::{service::native::os, unix_ffi::storage};
    use rustix::{
        fs::{self, Mode, OFlags},
        io::Errno,
    };
    use sha2::{Digest as _, Sha256};
    use std::{
        fs::File,
        io::Read,
        os::{fd::AsFd, unix::fs::MetadataExt},
    };

    const DIRECTORY: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    const LEAF: OFlags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC)
        .union(OFlags::NONBLOCK)
        .union(OFlags::NOCTTY);

    pub(super) fn meta(file: &File) -> Observation<Meta> {
        let m = file.metadata().map_err(|_| Missing)?;
        let unique =
            storage::statx(file.as_fd(), libc::STATX_MNT_ID_UNIQUE).map_err(|_| Missing)?;
        require(unique.stx_mask & libc::STATX_MNT_ID_UNIQUE != 0 && unique.stx_mnt_id != 0)?;
        Ok(Meta {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            nlink: m.nlink(),
            size: m.size(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
            mount: unique.stx_mnt_id,
        })
    }

    // An accepted local filesystem (the service layout's own list).
    fn local(file: &File) -> Observation<()> {
        os::local(file).map_err(|_| Missing)
    }

    fn no_acl(file: &File, name: &std::ffi::CStr) -> Observation<()> {
        require(fs::fgetxattr_query(file, name) == Err(Errno::NODATA))
    }

    /// Walk from `/` one component at a time without following links.
    /// Every directory is `0:0` on an accepted local filesystem, without
    /// group or other write, set-ID or sticky bits, and has no access ACL.
    pub(super) fn open(path: &str) -> Observation<(File, Meta)> {
        open_with(path, Meta::protected)
    }

    /// [`open`] with the leaf's own protection predicate.
    pub(super) fn open_with(path: &str, leaf_ok: fn(Meta) -> bool) -> Observation<(File, Meta)> {
        let relative = path.strip_prefix('/').ok_or(Missing)?;
        let names: Vec<&str> = relative.split('/').collect();
        require(
            names
                .iter()
                .all(|n| !n.is_empty() && *n != "." && *n != ".."),
        )?;
        let (leaf, parents) = names.split_last().ok_or(Missing)?;
        let mut dir = File::from(fs::open("/", DIRECTORY, Mode::empty())?);
        for name in std::iter::once(&".").chain(parents) {
            if *name != "." {
                dir = File::from(fs::openat(&dir, *name, DIRECTORY, Mode::empty())?);
            }
            let m = meta(&dir)?;
            require(
                m.mode & libc::S_IFMT == libc::S_IFDIR
                    && m.uid == 0
                    && m.gid == 0
                    && m.mode & 0o7022 == 0
                    && m.ino != 0
                    && m.mount != 0,
            )?;
            local(&dir)?;
            no_acl(&dir, c"system.posix_acl_access")?;
        }
        let file = File::from(fs::openat(&dir, *leaf, LEAF, Mode::empty())?);
        let m = meta(&file)?;
        require(m.mode & libc::S_IFMT == libc::S_IFREG && leaf_ok(m))?;
        local(&file)?;
        no_acl(&file, c"system.posix_acl_access")?;
        Ok((file, m))
    }

    pub(super) fn read(path: &str, limit: usize) -> Observation<(Vec<u8>, Meta)> {
        read_opened(open(path)?, limit)
    }

    pub(super) fn shadow(limit: usize) -> Observation<Vec<u8>> {
        read_opened(open_with(super::SHADOW, Meta::secret)?, limit).map(|(bytes, _)| bytes)
    }

    fn read_opened((file, before): (File, Meta), limit: usize) -> Observation<(Vec<u8>, Meta)> {
        let size = usize::try_from(before.size).map_err(|_| Missing)?;
        require(size <= limit)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size + 1).map_err(|_| Missing)?;
        (&file)
            .take(u64::try_from(limit).map_err(|_| Missing)? + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Missing)?;
        require(bytes.len() == size && meta(&file)? == before)?;
        Ok((bytes, before))
    }

    pub(super) fn digest(path: &str, limit: u64, until: Ns) -> Observation<(Digest, Meta)> {
        let (mut file, before) = open(path)?;
        require(before.size <= limit && before.mode & 0o111 != 0)?;
        no_acl(&file, c"security.capability")?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; 64 << 10];
        let mut total = 0u64;
        loop {
            require(now()? < until)?;
            let n = file.read(&mut buffer).map_err(|_| Missing)?;
            if n == 0 {
                break;
            }
            total += u64::try_from(n).map_err(|_| Missing)?;
            require(total <= before.size)?;
            hasher.update(&buffer[..n]);
        }
        require(total == before.size && meta(&file)? == before)?;
        Ok((hasher.finalize().into(), before))
    }

    fn kernel(path: &str, limit: u64) -> Observation<Vec<u8>> {
        let file = File::from(fs::open(path, LEAF, Mode::empty())?);
        require(
            storage::filesystem_type(file.as_fd()).map_err(|_| Missing)? == libc::PROC_SUPER_MAGIC,
        )?;
        let mut bytes = Vec::new();
        file.take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Missing)?;
        require(u64::try_from(bytes.len()).map_err(|_| Missing)? <= limit)?;
        Ok(bytes)
    }

    pub(super) fn boot() -> Observation<Id> {
        super::boot_id(&kernel("/proc/sys/kernel/random/boot_id", 37)?)
    }

    pub(super) fn status(pid: u32) -> Observation<Vec<u8>> {
        require(pid > 1)?;
        kernel(&format!("/proc/{pid}/status"), 64 << 10)
    }

    pub(super) fn absent(path: &str) -> Observation<bool> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(_) => Err(Missing),
        }
    }

    pub(super) fn own_image() -> Observation<FileId> {
        let m = std::fs::metadata("/proc/self/exe").map_err(|_| Missing)?;
        Ok(FileId {
            dev: m.dev(),
            ino: m.ino(),
        })
    }
}

/// Canonical lowercase UUID text with a final LF, never all zero.
pub(super) fn boot_id(bytes: &[u8]) -> Observation<Id> {
    require(bytes.len() == 37 && bytes[36] == b'\n')?;
    let mut compact = Vec::with_capacity(32);
    for (i, &b) in bytes[..36].iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            require(b == b'-')?;
        } else {
            require(b.is_ascii_digit() || (b'a'..=b'f').contains(&b))?;
            compact.push(b);
        }
    }
    let mut id = [0; 16];
    hex::decode_to_slice(compact, &mut id).map_err(|_| Missing)?;
    require(id != [0; 16])?;
    Ok(id)
}

impl Disk for HostDisk {
    fn read(&mut self, path: &str, limit: usize) -> Observation<(Vec<u8>, Meta)> {
        host::read(path, limit)
    }
    fn digest(&mut self, path: &str, until: Ns) -> Observation<(Digest, Meta)> {
        host::digest(path, IMAGE_BYTES, until)
    }
    fn shadow(&mut self) -> Observation<Vec<u8>> {
        host::shadow(TEXT_BYTES)
    }
    fn meta(&mut self, path: &str) -> Observation<Meta> {
        host::open(path).map(|(_, meta)| meta)
    }
    fn boot(&mut self) -> Observation<Id> {
        host::boot()
    }
    fn absent(&mut self, path: &str) -> Observation<bool> {
        host::absent(path)
    }
    fn own_image(&mut self) -> Observation<FileId> {
        host::own_image()
    }
    fn status(&mut self, pid: u32) -> Observation<Vec<u8>> {
        host::status(pid)
    }
}

#[cfg(test)]
#[path = "enrollment_production_tests.rs"]
pub(super) mod tests;
