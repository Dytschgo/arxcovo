//! Inspect P0's held golden directory and build the sealed golden record.
//!
//! The record carries the real on-disk identities: the object keys come from
//! the `<32 lowercase hex>.disk` and `.vars` names, and the evidence from the
//! held files. Nothing is synthesized. Both files are opened strictly beneath
//! the revalidated directory, on P0's mount, and hashed in full.
#![forbid(unsafe_code)]

use crate::vm::{
    ArtifactEvidence, ArtifactSlot, Id, PairSlots,
    linux_storage::native::installed::DirectoryPins,
    paths::{ArtifactPin, FileIdentity},
};
use anyhow::{Context, Result, ensure};
use rustix::fs::{self, FileType, Mode, OFlags, RawDir, ResolveFlags, StatVfsMountFlags};
use std::{
    fs::File,
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd},
};

/// Entries other than `.` and `..` the golden directory may hold.
const ENTRY_LIMIT: usize = 64;
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);
const BENEATH: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

/// Host facts that a unit test on an unprivileged temporary directory
/// cannot have. Production uses [`PRODUCTION`].
/// Measures a file's fs-verity digest, `None` without verity.
type Verity = fn(&File) -> Option<[u8; 32]>;

pub(super) struct Host {
    /// The golden directory's mount and custody.
    pub(super) mount: fn(BorrowedFd<'_>) -> Result<()>,
    /// The owner every golden file must have.
    pub(super) owner: u32,
    /// The fs-verity digest of the held disk.
    pub(super) verity: Verity,
}

pub(super) const PRODUCTION: Host = Host {
    mount: golden_mount,
    owner: 0,
    verity: crate::vm::measure_verity,
};

/// ext4, mounted read-only, nodev, nosuid and noexec, owned by root and not
/// writable by group or others.
fn golden_mount(golden: BorrowedFd<'_>) -> Result<()> {
    ensure!(
        crate::unix_ffi::storage::filesystem_type(golden)? == libc::EXT4_SUPER_MAGIC,
        "golden directory is not on ext4"
    );
    let required = StatVfsMountFlags::RDONLY
        | StatVfsMountFlags::NODEV
        | StatVfsMountFlags::NOSUID
        | StatVfsMountFlags::NOEXEC;
    ensure!(
        fs::fstatvfs(golden)?.f_flag.contains(required),
        "golden mount is writable or allows devices, setuid or execution"
    );
    let stat = fs::fstat(golden)?;
    ensure!(
        stat.st_uid == 0 && stat.st_mode & 0o022 == 0,
        "golden directory custody"
    );
    Ok(())
}

type Identity = (u64, (u32, u32), u64);

fn identity(fd: BorrowedFd<'_>) -> Result<Identity> {
    let mask = libc::STATX_INO | libc::STATX_MNT_ID_UNIQUE;
    let st = crate::unix_ffi::storage::statx(fd, mask)?;
    ensure!(st.stx_mask & mask == mask, "golden identity unavailable");
    Ok((
        st.stx_mnt_id,
        (st.stx_dev_major, st.stx_dev_minor),
        st.stx_ino,
    ))
}

/// Inspect `golden`, P0's held and pin-verified golden directory. Returns
/// the golden generation's slots and the evidence of exactly one disk and
/// one VARS file, each matching its stage pin.
pub(super) fn inspect(
    golden: BorrowedFd<'_>,
    pin: &DirectoryPins,
    generation: Id,
    pins: [ArtifactPin; 2],
    max_bytes: u64,
    host: &Host,
) -> Result<(PairSlots, [ArtifactEvidence; 2])> {
    ensure!(
        generation != [0; 16] && pin.path.is_absolute(),
        "golden pins"
    );
    (host.mount)(golden)?;
    // A fresh description of P0's directory: iteration starts at offset 0
    // and every child stays on P0's mount.
    let root = File::from(fs::openat2(
        golden,
        ".",
        READ | OFlags::DIRECTORY,
        Mode::empty(),
        BENEATH,
    )?);
    let named = File::from(fs::openat2(
        fs::CWD,
        &pin.path,
        READ | OFlags::DIRECTORY,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?);
    let (held, named) = (identity(root.as_fd())?, identity(named.as_fd())?);
    // The mount is proven by the held descriptor only. The pinned name must
    // still resolve to the same device and inode on this namespace's mount.
    ensure!(
        identity(golden)? == pin.identity
            && held == pin.identity
            && (named.1, named.2) == (pin.identity.1, pin.identity.2),
        "golden directory differs from its pin"
    );
    let [disk_key, vars_key] = keys(&root)?;
    let directory = u128::from(fs::fstat(&root)?.st_ino).to_le_bytes();
    let artifact = |key: Id, role: &str, pin: ArtifactPin, verity| {
        let name = format!("{}.{role}", hex::encode(key));
        artifact(
            &root,
            &name,
            pin,
            (directory, held.0, max_bytes),
            (host.owner, verity),
        )
        .with_context(|| format!("golden {role}"))
    };
    let disk = artifact(disk_key, "disk", pins[0], Some(host.verity))?;
    let vars = artifact(vars_key, "vars", pins[1], None)?;
    ensure!(disk.identity != vars.identity, "golden artifacts alias");
    let slot = |role, key| ArtifactSlot {
        generation,
        role,
        key,
    };
    Ok((
        PairSlots {
            disk: slot("disk", disk_key),
            vars: slot("vars", vars_key),
        },
        [disk, vars],
    ))
}

/// The keys of the one `.disk` and the one `.vars` entry. Other names, such
/// as clone media or `lost+found`, are ignored.
fn keys(root: &File) -> Result<[Id; 2]> {
    let mut buffer = vec![MaybeUninit::uninit(); 16 * 1024];
    let mut entries = RawDir::new(root, &mut buffer);
    let (mut disk, mut vars) = (None, None);
    let mut count = 0;
    while let Some(entry) = entries.next() {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        count += 1;
        ensure!(
            count <= ENTRY_LIMIT,
            "golden directory has too many entries"
        );
        let (stem, found) = if let Some(stem) = name.strip_suffix(b".disk") {
            (stem, &mut disk)
        } else if let Some(stem) = name.strip_suffix(b".vars") {
            (stem, &mut vars)
        } else {
            continue;
        };
        let key = key(stem).context("malformed golden artifact name")?;
        ensure!(found.replace(key).is_none(), "duplicate golden artifact");
    }
    let disk = disk.context("golden directory has no disk")?;
    let vars = vars.context("golden directory has no VARS")?;
    ensure!(disk != vars, "golden artifacts share one key");
    Ok([disk, vars])
}

/// Exactly 32 lowercase hexadecimal digits of a nonzero key.
fn key(stem: &[u8]) -> Option<Id> {
    if stem.len() != 32 || !stem.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut key = [0; 16];
    hex::decode_to_slice(stem, &mut key).ok()?;
    (key != [0; 16]).then_some(key)
}

fn artifact(
    root: &File,
    name: &str,
    pin: ArtifactPin,
    (directory, mount, max_bytes): (Id, u64, u64),
    (owner, verity): (u32, Option<Verity>),
) -> Result<ArtifactEvidence> {
    let open = |flags| -> Result<File> {
        Ok(File::from(fs::openat2(
            root,
            name,
            flags,
            Mode::empty(),
            BENEATH,
        )?))
    };
    let regular = |st: &fs::Stat| {
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile && st.st_nlink == 1
    };
    let before = fs::fstat(open(OFlags::PATH | OFlags::CLOEXEC)?)?;
    ensure!(
        regular(&before),
        "golden artifact is not a single-link file"
    );
    let file = open(READ)?;
    let st = fs::fstat(&file)?;
    ensure!(
        regular(&st) && (st.st_dev, st.st_ino) == (before.st_dev, before.st_ino),
        "golden artifact changed while opening"
    );
    ensure!(
        st.st_uid == owner && st.st_mode & 0o022 == 0,
        "golden artifact custody"
    );
    let unique = crate::unix_ffi::storage::statx(file.as_fd(), libc::STATX_MNT_ID_UNIQUE)?;
    ensure!(
        unique.stx_mask & libc::STATX_MNT_ID_UNIQUE != 0 && unique.stx_mnt_id == mount,
        "golden artifact is on another mount"
    );
    ensure!(
        pin.size > 0 && pin.size <= max_bytes && u64::try_from(st.st_size).ok() == Some(pin.size),
        "golden artifact size differs from its pin"
    );
    if let Some(verity) = verity {
        ensure!(
            verity(&file).is_some_and(|digest| digest != [0; 32]),
            "golden disk has no fs-verity"
        );
    }
    ensure!(
        pin.verify(&file, max_bytes)?,
        "golden artifact digest differs from its pin"
    );
    Ok(ArtifactEvidence {
        identity: FileIdentity {
            volume: st.st_dev,
            file: u128::from(st.st_ino).to_le_bytes(),
        },
        directory,
        pin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{fs as stdfs, os::unix::fs::PermissionsExt, path::Path};

    const DISK: &str = "0123456789abcdef0123456789abcdef";
    const VARS: &str = "fedcba9876543210fedcba9876543210";
    const DISK_BYTES: &[u8] = b"golden disk bytes";
    const VARS_BYTES: &[u8] = b"golden vars";

    /// A labelled alteration of the held golden directory.
    type Case = (&'static str, fn(&Golden));

    fn host(verity: Verity) -> Host {
        Host {
            mount: |_| Ok(()),
            owner: rustix::process::geteuid().as_raw(),
            verity,
        }
    }

    fn verified(_: &File) -> Option<[u8; 32]> {
        Some([7; 32])
    }

    fn pin(bytes: &[u8]) -> ArtifactPin {
        ArtifactPin {
            size: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        }
    }

    struct Golden {
        _temp: tempfile::TempDir,
        dir: std::path::PathBuf,
    }

    impl Golden {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path().canonicalize().unwrap().join("golden");
            stdfs::create_dir(&dir).unwrap();
            stdfs::write(dir.join(format!("{DISK}.disk")), DISK_BYTES).unwrap();
            stdfs::write(dir.join(format!("{VARS}.vars")), VARS_BYTES).unwrap();
            Self { _temp: temp, dir }
        }

        fn pins(&self) -> DirectoryPins {
            let fd = File::open(&self.dir).unwrap();
            DirectoryPins {
                path: self.dir.clone(),
                identity: identity(fd.as_fd()).unwrap(),
            }
        }

        fn inspect_with(
            &self,
            pins: [ArtifactPin; 2],
            host: &Host,
        ) -> Result<(PairSlots, [ArtifactEvidence; 2])> {
            let held = File::open(&self.dir).unwrap();
            inspect(held.as_fd(), &self.pins(), [9; 16], pins, 1 << 20, host)
        }

        fn inspect(&self) -> Result<(PairSlots, [ArtifactEvidence; 2])> {
            self.inspect_with([pin(DISK_BYTES), pin(VARS_BYTES)], &host(verified))
        }

        fn path(&self, name: &str) -> std::path::PathBuf {
            self.dir.join(name)
        }
    }

    fn key_of(text: &str) -> Id {
        let mut key = [0; 16];
        hex::decode_to_slice(text, &mut key).unwrap();
        key
    }

    #[test]
    fn the_held_pair_yields_real_slots_and_evidence() {
        let golden = Golden::new();
        // Unrelated names and lost+found are ignored.
        for extra in ["clone-media.json", "seed.iso", "vars.fd", "linked.qcow2"] {
            stdfs::write(golden.path(extra), b"x").unwrap();
        }
        stdfs::create_dir(golden.path("lost+found")).unwrap();
        let (slots, [disk, vars]) = golden.inspect().unwrap();
        assert_eq!((slots.disk.role, slots.vars.role), ("disk", "vars"));
        assert_eq!(
            (slots.disk.generation, slots.vars.generation),
            ([9; 16], [9; 16])
        );
        assert_eq!(
            (slots.disk.key, slots.vars.key),
            (key_of(DISK), key_of(VARS))
        );
        let stat = |name: &str| stdfs::metadata(golden.path(name)).unwrap();
        use std::os::unix::fs::MetadataExt;
        for (evidence, name, bytes) in [
            (disk, format!("{DISK}.disk"), DISK_BYTES),
            (vars, format!("{VARS}.vars"), VARS_BYTES),
        ] {
            let st = stat(&name);
            assert_eq!(evidence.identity.volume, st.dev());
            assert_eq!(evidence.identity.file, u128::from(st.ino()).to_le_bytes());
            assert_eq!(
                evidence.directory,
                u128::from(stdfs::metadata(&golden.dir).unwrap().ino()).to_le_bytes()
            );
            assert_eq!(evidence.pin, pin(bytes));
        }
    }

    #[test]
    fn missing_duplicate_or_malformed_names_refuse() {
        let cases: &[Case] = &[
            ("missing disk", |g| {
                stdfs::remove_file(g.path(&format!("{DISK}.disk"))).unwrap();
            }),
            ("missing vars", |g| {
                stdfs::remove_file(g.path(&format!("{VARS}.vars"))).unwrap();
            }),
            ("duplicate disk", |g| {
                stdfs::write(g.path("00112233445566778899aabbccddeeff.disk"), b"x").unwrap();
            }),
            ("duplicate vars", |g| {
                stdfs::write(g.path("00112233445566778899aabbccddeeff.vars"), b"x").unwrap();
            }),
            ("uppercase hex", |g| {
                stdfs::write(g.path("0123456789ABCDEF0123456789ABCDEF.vars"), b"x").unwrap();
            }),
            ("short name", |g| {
                stdfs::write(g.path("0123456789abcdef.disk"), b"x").unwrap();
            }),
            ("non-hex name", |g| {
                stdfs::write(g.path("0123456789abcdef0123456789abcdeg.disk"), b"x").unwrap();
            }),
            ("zero key", |g| {
                stdfs::remove_file(g.path(&format!("{VARS}.vars"))).unwrap();
                stdfs::write(g.path(&format!("{}.vars", "0".repeat(32))), VARS_BYTES).unwrap();
            }),
            ("equal keys", |g| {
                stdfs::remove_file(g.path(&format!("{VARS}.vars"))).unwrap();
                stdfs::write(g.path(&format!("{DISK}.vars")), VARS_BYTES).unwrap();
            }),
            ("too many entries", |g| {
                for i in 0..ENTRY_LIMIT {
                    stdfs::write(g.path(&format!("extra-{i}")), b"").unwrap();
                }
            }),
        ];
        for (label, change) in cases {
            let golden = Golden::new();
            change(&golden);
            assert!(golden.inspect().is_err(), "{label}");
        }
    }

    #[test]
    fn links_custody_size_digest_and_verity_are_enforced() {
        let disk = format!("{DISK}.disk");
        let cases: &[Case] = &[
            ("symlinked disk", |g| {
                let name = format!("{DISK}.disk");
                stdfs::rename(g.path(&name), g.path("real")).unwrap();
                std::os::unix::fs::symlink("real", g.path(&name)).unwrap();
            }),
            ("hard-linked vars", |g| {
                stdfs::hard_link(g.path(&format!("{VARS}.vars")), g.path("second")).unwrap();
            }),
            ("directory disk", |g| {
                let name = format!("{DISK}.disk");
                stdfs::remove_file(g.path(&name)).unwrap();
                stdfs::create_dir(g.path(&name)).unwrap();
            }),
            ("group-writable vars", |g| {
                let path = g.path(&format!("{VARS}.vars"));
                stdfs::set_permissions(path, stdfs::Permissions::from_mode(0o664)).unwrap();
            }),
            ("grown disk", |g| {
                stdfs::write(g.path(&format!("{DISK}.disk")), b"golden disk bytes!").unwrap();
            }),
            ("altered vars", |g| {
                stdfs::write(g.path(&format!("{VARS}.vars")), b"GOLDEN VARS").unwrap();
            }),
        ];
        for (label, change) in cases {
            let golden = Golden::new();
            change(&golden);
            assert!(golden.inspect().is_err(), "{label}");
        }
        let golden = Golden::new();
        assert!(golden.inspect().is_ok());
        let pins = [pin(DISK_BYTES), pin(VARS_BYTES)];
        let mut wrong = pins;
        wrong[1].sha256[0] ^= 1;
        assert!(
            golden.inspect_with(wrong, &host(verified)).is_err(),
            "pin digest"
        );
        let mut wrong = pins;
        wrong[0].size += 1;
        assert!(
            golden.inspect_with(wrong, &host(verified)).is_err(),
            "pin size"
        );
        for verity in [(|_: &File| None) as Verity, |_| Some([0; 32])] {
            assert!(
                golden.inspect_with(pins, &host(verity)).is_err(),
                "disk verity"
            );
        }
        let other_owner = Host {
            owner: rustix::process::geteuid().as_raw().wrapping_add(1),
            ..host(verified)
        };
        assert!(golden.inspect_with(pins, &other_owner).is_err(), "owner");
        let closed = Host {
            mount: |_| anyhow::bail!("not the golden mount"),
            ..host(verified)
        };
        assert!(golden.inspect_with(pins, &closed).is_err(), "mount");
        assert!(stdfs::metadata(golden.path(&disk)).is_ok());
    }

    #[test]
    fn the_held_directory_must_match_its_pin() {
        let golden = Golden::new();
        let held = File::open(&golden.dir).unwrap();
        let pins = [pin(DISK_BYTES), pin(VARS_BYTES)];
        let check = |pin: &DirectoryPins| {
            inspect(held.as_fd(), pin, [9; 16], pins, 1 << 20, &host(verified))
        };
        assert!(check(&golden.pins()).is_ok());
        let mut moved = golden.pins();
        moved.identity.2 += 1;
        assert!(check(&moved).is_err(), "another inode");
        let mut mount = golden.pins();
        mount.identity.0 += 1;
        assert!(check(&mount).is_err(), "another mount");
        let elsewhere = golden.dir.parent().unwrap().join("elsewhere");
        stdfs::create_dir(&elsewhere).unwrap();
        let renamed = DirectoryPins {
            path: elsewhere,
            ..golden.pins()
        };
        assert!(
            check(&renamed).is_err(),
            "the pinned name resolves elsewhere"
        );
        let relative = DirectoryPins {
            path: Path::new("golden").to_owned(),
            ..golden.pins()
        };
        assert!(check(&relative).is_err(), "relative pin");
        assert!(
            inspect(
                held.as_fd(),
                &golden.pins(),
                [0; 16],
                pins,
                1 << 20,
                &host(verified)
            )
            .is_err(),
            "zero generation"
        );
        assert!(
            inspect(
                held.as_fd(),
                &golden.pins(),
                [9; 16],
                pins,
                4,
                &host(verified)
            )
            .is_err(),
            "over the hard bound"
        );
    }
}
