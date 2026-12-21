//! Whole-filesystem headroom read from one empty anchor per enrolled volume.
//!
//! Neither anchor lives inside `/srv/outer`, which holds exactly the two
//! enrolled images. The outer anchor is an empty sibling Btrfs subvolume:
//! every subvolume has its own anonymous `st_dev`, so it is authenticated by
//! the enrolled filesystem id instead. The workspace anchor is an empty
//! directory on the enrolled ext4 device, bound only into the publisher's
//! namespace, so the host mount table keeps only the writer and quota view.
#![forbid(unsafe_code)]
use crate::{unix_ffi::storage, vm::linux_test_admission::StorageGrowth};
use rustix::fs::{self, FileType, Mode, OFlags, StatVfsMountFlags};
use std::{
    io,
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

/// Empty sibling subvolume of the enrolled outer Btrfs filesystem.
pub(super) const OUTER: &str = "/srv/arxcovo-guest-observe/outer";
/// Empty directory on the enrolled ext4 workspace, as the unit binds it.
pub(super) const WORKSPACE: &str = "/srv/arxcovo-guest-observe/workspace";
/// Every Btrfs subvolume root has this inode number.
const SUBVOLUME_ROOT: u64 = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Volume {
    /// The enrolled workspace ext4 device `(major, minor)`.
    Workspace((u32, u32)),
    /// The enrolled outer Btrfs filesystem id.
    Outer([u8; 16]),
}

impl Volume {
    fn path(self) -> &'static str {
        match self {
            Self::Workspace(_) => WORKSPACE,
            Self::Outer(_) => OUTER,
        }
    }
}

/// What one opened anchor showed. Every field comes from the same descriptor.
#[derive(Clone, Copy, Debug)]
struct Reading {
    file_type: FileType,
    inode: u64,
    owner: (u32, u32),
    mode: u32,
    device: (u32, u32),
    empty: bool,
    read_only: bool,
    fsid: Option<[u8; 16]>,
    bytes: Option<u64>,
    /// `f_files`, `f_ffree` and `f_favail`.
    files: u64,
    files_free: u64,
    inodes: u64,
}

/// Headroom of the enrolled volume, or `None` for anything unexpected.
pub(super) fn growth(volume: Volume) -> Option<StorageGrowth> {
    let reading = read(volume.path(), volume, |fd| {
        storage::btrfs_identity(fd).map(|identity| identity.fsid)
    })?;
    accept(volume, &reading)
}

fn open(path: &str) -> Option<OwnedFd> {
    // RestrictSUIDSGID denies openat2: walk the path one directory at a time.
    storage::open_no_symlinks(
        path,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
    )
    .ok()
}

/// Only `.` and `..`; any other entry or any read error fails closed.
/// `RawDir` keeps every `getdents` error: `Dir` reports `ENOENT` from a
/// removed directory as the end of an empty listing.
fn empty(dir: BorrowedFd<'_>) -> Option<bool> {
    let fresh = fs::openat(
        dir,
        c".",
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .ok()?;
    let mut buf = [MaybeUninit::uninit(); 4096];
    let mut entries = fs::RawDir::new(&fresh, &mut buf);
    while let Some(entry) = entries.next() {
        if !matches!(entry.ok()?.file_name().to_bytes(), b"." | b"..") {
            return Some(false);
        }
    }
    Some(true)
}

/// The filesystem id is queried only for the outer anchor, through `fsid`.
fn read(
    path: &str,
    volume: Volume,
    fsid: impl FnOnce(BorrowedFd<'_>) -> io::Result<[u8; 16]>,
) -> Option<Reading> {
    let dir = open(path)?;
    let st = fs::fstat(&dir).ok()?;
    let fsid = match volume {
        Volume::Outer(_) => Some(fsid(dir.as_fd()).ok()?),
        Volume::Workspace(_) => None,
    };
    let empty = empty(dir.as_fd())?;
    let v = fs::fstatvfs(&dir).ok()?;
    Some(Reading {
        file_type: FileType::from_raw_mode(st.st_mode),
        inode: st.st_ino,
        owner: (st.st_uid, st.st_gid),
        mode: st.st_mode,
        device: (fs::major(st.st_dev), fs::minor(st.st_dev)),
        empty,
        read_only: v.f_flag.contains(StatVfsMountFlags::RDONLY),
        fsid,
        bytes: v.f_bavail.checked_mul(v.f_frsize),
        files: v.f_files,
        files_free: v.f_ffree,
        inodes: v.f_favail,
    })
}

/// Inode headroom. Btrfs allocates inodes on demand and its `statfs` reports
/// the all-zero tuple. Only the authenticated outer subvolume may carry it;
/// as in the native storage sample it then bounds no inode growth. Any other
/// zero or incoherent tuple fails closed.
fn inode_headroom(volume: Volume, r: &Reading) -> Option<u64> {
    match (volume, r.files, r.files_free, r.inodes) {
        (Volume::Outer(_), 0, 0, 0) => Some(u64::MAX),
        (_, 0 | u64::MAX, _, _) => None,
        (_, files, free, available) => (available <= free && free <= files).then_some(available),
    }
}

fn accept(volume: Volume, r: &Reading) -> Option<StorageGrowth> {
    let enrolled = match volume {
        Volume::Workspace(device) => r.device == device,
        Volume::Outer(fsid) => fsid != [0; 16] && r.inode == SUBVOLUME_ROOT && r.fsid == Some(fsid),
    };
    if !enrolled
        || r.file_type != FileType::Directory
        || r.owner != (0, 0)
        || r.mode & 0o022 != 0
        || !r.empty
        || !r.read_only
    {
        return None;
    }
    // `accept` has authenticated the outer filesystem id before this runs.
    Some(StorageGrowth {
        bytes: r.bytes?,
        inodes: inode_headroom(volume, r)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::linux_test_admission::{Cpus, Peak, StorageSample};

    const FSID: [u8; 16] = [0x74; 16];
    const DEVICE: (u32, u32) = (7, 3);

    fn anchor(volume: Volume) -> Reading {
        Reading {
            file_type: FileType::Directory,
            inode: match volume {
                Volume::Outer(_) => SUBVOLUME_ROOT,
                Volume::Workspace(_) => 2,
            },
            owner: (0, 0),
            mode: 0o40555,
            device: match volume {
                // Sibling subvolumes report an anonymous device of their own.
                Volume::Outer(_) => (0, 87),
                Volume::Workspace(device) => device,
            },
            empty: true,
            read_only: true,
            fsid: match volume {
                Volume::Outer(fsid) => Some(fsid),
                Volume::Workspace(_) => None,
            },
            bytes: Some(4096 * 1000),
            files: 1000,
            files_free: 100,
            inodes: 77,
        }
    }

    /// The publisher's own admission: full peak growth still pending.
    fn admitted(workspace: Reading, outer: Reading) -> bool {
        let peak = Peak {
            vcpus: 1,
            cpus: Cpus::parse(b"0").unwrap(),
            guest_bytes: 1 << 30,
            leaf_overhead: None,
            external_overhead: None,
            tasks: 1,
            disk_bytes: 1 << 20,
            inodes: 10,
        };
        let (Some(workspace), Some(outer)) = (
            accept(Volume::Workspace(DEVICE), &workspace),
            accept(Volume::Outer(FSID), &outer),
        ) else {
            return false;
        };
        let pending = StorageGrowth {
            bytes: peak.disk_bytes,
            inodes: peak.inodes,
        };
        StorageSample {
            workspace,
            outer,
            pending,
        }
        .check(&peak)
        .is_ok()
    }

    #[test]
    fn only_the_authenticated_btrfs_outer_may_report_dynamic_inodes() {
        let (workspace, outer) = (
            anchor(Volume::Workspace(DEVICE)),
            anchor(Volume::Outer(FSID)),
        );
        let dynamic = |r: Reading| Reading {
            files: 0,
            files_free: 0,
            inodes: 0,
            ..r
        };
        assert!(admitted(workspace, outer));
        // Btrfs statfs: f_files = f_ffree = f_favail = 0, ample bytes.
        assert!(admitted(workspace, dynamic(outer)));
        let growth = accept(Volume::Outer(FSID), &dynamic(outer)).unwrap();
        assert_eq!(growth.inodes, u64::MAX);
        // Exhausted ext4 workspace inodes, or the zero tuple on ext4.
        let exhausted = |r: Reading| Reading {
            files_free: 0,
            inodes: 0,
            ..r
        };
        assert!(!admitted(exhausted(workspace), outer));
        assert!(!admitted(dynamic(workspace), outer));
        assert!(!admitted(dynamic(workspace), dynamic(outer)));
        // A nonzero outer inode count with nothing available stays a limit.
        assert!(!admitted(workspace, exhausted(outer)));
        assert!(!admitted(workspace, Reading { inodes: 9, ..outer }));
        // Bytes still bound the dynamic outer.
        let short = Reading {
            bytes: Some((1 << 20) - 1),
            ..dynamic(outer)
        };
        assert!(!admitted(workspace, short));
        assert!(!admitted(
            workspace,
            Reading {
                bytes: None,
                ..dynamic(outer)
            }
        ));
        // Partial or incoherent tuples fail closed on either volume.
        for volume in [Volume::Outer(FSID), Volume::Workspace(DEVICE)] {
            assert!(refused(volume, |r| r.files = 0));
            assert!(refused(volume, |r| (r.files, r.inodes) = (0, 0)));
            assert!(refused(volume, |r| r.files = u64::MAX));
            assert!(refused(volume, |r| r.inodes = r.files_free + 1));
            assert!(refused(volume, |r| r.files_free = r.files + 1));
        }
    }

    fn refused(volume: Volume, change: impl FnOnce(&mut Reading)) -> bool {
        let mut reading = anchor(volume);
        change(&mut reading);
        accept(volume, &reading).is_none()
    }

    #[test]
    fn accepts_the_empty_root_owned_read_only_sibling_of_the_enrolled_volume() {
        for volume in [Volume::Outer(FSID), Volume::Workspace(DEVICE)] {
            let growth = accept(volume, &anchor(volume)).unwrap();
            assert_eq!((growth.bytes, growth.inodes), (4096 * 1000, 77));
        }
        // The outer sibling's synthetic device never takes part in the match.
        let outer = Volume::Outer(FSID);
        assert!(!refused(outer, |r| r.device = (0, 51)));
    }

    #[test]
    fn refuses_a_sibling_on_another_filesystem_or_a_nested_directory() {
        let outer = Volume::Outer(FSID);
        assert!(refused(outer, |r| r.fsid = Some([0x75; 16])));
        assert!(refused(outer, |r| r.fsid = None));
        assert!(refused(outer, |r| r.inode = 257));
        assert!(refused(Volume::Outer([0; 16]), |r| r.fsid = Some([0; 16])));
        let workspace = Volume::Workspace(DEVICE);
        assert!(refused(workspace, |r| r.device = (7, 4)));
        assert!(refused(workspace, |r| r.device = (8, 3)));
    }

    #[test]
    fn refuses_any_entry_wrong_owner_writable_mode_or_writable_mount() {
        for volume in [Volume::Outer(FSID), Volume::Workspace(DEVICE)] {
            assert!(refused(volume, |r| r.empty = false));
            assert!(refused(volume, |r| r.owner = (1000, 0)));
            assert!(refused(volume, |r| r.owner = (0, 1000)));
            assert!(refused(volume, |r| r.mode = 0o40575));
            assert!(refused(volume, |r| r.mode = 0o40557));
            assert!(refused(volume, |r| r.read_only = false));
            assert!(refused(volume, |r| r.file_type = FileType::Symlink));
            assert!(refused(volume, |r| r.file_type = FileType::RegularFile));
            assert!(refused(volume, |r| r.bytes = None));
        }
    }

    #[test]
    fn real_reads_refuse_symlinks_and_any_entry_including_hidden_ones() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("anchor");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.to_str().unwrap();
        let outer = Volume::Outer(FSID);
        let reading = read(path, outer, |_| Ok(FSID)).unwrap();
        assert!(reading.empty);
        assert_eq!(reading.file_type, FileType::Directory);
        assert_eq!(reading.fsid, Some(FSID));
        // Unprivileged CI cannot mount Btrfs or own files as root: lend the
        // real descriptor reading only those properties, and coherent inode
        // counters in case the runner's temporary filesystem reports none.
        let lent = |reading: Reading| Reading {
            inode: SUBVOLUME_ROOT,
            owner: (0, 0),
            mode: reading.mode & !0o022,
            read_only: true,
            files: 1000,
            files_free: 100,
            inodes: 77,
            ..reading
        };
        assert!(accept(outer, &lent(reading)).is_some());
        // A writable mount is refused as read.
        assert!(!reading.read_only);
        assert!(accept(outer, &reading).is_none());
        for entry in ["file", ".hidden"] {
            std::fs::write(dir.join(entry), b"").unwrap();
            let reading = read(path, outer, |_| Ok(FSID)).unwrap();
            assert!(!reading.empty);
            assert!(accept(outer, &lent(reading)).is_none());
            std::fs::remove_file(dir.join(entry)).unwrap();
        }
        std::fs::create_dir(dir.join("nested")).unwrap();
        assert!(!read(path, outer, |_| Ok(FSID)).unwrap().empty);
        std::fs::remove_dir(dir.join("nested")).unwrap();
        assert_eq!(empty(open(path).unwrap().as_fd()), Some(true));
        // A directory removed after it was opened is dead, never empty:
        // getdents reports ENOENT and the reader fails closed.
        let gone = temp.path().join("gone");
        std::fs::create_dir(&gone).unwrap();
        let held = open(gone.to_str().unwrap()).unwrap();
        std::fs::remove_dir(&gone).unwrap();
        assert_eq!(empty(held.as_fd()), None);

        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(read(link.to_str().unwrap(), outer, |_| Ok(FSID)).is_none());
        let file = temp.path().join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(read(file.to_str().unwrap(), outer, |_| Ok(FSID)).is_none());
        // A failed filesystem-id query (ext4, tmpfs) fails closed.
        assert!(read(path, outer, |_| Err(io::ErrorKind::Unsupported.into())).is_none());
        // The workspace anchor never asks for a Btrfs id.
        let device = read(path, Volume::Workspace(DEVICE), |_| unreachable!()).unwrap();
        assert_eq!(device.fsid, None);
        let workspace = Volume::Workspace(device.device);
        assert!(accept(workspace, &lent(device)).is_some());
        assert!(
            accept(
                Volume::Workspace((device.device.0, device.device.1 + 1)),
                &lent(device)
            )
            .is_none()
        );
    }

    #[test]
    fn anchors_stay_outside_the_two_image_outer_root_and_match_the_unit() {
        const UNIT: &str = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/linux/guest-publisher/arxcovo-guest-publisher.service"
        ));
        for path in [OUTER, WORKSPACE] {
            assert!(!path.starts_with("/srv/outer/") && !path.starts_with("/srv/test/"));
        }
        let binds = format!(
            "BindReadOnlyPaths={OUTER}:{OUTER}:norbind /srv/test/guest-observe:{WORKSPACE}:norbind"
        );
        assert_eq!(UNIT.lines().filter(|line| *line == binds).count(), 1);
        assert!(!UNIT.contains("/srv/outer/"));
        assert!(
            UNIT.lines()
                .any(|line| line == "TemporaryFileSystem=/srv:ro,mode=0555,nosuid,nodev,noexec")
        );
    }
}
