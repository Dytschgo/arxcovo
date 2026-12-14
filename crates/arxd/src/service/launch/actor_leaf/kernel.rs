//! The real cgroup2 adapter: `openat2` one component at a time beneath a held directory
//! (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`) for
//! every lookup, including `statx` (through an `O_PATH` handle) and ownership changes
//! (through an `O_RDONLY` handle), each checked as a cgroup2 object; bounded reads and
//! whole writes; `fchown`/`fchmod` on held handles only. Safe `rustix` wrappers only.
//! **Unverified on real hardware.**
#![forbid(unsafe_code)]

use super::{CgroupTree, Kind, Meta, Node};
use rustix::fs::{
    self, AtFlags, CWD, Dir, FileType, Mode, OFlags, ResolveFlags, StatxAttributes, StatxFlags,
};
use std::{
    io::{Error, ErrorKind, Result},
    os::fd::{AsFd, OwnedFd},
};

/// The unified hierarchy's conventional mount point.
const ROOT: &str = "/sys/fs/cgroup";
/// Linux UAPI `CGROUP2_SUPER_MAGIC`.
const CGROUP2_MAGIC: u64 = 0x6367_7270;
const READ_MAX: usize = 4096;
const CHILDREN_MAX: usize = 64;

fn resolve() -> ResolveFlags {
    ResolveFlags::BENEATH
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS
        | ResolveFlags::NO_XDEV
}

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, what)
}

/// Exactly one component: the walk never hands the kernel a path.
fn one(name: &str) -> Result<&str> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(invalid("cgroup component"));
    }
    Ok(name)
}

fn kind(mode: u16) -> Kind {
    match FileType::from_raw_mode(u32::from(mode)) {
        FileType::Directory => Kind::Directory,
        FileType::RegularFile => Kind::Regular,
        _ => Kind::Other,
    }
}

fn meta_of(st: &fs::Statx) -> Result<Meta> {
    let need = StatxFlags::TYPE
        | StatxFlags::MODE
        | StatxFlags::UID
        | StatxFlags::GID
        | StatxFlags::INO
        | StatxFlags::MNT_ID;
    if !StatxFlags::from_bits_retain(st.stx_mask).contains(need) {
        return Err(invalid("statx omitted a required field"));
    }
    let dev = (u64::from(st.stx_dev_major) << 32) | u64::from(st.stx_dev_minor);
    Ok(Meta {
        node: Node {
            mount: st.stx_mnt_id,
            dev,
            ino: st.stx_ino,
        },
        kind: kind(st.stx_mode),
        uid: st.stx_uid,
        gid: st.stx_gid,
        mode: u32::from(st.stx_mode) & 0o7777,
    })
}

fn mask() -> StatxFlags {
    StatxFlags::BASIC_STATS | StatxFlags::MNT_ID
}

fn statx_fd(fd: impl AsFd) -> Result<Meta> {
    meta_of(&fs::statx(fd, "", AtFlags::EMPTY_PATH, mask())?)
}

fn cgroup2(fd: impl AsFd) -> Result<bool> {
    // `f_type` is a signed word on some targets; compare its bit pattern.
    #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
    let magic = fs::fstatfs(fd)?.f_type as u64;
    Ok(magic == CGROUP2_MAGIC)
}

/// One component beneath `dir` through the constrained resolution, on cgroup2 only.
fn constrained(dir: &OwnedFd, name: &str, flags: OFlags) -> Result<OwnedFd> {
    let fd = fs::openat2(
        dir,
        one(name)?,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        resolve(),
    )?;
    if !cgroup2(&fd)? {
        return Err(invalid("not a cgroup2 object"));
    }
    Ok(fd)
}

fn owner((uid, gid): (u32, u32)) -> (Option<fs::Uid>, Option<fs::Gid>) {
    (Some(fs::Uid::from_raw(uid)), Some(fs::Gid::from_raw(gid)))
}

/// The production cgroup2 tree rooted at `/sys/fs/cgroup`.
pub(crate) struct KernelTree;

impl CgroupTree for KernelTree {
    type Dir = OwnedFd;
    type File = OwnedFd;

    fn root(&self) -> Result<OwnedFd> {
        // An absolute path cannot be `BENEATH` and crosses `/sys`; no link is followed.
        let fd = fs::openat2(
            CWD,
            ROOT,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )?;
        let st = fs::statx(&fd, "", AtFlags::EMPTY_PATH, mask())?;
        let root = st.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT)
            && st.stx_attributes.contains(StatxAttributes::MOUNT_ROOT);
        if !root || !cgroup2(&fd)? {
            return Err(invalid("not the cgroup2 mount root"));
        }
        Ok(fd)
    }

    fn open_dir(&self, parent: &OwnedFd, name: &str) -> Result<Option<OwnedFd>> {
        match fs::openat2(
            parent,
            one(name)?,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            resolve(),
        ) {
            Ok(fd) => Ok(Some(fd)),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn make_dir(&self, parent: &OwnedFd, name: &str) -> Result<()> {
        Ok(fs::mkdirat(parent, one(name)?, Mode::from_raw_mode(0o755))?)
    }

    fn meta(&self, dir: &OwnedFd) -> Result<Meta> {
        statx_fd(dir)
    }

    fn meta_at(&self, dir: &OwnedFd, name: &str) -> Result<Meta> {
        statx_fd(constrained(dir, name, OFlags::PATH)?)
    }

    fn is_cgroup2(&self, dir: &OwnedFd) -> Result<bool> {
        cgroup2(dir)
    }

    fn read(&self, dir: &OwnedFd, file: &str) -> Result<Vec<u8>> {
        let fd = constrained(dir, file, OFlags::RDONLY)?;
        let mut out = vec![0; READ_MAX + 1];
        let mut len = 0;
        loop {
            let n = rustix::io::read(&fd, &mut out[len..])?;
            if n == 0 {
                break;
            }
            len += n;
            if len > READ_MAX {
                return Err(invalid("cgroup file over bound"));
            }
        }
        out.truncate(len);
        Ok(out)
    }

    fn write(&self, dir: &OwnedFd, file: &str, bytes: &[u8]) -> Result<()> {
        let fd = constrained(dir, file, OFlags::WRONLY)?;
        // A cgroup control write is one whole record.
        if rustix::io::write(&fd, bytes)? != bytes.len() {
            return Err(invalid("short cgroup write"));
        }
        Ok(())
    }

    fn open_file(&self, dir: &OwnedFd, file: &str) -> Result<OwnedFd> {
        constrained(dir, file, OFlags::RDONLY)
    }

    fn file_meta(&self, file: &OwnedFd) -> Result<Meta> {
        statx_fd(file)
    }

    fn chown_file(&self, file: &OwnedFd, to: (u32, u32)) -> Result<()> {
        let (uid, gid) = owner(to);
        Ok(fs::fchown(file, uid, gid)?)
    }

    fn chown_dir(&self, dir: &OwnedFd, to: (u32, u32)) -> Result<()> {
        let (uid, gid) = owner(to);
        Ok(fs::fchown(dir, uid, gid)?)
    }

    fn chmod_dir(&self, dir: &OwnedFd, mode: u32) -> Result<()> {
        Ok(fs::fchmod(dir, Mode::from_raw_mode(mode))?)
    }

    fn children(&self, dir: &OwnedFd) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if entry.file_type() != FileType::Directory || name == b"." || name == b".." {
                continue;
            }
            if names.len() == CHILDREN_MAX {
                return Err(invalid("too many cgroup children"));
            }
            names.push(String::from_utf8(name.to_vec()).map_err(|_| invalid("cgroup name"))?);
        }
        Ok(names)
    }
}
