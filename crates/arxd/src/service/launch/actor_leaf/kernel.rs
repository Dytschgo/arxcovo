//! The real cgroup2 adapter: `openat2` one component at a time beneath a held directory
//! (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`),
//! no-follow `statx` with the mount id, bounded reads and whole writes. Safe `rustix`
//! wrappers only. **Unverified on real hardware.**
#![forbid(unsafe_code)]

use super::{CgroupTree, Kind, Meta, Node};
use rustix::fs::{
    self, AtFlags, CWD, Dir, FileType, Mode, OFlags, ResolveFlags, StatxAttributes, StatxFlags,
};
use std::{
    io::{Error, ErrorKind, Result},
    os::fd::OwnedFd,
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

/// The production cgroup2 tree rooted at `/sys/fs/cgroup`.
pub(crate) struct KernelTree;

impl CgroupTree for KernelTree {
    type Dir = OwnedFd;

    fn root(&self) -> Result<OwnedFd> {
        let fd = fs::openat(
            CWD,
            ROOT,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let st = fs::statx(&fd, "", AtFlags::EMPTY_PATH, mask())?;
        let root = st.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT)
            && st.stx_attributes.contains(StatxAttributes::MOUNT_ROOT);
        if !root || !self.is_cgroup2(&fd)? {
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
        meta_of(&fs::statx(dir, "", AtFlags::EMPTY_PATH, mask())?)
    }

    fn meta_at(&self, dir: &OwnedFd, file: &str) -> Result<Meta> {
        meta_of(&fs::statx(
            dir,
            one(file)?,
            AtFlags::SYMLINK_NOFOLLOW,
            mask(),
        )?)
    }

    fn is_cgroup2(&self, dir: &OwnedFd) -> Result<bool> {
        // `f_type` is a signed word on some targets; compare its bit pattern.
        #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
        let magic = fs::fstatfs(dir)?.f_type as u64;
        Ok(magic == CGROUP2_MAGIC)
    }

    fn read(&self, dir: &OwnedFd, file: &str) -> Result<Vec<u8>> {
        let fd = fs::openat2(
            dir,
            one(file)?,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            resolve(),
        )?;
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
        let fd = fs::openat2(
            dir,
            one(file)?,
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            resolve(),
        )?;
        // A cgroup control write is one whole record.
        if rustix::io::write(&fd, bytes)? != bytes.len() {
            return Err(invalid("short cgroup write"));
        }
        Ok(())
    }

    fn chown(&self, dir: &OwnedFd, file: Option<&str>, (uid, gid): (u32, u32)) -> Result<()> {
        let (uid, gid) = (Some(fs::Uid::from_raw(uid)), Some(fs::Gid::from_raw(gid)));
        match file {
            None => Ok(fs::fchown(dir, uid, gid)?),
            Some(file) => Ok(fs::chownat(
                dir,
                one(file)?,
                uid,
                gid,
                AtFlags::SYMLINK_NOFOLLOW,
            )?),
        }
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
