//! Process observations through a held procfs root and the original pidfd.
#![forbid(unsafe_code)]

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{self, AtFlags, Dir, Mode, OFlags},
    process::Pid,
};
use std::{
    fs::File,
    io::{self, Read},
    os::fd::AsFd,
};

use crate::vm::{
    Id,
    linux_bootstrap::manifest::{ObjectId, native::object_id},
    linux_cgroup_spawn::native::Child,
    linux_kvm_worker::{DirectoryKey, ProcessKey, Scope},
    linux_test_admission::owner_custody::{Credentials, ScopeIdentity},
};

const STATUS_LIMIT: u64 = 64 * 1024;
const THREAD_LIMIT: usize = 256;

pub(super) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "unexpected qualifier process evidence",
    )
}

pub(super) struct BoundedBytes {
    pub(super) bytes: Vec<u8>,
    pub(super) truncated: bool,
}

pub(super) fn read_bounded(file: File, limit: u64) -> io::Result<BoundedBytes> {
    let limit_usize = usize::try_from(limit).map_err(io::Error::other)?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    let truncated = bytes.len() > limit_usize;
    if truncated {
        bytes.truncate(limit_usize);
    }
    Ok(BoundedBytes { bytes, truncated })
}

pub(super) fn read_text(file: File, limit: u64) -> io::Result<String> {
    let read = read_bounded(file, limit)?;
    if read.truncated {
        return Err(invalid());
    }
    String::from_utf8(read.bytes).map_err(|_| invalid())
}

pub(super) fn held(dir: &File, name: &str, flags: OFlags) -> io::Result<File> {
    Ok(File::from(fs::openat(
        dir,
        name,
        flags | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?))
}

pub(super) fn pid_directory(procfs: &File, pid: Pid) -> io::Result<File> {
    held(
        procfs,
        &pid.as_raw_nonzero().to_string(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
    )
}

pub(super) fn boot_id(procfs: &File) -> io::Result<Id> {
    let mut dir = procfs.try_clone()?;
    for component in ["sys", "kernel", "random"] {
        dir = held(
            &dir,
            component,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        )?;
    }
    let text = read_text(
        held(&dir, "boot_id", OFlags::RDONLY | OFlags::NOFOLLOW)?,
        64,
    )?;
    let mut boot = [0; 16];
    hex::decode_to_slice(text.trim().replace('-', ""), &mut boot).map_err(|_| invalid())?;
    Ok(boot)
}

pub(super) fn birth_id(pid: u32, ticks: u64) -> Id {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&pid.to_le_bytes());
    id[4..12].copy_from_slice(&ticks.to_le_bytes());
    id
}

pub(super) fn namespace(dir: &File, name: &str) -> io::Result<u64> {
    let stat = fs::statat(dir, name, AtFlags::empty())?;
    Ok(stat.st_ino)
}

pub(super) fn check_namespaces(dir: &File, scope: &ScopeIdentity) -> io::Result<()> {
    for (name, expected) in [
        ("ns/pid", scope.pid_namespace),
        ("ns/user", scope.user_namespace),
        ("ns/cgroup", scope.cgroup_namespace),
        ("ns/mnt", scope.mount_namespace),
    ] {
        let inode = namespace(dir, name)?;
        if inode == 0 || u128::from(inode).to_le_bytes() != expected {
            return Err(invalid());
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Stat {
    pub(super) start: u64,
    pub(super) parent: u32,
    policy: u32,
}

pub(super) fn read_stat(dir: &File) -> io::Result<Stat> {
    let stat = read_text(held(dir, "stat", OFlags::RDONLY | OFlags::NOFOLLOW)?, 4096)?;
    let text = stat.rsplit_once(") ").ok_or_else(invalid)?.1;
    let fields: Vec<_> = text.split_ascii_whitespace().collect();
    let field = |index: usize| fields.get(index).copied().ok_or_else(invalid);
    let result = Stat {
        parent: field(1)?.parse().map_err(|_| invalid())?,
        start: field(19)?.parse().map_err(|_| invalid())?,
        policy: field(38)?.parse().map_err(|_| invalid())?,
    };
    if result.start == 0 || matches!(field(0)?, "X" | "Z" | "x") {
        return Err(invalid());
    }
    Ok(result)
}

pub(super) fn pid_u32(pid: Pid) -> io::Result<u32> {
    u32::try_from(pid.as_raw_nonzero().get()).map_err(io::Error::other)
}

pub(super) fn live(child: &Child) -> io::Result<bool> {
    let mut watch = [PollFd::from_borrowed_fd(child.pidfd(), PollFlags::IN)];
    Ok(poll(&mut watch, Some(&Timespec::default()))? == 0)
}

/// The held proc directory is observed only while the original pidfd is
/// live and the original parent, start time and namespaces agree.
pub(in crate::vm) struct Birth {
    key: ProcessKey,
    dir: File,
    parent: u32,
}

impl Birth {
    pub(super) fn observe(
        child: &Child,
        procfs: &File,
        scope: &Scope,
        owner: &ScopeIdentity,
        leaf: DirectoryKey,
    ) -> io::Result<Self> {
        if !live(child)? {
            return Err(invalid());
        }
        let dir = pid_directory(procfs, child.pid())?;
        let parent = pid_u32(rustix::process::getpid())?;
        let first = read_stat(&dir)?;
        if first.parent != parent {
            return Err(invalid());
        }
        let birth = Self {
            key: ProcessKey {
                attempt: crate::vm::linux_kvm_worker::AttemptId(child.attempt()),
                boot: scope.boot,
                pid_namespace: scope.pid_namespace,
                pid: pid_u32(child.pid())?,
                start_ticks: first.start,
                leaf,
            },
            dir,
            parent,
        };
        birth.check(child, owner)?;
        Ok(birth)
    }

    pub(in crate::vm) fn key(&self) -> ProcessKey {
        self.key
    }

    pub(in crate::vm) fn directory(&self) -> &File {
        &self.dir
    }

    pub(super) fn check(&self, child: &Child, scope: &ScopeIdentity) -> io::Result<()> {
        if child.attempt() != self.key.attempt.0
            || pid_u32(child.pid())? != self.key.pid
            || !live(child)?
        {
            return Err(invalid());
        }
        let stat = read_stat(&self.dir)?;
        check_namespaces(&self.dir, scope)?;
        if stat.parent != self.parent || stat.start != self.key.start_ticks || !live(child)? {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn image(&self) -> io::Result<ObjectId> {
        self.object("exe")
    }

    pub(super) fn object(&self, name: &str) -> io::Result<ObjectId> {
        // procfs fd and exe links are kernel-held object observations. O_PATH
        // follows them without reopening the target for data access.
        object_id(held(&self.dir, name, OFlags::PATH)?.as_fd())
    }
}

pub(super) fn credentials(
    dir: &File,
    scope: &ScopeIdentity,
    filtered: bool,
) -> io::Result<Credentials> {
    let tasks = held(
        dir,
        "task",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
    )?;
    let list = || -> io::Result<Vec<String>> {
        let mut ids = Vec::new();
        for entry in Dir::read_from(&tasks)? {
            let entry = entry?;
            let name = entry.file_name().to_str().map_err(|_| invalid())?;
            if matches!(name, "." | "..") {
                continue;
            }
            if ids.len() == THREAD_LIMIT || !name.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            ids.push(name.to_owned());
        }
        ids.sort_unstable();
        Ok(ids)
    };
    let ids = list()?;
    let mut observed = None;
    for id in &ids {
        let thread = held(
            &tasks,
            id,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        )?;
        let stat = read_stat(&thread)?;
        if stat.policy != 0 {
            return Err(invalid());
        }
        check_namespaces(&thread, scope)?;
        let text = read_text(
            held(&thread, "status", OFlags::RDONLY | OFlags::NOFOLLOW)?,
            STATUS_LIMIT,
        )?;
        let credentials = parse_credentials(&text, filtered)?;
        credentials
            .check(scope.owner.uid, scope.owner.primary_gid)
            .map_err(|_| invalid())?;
        observed = Some(credentials);
    }
    if list()? != ids {
        return Err(invalid());
    }
    observed.ok_or_else(invalid)
}

fn status_value<'a>(text: &'a str, key: &str) -> io::Result<&'a str> {
    let mut values = text.lines().filter_map(|line| line.strip_prefix(key));
    let value = values.next().ok_or_else(invalid)?.trim();
    if values.next().is_some() {
        return Err(invalid());
    }
    Ok(value)
}

fn parse_credentials(text: &str, filtered: bool) -> io::Result<Credentials> {
    let ids = |key| -> io::Result<[u32; 4]> {
        let values = status_value(text, key)?
            .split_ascii_whitespace()
            .map(str::parse)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid())?;
        values.try_into().map_err(|_| invalid())
    };
    let mask = |key| u64::from_str_radix(status_value(text, key)?, 16).map_err(|_| invalid());
    if filtered && status_value(text, "Seccomp:")? != "2" {
        return Err(invalid());
    }
    Ok(Credentials {
        uids: ids("Uid:")?,
        gids: ids("Gid:")?,
        masks: [
            mask("CapInh:")?,
            mask("CapPrm:")?,
            mask("CapEff:")?,
            mask("CapBnd:")?,
            mask("CapAmb:")?,
        ],
        no_new_privs: status_value(text, "NoNewPrivs:")?
            .parse()
            .map_err(|_| invalid())?,
        groups: status_value(text, "Groups:")?
            .split_ascii_whitespace()
            .count(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn procfs_parser_requires_bounding_mask_and_all_id_slots() {
        let status = "Uid: 1000 1000 1000 1000\nGid: 1001 1001 1001 1001\nGroups:\nNoNewPrivs: 1\nCapInh: 0\nCapPrm: 0\nCapEff: 0\nCapBnd: 0\nCapAmb: 0\nSeccomp: 2";
        assert!(
            parse_credentials(status, true)
                .unwrap()
                .check(1000, 1001)
                .is_ok()
        );
        assert!(parse_credentials(&status.replace("CapBnd: 0\n", ""), true).is_err());
        assert!(
            parse_credentials(&status.replace("CapBnd: 0", "CapBnd: 100"), true)
                .unwrap()
                .check(1000, 1001)
                .is_err()
        );
        assert!(
            parse_credentials(
                &status.replace("1001 1001 1001 1001", "1001 1001 1001"),
                true
            )
            .is_err()
        );
        assert!(parse_credentials(&status.replace("Seccomp: 2", "Seccomp: 0"), true).is_err());
    }
}
