//! A proc directory pins a particular task, even across numeric PID reuse.
//! Reopen mountinfo on every observation so remounts and new aliases are visible.
#![forbid(unsafe_code)]

use super::{NativeRefusal, UNKNOWN, storage};
use rustix::{
    fs::{self, Mode, OFlags, ResolveFlags},
    process::Pid,
};
use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, OwnedFd},
};

const LIMIT: u64 = 1024 * 1024;
const BELOW: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

pub(in crate::vm::linux_storage::native) struct MountSource(OwnedFd);

impl MountSource {
    pub(in crate::vm::linux_storage::native) fn open(pid: Pid) -> Result<Self, NativeRefusal> {
        let flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::DIRECTORY;
        let proc = fs::openat2(
            fs::CWD,
            c"/proc",
            flags,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(|_| UNKNOWN)?;
        if storage::filesystem_type(proc.as_fd()).map_err(|_| UNKNOWN)? != libc::PROC_SUPER_MAGIC {
            return Err(UNKNOWN);
        }
        let task = fs::openat2(
            &proc,
            pid.as_raw_nonzero().to_string(),
            flags,
            Mode::empty(),
            BELOW,
        )
        .map_err(|_| UNKNOWN)?;
        Ok(Self(task))
    }

    pub(in crate::vm::linux_storage::native) fn read(&self) -> Result<Vec<u8>, NativeRefusal> {
        let file = fs::openat2(
            &self.0,
            c"mountinfo",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
            BELOW,
        )
        .map_err(|_| UNKNOWN)?;
        snapshot(File::from(file))
    }
}

fn snapshot(reader: impl Read) -> Result<Vec<u8>, NativeRefusal> {
    let bytes = super::super::bounded_bytes(reader, LIMIT)?;
    if !bytes.ends_with(b"\n") || bytes.contains(&0) {
        return Err(UNKNOWN);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::super::{Mount, QuotaMount, ext4_mount};
    use super::*;

    const WRITER: &str = "95 1 7:4 / /test rw,nodev,nosuid,noexec - ext4 /dev/loop4 rw,grpquota\n";
    const VIEW: &str = "96 1 7:4 / /quota ro,nodev,nosuid,noexec - ext4 /dev/loop4 rw,grpquota\n";

    fn check(source: &MountSource) -> Result<Mount, NativeRefusal> {
        ext4_mount(
            &source.read()?,
            95,
            (7, 4),
            Some(QuotaMount {
                id: 96,
                path: b"/quota",
            }),
        )
    }

    #[test]
    fn transferred_ids_join_only_the_openers_table_and_recheck_live_changes() {
        // Stand in for the two proc directories after the peer has been pinned.
        let opener = tempfile::tempdir().unwrap();
        let receiver = tempfile::tempdir().unwrap();
        let table = format!("{WRITER}{VIEW}");
        let local = table.replace("95 ", "195 ").replace("96 ", "196 ");
        let path = opener.path().join("mountinfo");
        std::fs::write(&path, &table).unwrap();
        std::fs::write(receiver.path().join("mountinfo"), local).unwrap();
        let p0 = MountSource(File::open(opener.path()).unwrap().into());
        let arxd = MountSource(File::open(receiver.path()).unwrap().into());
        assert_eq!(check(&p0).unwrap().path, b"/test");
        assert!(check(&arxd).is_err());
        for changed in [
            table.replace("95 ", "195 "),
            table.replace("96 ", "196 "),
            format!(
                "{table}{}",
                VIEW.replace("96 ", "97 ").replace("/quota", "/rogue")
            ),
            table.replacen(",nodev", "", 1),
            table.replacen(",nosuid", "", 1),
            table.replacen(",noexec", "", 1),
            table.replacen(",grpquota", "", 1),
            table.replacen(",grpquota", ",discard,grpquota", 1),
            format!("{WRITER}{}", VIEW.replace(",nodev", "")),
            format!("{WRITER}{}", VIEW.replace(",nosuid", "")),
            format!("{WRITER}{}", VIEW.replace(",noexec", "")),
            format!("{WRITER}{}", VIEW.replace(",grpquota", "")),
            table.replace("95 1 ", "95 bad "),
            table.replace("7:4", "7:04"),
            table.replace("grpquota\n", "grpquota trailing\n"),
            format!("{table}broken\n"),
        ] {
            std::fs::write(&path, changed).unwrap();
            assert!(check(&p0).is_err());
        }
        std::fs::remove_file(&path).unwrap();
        assert!(check(&p0).is_err());
    }

    #[test]
    fn refuses_empty_truncated_nul_and_oversized_snapshots() {
        assert!(snapshot(b"".as_slice()).is_err());
        assert!(snapshot(WRITER.trim_end().as_bytes()).is_err());
        assert!(snapshot(b"bad\0row\n".as_slice()).is_err());
        let mut bytes = vec![b'x'; usize::try_from(LIMIT).unwrap()];
        bytes.push(b'\n');
        assert!(snapshot(bytes.as_slice()).is_err());
    }
}
