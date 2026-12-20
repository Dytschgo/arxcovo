//! Prove that one trim snapshot read a stable unit configuration.
//!
//! Comparing two full snapshots rescans every unit file through PID 1
//! twice, which takes seconds under TCG. Instead, one snapshot is
//! bracketed. Before and after it, read the manager's unit search path and
//! its generator and unit-load timestamps, then fingerprint every
//! search-path directory without following symlinks. Both brackets must be
//! equal. A daemon reload reruns the generators and reloads every unit, so
//! it moves those timestamps. Any unit file, drop-in, control or transient
//! file, or `.wants`/`.requires` link that is created, removed, renamed or
//! changed moves a directory or entry stamp. The active timers and pending
//! jobs read afterwards must also equal the snapshot's own.
#![forbid(unsafe_code)]

use super::{Manager, Result, UNKNOWN, inventory::Inventory};
use arxcovo_b1::manager::{MANAGER, MANAGER_OBJECT, Value, variant};
use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags, Stat},
    io::Errno,
};
use std::{ffi::CString, fmt::Write, os::fd::OwnedFd};

const MANAGER_KEYS: &[&str] = &[
    "UnitPath",
    "GeneratorsStartTimestampMonotonic",
    "GeneratorsFinishTimestampMonotonic",
    "UnitsLoadStartTimestampMonotonic",
    "UnitsLoadFinishTimestampMonotonic",
];
const ROOT_LIMIT: usize = 64;
const DIRECTORY_LIMIT: usize = 4096;
const ENTRY_LIMIT: usize = 32 * 1024;
const FINGERPRINT_LIMIT: usize = 8 * 1024 * 1024;
const OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

#[derive(PartialEq, Eq)]
pub(super) struct Bracket {
    manager: Vec<Vec<u8>>,
    paths: String,
}

impl Manager {
    pub(super) fn bracket(&self) -> Result<Bracket> {
        let manager = self.properties(MANAGER_OBJECT, MANAGER, MANAGER_KEYS)?;
        let (unit_path, timestamps) = manager.split_first().ok_or(UNKNOWN)?;
        let Some(Value::Strs(roots)) =
            variant(unit_path).filter(|_| unit_path.starts_with(b"\x02as\0"))
        else {
            return Err(UNKNOWN);
        };
        if timestamps
            .iter()
            .any(|stamp| stamp.len() != 16 || !stamp.starts_with(b"\x01t\0\0\0\0\0\0"))
        {
            return Err(UNKNOWN);
        }
        let paths = fingerprint(&roots, &|| self.check_time())?;
        Ok(Bracket { manager, paths })
    }

    /// One trim snapshot between two equal configuration brackets, followed
    /// by the same active timers and pending jobs.
    pub(in crate::vm::linux_storage::native::stock::trim) fn stable_trim_snapshot(
        &self,
        workspace: &[u8],
    ) -> Result<()> {
        let before = self.bracket()?;
        let snapshot = self.trim_snapshot(workspace)?;
        if self.bracket()? != before {
            return Err(UNKNOWN);
        }
        let inventory = Inventory::new(self);
        snapshot.same_schedule(&|request| inventory.read(request))?;
        self.finish()
    }
}

/// Stamp every search-path directory, its entries, one level of
/// subdirectories (`*.wants`, `*.requires`, `*.d`) and every symlink target.
/// A missing directory is recorded as absent, so creating it changes the
/// fingerprint. A symlinked or unreadable directory refuses.
fn fingerprint(roots: &[String], check_time: &dyn Fn() -> Result<()>) -> Result<String> {
    if roots.is_empty() || roots.len() > ROOT_LIMIT {
        return Err(UNKNOWN);
    }
    let mut out = String::new();
    let mut entries = 0;
    for root in roots {
        check_time()?;
        writeln!(out, "root {root:?}").map_err(|_| UNKNOWN)?;
        match crate::unix_ffi::storage::open_no_symlinks(root, OPEN) {
            Ok(fd) => directory(&fd, 1, &mut out, &mut entries, check_time)?,
            Err(Errno::NOENT) => out.push_str("absent\n"),
            Err(_) => return Err(UNKNOWN),
        }
    }
    Ok(out)
}

fn directory(
    fd: &OwnedFd,
    depth: usize,
    out: &mut String,
    entries: &mut usize,
    check_time: &dyn Fn() -> Result<()>,
) -> Result<()> {
    let stat = fs::fstat(fd).map_err(|_| UNKNOWN)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(UNKNOWN);
    }
    stamp(out, &stat, true)?;
    let mut names = Vec::new();
    for entry in fs::Dir::read_from(fd).map_err(|_| UNKNOWN)? {
        let entry = entry.map_err(|_| UNKNOWN)?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        names.push(CString::from(name));
        if names.len() > DIRECTORY_LIMIT {
            return Err(UNKNOWN);
        }
    }
    names.sort();
    *entries += names.len();
    if *entries > ENTRY_LIMIT {
        return Err(UNKNOWN);
    }
    for name in names {
        let name = name.as_c_str();
        let stat = fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| UNKNOWN)?;
        write!(out, "{} ", name.to_bytes().escape_ascii()).map_err(|_| UNKNOWN)?;
        stamp(out, &stat, true)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory if depth > 0 => {
                check_time()?;
                let child = fs::openat(fd, name, OPEN, Mode::empty()).map_err(|_| UNKNOWN)?;
                let opened = fs::fstat(&child).map_err(|_| UNKNOWN)?;
                if (opened.st_dev, opened.st_ino) != (stat.st_dev, stat.st_ino) {
                    return Err(UNKNOWN);
                }
                out.push_str("{\n");
                directory(&child, depth - 1, out, entries, check_time)?;
                out.push_str("}\n");
            }
            // PID 1 follows links to unit files outside the search path.
            FileType::Symlink => match fs::statat(fd, name, AtFlags::empty()) {
                Ok(target) => {
                    out.push_str("-> ");
                    let file = matches!(
                        FileType::from_raw_mode(target.st_mode),
                        FileType::RegularFile | FileType::Directory
                    );
                    // A device target such as a mask's /dev/null keeps only
                    // its identity: its times are not configuration.
                    stamp(out, &target, file)?;
                }
                Err(Errno::NOENT | Errno::NOTDIR) => out.push_str("-> absent\n"),
                Err(_) => return Err(UNKNOWN),
            },
            _ => {}
        }
        if out.len() > FINGERPRINT_LIMIT {
            return Err(UNKNOWN);
        }
    }
    Ok(())
}

fn stamp(out: &mut String, stat: &Stat, times: bool) -> Result<()> {
    write!(
        out,
        "{} {} {:o} {} {}",
        stat.st_dev, stat.st_ino, stat.st_mode, stat.st_uid, stat.st_gid
    )
    .map_err(|_| UNKNOWN)?;
    if times {
        write!(
            out,
            " {} {}.{} {}.{}",
            stat.st_size, stat.st_mtime, stat.st_mtime_nsec, stat.st_ctime, stat.st_ctime_nsec
        )
        .map_err(|_| UNKNOWN)?;
    }
    out.push('\n');
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs as stdfs, os::unix::fs::symlink, path::Path};

    fn ok() -> Result<()> {
        Ok(())
    }

    fn print(roots: &[&Path]) -> Result<String> {
        let roots: Vec<_> = roots
            .iter()
            .map(|path| path.to_str().unwrap().to_owned())
            .collect();
        fingerprint(&roots, &ok)
    }

    #[test]
    fn search_paths_must_be_plain_absolute_directories_within_bounds() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let unit = base.join("system");
        stdfs::create_dir(&unit).unwrap();
        symlink(&unit, base.join("linked")).unwrap();
        stdfs::write(base.join("file"), b"").unwrap();
        assert!(print(&[&unit, &base.join("absent")]).is_ok());
        assert!(
            print(&[&base.join("absent")])
                .unwrap()
                .ends_with("absent\n")
        );
        for bad in ["linked", "file", "system/", "system/../system"] {
            let path = format!("{}/{bad}", base.display());
            assert!(fingerprint(&[path], &ok).is_err(), "{bad}");
        }
        assert!(fingerprint(&["relative".to_owned()], &ok).is_err());
        assert!(fingerprint(&[], &ok).is_err());
        let many = vec![unit.to_str().unwrap().to_owned(); ROOT_LIMIT + 1];
        assert!(fingerprint(&many, &ok).is_err());
        assert!(fingerprint(&[unit.to_str().unwrap().to_owned()], &|| Err(UNKNOWN)).is_err());
        for index in 0..=DIRECTORY_LIMIT {
            stdfs::write(unit.join(format!("u{index}.service")), b"").unwrap();
        }
        assert!(print(&[&unit]).is_err());
    }

    #[test]
    fn any_change_in_the_search_path_changes_the_fingerprint() {
        type Change = fn(&Path, &Path);
        let changes: &[(&str, Change)] = &[
            ("add a unit", |unit, _| {
                stdfs::write(unit.join("new.service"), b"[Service]\n").unwrap();
            }),
            ("remove a unit", |unit, _| {
                stdfs::remove_file(unit.join("a.service")).unwrap();
            }),
            ("modify a unit", |unit, _| {
                stdfs::write(unit.join("a.service"), b"[Service]\nExecStart=/x\n").unwrap();
            }),
            ("rename a unit", |unit, _| {
                stdfs::rename(unit.join("a.service"), unit.join("b.service")).unwrap();
            }),
            ("add a wants link", |unit, _| {
                symlink(
                    "../a.service",
                    unit.join("multi-user.target.wants/a.service"),
                )
                .unwrap();
            }),
            ("retarget a link", |unit, _| {
                let link = unit.join("timers.target.wants/sweep.timer");
                stdfs::remove_file(&link).unwrap();
                symlink("../a.service", &link).unwrap();
            }),
            ("add a drop-in", |unit, _| {
                stdfs::write(unit.join("a.service.d/override.conf"), b"[Service]\n").unwrap();
            }),
            ("modify a drop-in", |unit, _| {
                stdfs::write(unit.join("a.service.d/10-base.conf"), b"[Unit]\nX=1\n").unwrap();
            }),
            ("modify a linked unit outside the search path", |_, base| {
                stdfs::write(base.join("outside.service"), b"[Service]\nExecStart=/y\n").unwrap();
            }),
            ("create an absent search directory", |_, base| {
                stdfs::create_dir(base.join("transient")).unwrap();
            }),
        ];
        for (label, change) in changes {
            let temp = tempfile::tempdir().unwrap();
            let base = temp.path().canonicalize().unwrap();
            let unit = base.join("system");
            for dir in [
                "",
                "multi-user.target.wants",
                "timers.target.wants",
                "a.service.d",
            ] {
                stdfs::create_dir_all(unit.join(dir)).unwrap();
            }
            stdfs::write(unit.join("a.service"), b"[Service]\n").unwrap();
            stdfs::write(unit.join("a.service.d/10-base.conf"), b"[Unit]\n").unwrap();
            stdfs::write(unit.join("sweep.timer"), b"[Timer]\n").unwrap();
            symlink(
                "../sweep.timer",
                unit.join("timers.target.wants/sweep.timer"),
            )
            .unwrap();
            stdfs::write(base.join("outside.service"), b"[Service]\n").unwrap();
            symlink(base.join("outside.service"), unit.join("outside.service")).unwrap();
            symlink("/dev/null", unit.join("masked.service")).unwrap();
            symlink(base.join("missing"), unit.join("dangling.service")).unwrap();
            let roots = [unit.as_path(), &base.join("transient")];
            let before = print(&roots).unwrap();
            assert_eq!(print(&roots).unwrap(), before, "{label}: stable");
            change(&unit, &base);
            assert_ne!(print(&roots).unwrap(), before, "{label}");
        }
    }
}
