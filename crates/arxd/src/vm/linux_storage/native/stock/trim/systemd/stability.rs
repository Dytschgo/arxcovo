//! Prove that one trim snapshot read a stable unit configuration.
//!
//! Comparing two full snapshots rescans every unit file through PID 1
//! twice, which takes seconds under TCG. Instead, one snapshot is
//! bracketed. Before and after it, read the manager's unit search path and
//! its generator and unit-load timestamps, then fingerprint every
//! search-path directory without following symlinks. Both brackets must be
//! equal. A daemon reload moves `UnitsLoadTimestampMonotonic`. The other four
//! timestamps cover only the manager's own start, and systemd 262.1 leaves
//! them alone on a reload. Any unit file, drop-in, control or transient
//! file, or `.wants`/`.requires` link that is created, removed, renamed or
//! changed moves a directory or entry stamp.
//!
//! The brackets do not cover live state. Before the second one, read again
//! the state that shaped the activation walk, then the active timers, pending
//! jobs and template instances. All must equal the snapshot's own.
//!
//! The same brackets let a later observation reuse a snapshot. A lease check
//! observes the volume several times inside one 5 s step, so [`TrimCache`]
//! keeps the last verified snapshot. A reuse still reads both brackets, the
//! live state that shaped the activation walk, and the timers, jobs and
//! template instances both before and after it. It skips only the unit file
//! scan and the screening of each unit's configuration. Live state that
//! changed repeats the full snapshot. A failed, missing or malformed answer,
//! or a changed second bracket, refuses at once.
#![forbid(unsafe_code)]

use super::{
    Manager, Result, UNKNOWN,
    inspection::{Recheck, Request, Snapshot},
    inventory::Inventory,
};
use arxcovo_b1::manager::{MANAGER, MANAGER_OBJECT, Value, variant};
use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags, Stat},
    io::Errno,
};
use std::{
    ffi::CString,
    fmt::Write,
    os::fd::OwnedFd,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MANAGER_KEYS: &[&str] = &[
    "UnitPath",
    "GeneratorsStartTimestampMonotonic",
    "GeneratorsFinishTimestampMonotonic",
    "UnitsLoadStartTimestampMonotonic",
    "UnitsLoadFinishTimestampMonotonic",
    "UnitsLoadTimestampMonotonic",
];
const ROOT_LIMIT: usize = 64;
const DIRECTORY_LIMIT: usize = 4096;
const ENTRY_LIMIT: usize = 32 * 1024;
const FINGERPRINT_LIMIT: usize = 8 * 1024 * 1024;
/// A full snapshot repeats at least this often, even if nothing changed.
const REUSE_LIMIT: Duration = Duration::from_mins(1);
/// A reuse starts only with this much of the limit left. Reaching the limit
/// midway refuses, which should stay rare.
const REUSE_MARGIN: Duration = Duration::from_millis(1500);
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

struct VerifiedTrim {
    workspace: Vec<u8>,
    bracket: Bracket,
    snapshot: Snapshot,
    /// [`REUSE_LIMIT`] after a time taken before the snapshot was read.
    expires: Instant,
}

/// The last verified snapshot of one long-lived observer, shared by clones.
/// It is never evidence alone: see [`Manager::stable_trim_snapshot_cached`].
#[derive(Clone, Default)]
pub(in crate::vm::linux_storage::native) struct TrimCache(Arc<Mutex<Option<Arc<VerifiedTrim>>>>);

impl TrimCache {
    // Neither call keeps the lock during D-Bus or file reads.
    fn get(&self) -> Result<Option<Arc<VerifiedTrim>>> {
        Ok(self.0.lock().map_err(|_| UNKNOWN)?.clone())
    }

    fn set(&self, verified: Option<VerifiedTrim>) -> Result<()> {
        *self.0.lock().map_err(|_| UNKNOWN)? = verified.map(Arc::new);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn age(&self, by: Duration) {
        let mut held = self.0.lock().unwrap();
        let held = Arc::get_mut(held.as_mut().unwrap()).unwrap();
        held.expires = held.expires.checked_sub(by).unwrap();
    }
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

    fn unmoved(&self, before: &Bracket) -> Result<()> {
        (self.bracket()? == *before).then_some(()).ok_or(UNKNOWN)
    }

    /// Prove `held` current before it expires, ending in a bracket equal to
    /// `before`. Only a validly read difference in live state is `Changed`.
    fn recheck(&self, held: &VerifiedTrim, before: &Bracket) -> Result<Recheck> {
        let inventory = Inventory::new(self);
        let recheck = held.snapshot.still_holds(
            &|request: Request<'_>| inventory.read(request),
            &|properties: &str, unit: &str| self.show(properties, unit),
        )?;
        if recheck == Recheck::Valid {
            self.unmoved(before)?;
            self.finish()?;
        }
        Ok(recheck)
    }

    /// One trim snapshot between two equal configuration brackets, whose live
    /// state still holds before the second. A cached snapshot of the same
    /// configuration is proved current instead of being read again.
    pub(in crate::vm::linux_storage::native::stock::trim) fn stable_trim_snapshot_cached(
        &self,
        workspace: &[u8],
        cache: &TrimCache,
    ) -> Result<()> {
        let expires = Instant::now() + REUSE_LIMIT;
        let before = match self.bracket() {
            Ok(before) => before,
            Err(refusal) => {
                cache.set(None)?;
                return Err(refusal);
            }
        };
        let held = cache.get()?.filter(|held| {
            held.workspace == workspace
                && held.bracket == before
                && Instant::now() + REUSE_MARGIN <= held.expires
        });
        if let Some(held) = held {
            self.expires.set(Some(held.expires));
            let recheck = self.recheck(&held, &before);
            self.expires.set(None);
            match recheck {
                Ok(Recheck::Valid) if Instant::now() <= held.expires => return Ok(()),
                Ok(Recheck::Changed) => {}
                // A failed read or an expired snapshot proves nothing. Never
                // hide it behind a full snapshot that happens to pass.
                _ => {
                    cache.set(None)?;
                    return Err(UNKNOWN);
                }
            }
        }
        // A refusal below must not leave the old snapshot behind.
        cache.set(None)?;
        let snapshot = self.trim_snapshot(workspace)?;
        let inventory = Inventory::new(self);
        let show = |properties: &str, unit: &str| self.show(properties, unit);
        // The schedule comes last, so it covers the walk's reads too.
        if snapshot.same_walk(&show)? == Recheck::Changed
            || snapshot.same_schedule(&|request: Request<'_>| inventory.read(request))?
                == Recheck::Changed
        {
            return Err(UNKNOWN);
        }
        self.unmoved(&before)?;
        self.finish()?;
        cache.set(Some(VerifiedTrim {
            workspace: workspace.to_vec(),
            bracket: before,
            snapshot,
            expires,
        }))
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
