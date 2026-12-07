//! Guest birth inputs held by the native fence. This layer holds the bounded
//! leaf-membership classifier over a held cgroup leaf directory.
#![forbid(unsafe_code)]

use std::{fs::File, io::Read, os::fd::BorrowedFd};

use rustix::fs::{self as rfs, Mode, OFlags};

use super::super::{Refusal, Result};

const PROCS_LIMIT: usize = 4096;
const KEYED_LIMIT: usize = 1024;
const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);
const DENY: Refusal = Refusal::CleanupUnconfirmed;

/// Bounded classification of one held cgroup leaf directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm::linux_test_admission::native) enum LeafMembership {
    Empty,
    Original,
    Foreign(Vec<u8>),
}

/// Bounded membership classifier over a plain held leaf directory: reads
/// `cgroup.stat` descendants, `cgroup.procs` (with an overflow probe), then
/// `cgroup.events` populated. Any anomaly is foreign, never empty.
pub(in crate::vm::linux_test_admission::native) fn classify_leaf(
    dir: BorrowedFd<'_>,
    expected_child: Option<u32>,
) -> Result<LeafMembership> {
    let foreign = |why: &str| Ok(LeafMembership::Foreign(why.as_bytes().to_vec()));
    let stat = read_bounded(dir, "cgroup.stat", KEYED_LIMIT)?;
    match stat.as_deref().map(|s| keyed(s, "nr_descendants")) {
        Some(Some(0)) => {}
        Some(Some(_)) => return foreign("leaf-descendant-cgroup"),
        _ => return foreign("leaf-stat-malformed"),
    }
    let Some(procs) = read_bounded(dir, "cgroup.procs", PROCS_LIMIT)? else {
        return foreign("leaf-procs-overflow");
    };
    let mut members: Vec<u32> = Vec::new();
    for line in procs.lines() {
        match line.parse::<u32>() {
            Ok(pid) if pid != 0 && !members.contains(&pid) => members.push(pid),
            _ => return foreign("leaf-procs-malformed"),
        }
    }
    let events = read_bounded(dir, "cgroup.events", KEYED_LIMIT)?;
    let Some(Some(populated @ 0..=1)) = events.as_deref().map(|e| keyed(e, "populated")) else {
        return foreign("leaf-events-malformed");
    };
    match (members.as_slice(), expected_child, populated) {
        ([], _, 0) => Ok(LeafMembership::Empty),
        ([pid], Some(want), 1) if *pid == want => Ok(LeafMembership::Original),
        ([], _, _) => foreign("leaf-populated-without-member"),
        _ => foreign("leaf-foreign-member"),
    }
}

/// `None` when the file exceeds `limit` bytes or is not UTF-8.
fn read_bounded(dir: BorrowedFd<'_>, name: &str, limit: usize) -> Result<Option<String>> {
    let fd = rfs::openat(dir, name, READ_FLAGS, Mode::empty()).map_err(|_| DENY)?;
    let mut bytes = Vec::new();
    let cap = u64::try_from(limit).map_err(|_| DENY)? + 1;
    File::from(fd)
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(|_| DENY)?;
    Ok((bytes.len() <= limit)
        .then(|| String::from_utf8(bytes).ok())
        .flatten())
}

/// One well-formed `key value` line per key; duplicates or junk refuse.
fn keyed(text: &str, key: &str) -> Option<u64> {
    let mut seen: Vec<&str> = Vec::new();
    let mut found = None;
    for line in text.lines() {
        let mut parts = line.split(' ');
        let (Some(k), Some(v), None) = (parts.next(), parts.next(), parts.next()) else {
            return None;
        };
        let value = v.parse::<u64>().ok()?;
        if k.is_empty() || seen.contains(&k) {
            return None;
        }
        seen.push(k);
        found = if k == key { Some(value) } else { found };
    }
    found
}
