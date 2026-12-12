//! ADR 0101 proof 2. Decode two complete, already bounded byte snapshots.
//! The caller must validate the requested login first and establish custody,
//! EOF and freshness independently. Even a final LF cannot prove EOF.
//! No lookup, filtering, normalization or choice of owner happens here.
#![forbid(unsafe_code)]

use super::owner_compare::{Group, GroupRow, LocalRows, Passwd, Refusal};
use Refusal::{Incomplete, Malformed};

pub const MAX_PASSWD_BYTES: usize = 1 << 20;
// Conservative fixture limits for integration review. Count LF in record sizes.
// Passwd allows one record up to the whole file cap (including a long GECOS).
pub const MAX_GROUP_BYTES: usize = 1 << 20;
const MAX_GROUP_RECORD: usize = 64 << 10;
const MAX_ROWS_PER_FILE: usize = 16_384;
const MAX_MEMBERS_TOTAL: usize = 65_536;

/// Call once, only after decoding both files in full. The callback can prepare
/// and compare scoped rows, but cannot let references to scratch vectors escape.
/// Return the comparator's negative results unchanged.
pub fn with_local_rows<T>(
    passwd: &[u8],
    group: &[u8],
    visit: impl for<'rows> FnOnce(LocalRows<'rows>) -> Result<T, Refusal>,
) -> Result<T, Refusal> {
    if passwd.len() > MAX_PASSWD_BYTES || group.len() > MAX_GROUP_BYTES {
        return Err(Malformed);
    }
    let passwd = records(passwd, MAX_PASSWD_BYTES, passwd_row)?;
    let mut remaining = MAX_MEMBERS_TOTAL;
    let backing = records(group, MAX_GROUP_RECORD, |line| {
        let [name, _, gid, list] = fields(line)?;
        let group = Group {
            name: identifier(name)?.as_bytes(),
            gid: decimal(gid)?,
        };
        let mut members = Vec::new();
        if !list.is_empty() {
            let entries = list.split(',');
            let count = entries.clone().count();
            remaining = remaining.checked_sub(count).ok_or(Malformed)?;
            members.try_reserve_exact(count).map_err(|_| Incomplete)?;
            for entry in entries {
                members.push(identifier(entry)?);
            }
        }
        Ok((group, members))
    })?;

    let mut groups = Vec::new();
    groups
        .try_reserve_exact(backing.len())
        .map_err(|_| Incomplete)?;
    for (group, members) in &backing {
        groups.push(GroupRow {
            group: *group,
            members,
        });
    }
    visit(LocalRows {
        passwd: &passwd,
        groups: &groups,
    })
}

fn records<'a, T>(
    bytes: &'a [u8],
    max_record: usize,
    mut parse: impl FnMut(&'a str) -> Result<T, Refusal>,
) -> Result<Vec<T>, Refusal> {
    // Strip exactly one required terminator. Do not fold CRLF or skip blanks.
    let text = std::str::from_utf8(bytes).map_err(|_| Malformed)?;
    let lines = text.strip_suffix('\n').ok_or(Incomplete)?.split('\n');
    let count = lines.clone().count();
    if count > MAX_ROWS_PER_FILE {
        return Err(Malformed);
    }
    let mut rows = Vec::new();
    rows.try_reserve_exact(count).map_err(|_| Incomplete)?;
    for line in lines {
        if line.len() >= max_record || line.chars().any(char::is_control) {
            return Err(Malformed);
        }
        rows.push(parse(line)?);
    }
    Ok(rows)
}

// Preserve empty fields (including an empty member list or disabled shell).
// A fixed array bounds work even on delimiter floods.
fn fields<const N: usize>(line: &str) -> Result<[&str; N], Refusal> {
    let mut parts = line.split(':');
    let mut result = [""; N];
    for field in &mut result {
        *field = parts.next().ok_or(Malformed)?;
    }
    if parts.next().is_some() {
        return Err(Malformed);
    }
    Ok(result)
}

// This is a conservative local-file grammar, not the owner's login predicate.
// Refuse comments and compatibility directives instead of interpreting them.
fn identifier(value: &str) -> Result<&str, Refusal> {
    if value.is_empty()
        || value.starts_with(['#', '+', '-'])
        || value.contains(',')
        || value.contains(char::is_whitespace)
    {
        return Err(Malformed);
    }
    Ok(value)
}

fn decimal(value: &str) -> Result<u32, Refusal> {
    // Keep leading zeroes meaningful for alias detection. No signs or sentinel.
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Malformed);
    }
    match value.parse::<u32>() {
        Ok(id) if id != u32::MAX => Ok(id),
        _ => Err(Malformed),
    }
}

fn passwd_row(line: &str) -> Result<Passwd<'_>, Refusal> {
    let [login, _, uid, gid, _, _, shell] = fields(line)?;
    if shell.starts_with(char::is_whitespace) || shell.ends_with(char::is_whitespace) {
        return Err(Malformed);
    }
    Ok(Passwd {
        login: identifier(login)?,
        uid: decimal(uid)?,
        primary_gid: decimal(gid)?,
        shell: shell.as_bytes(),
    })
}

#[cfg(test)]
#[path = "owner_local_tests.rs"]
mod tests;
