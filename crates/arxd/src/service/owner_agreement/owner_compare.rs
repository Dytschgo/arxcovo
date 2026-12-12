//! Pure ADR 0101 proof 2 comparison. These types carry facts, never authority.
//!
//! Native code must validate the request before lookup, decode complete bounded
//! local files under custody, and keep the handles alive through final recheck.
//! Each libc adapter supplies its own unabridged answers, including actual
//! lookup keys. Authenticate, qualify and freshness-check those answers outside
//! this module. No successful comparison substitutes for final revalidation,
//! profile eligibility, or the installed execution fences.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

const MAX_GROUPS: usize = 1024;

/// Use the stored login on every bound check. UID-only legacy configurations
/// cannot construct a bound request. Keep the original decimal spelling.
#[derive(Clone, Copy)]
pub enum Request<'a> {
    Bind {
        login: &'a str,
    },
    Bound {
        login: &'a str,
        identity: &'a str,
        primary_gid: u32,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Passwd<'a> {
    pub login: &'a str,
    pub uid: u32,
    pub primary_gid: u32,
    pub shell: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Group<'a> {
    pub name: &'a [u8],
    pub gid: u32,
}

pub struct GroupRow<'a> {
    pub group: Group<'a>,
    pub members: &'a [&'a str],
}

/// All decoded rows in file order, including aliases and duplicate records.
/// The decoder rejects malformed data and parses numeric IDs before indexing.
pub struct LocalRows<'a> {
    pub passwd: &'a [Passwd<'a>],
    pub groups: &'a [GroupRow<'a>],
}

/// Never turn an error, incomplete result or uncertain negative into absence.
#[derive(Clone, Copy)]
pub enum Lookup<T> {
    One(T),
    ConfirmedAbsent,
    Ambiguous,
    Unresolved,
}

impl<T> Lookup<T> {
    fn optional(self) -> Result<Option<T>, Refusal> {
        match self {
            Self::One(value) => Ok(Some(value)),
            Self::ConfirmedAbsent => Ok(None),
            Self::Ambiguous => Err(Refusal::Ambiguous),
            Self::Unresolved => Err(Refusal::Incomplete),
        }
    }

    fn required(self) -> Result<T, Refusal> {
        self.optional()?.ok_or(Refusal::Incomplete)
    }
}

/// The adapter must check native status, capacity and returned count and pass
/// exactly that initialized slice, without deduplicating or adding the primary.
#[derive(Clone, Copy)]
pub struct Membership<'a> {
    pub login: &'a str,
    pub primary_gid: u32,
    pub raw: &'a [u32],
}

/// Fixed operations only. Reverse UID, primary group and membership keys are
/// the actual arguments each provider used against its own forward result.
#[derive(Clone, Copy)]
pub struct Lookups<'a> {
    pub forward: Lookup<Passwd<'a>>,
    pub reverse_uid: u32,
    pub reverse: Lookup<Passwd<'a>>,
    pub primary_lookup_gid: u32,
    pub primary: Lookup<Group<'a>>,
    pub membership: Membership<'a>,
    pub sudo: Lookup<Group<'a>>,
    pub wheel: Lookup<Group<'a>>,
}

pub struct Answers<'a> {
    pub candidate: Lookups<'a>,
    pub host: Lookups<'a>,
}

/// Internal reasons only. Do not expose account facts in errors or logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    InvalidLogin,
    MissingLocal,
    Ambiguous,
    Incomplete,
    Malformed,
    Ineligible,
    Disagreement,
    StoredIdsChanged,
}

/// Provisional comparison result. No credential or workload authority.
pub struct Agreement {
    pub uid: u32,
    pub primary_gid: u32,
    pub administrative: bool,
}

#[derive(PartialEq, Eq)]
struct View<'a> {
    forward: Passwd<'a>,
    reverse: Passwd<'a>,
    primary: Group<'a>,
    groups: Vec<u32>,
    sudo: Option<u32>,
    wheel: Option<u32>,
    gid_zero_member: bool,
}

pub struct Prepared<'a> {
    request: Request<'a>,
    local: View<'a>,
}

// Mirror the pinned owner predicates here. Native integration must retain
// config/profile checks and use the shared login and shell predicates.
impl<'a> Request<'a> {
    pub fn login(self) -> Result<&'a str, Refusal> {
        let login = match self {
            Self::Bind { login } | Self::Bound { login, .. } => login,
        };
        if login.is_empty()
            || login.len() > 256
            || login.chars().any(|c| c.is_control() || c == ':')
            || login.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Refusal::InvalidLogin);
        }
        Ok(login)
    }

    pub fn prepare(self, rows: LocalRows<'a>) -> Result<Prepared<'a>, Refusal> {
        let login = self.login()?;
        let mut named = rows.passwd.iter().filter(|p| p.login == login);
        let forward = *named.next().ok_or(Refusal::MissingLocal)?;
        if named.next().is_some() {
            return Err(Refusal::Ambiguous);
        }
        let mut by_uid = rows.passwd.iter().filter(|p| p.uid == forward.uid);
        let reverse = *by_uid.next().ok_or(Refusal::Incomplete)?;
        if by_uid.next().is_some() {
            return Err(Refusal::Ambiguous);
        }
        eligible(forward)?;

        let mut names = BTreeSet::new();
        let mut gids = BTreeSet::new();
        let mut primary = Lookup::ConfirmedAbsent;
        let mut sudo = Lookup::ConfirmedAbsent;
        let mut wheel = Lookup::ConfirmedAbsent;
        let mut raw = vec![forward.primary_gid];
        for row in rows.groups {
            let group = row.group;
            if !valid_field(group.name) || group.name.contains(&b',') || group.gid == u32::MAX {
                return Err(Refusal::Malformed);
            }
            if !names.insert(group.name) || !gids.insert(group.gid) {
                return Err(Refusal::Ambiguous);
            }
            if group.gid == forward.primary_gid {
                primary = Lookup::One(group);
            }
            match group.name {
                b"sudo" => sudo = Lookup::One(group),
                b"wheel" => wheel = Lookup::One(group),
                _ => {}
            }
            // Count each explicit occurrence, even a repeated primary,
            // in addition to the implicit primary from passwd.
            for &member in row.members {
                if member == login {
                    if raw.len() == MAX_GROUPS {
                        return Err(Refusal::Malformed);
                    }
                    raw.push(group.gid);
                }
            }
        }
        let local = checked_view(
            login,
            forward,
            reverse,
            primary.required()?,
            &raw,
            sudo,
            wheel,
        )?;
        Ok(Prepared {
            request: self,
            local,
        })
    }
}

fn valid_field(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && !bytes
            .iter()
            .any(|c| matches!(c, b'\0' | b':' | b'\r' | b'\n'))
}

fn eligible(record: Passwd<'_>) -> Result<(), Refusal> {
    if !(1000..u32::MAX).contains(&record.uid)
        || matches!(record.primary_gid, 0 | u32::MAX)
        || !valid_field(record.shell)
        || record.shell.ends_with(b"nologin")
        || record.shell.ends_with(b"false")
    {
        return Err(Refusal::Ineligible);
    }
    Ok(())
}

fn mapping(
    key: &[u8],
    answer: Lookup<Group<'_>>,
    primary: Group<'_>,
) -> Result<Option<u32>, Refusal> {
    let group = answer.optional()?;
    if group.is_some_and(|g| g.name != key || g.gid == u32::MAX) {
        return Err(Refusal::Malformed);
    }
    let gid = group.map(|g| g.gid);
    if (primary.name == key) != (gid == Some(primary.gid)) {
        return Err(Refusal::Ambiguous);
    }
    Ok(gid)
}

fn checked_view<'a>(
    login: &str,
    forward: Passwd<'a>,
    reverse: Passwd<'a>,
    primary: Group<'a>,
    raw: &[u32],
    sudo: Lookup<Group<'a>>,
    wheel: Lookup<Group<'a>>,
) -> Result<View<'a>, Refusal> {
    if forward.login != login || reverse != forward {
        return Err(Refusal::Disagreement);
    }
    eligible(forward)?;
    if primary.gid != forward.primary_gid
        || !valid_field(primary.name)
        || primary.name.contains(&b',')
    {
        return Err(Refusal::Malformed);
    }
    if !(1..=MAX_GROUPS).contains(&raw.len()) || raw.contains(&u32::MAX) {
        return Err(Refusal::Malformed);
    }
    if !raw.contains(&forward.primary_gid) {
        return Err(Refusal::Incomplete);
    }
    let sudo = mapping(b"sudo", sudo, primary)?;
    let wheel = mapping(b"wheel", wheel, primary)?;
    if sudo.is_some() && sudo == wheel {
        return Err(Refusal::Ambiguous);
    }
    let mut groups = raw.to_vec();
    groups.sort_unstable();
    groups.dedup();
    Ok(View {
        forward,
        reverse,
        primary,
        groups,
        sudo,
        wheel,
        gid_zero_member: raw.contains(&0),
    })
}

impl<'a> Lookups<'a> {
    fn validate(self, login: &str) -> Result<View<'a>, Refusal> {
        let forward = self.forward.required()?;
        if self.reverse_uid != forward.uid
            || self.primary_lookup_gid != forward.primary_gid
            || self.membership.primary_gid != forward.primary_gid
            || self.membership.login != login
        {
            return Err(Refusal::Malformed);
        }
        checked_view(
            login,
            forward,
            self.reverse.required()?,
            self.primary.required()?,
            self.membership.raw,
            self.sudo,
            self.wheel,
        )
    }
}

impl Prepared<'_> {
    /// Local challenge inputs only.
    pub fn local_ids(&self) -> (u32, u32) {
        (self.local.forward.uid, self.local.forward.primary_gid)
    }

    pub fn compare(self, answers: Answers<'_>) -> Result<Agreement, Refusal> {
        let login = self.local.forward.login;
        let candidate = answers.candidate.validate(login)?;
        let host = answers.host.validate(login)?;
        if self.local != candidate || self.local != host {
            return Err(Refusal::Disagreement);
        }

        let (uid, primary_gid) = self.local_ids();
        if let Request::Bound {
            identity,
            primary_gid: stored_gid,
            ..
        } = self.request
        {
            if identity != uid.to_string() || stored_gid != primary_gid {
                return Err(Refusal::StoredIdsChanged);
            }
        }
        let member = |gid| self.local.groups.contains(&gid);
        Ok(Agreement {
            uid,
            primary_gid,
            administrative: self.local.gid_zero_member
                || self.local.sudo.is_some_and(member)
                || self.local.wheel.is_some_and(member),
        })
    }
}

#[cfg(test)]
#[path = "owner_compare_tests.rs"]
mod tests;
