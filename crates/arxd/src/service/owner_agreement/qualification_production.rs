//! ADR 0101 D2-2 production NSS completeness qualification. Dormant at
//! `d2-1`. This is about NSS completeness only. It does not bind the unit,
//! binary or identity policy; the pins, manager and custody do.
//!
//! The candidate (static musl, files only) requires its answers to equal
//! the decode of the held bytes and no nscd socket, because musl would
//! consult nscd. The service (host glibc) runs only under a closed
//! `nsswitch.conf` provider allowlist.
//!
//! Per-call completeness (owner 2026-12-14, Option 2A). glibc continues past
//! an unavailable `systemd` provider, so a silent userdb failure could leave
//! a files-only answer that hides a different host identity. Whenever the
//! held policy names `systemd` for `passwd`, `group` or `initgroups`, the
//! service asks the userdb multiplexer itself on every call, for positive
//! and negative answers alike (`userdb_varlink`). A matching record, or a
//! definitive `NoRecordFound` for an answer the held files fully explain,
//! qualifies. Unavailable userdb, any other error, a disagreeing record or a
//! record where the host saw none refuses. A files-only policy needs no
//! userdb. The candidate's three-view comparison still decides.
#![forbid(unsafe_code)]

use super::super::owner_compare::{Answers, Group, Lookup, Lookups, Membership, Passwd, Request};
use super::super::owner_local::with_local_rows;
use super::super::owner_lookup::{Error, Packing, Qualification};
use super::enrollment_production::{Disk, HostDisk, NSSWITCH, now};
use super::userdb_varlink::{self as userdb, Answer, Endpoint, Query};
use super::{Call, Missing, Ns, Observation, Role};
use crate::service::native::owner_handles::Origin;
use std::ffi::CStr;

/// Both nscd sockets musl and glibc consult.
pub(super) const NSCD: [&str; 2] = ["/var/run/nscd/socket", "/run/nscd/socket"];
const TEXT_BYTES: usize = 64 << 10;

/// Why a dispatch policy is outside the closed allowlist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Policy {
    /// Not text, a control byte, a continuation or a line without a database.
    Malformed,
    /// A database appears twice.
    Duplicate,
    /// `passwd` or `group` is missing.
    Missing,
    /// A provider other than `files` or `systemd`, a repeated provider or an
    /// action other than `group`'s `[SUCCESS=merge]` between two providers.
    Provider,
}

const ACCOUNT_DATABASES: [&str; 3] = ["passwd", "group", "initgroups"];

fn sources(database: &str, rest: &str) -> Result<(), Policy> {
    let tokens: Vec<&str> = rest.split_ascii_whitespace().collect();
    let mut seen = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        match *token {
            "files" | "systemd" => {
                if seen.contains(token) {
                    return Err(Policy::Provider);
                }
                seen.push(token);
            }
            // Merge group members from both providers. Only between two.
            "[SUCCESS=merge]"
                if database == "group"
                    && index > 0
                    && matches!(tokens[index - 1], "files" | "systemd")
                    && tokens
                        .get(index + 1)
                        .is_some_and(|next| matches!(*next, "files" | "systemd")) => {}
            _ => return Err(Policy::Provider),
        }
    }
    if seen.is_empty() {
        return Err(Policy::Provider);
    }
    Ok(())
}

/// The closed allowlist for the host glibc service: `passwd`, `group` and
/// (if present) `initgroups` use only `files` and `systemd`, each at most
/// once; `group` may merge them with `[SUCCESS=merge]`. Every other database
/// line must still parse. Comments are allowed; continuations are not.
pub(super) fn allowed(bytes: &[u8]) -> Result<(), Policy> {
    if bytes.is_empty() || bytes.len() > TEXT_BYTES {
        return Err(Policy::Malformed);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Policy::Malformed)?;
    let mut databases: Vec<&str> = Vec::new();
    for raw in text.split('\n') {
        if raw.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return Err(Policy::Malformed);
        }
        let line = raw.split('#').next().unwrap_or_default();
        if line.trim_end_matches([' ', '\t']).ends_with('\\') {
            return Err(Policy::Malformed);
        }
        let line = line.trim_matches([' ', '\t']);
        if line.is_empty() {
            continue;
        }
        let (database, rest) = line.split_once(':').ok_or(Policy::Malformed)?;
        if database.is_empty()
            || !database
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_')
        {
            return Err(Policy::Malformed);
        }
        if databases.contains(&database) {
            return Err(Policy::Duplicate);
        }
        databases.push(database);
        if ACCOUNT_DATABASES.contains(&database) {
            sources(database, rest)?;
        }
    }
    if !databases.contains(&"passwd") || !databases.contains(&"group") {
        return Err(Policy::Missing);
    }
    Ok(())
}

/// Which account databases glibc dispatches to `systemd` (userdb). Without
/// an `initgroups` line, glibc uses `group`'s providers for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Userdb {
    pub(super) passwd: bool,
    pub(super) group: bool,
    pub(super) initgroups: bool,
}

/// The userdb dispatch of an allowed policy.
pub(super) fn dispatch(bytes: &[u8]) -> Result<Userdb, Policy> {
    allowed(bytes)?;
    let text = std::str::from_utf8(bytes).map_err(|_| Policy::Malformed)?;
    let mut found = Userdb::default();
    let mut initgroups = None;
    for raw in text.split('\n') {
        let line = raw.split('#').next().unwrap_or_default();
        let Some((database, rest)) = line.trim_matches([' ', '\t']).split_once(':') else {
            continue;
        };
        let systemd = rest
            .split_ascii_whitespace()
            .any(|token| token == "systemd");
        match database {
            "passwd" => found.passwd = systemd,
            "group" => found.group = systemd,
            "initgroups" => initgroups = Some(systemd),
            _ => {}
        }
    }
    found.initgroups = initgroups.unwrap_or(found.group);
    Ok(found)
}

/// Every name in the held group file, in file order.
fn group_names(group: &[u8]) -> impl Iterator<Item = &[u8]> {
    group
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| line.split(|b| *b == b':').next().unwrap_or_default())
}

/// Fresh host observations for one request. [`HostSource`] is the trusted one.
pub(super) trait Source {
    fn now(&mut self) -> Observation<Ns>;
    /// Reread `/etc/passwd` and `/etc/group` through the no-follow walk.
    fn accounts(&mut self) -> Observation<(Vec<u8>, Vec<u8>)>;
    fn nsswitch(&mut self) -> Observation<Vec<u8>>;
    /// Neither nscd socket exists.
    fn no_nscd(&mut self) -> Observation<bool>;
    /// One fresh userdb multiplexer query under the request cutoff.
    fn userdb(&mut self, query: Query<'_>) -> Observation<Answer>;
}

/// The host: the enrolled account origin and protected reads.
pub(super) struct HostSource<O> {
    pub(super) origin: O,
    pub(super) until: Ns,
}

impl<O: Origin> Source for HostSource<O> {
    fn now(&mut self) -> Observation<Ns> {
        now()
    }
    fn accounts(&mut self) -> Observation<(Vec<u8>, Vec<u8>)> {
        let held = super::custody_production::hold(self.origin.clone(), self.until)?;
        Ok((held.passwd, held.group))
    }
    fn nsswitch(&mut self) -> Observation<Vec<u8>> {
        HostDisk.read(NSSWITCH, TEXT_BYTES).map(|(bytes, _)| bytes)
    }
    fn no_nscd(&mut self) -> Observation<bool> {
        let mut disk = HostDisk;
        Ok(disk.absent(NSCD[0])? && disk.absent(NSCD[1])?)
    }
    fn userdb(&mut self, query: Query<'_>) -> Observation<Answer> {
        userdb::query(Endpoint::SYSTEM, query, self.until)
    }
}

/// The held enrollment bytes each request is qualified against.
#[derive(Clone, Copy)]
pub(super) struct Held<'h> {
    pub(super) passwd: &'h [u8],
    pub(super) group: &'h [u8],
    pub(super) nsswitch: &'h [u8],
}

/// One request's qualification, scoped to its login and absolute cutoff.
/// A fresh instance is consumed by every resolution. `G` is held for the
/// whole resolution and dropped when it ends (the `arx-lookup` watchdog).
pub(super) struct Live<'h, S, G = ()> {
    role: Role,
    login: String,
    until: Ns,
    held: Held<'h>,
    source: S,
    _guard: G,
}

impl<'h, S: Source, G> Live<'h, S, G> {
    pub(super) fn new(role: Role, call: Call<'_>, held: Held<'h>, source: S, guard: G) -> Self {
        Self {
            role,
            login: call.login.to_owned(),
            until: call.deadline_ns,
            held,
            source,
            _guard: guard,
        }
    }

    fn live(&mut self, login: &str) -> Result<(), Error> {
        if login != self.login || self.source.now().map_err(unavailable)? >= self.until {
            return Err(Error::Unverified);
        }
        let (passwd, group) = self.source.accounts().map_err(unavailable)?;
        if passwd != self.held.passwd || group != self.held.group {
            return Err(Error::Unverified);
        }
        if self.role == Role::Service {
            self.policy()?;
        }
        Ok(())
    }

    // Unchanged since enrollment and inside the allowlist.
    fn policy(&mut self) -> Result<(), Error> {
        let nsswitch = self.source.nsswitch().map_err(unavailable)?;
        if nsswitch != self.held.nsswitch || allowed(&nsswitch).is_err() {
            return Err(Error::Unverified);
        }
        Ok(())
    }

    fn no_cache(&mut self) -> Result<(), Error> {
        if self.source.no_nscd().map_err(unavailable)? {
            Ok(())
        } else {
            Err(Error::Unverified)
        }
    }

    fn dispatch(&self) -> Result<Userdb, Error> {
        dispatch(self.held.nsswitch).map_err(|_| Error::Unverified)
    }

    // One fresh userdb answer, inside the request cutoff.
    fn ask(&mut self, query: Query<'_>) -> Result<Answer, Error> {
        if self.source.now().map_err(unavailable)? >= self.until {
            return Err(Error::Unverified);
        }
        self.source.userdb(query).map_err(unavailable)
    }

    fn held_rows<T>(&self, visit: impl FnOnce(&[Passwd<'_>], &[(Group<'_>, bool)]) -> T) -> T
    where
        T: Default,
    {
        let login = self.login.as_str();
        with_local_rows(self.held.passwd, self.held.group, |rows| {
            let groups: Vec<(Group<'_>, bool)> = rows
                .groups
                .iter()
                .map(|row| (row.group, row.members.contains(&login)))
                .collect();
            Ok(visit(rows.passwd, &groups))
        })
        .unwrap_or_default()
    }

    // A userdb user that agrees on name, UID, primary GID and exact login
    // shell, or a definitive negative the held files fully explain.
    fn user(&mut self, query: Query<'_>, host: Passwd<'_>) -> Result<(), Error> {
        let explained = |answer: &Answer, this: &Self| match answer {
            Answer::User(user) => {
                user.name == host.login
                    && user.uid == host.uid
                    && user.gid == host.primary_gid
                    && user.shell.as_bytes() == host.shell
            }
            Answer::Absent => this.held_rows(|passwd, _| {
                passwd.iter().any(|row| {
                    row.login == host.login
                        && row.uid == host.uid
                        && row.primary_gid == host.primary_gid
                        && row.shell == host.shell
                })
            }),
            _ => false,
        };
        let answer = self.ask(query)?;
        if explained(&answer, self) {
            Ok(())
        } else {
            Err(Error::Unverified)
        }
    }

    fn group(&mut self, query: Query<'_>, host: Group<'_>) -> Result<(), Error> {
        let answer = self.ask(query)?;
        let agrees = match &answer {
            Answer::Group(group) => group.name.as_bytes() == host.name && group.gid == host.gid,
            Answer::Absent => self.held_rows(|_, groups| groups.iter().any(|(g, _)| *g == host)),
            _ => false,
        };
        if agrees {
            Ok(())
        } else {
            Err(Error::Unverified)
        }
    }

    fn absent(&mut self, query: Query<'_>) -> Result<(), Error> {
        match self.ask(query)? {
            Answer::Absent => Ok(()),
            _ => Err(Error::Unverified),
        }
    }

    // Every userdb membership must be in the host list, and every host GID
    // must be the primary group, a held files membership or a userdb one.
    fn memberships(&mut self, host: Membership<'_>) -> Result<(), Error> {
        let Answer::Memberships(names) = self.ask(Query::Memberships(host.login))? else {
            return Err(Error::Unverified);
        };
        let mut userdb = Vec::with_capacity(names.len());
        for name in &names {
            let gid = match self.ask(Query::GroupName(name))? {
                Answer::Group(group) if group.name == *name => group.gid,
                Answer::Absent => self
                    .held_rows(|_, groups| {
                        groups
                            .iter()
                            .find(|(g, _)| g.name == name.as_bytes())
                            .map(|(g, _)| g.gid)
                    })
                    .ok_or(Error::Unverified)?,
                _ => return Err(Error::Unverified),
            };
            if !host.raw.contains(&gid) {
                return Err(Error::Unverified);
            }
            userdb.push(gid);
        }
        let files: Vec<u32> = self.held_rows(|_, groups| {
            groups
                .iter()
                .filter(|(_, member)| *member)
                .map(|(g, _)| g.gid)
                .collect()
        });
        if host
            .raw
            .iter()
            .all(|gid| *gid == host.primary_gid || files.contains(gid) || userdb.contains(gid))
        {
            Ok(())
        } else {
            Err(Error::Unverified)
        }
    }

    // The service's per-call userdb completeness for every answer whose
    // database glibc dispatched to `systemd`.
    fn complete(&mut self, answers: Lookups<'_>) -> Result<(), Error> {
        let dispatch = self.dispatch()?;
        if dispatch.passwd {
            let (Lookup::One(forward), Lookup::One(reverse)) = (answers.forward, answers.reverse)
            else {
                return Err(Error::Unverified);
            };
            self.user(Query::UserName(forward.login), forward)?;
            self.user(Query::Uid(answers.reverse_uid), reverse)?;
        }
        if dispatch.group {
            let Lookup::One(primary) = answers.primary else {
                return Err(Error::Unverified);
            };
            self.group(Query::Gid(answers.primary_lookup_gid), primary)?;
            for (name, lookup) in [("sudo", answers.sudo), ("wheel", answers.wheel)] {
                match lookup {
                    Lookup::One(group) if group.name == name.as_bytes() => {
                        self.group(Query::GroupName(name), group)?;
                    }
                    Lookup::ConfirmedAbsent => self.absent(Query::GroupName(name))?,
                    _ => return Err(Error::Unverified),
                }
            }
        }
        if dispatch.initgroups {
            self.memberships(answers.membership)?;
        }
        Ok(())
    }
}

fn unavailable(_: Missing) -> Error {
    Error::Unavailable
}

impl<S: Source, G> Qualification for Live<'_, S, G> {
    fn check_live(&mut self, login: &str) -> Result<(), Error> {
        self.live(login)
    }

    fn confirm_absence(&mut self, login: &str, key: &CStr) -> Result<(), Error> {
        self.live(login)?;
        let key = key.to_bytes();
        if !matches!(key, b"sudo" | b"wheel") || group_names(self.held.group).any(|n| n == key) {
            return Err(Error::Unverified);
        }
        self.no_cache()?;
        // A local negative alone cannot certify a userdb negative.
        if self.role == Role::Service && self.dispatch()?.group {
            let name = std::str::from_utf8(key).map_err(|_| Error::Unverified)?;
            self.absent(Query::GroupName(name))?;
        }
        Ok(())
    }

    fn verify_complete(&mut self, answers: Lookups<'_>, _: [Packing; 2]) -> Result<(), Error> {
        let login = self.login.clone();
        self.live(&login)?;
        self.no_cache()?;
        match self.role {
            // The static candidate reads files only: its answers must be
            // exactly the decode of the held bytes.
            Role::Candidate => with_local_rows(self.held.passwd, self.held.group, |rows| {
                Request::Bind { login: &login }
                    .prepare(rows)?
                    .compare(Answers {
                        candidate: answers,
                        host: answers,
                    })
            })
            .map(|_| ())
            .map_err(|_| Error::Unverified),
            // The host answer is a live fact, complete for this call. The
            // candidate decides.
            Role::Service => {
                self.policy()?;
                self.complete(answers)
            }
        }
    }

    fn verify_reply(&mut self, _: Lookups<'_>) -> Result<(), Error> {
        match self.role {
            // No witness exists: the three-view comparison decides.
            Role::Candidate => Ok(()),
            Role::Service => Err(Error::Unverified),
        }
    }
}

#[cfg(test)]
#[path = "qualification_production_tests.rs"]
mod tests;
