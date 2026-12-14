//! ADR 0101 D2-2 production NSS completeness qualification. Dormant at
//! `d2-1`. This is about NSS completeness only. It does not bind the unit,
//! binary or identity policy; the pins, manager and custody do.
//!
//! Neither role has an independent witness here. The candidate (static
//! musl, files only) requires its answers to equal the decode of the held
//! bytes and no nscd socket, because musl would consult nscd. The service
//! (host glibc) runs only under a closed `nsswitch.conf` provider allowlist.
//! A `systemd` (userdb) provider that silently fails cannot be detected in
//! process; that stays an accepted residual risk. Its different answer is
//! still refused by the candidate's three-view comparison.
#![forbid(unsafe_code)]

use super::super::owner_compare::{Answers, Lookups, Request};
use super::super::owner_local::with_local_rows;
use super::super::owner_lookup::{Error, Packing, Qualification};
use super::enrollment_production::{Disk, HostDisk, NSSWITCH, now};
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
        self.no_cache()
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
            // The host answer is a live fact. The candidate decides.
            Role::Service => self.policy(),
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
