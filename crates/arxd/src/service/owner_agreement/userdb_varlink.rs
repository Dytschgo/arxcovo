//! ADR 0101 D2-2 per-call userdb completeness (owner 2026-12-14, Option 2A).
//! Dormant at `d2-1`.
//!
//! When `/etc/nsswitch.conf` names `systemd` for an account database, glibc
//! skips an unavailable userdb and answers from `files` alone. The lookup
//! therefore asks systemd's own userdb multiplexer directly, on every call,
//! over one bounded Varlink connection per query: `\0`-terminated JSON
//! messages, a fixed method set, a size cap and the call's absolute
//! deadline on every connect, write and read. Only
//! `io.systemd.UserDatabase.NoRecordFound` is a definitive negative. Every
//! other error, a closed or missing socket, a timeout, a foreign listener or
//! a malformed or unexpected message is unavailable evidence, which refuses.
#![forbid(unsafe_code)]

use super::{super::transport_uapi as uapi, Missing, Ns, Observation, enrollment_production::now};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    net::{self, AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType},
};
use serde_json::{Map, Value, json};
use std::os::{
    fd::OwnedFd,
    unix::fs::{FileTypeExt, MetadataExt},
};

/// systemd's userdb multiplexer, which also covers its NSS bridge.
pub(super) const MULTIPLEXER: &str = "/run/systemd/userdb/io.systemd.Multiplexer";
const SERVICE: &str = "io.systemd.Multiplexer";
const NO_RECORD: &str = "io.systemd.UserDatabase.NoRecordFound";
/// One message, terminator included.
const MESSAGE_BYTES: usize = 64 << 10;
/// Membership replies per call.
const MEMBERSHIPS: usize = 256;
/// Longest accepted login shell, glibc's `PATH_MAX`.
const SHELL_BYTES: usize = 4096;

/// Where to ask, and which UID must own both the socket node and the
/// listener (root for the system multiplexer).
#[derive(Clone, Copy)]
pub(super) struct Endpoint<'a> {
    pub(super) path: &'a str,
    pub(super) owner: u32,
}

impl Endpoint<'static> {
    pub(super) const SYSTEM: Self = Self {
        path: MULTIPLEXER,
        owner: 0,
    };
}

/// The fixed queries. Names are already validated login or group names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Query<'a> {
    UserName(&'a str),
    Uid(u32),
    GroupName(&'a str),
    Gid(u32),
    /// Every group the user is a listed member of (not its primary group).
    Memberships(&'a str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct User {
    pub(super) name: String,
    pub(super) uid: u32,
    pub(super) gid: u32,
    /// The record's own login shell, compared exactly with the host's.
    pub(super) shell: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Group {
    pub(super) name: String,
    pub(super) gid: u32,
}

/// A complete userdb answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Answer {
    User(User),
    Group(Group),
    /// Group names, possibly empty.
    Memberships(Vec<String>),
    /// `NoRecordFound`: userdb definitively knows no such record.
    Absent,
}

impl Query<'_> {
    fn call(self) -> Value {
        let (method, mut parameters, more) = match self {
            Self::UserName(name) => ("GetUserRecord", json!({ "userName": name }), false),
            Self::Uid(uid) => ("GetUserRecord", json!({ "uid": uid }), false),
            Self::GroupName(name) => ("GetGroupRecord", json!({ "groupName": name }), false),
            Self::Gid(gid) => ("GetGroupRecord", json!({ "gid": gid }), false),
            Self::Memberships(name) => ("GetMemberships", json!({ "userName": name }), true),
        };
        parameters["service"] = json!(SERVICE);
        let mut call = json!({
            "method": format!("io.systemd.UserDatabase.{method}"),
            "parameters": parameters,
        });
        if more {
            call["more"] = json!(true);
        }
        call
    }
}

/// Encode one call as a single `\0`-terminated message.
pub(super) fn encode(query: Query<'_>) -> Observation<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&query.call()).map_err(|_| Missing)?;
    require(!bytes.contains(&0) && bytes.len() < MESSAGE_BYTES)?;
    bytes.push(0);
    Ok(bytes)
}

fn require(ok: bool) -> Observation<()> {
    ok.then_some(()).ok_or(Missing)
}

/// One decoded reply message: its parameters, or `None` for `NoRecordFound`,
/// and whether more replies follow.
struct Reply {
    parameters: Option<Map<String, Value>>,
    continues: bool,
}

fn reply(message: &[u8]) -> Observation<Reply> {
    let Value::Object(mut top) = serde_json::from_slice(message).map_err(|_| Missing)? else {
        return Err(Missing);
    };
    require(
        top.keys()
            .all(|k| matches!(k.as_str(), "parameters" | "error" | "continues")),
    )?;
    let continues = match top.remove("continues") {
        None => false,
        Some(Value::Bool(flag)) => flag,
        Some(_) => return Err(Missing),
    };
    let parameters = match top.remove("parameters") {
        None => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => return Err(Missing),
    };
    match top.remove("error") {
        None => Ok(Reply {
            parameters: Some(parameters),
            continues,
        }),
        // A definitive negative ends the call.
        Some(Value::String(error)) if error == NO_RECORD && !continues => Ok(Reply {
            parameters: None,
            continues: false,
        }),
        Some(_) => Err(Missing),
    }
}

fn id(value: Option<&Value>) -> Observation<u32> {
    value
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n != u32::MAX)
        .ok_or(Missing)
}

fn text(value: Option<&Value>) -> Observation<String> {
    let text = value.and_then(Value::as_str).ok_or(Missing)?;
    require(!text.is_empty() && text.len() <= 256 && !text.contains([':', '\n', '\0']))?;
    Ok(text.to_owned())
}

/// The record's login shell. systemd falls back to a build- and
/// disposition-dependent default when a record has none, and a per-machine
/// section may override it, so an absent, overridden, empty or malformed
/// shell is unverifiable.
fn shell(record: &Map<String, Value>) -> Observation<String> {
    let overridden = match record.get("perMachine") {
        None => false,
        Some(Value::Array(sections)) => sections
            .iter()
            .any(|section| section.as_object().is_none_or(|m| m.contains_key("shell"))),
        Some(_) => true,
    };
    require(!overridden)?;
    let shell = record.get("shell").and_then(Value::as_str).ok_or(Missing)?;
    require(
        !shell.is_empty()
            && shell.len() <= SHELL_BYTES
            && shell.trim() == shell
            && !shell.contains(':')
            && !shell.chars().any(char::is_control),
    )?;
    Ok(shell.to_owned())
}

fn record(parameters: &Map<String, Value>) -> Observation<&Map<String, Value>> {
    require(
        parameters
            .keys()
            .all(|k| matches!(k.as_str(), "record" | "incomplete")),
    )?;
    if let Some(incomplete) = parameters.get("incomplete") {
        // `incomplete` only says privileged fields were withheld.
        require(incomplete.is_boolean())?;
    }
    parameters
        .get("record")
        .and_then(Value::as_object)
        .ok_or(Missing)
}

/// Decode the complete reply sequence for `query`, checking that each
/// record is the one asked for.
pub(super) fn answer(query: Query<'_>, messages: &[&[u8]]) -> Observation<Answer> {
    let mut replies = Vec::with_capacity(messages.len());
    for message in messages {
        replies.push(reply(message)?);
    }
    let (last, earlier) = replies.split_last().ok_or(Missing)?;
    require(!last.continues && earlier.iter().all(|r| r.continues))?;
    if let Query::Memberships(user) = query {
        if last.parameters.is_none() {
            return if earlier.is_empty() {
                Ok(Answer::Memberships(Vec::new()))
            } else {
                Err(Missing)
            };
        }
        require(replies.len() <= MEMBERSHIPS)?;
        let mut groups = Vec::with_capacity(replies.len());
        for parameters in replies.iter().map(|r| r.parameters.as_ref()) {
            let parameters = parameters.ok_or(Missing)?;
            require(
                parameters.len() == 2
                    && text(parameters.get("userName"))? == user
                    && parameters.contains_key("groupName"),
            )?;
            let group = text(parameters.get("groupName"))?;
            require(!groups.contains(&group))?;
            groups.push(group);
        }
        return Ok(Answer::Memberships(groups));
    }
    require(earlier.is_empty())?;
    let Some(parameters) = &last.parameters else {
        return Ok(Answer::Absent);
    };
    let record = record(parameters)?;
    match query {
        Query::UserName(_) | Query::Uid(_) => {
            let name = text(record.get("userName"))?;
            let uid = id(record.get("uid"))?;
            // A user record without `gid` uses its UID as its primary GID.
            let gid = match record.get("gid") {
                None => uid,
                gid => id(gid)?,
            };
            require(match query {
                Query::UserName(asked) => name == asked,
                Query::Uid(asked) => uid == asked,
                _ => false,
            })?;
            let shell = shell(record)?;
            Ok(Answer::User(User {
                name,
                uid,
                gid,
                shell,
            }))
        }
        Query::GroupName(_) | Query::Gid(_) => {
            let name = text(record.get("groupName"))?;
            let gid = id(record.get("gid"))?;
            require(match query {
                Query::GroupName(asked) => name == asked,
                Query::Gid(asked) => gid == asked,
                _ => false,
            })?;
            Ok(Answer::Group(Group { name, gid }))
        }
        Query::Memberships(_) => Err(Missing),
    }
}

fn remaining(until: Ns) -> Observation<Timespec> {
    let left = until.saturating_sub(now()?);
    require(left > 0)?;
    Ok(Timespec {
        tv_sec: i64::try_from(left / 1_000_000_000).map_err(|_| Missing)?,
        tv_nsec: i64::try_from(left % 1_000_000_000).map_err(|_| Missing)?,
    })
}

fn wait(fd: &OwnedFd, events: PollFlags, until: Ns) -> Observation<()> {
    loop {
        let mut fds = [PollFd::new(fd, events)];
        match poll(&mut fds, Some(&remaining(until)?)) {
            Err(Errno::INTR) => continue,
            Ok(0) | Err(_) => return Err(Missing),
            Ok(_) => {}
        }
        let seen = fds[0].revents();
        // A hangup with data still pending is read first; EOF then refuses.
        require(!seen.intersects(PollFlags::ERR | PollFlags::NVAL) && seen.intersects(events))?;
        return Ok(());
    }
}

/// Connect without blocking: a full backlog or a missing listener refuses
/// at once. The node and the listener must both belong to `owner`.
fn connect(endpoint: Endpoint<'_>, until: Ns) -> Observation<OwnedFd> {
    remaining(until)?;
    let node = std::fs::symlink_metadata(endpoint.path).map_err(|_| Missing)?;
    require(node.file_type().is_socket() && node.uid() == endpoint.owner)?;
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|_| Missing)?;
    let address = SocketAddrUnix::new(endpoint.path).map_err(|_| Missing)?;
    match net::connect(&fd, &address) {
        Ok(()) => {}
        Err(Errno::INPROGRESS) => wait(&fd, PollFlags::OUT, until)?,
        Err(_) => return Err(Missing),
    }
    let peer = uapi::peer_credentials(&fd).map_err(|_| Missing)?;
    require(peer.pid > 0 && peer.uid == endpoint.owner)?;
    remaining(until)?;
    Ok(fd)
}

fn send(fd: &OwnedFd, mut bytes: &[u8], until: Ns) -> Observation<()> {
    while !bytes.is_empty() {
        wait(fd, PollFlags::OUT, until)?;
        match net::send(fd, bytes, SendFlags::DONTWAIT | SendFlags::NOSIGNAL) {
            Ok(0) => return Err(Missing),
            Ok(n) => bytes = bytes.get(n..).ok_or(Missing)?,
            Err(Errno::INTR | Errno::AGAIN) => {}
            Err(_) => return Err(Missing),
        }
    }
    Ok(())
}

/// Read whole messages until `done` says the last one ended the reply. Every
/// message, its terminator included, is at most [`MESSAGE_BYTES`]: a frame
/// is measured before it is decoded, however the reads split it.
fn receive(
    fd: &OwnedFd,
    until: Ns,
    mut done: impl FnMut(&[u8]) -> Observation<bool>,
) -> Observation<Vec<Vec<u8>>> {
    let mut messages = Vec::new();
    let mut pending = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        wait(fd, PollFlags::IN, until)?;
        let n = match net::recv(fd, &mut chunk, RecvFlags::DONTWAIT) {
            Ok((0, _)) => return Err(Missing),
            Ok((n, _)) => n,
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(_) => return Err(Missing),
        };
        pending.extend_from_slice(chunk.get(..n).ok_or(Missing)?);
        while let Some(end) = pending.iter().position(|b| *b == 0) {
            require(end < MESSAGE_BYTES)?;
            let message: Vec<u8> = pending.drain(..=end).take(end).collect();
            let finished = done(&message)?;
            messages.push(message);
            require(messages.len() <= MEMBERSHIPS)?;
            if finished {
                // Nothing may follow the final reply.
                require(pending.is_empty())?;
                return Ok(messages);
            }
        }
        // An unterminated remainder must still leave room for its `\0`.
        require(pending.len() < MESSAGE_BYTES)?;
    }
}

/// Ask `endpoint` one query under the absolute deadline `until`.
pub(super) fn query(endpoint: Endpoint<'_>, query: Query<'_>, until: Ns) -> Observation<Answer> {
    let request = encode(query)?;
    let fd = connect(endpoint, until)?;
    send(&fd, &request, until)?;
    let messages = receive(&fd, until, |message| Ok(!reply(message)?.continues))?;
    remaining(until)?;
    let views: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
    answer(query, &views)
}

#[cfg(test)]
#[path = "userdb_varlink_tests.rs"]
mod tests;
