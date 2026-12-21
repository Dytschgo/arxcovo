//! B1's independent live manager evidence (ADR 0101 B1 step 2 and "Independent evidence";
//! D2-2 C2): the minimal, dependency-free D-Bus wire B1 speaks to PID 1 over the root-only
//! `/run/systemd/private` socket, and the pure check of what the manager answers.
//!
//! Before any owner ID or digest is trusted, B1 asks the protected manager itself, with the
//! original process handles: `GetUnitByPIDFD` for the supervisor's socket-derived pidfd and
//! for its own pidfd must name the same enrolled `arxd.service` object and manager
//! invocation; that unit's `MainPID` is the supervisor and never B1; and its live effective
//! definition is exactly the fragment and single drop-in whose bytes B1 hashed, with no
//! pending reload and the unit cgroup B1 sits beneath. A sibling in the right unit, a stale
//! definition or a second drop-in refuses.
//!
//! Only little-endian method returns, errors and well-formed signals with the few header
//! and body signatures below are accepted; everything else refuses. Bounded,
//! allocation-light and portable: the Linux transport lives in `kernel`.
#![forbid(unsafe_code)]

use crate::protocol::{Activation, DROPIN_PATH, UNIT_PATH};

/// The manager's private peer-to-peer bus socket (root only, served by PID 1).
pub const PRIVATE_SOCKET: &str = "/run/systemd/private";
/// The largest message or authentication exchange B1 reads.
pub const MESSAGE_MAX: usize = 64 * 1024;
/// The enrolled unit.
pub const SERVICE: &str = "arxd.service";
/// `arxd.service`'s manager object path (`_2e` escapes the dot).
pub const UNIT_OBJECT: &str = "/org/freedesktop/systemd1/unit/arxd_2eservice";
pub const MANAGER_OBJECT: &str = "/org/freedesktop/systemd1";
pub const MANAGER: &str = "org.freedesktop.systemd1.Manager";
pub const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
pub const UNIT: &str = "org.freedesktop.systemd1.Unit";
pub const SERVICE_INTERFACE: &str = "org.freedesktop.systemd1.Service";

/// SASL `EXTERNAL` for `uid`, preceded by the mandatory NUL byte.
#[must_use]
pub fn auth_request(uid: u32) -> Vec<u8> {
    let mut line = b"\0AUTH EXTERNAL ".to_vec();
    for digit in uid.to_string().bytes() {
        line.extend_from_slice(format!("{digit:02x}").as_bytes());
    }
    line.extend_from_slice(b"\r\n");
    line
}

/// `OK <32 lowercase hex server GUID>\r\n`.
#[must_use]
pub fn auth_ok(line: &[u8]) -> bool {
    line.strip_prefix(b"OK ")
        .and_then(|rest| rest.strip_suffix(b"\r\n"))
        .is_some_and(|guid| {
            guid.len() == 32
                && guid
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        })
}

pub const NEGOTIATE_UNIX_FD: &[u8] = b"NEGOTIATE_UNIX_FD\r\n";
pub const AGREE_UNIX_FD: &[u8] = b"AGREE_UNIX_FD\r\n";
pub const BEGIN: &[u8] = b"BEGIN\r\n";
/// `NEGOTIATE_UNIX_FD` and `BEGIN` in one write, as sd-bus's own client sends them
/// (systemd `bus-socket.c`). PID 1 defers the buffered `BEGIN`, writes `AGREE_UNIX_FD`
/// and enters `RUNNING` before it reads again. A separate `BEGIN` can share one read
/// with the first call, whose descriptor then arrives while PID 1 still authenticates;
/// sd-bus fails that read with `-EIO` and drops the connection.
pub const NEGOTIATE_AND_BEGIN: &[u8] = b"NEGOTIATE_UNIX_FD\r\nBEGIN\r\n";
/// Unsolicited message bytes (signals PID 1 sends a direct private connection) a
/// client may skip over one connection before it refuses, as `arx-entry`'s reader.
pub const SKIP_BUDGET: usize = 4 << 20;

/// One body argument of a method call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Arg<'a> {
    Str(&'a str),
    /// A `h`: the index of a descriptor sent with the message.
    Fd(u32),
}

const METHOD_CALL: u8 = 1;
const METHOD_RETURN: u8 = 2;
const ERROR: u8 = 3;
const SIGNAL: u8 = 4;
const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_ERROR_NAME: u8 = 4;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SENDER: u8 = 7;
const FIELD_SIGNATURE: u8 = 8;
const FIELD_UNIX_FDS: u8 = 9;

/// A little-endian writer whose alignment is relative to its own start.
struct Out(Vec<u8>);

impl Out {
    fn align(&mut self, to: usize) {
        while !self.0.len().is_multiple_of(to) {
            self.0.push(0);
        }
    }
    fn byte(&mut self, value: u8) {
        self.0.push(value);
    }
    fn u32(&mut self, value: u32) {
        self.align(4);
        self.0.extend_from_slice(&value.to_le_bytes());
    }
    fn string(&mut self, value: &str) {
        self.u32(u32::try_from(value.len()).unwrap_or(u32::MAX));
        self.0.extend_from_slice(value.as_bytes());
        self.0.push(0);
    }
    fn signature(&mut self, value: &str) {
        self.byte(u8::try_from(value.len()).unwrap_or(u8::MAX));
        self.0.extend_from_slice(value.as_bytes());
        self.0.push(0);
    }
    fn field(&mut self, code: u8, signature: &str, value: impl FnOnce(&mut Self)) {
        self.align(8);
        self.byte(code);
        self.signature(signature);
        value(self);
    }
}

/// A method call to `path`'s `interface.member` with serial `serial` (nonzero), flags 0.
#[must_use]
pub fn call(serial: u32, path: &str, interface: &str, member: &str, args: &[Arg<'_>]) -> Vec<u8> {
    let mut body = Out(Vec::new());
    let mut signature = String::new();
    let mut fds = 0_u32;
    for arg in args {
        match arg {
            Arg::Str(value) => {
                signature.push('s');
                body.string(value);
            }
            Arg::Fd(index) => {
                signature.push('h');
                body.u32(*index);
                fds += 1;
            }
        }
    }
    let mut out = Out(vec![b'l', METHOD_CALL, 0, 1]);
    out.u32(u32::try_from(body.0.len()).unwrap_or(u32::MAX));
    out.u32(serial);
    out.u32(0); // the header field array's length, patched below
    let start = out.0.len();
    out.field(FIELD_PATH, "o", |o| o.string(path));
    out.field(FIELD_INTERFACE, "s", |o| o.string(interface));
    out.field(FIELD_MEMBER, "s", |o| o.string(member));
    if !signature.is_empty() {
        out.field(FIELD_SIGNATURE, "g", |o| o.signature(&signature));
    }
    if fds > 0 {
        out.field(FIELD_UNIX_FDS, "u", |o| o.u32(fds));
    }
    let fields = u32::try_from(out.0.len() - start).unwrap_or(u32::MAX);
    out.0[12..16].copy_from_slice(&fields.to_le_bytes());
    out.align(8);
    out.0.extend_from_slice(&body.0);
    out.0
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The whole length of the message that starts with `prefix` (at least 16 bytes), or
/// `None` for a big-endian, malformed or oversized message.
#[must_use]
pub fn message_len(prefix: &[u8]) -> Option<usize> {
    if prefix.len() < 16 || prefix[0] != b'l' || prefix[3] != 1 {
        return None;
    }
    let body = usize::try_from(le32(prefix, 4)?).ok()?;
    let fields = usize::try_from(le32(prefix, 12)?).ok()?;
    let total = (16 + fields)
        .checked_next_multiple_of(8)?
        .checked_add(body)?;
    (total <= MESSAGE_MAX).then_some(total)
}

/// A little-endian reader whose alignment is relative to its own start.
struct In<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> In<'a> {
    fn align(&mut self, to: usize) -> Option<()> {
        let next = self.at.checked_next_multiple_of(to)?;
        let padding = self.bytes.get(self.at..next)?;
        self.at = next;
        padding.iter().all(|b| *b == 0).then_some(())
    }
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let slice = self.bytes.get(self.at..self.at.checked_add(len)?)?;
        self.at += len;
        Some(slice)
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        self.align(4)?;
        le32(self.take(4)?, 0)
    }
    fn text(&mut self, len: usize) -> Option<String> {
        let text = self.take(len)?;
        (self.byte()? == 0 && !text.contains(&0))
            .then(|| String::from_utf8(text.to_vec()).ok())
            .flatten()
    }
    fn string(&mut self) -> Option<String> {
        let len = usize::try_from(self.u32()?).ok()?;
        self.text(len)
    }
    fn signature(&mut self) -> Option<String> {
        let len = usize::from(self.byte()?);
        self.text(len)
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let len = usize::try_from(self.u32()?).ok()?;
        Some(self.take(len)?.to_vec())
    }
    fn strings(&mut self) -> Option<Vec<String>> {
        let len = usize::try_from(self.u32()?).ok()?;
        let end = self.at.checked_add(len)?;
        let mut out = Vec::new();
        while self.at < end {
            out.push(self.string()?);
        }
        (self.at == end).then_some(out)
    }
    fn done(&self) -> bool {
        self.at == self.bytes.len()
    }
}

/// A D-Bus object path: `/`, or `/`-separated nonempty `[A-Za-z0-9_]` elements.
fn object_path(path: &str) -> bool {
    path == "/"
        || path.strip_prefix('/').is_some_and(|rest| {
            rest.split('/').all(|element| {
                !element.is_empty()
                    && element
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        })
}

/// A D-Bus member name, or one element of an interface name.
fn member_name(name: &str) -> bool {
    name.len() <= 255
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A D-Bus interface name: at least two dot-separated elements.
fn interface_name(name: &str) -> bool {
    name.len() <= 255 && name.contains('.') && name.split('.').all(member_name)
}

fn basic_type(code: u8) -> bool {
    b"ybnqiuxtdhsog".contains(&code)
}

/// What follows the one complete type that starts `signature`. D-Bus allows 32 nested
/// arrays and 32 nested structs or dict entries.
fn complete_type(signature: &[u8], arrays: u8, structs: u8) -> Option<&[u8]> {
    let (&code, rest) = signature.split_first()?;
    match (code, rest) {
        (b'v', _) => Some(rest),
        (b'a', [b'{', key, value @ ..]) if arrays < 32 && structs < 32 && basic_type(*key) => {
            complete_type(value, arrays + 1, structs + 1)?.strip_prefix(b"}")
        }
        (b'a', _) if arrays < 32 => complete_type(rest, arrays + 1, structs),
        (b'(', _) if structs < 32 => {
            let mut rest = complete_type(rest, arrays, structs + 1)?;
            while *rest.first()? != b')' {
                rest = complete_type(rest, arrays, structs + 1)?;
            }
            Some(&rest[1..])
        }
        _ => basic_type(code).then_some(rest),
    }
}

/// `signature` frames `body`: valid and nonempty exactly when there is a body.
fn framed(signature: &str, body: &[u8]) -> bool {
    let mut rest = signature.as_bytes();
    while !rest.is_empty() {
        let Some(next) = complete_type(rest, 0, 0) else {
            return false;
        };
        rest = next;
    }
    signature.is_empty() == body.is_empty()
}

/// One parsed message from the manager.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Reply {
    /// A method return for `serial`, with its body signature and body.
    Return {
        serial: u32,
        signature: String,
        body: Vec<u8>,
    },
    /// An error for `serial`.
    Error { serial: u32 },
    /// A signal naming a valid object path, interface and member: skipped by the caller.
    Other,
}

/// Parses one whole message (`bytes.len() == message_len(bytes)`). `None` for anything
/// malformed, a zero message serial, a repeated signature, any unknown header field type,
/// descriptors in a reply, a method call, or a signal without exactly one valid object path,
/// interface and member (all mandatory) or whose signature does not frame its body.
#[must_use]
pub fn parse(bytes: &[u8]) -> Option<Reply> {
    if message_len(bytes)? != bytes.len() {
        return None;
    }
    // The sender's own serial, not the one a reply answers. D-Bus forbids zero.
    (le32(bytes, 8)? != 0).then_some(())?;
    let kind = bytes[1];
    let fields_len = usize::try_from(le32(bytes, 12)?).ok()?;
    let fields_end = 16 + fields_len;
    let mut r = In { bytes, at: 16 };
    let (mut serial, mut signature, mut fds) = (None, None, 0);
    let (mut path, mut interface, mut member) = (None, None, None);
    while r.at < fields_end {
        r.align(8)?;
        let code = r.byte()?;
        let field_signature = r.signature()?;
        match (code, field_signature.as_str()) {
            (FIELD_REPLY_SERIAL, "u") => serial = Some(r.u32()?),
            (FIELD_UNIX_FDS, "u") => fds = r.u32()?,
            (FIELD_SIGNATURE, "g") => once(&mut signature, r.signature()?)?,
            (FIELD_PATH, "o") => once(&mut path, r.string()?)?,
            (FIELD_INTERFACE, "s") => once(&mut interface, r.string()?)?,
            (FIELD_MEMBER, "s") => once(&mut member, r.string()?)?,
            (FIELD_ERROR_NAME | FIELD_DESTINATION | FIELD_SENDER, "s") => {
                r.string()?;
            }
            _ => return None,
        }
    }
    if r.at != fields_end {
        return None;
    }
    r.align(8)?;
    let body = bytes.get(r.at..)?.to_vec();
    let signature = signature.unwrap_or_default();
    match kind {
        METHOD_RETURN if fds == 0 => Some(Reply::Return {
            serial: serial?,
            signature,
            body,
        }),
        ERROR => Some(Reply::Error { serial: serial? }),
        SIGNAL => (object_path(&path?)
            && interface_name(&interface?)
            && member_name(&member?)
            && framed(&signature, &body))
        .then_some(Reply::Other),
        _ => None,
    }
}

/// Stores a header field's value; a second one refuses.
fn once(field: &mut Option<String>, value: String) -> Option<()> {
    field.replace(value).is_none().then_some(())
}

/// One unit as `GetUnitByPIDFD` names it: `(object path, unit ID, invocation ID)`.
pub type UnitOf = (String, String, Vec<u8>);

/// The `osay` body of a `GetUnitByPIDFD` return.
#[must_use]
pub fn unit_of(body: &[u8]) -> Option<UnitOf> {
    let mut r = In { bytes: body, at: 0 };
    let unit = (r.string()?, r.string()?, r.bytes()?);
    r.done().then_some(unit)
}

/// One property value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Value {
    U32(u32),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
    Strs(Vec<String>),
}

/// The `v` body of a `Properties.Get` return.
#[must_use]
pub fn variant(body: &[u8]) -> Option<Value> {
    let mut r = In { bytes: body, at: 0 };
    let value = match r.signature()?.as_str() {
        "u" => Value::U32(r.u32()?),
        "b" => match r.u32()? {
            0 => Value::Bool(false),
            1 => Value::Bool(true),
            _ => return None,
        },
        "s" | "o" => Value::Str(r.string()?),
        "ay" => Value::Bytes(r.bytes()?),
        "as" => Value::Strs(r.strings()?),
        _ => return None,
    };
    r.done().then_some(value)
}

/// The properties B1 reads from the unit object, in order.
pub const QUERIED: [(&str, &str); 6] = [
    (SERVICE_INTERFACE, "MainPID"),
    (UNIT, "InvocationID"),
    (UNIT, "FragmentPath"),
    (UNIT, "DropInPaths"),
    (UNIT, "NeedDaemonReload"),
    (SERVICE_INTERFACE, "ControlGroup"),
];

/// Everything the manager answered, in [`QUERIED`] order after the two task lookups.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Facts {
    pub supervisor: UnitOf,
    pub actor: UnitOf,
    pub properties: [Value; 6],
}

/// The unit cgroup of a task placed in `<unit>/actor/process`, where `<unit>` ends in
/// `/arxd.service`.
#[must_use]
pub fn actor_unit(cgroup: &str) -> Option<&str> {
    let unit = cgroup.strip_suffix("/actor/process")?;
    unit.ends_with("/arxd.service").then_some(unit)
}

/// Both tasks belong to the same enrolled `arxd.service` object and manager invocation,
/// the activation's invocation; only the supervisor is `MainPID`; the live effective
/// definition is exactly the hashed fragment and drop-in with no pending reload; and the
/// unit cgroup is `unit_cgroup`.
#[must_use]
pub fn facts_match(facts: &Facts, a: &Activation, own_pid: u32, unit_cgroup: &str) -> bool {
    let task = |unit: &UnitOf| {
        unit.0 == UNIT_OBJECT && unit.1 == SERVICE && unit.2.as_slice() == a.invocation.as_slice()
    };
    let expected = [
        Value::U32(a.supervisor_pid),
        Value::Bytes(a.invocation.to_vec()),
        Value::Str(UNIT_PATH.to_owned()),
        Value::Strs(vec![DROPIN_PATH.to_owned()]),
        Value::Bool(false),
        Value::Str(unit_cgroup.to_owned()),
    ];
    task(&facts.supervisor)
        && task(&facts.actor)
        && facts.supervisor == facts.actor
        && a.supervisor_pid != own_pid
        && a.supervisor_pid != 0
        && facts.properties == expected
}

#[cfg(test)]
#[path = "manager/tests.rs"]
mod tests;
