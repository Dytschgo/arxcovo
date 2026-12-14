//! Entry checks for the ADR 0101 account lookup service.
//!
//! The service runs under the dedicated static, locked, non-login system
//! identity `arx-lookup` (ADR 0101, lookup identity option 1) with
//! `NoNewPrivileges` and all five capability sets empty. Before it touches
//! any socket, account or manager state it confirms those facts from its own
//! process status and refuses anything else, including root and a
//! `DynamicUser=` allocation.
#![forbid(unsafe_code)]

use std::ops::RangeInclusive;

/// The installed path in `arx-lookup.service`.
pub const BINARY: &str = "/usr/local/libexec/arxcovo/arx-lookup";

/// `/proc/self/status` is a few KiB. Refuse anything larger.
pub const STATUS_LIMIT: usize = 64 * 1024;

/// systemd's default `SYSTEM_UID_MAX`. sysusers allocates static system
/// accounts at or below it.
pub const SYSTEM_MAX: u32 = 999;

/// systemd's `DynamicUser=` allocation range.
pub const DYNAMIC: RangeInclusive<u32> = 61_184..=65_519;

/// systemd's notification socket for system services. `arx-lookup.service`
/// has no root directory, so PID 1 passes exactly this path.
pub const NOTIFY_PATH: &str = "/run/systemd/notify";

/// The one readiness datagram, sent once after the endpoint listens.
pub const READY: &[u8] = b"READY=1";

/// How the service reports readiness, from `NOTIFY_SOCKET`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Readiness {
    /// Unset: no readiness protocol (`Type=exec`). Nothing is sent.
    Unmanaged,
    /// Exactly [`NOTIFY_PATH`]: send [`READY`] there.
    Notify,
}

/// Classify the raw `NOTIFY_SOCKET` value. Any other value, including an
/// abstract or relative address, an empty value or a different path, is
/// `None` and the service must stop rather than serve unannounced.
#[must_use]
pub fn readiness(value: Option<&[u8]>) -> Option<Readiness> {
    match value {
        None => Some(Readiness::Unmanaged),
        Some(path) if path == NOTIFY_PATH.as_bytes() => Some(Readiness::Notify),
        Some(_) => None,
    }
}

/// Why the service refused at entry. Labels carry no IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not a Linux system-glibc build.
    Platform,
    /// The image is statically linked, so it cannot use the host's NSS.
    Libc,
    /// Process status was unreadable, oversized, malformed or inconsistent
    /// with the kernel's own credential calls.
    Status,
    /// Running as root, with GID 0, or under a supplementary group 0.
    Root,
    /// Real, effective, saved and filesystem IDs differ, or UID and GID do.
    Mixed,
    /// A `DynamicUser=` allocation, which `dbus-daemon` cannot resolve.
    Dynamic,
    /// Not a static system account.
    NotSystem,
    /// Supplementary groups other than the primary group.
    Groups,
    /// A nonzero inheritable, permitted, effective, bounding or ambient set.
    Capabilities,
    /// `NoNewPrivileges` is not set.
    NoNewPrivileges,
}

impl Refusal {
    /// A fixed label for diagnostics.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Libc => "libc",
            Self::Status => "status",
            Self::Root => "root",
            Self::Mixed => "mixed-ids",
            Self::Dynamic => "dynamic-identity",
            Self::NotSystem => "not-system",
            Self::Groups => "groups",
            Self::Capabilities => "capabilities",
            Self::NoNewPrivileges => "no-new-privileges",
        }
    }

    /// A distinct process exit status, 64..=73.
    #[must_use]
    pub fn status(self) -> u8 {
        64 + self as u8
    }
}

/// Credential facts from `/proc/self/status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// Real, effective, saved and filesystem UIDs.
    pub uids: [u32; 4],
    /// Real, effective, saved and filesystem GIDs.
    pub gids: [u32; 4],
    /// Supplementary groups as the kernel lists them.
    pub groups: Vec<u32>,
    /// `NoNewPrivs`.
    pub no_new_privs: bool,
    /// `CapInh`, `CapPrm`, `CapEff`, `CapBnd` and `CapAmb`.
    pub capabilities: [u64; 5],
}

const KEYS: [&str; 9] = [
    "Uid",
    "Gid",
    "Groups",
    "NoNewPrivs",
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
];

fn decimal(field: &str) -> Result<u32, Refusal> {
    if field.is_empty() || field.len() > 10 || !field.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Refusal::Status);
    }
    field.parse().map_err(|_| Refusal::Status)
}

fn ids(value: &str) -> Result<[u32; 4], Refusal> {
    let fields: Vec<&str> = value.split('\t').collect();
    let [a, b, c, d] = fields.as_slice() else {
        return Err(Refusal::Status);
    };
    Ok([decimal(a)?, decimal(b)?, decimal(c)?, decimal(d)?])
}

fn mask(value: &str) -> Result<u64, Refusal> {
    if value.len() != 16 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Refusal::Status);
    }
    u64::from_str_radix(value, 16).map_err(|_| Refusal::Status)
}

/// Parse the kernel's status text. Each required key must appear exactly
/// once in its kernel format, and the text must end with a newline. Other
/// keys are ignored.
///
/// # Errors
///
/// [`Refusal::Status`] for oversized, non-ASCII, unterminated, duplicate,
/// missing or malformed input.
pub fn parse(status: &[u8]) -> Result<Facts, Refusal> {
    if status.len() > STATUS_LIMIT || !status.is_ascii() {
        return Err(Refusal::Status);
    }
    let text = std::str::from_utf8(status).map_err(|_| Refusal::Status)?;
    // The kernel ends every line, the last included, with one newline.
    let text = text.strip_suffix('\n').ok_or(Refusal::Status)?;
    let mut values: [Option<&str>; 9] = [None; 9];
    for line in text.split('\n') {
        let Some((key, value)) = line.split_once(':') else {
            return Err(Refusal::Status);
        };
        let Some(index) = KEYS.iter().position(|k| *k == key) else {
            continue;
        };
        if values[index].is_some() {
            return Err(Refusal::Status);
        }
        values[index] = Some(value.strip_prefix('\t').ok_or(Refusal::Status)?);
    }
    let [
        Some(uid),
        Some(gid),
        Some(groups),
        Some(nnp),
        Some(inh),
        Some(prm),
        Some(eff),
        Some(bnd),
        Some(amb),
    ] = values
    else {
        return Err(Refusal::Status);
    };
    // Current kernels (fs/proc/array.c, Linux 6.x) separate groups with one
    // space and always end the list with one space, so no groups print as
    // " ". Older kernels print "g " per group and nothing for no groups.
    let groups = match groups {
        "" | " " => Vec::new(),
        listed => listed
            .strip_suffix(' ')
            .ok_or(Refusal::Status)?
            .split(' ')
            .map(decimal)
            .collect::<Result<_, _>>()?,
    };
    let no_new_privs = match nnp {
        "0" => false,
        "1" => true,
        _ => return Err(Refusal::Status),
    };
    Ok(Facts {
        uids: ids(uid)?,
        gids: ids(gid)?,
        groups,
        no_new_privs,
        capabilities: [mask(inh)?, mask(prm)?, mask(eff)?, mask(bnd)?, mask(amb)?],
    })
}

/// Admit only the dedicated static system identity, without privileges.
///
/// # Errors
///
/// The first failed check, in a fixed order.
pub fn check(facts: &Facts) -> Result<u32, Refusal> {
    let [uid, ..] = facts.uids;
    let [gid, ..] = facts.gids;
    if facts.uids.contains(&0) || facts.gids.contains(&0) || facts.groups.contains(&0) {
        return Err(Refusal::Root);
    }
    if facts.uids != [uid; 4] || facts.gids != [gid; 4] || uid != gid {
        return Err(Refusal::Mixed);
    }
    if DYNAMIC.contains(&uid) {
        return Err(Refusal::Dynamic);
    }
    if uid > SYSTEM_MAX {
        return Err(Refusal::NotSystem);
    }
    if !(facts.groups.is_empty() || facts.groups == [gid]) {
        return Err(Refusal::Groups);
    }
    if facts.capabilities != [0; 5] {
        return Err(Refusal::Capabilities);
    }
    if !facts.no_new_privs {
        return Err(Refusal::NoNewPrivileges);
    }
    Ok(uid)
}

#[cfg(test)]
mod tests;
