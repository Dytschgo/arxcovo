//! The closed environment allowlist for Roles 1 and 2 (ADR 0101, the per-key
//! table and "Forbidden keys"). Both rows of the two-profile `systemd` table
//! share it; only the `PATH` and `LANG` values differ (`crate::profile`).
//!
//! Every key outside the role's allowlist refuses, so the forbidden keys
//! (`LISTEN_*`, `FDSTORE`, `MAINPID`, `MAINPIDFDID`, `MANAGERPID*`,
//! `PIDFILE`, `WATCHDOG_*`, `TMPDIR`, `CREDENTIALS_DIRECTORY`,
//! `LOG_NAMESPACE`, `REMOTE_*`, `SO_COOKIE`, `MONITOR_*`, `TRIGGER_*`,
//! `DEBUG_INVOCATION`, `LOGNAME`, `HOME`, `SHELL`, `TERM`, `COLORTERM`,
//! `NO_COLOR`, `LANGUAGE`, `LC_*`, `CPU_PRESSURE_*`, `IO_PRESSURE_*`, `LD_*`,
//! `NSS_*`, `GLIBC_TUNABLES` and every `SYSTEMD_*` but `SYSTEMD_EXEC_PID`)
//! refuse by construction. `MAINPID` and `MAINPIDFDID` carry their own reason
//! (Decision A1).

use crate::ground::Service;
use crate::host::Sys;
use crate::refuse::Refuse;
use crate::text::{eq, find, sub};

pub(crate) const INVOCATION_ID: u32 = 0;
pub(crate) const NOTIFY_SOCKET: u32 = 1;
pub(crate) const USER: u32 = 2;
pub(crate) const RUNTIME_DIRECTORY: u32 = 3;
pub(crate) const SYSTEMD_EXEC_PID: u32 = 4;
pub(crate) const JOURNAL_STREAM: u32 = 5;
pub(crate) const MEMORY_PRESSURE_WATCH: u32 = 6;
pub(crate) const MEMORY_PRESSURE_WRITE: u32 = 7;
pub(crate) const PATH: u32 = 8;
pub(crate) const LANG: u32 = 9;
pub(crate) const SERVICE_RESULT: u32 = 10;
pub(crate) const EXIT_CODE: u32 = 11;
pub(crate) const EXIT_STATUS: u32 = 12;
const UNKNOWN: u32 = 0xff;

const fn bit(key: u32) -> u32 {
    1 << key
}

const ALWAYS: u32 = bit(INVOCATION_ID)
    | bit(USER)
    | bit(RUNTIME_DIRECTORY)
    | bit(SYSTEMD_EXEC_PID)
    | bit(PATH)
    | bit(LANG);
const CONDITIONAL: u32 =
    bit(JOURNAL_STREAM) | bit(MEMORY_PRESSURE_WATCH) | bit(MEMORY_PRESSURE_WRITE);
/// Role 1: seven required keys plus three conditional ones, at most ten.
const RUN_REQUIRED: u32 = ALWAYS | bit(NOTIFY_SOCKET);
const RUN_ALLOWED: u32 = RUN_REQUIRED | CONDITIONAL;
const RUN_MAX: usize = 10;
/// Role 2: seven required keys plus three conditional ones and the
/// conditional exit pair, at most twelve.
const STOP_REQUIRED: u32 = ALWAYS | bit(SERVICE_RESULT);
const STOP_ALLOWED: u32 = STOP_REQUIRED | CONDITIONAL | bit(EXIT_CODE) | bit(EXIT_STATUS);
const STOP_MAX: usize = 12;

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn key_id(key: &[u8]) -> u32 {
    if eq(key, b"INVOCATION_ID") {
        INVOCATION_ID
    } else if eq(key, b"NOTIFY_SOCKET") {
        NOTIFY_SOCKET
    } else if eq(key, b"USER") {
        USER
    } else if eq(key, b"RUNTIME_DIRECTORY") {
        RUNTIME_DIRECTORY
    } else if eq(key, b"SYSTEMD_EXEC_PID") {
        SYSTEMD_EXEC_PID
    } else if eq(key, b"JOURNAL_STREAM") {
        JOURNAL_STREAM
    } else if eq(key, b"MEMORY_PRESSURE_WATCH") {
        MEMORY_PRESSURE_WATCH
    } else if eq(key, b"MEMORY_PRESSURE_WRITE") {
        MEMORY_PRESSURE_WRITE
    } else if eq(key, b"PATH") {
        PATH
    } else if eq(key, b"LANG") {
        LANG
    } else if eq(key, b"SERVICE_RESULT") {
        SERVICE_RESULT
    } else if eq(key, b"EXIT_CODE") {
        EXIT_CODE
    } else if eq(key, b"EXIT_STATUS") {
        EXIT_STATUS
    } else {
        UNKNOWN
    }
}

/// The parsed environment: for each allowlisted key, which `envp` slot holds
/// it. Nibble `key` of `slots` is that slot plus one, or zero when absent.
#[derive(Clone, Copy)]
pub(crate) struct Env {
    slots: u64,
    present: u32,
}

impl Env {
    /// Validate `envp` against the role's closed allowlist.
    ///
    /// Stops at the first excess, empty, malformed, unknown, forbidden or
    /// duplicate entry, then requires every always-required key and both or
    /// neither key of each conditional pair.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn parse(h: &Sys, role: Service) -> Result<Env, Refuse> {
        let (allowed, required, max) = match role {
            Service::Run => (RUN_ALLOWED, RUN_REQUIRED, RUN_MAX),
            Service::StopCleanup => (STOP_ALLOWED, STOP_REQUIRED, STOP_MAX),
        };
        let count = h.envc();
        let mut slots: u64 = 0;
        let mut present: u32 = 0;
        let mut i = 0;
        while i < count {
            if i >= max {
                return Err(Refuse::TooManyEntries);
            }
            let Some(entry) = h.env(i) else {
                return Err(Refuse::MalformedEntry);
            };
            if entry.is_empty() {
                return Err(Refuse::EmptyEntry);
            }
            let Some(split) = find(entry, b'=') else {
                return Err(Refuse::MalformedEntry);
            };
            if split == 0 || split + 1 >= entry.len() {
                return Err(Refuse::MalformedEntry);
            }
            let Some(key) = sub(entry, 0, split) else {
                return Err(Refuse::MalformedEntry);
            };
            let id = key_id(key);
            if id == UNKNOWN || allowed & bit(id) == 0 {
                if eq(key, b"MAINPID") || eq(key, b"MAINPIDFDID") {
                    return Err(Refuse::MainPid);
                }
                return Err(Refuse::KeyNotAllowed);
            }
            if present & bit(id) != 0 {
                return Err(Refuse::DuplicateKey);
            }
            present |= bit(id);
            slots |= ((i as u64) + 1) << (4 * id);
            i += 1;
        }
        if present & required != required {
            return Err(Refuse::MissingKey);
        }
        let watch = present & bit(MEMORY_PRESSURE_WATCH) != 0;
        let write = present & bit(MEMORY_PRESSURE_WRITE) != 0;
        let code = present & bit(EXIT_CODE) != 0;
        let status = present & bit(EXIT_STATUS) != 0;
        if watch != write || code != status {
            return Err(Refuse::PairIncomplete);
        }
        Ok(Env { slots, present })
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(always)]
    pub(crate) fn has(&self, key: u32) -> bool {
        self.present & bit(key) != 0
    }

    /// The value of `key`, after its `=`.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn get<'h>(&self, h: &'h Sys, key: u32) -> Option<&'h [u8]> {
        let slot = (self.slots >> (4 * key)) & 0xf;
        if slot == 0 {
            return None;
        }
        let entry = h.env((slot - 1) as usize)?;
        let split = find(entry, b'=')?;
        sub(entry, split + 1, entry.len() - split - 1)
    }
}
