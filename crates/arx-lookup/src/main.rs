//! `arx-lookup`: the ADR 0101 account lookup service.
//!
//! PID 1 starts it from `arx-lookup.service` as the static `arx-lookup`
//! identity. It checks its own credentials first. At `d2-1` no release
//! generation enrolls it, so it then refuses before binding its endpoint.
//! Diagnostics are fixed labels without IDs, paths or account values.
#![forbid(unsafe_code)]

use std::process::ExitCode;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn run() -> u8 {
    use arxd::service::account_lookup::{self, LookupRefusal};
    if cfg!(target_feature = "crt-static") {
        return refuse(arx_lookup::Refusal::Libc);
    }
    if let Err(refusal) = linux::status()
        .and_then(|facts| arx_lookup::check(&facts))
        .and_then(linux::kernel_agrees)
    {
        return refuse(refusal);
    }
    let stopped = account_lookup::run();
    eprintln!("arx-lookup: stopped service={}", stopped.label());
    // A distinct status per class, 80..=89. Exhaustive on purpose.
    80 + match stopped {
        LookupRefusal::NotEnrolled => 0,
        LookupRefusal::Unavailable => 1,
        LookupRefusal::Expired => 2,
        LookupRefusal::Peer => 3,
        LookupRefusal::Malformed => 4,
        LookupRefusal::Stale => 5,
        LookupRefusal::Custody => 6,
        LookupRefusal::Unverified => 7,
        LookupRefusal::Disagreement => 8,
        LookupRefusal::Ineligible => 9,
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn run() -> u8 {
    refuse(arx_lookup::Refusal::Platform)
}

fn refuse(refusal: arx_lookup::Refusal) -> u8 {
    eprintln!("arx-lookup: refused entry={}", refusal.label());
    refusal.status()
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod linux {
    use arx_lookup::{Facts, Refusal, STATUS_LIMIT, parse};
    use rustix::{fs::fstatfs, process};
    use std::{fs::File, io::Read};

    const PROC_SUPER_MAGIC: rustix::fs::FsWord = 0x9fa0;

    /// Read this process's status from procfs, bounded.
    pub(super) fn status() -> Result<Facts, Refusal> {
        let file = File::open("/proc/self/status").map_err(|_| Refusal::Status)?;
        let magic = fstatfs(&file).map_err(|_| Refusal::Status)?.f_type;
        if magic != PROC_SUPER_MAGIC {
            return Err(Refusal::Status);
        }
        let mut bytes = Vec::with_capacity(4096);
        file.take(STATUS_LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Refusal::Status)?;
        parse(&bytes)
    }

    /// The kernel's own credential calls must report the same identity.
    pub(super) fn kernel_agrees(uid: u32) -> Result<(), Refusal> {
        let ids = [
            process::getuid().as_raw(),
            process::geteuid().as_raw(),
            process::getgid().as_raw(),
            process::getegid().as_raw(),
        ];
        if ids == [uid; 4] {
            Ok(())
        } else {
            Err(Refusal::Status)
        }
    }
}

fn main() -> ExitCode {
    ExitCode::from(run())
}
