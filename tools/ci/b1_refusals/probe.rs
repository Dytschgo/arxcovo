//! The `arxd` stand-in of the privileged B1 harness (ADR 0101 D2-2 C2).
//!
//! Built as a static PIE (`rustc --target x86_64-unknown-linux-musl -C
//! target-feature=+crt-static -C relocation-model=pie`) and installed as the held
//! `arxd`, so a successful B1 transition executes it as Role 4 would start: with the
//! exact actor vector, an empty environment, the owner's IDs, no supplementary groups,
//! NNP, the inherited filter, five zero capability sets and exactly fd 3 open beyond
//! stdio, a connected socket. Only when every fact holds does it write the marker on
//! fd 3; the harness authenticates it by `SCM_CREDENTIALS` (B1's task, the owner).
//! The harness-owned mode file can make it stay silent or register from another task,
//! so the harness proves it refuses both. Not part of any release.

use std::io::Write;
use std::os::fd::{FromRawFd, OwnedFd};

const MARKER: &[u8] = b"arxcovo-b1-probe: zero-set owner registration\n";
const OWNER: (u32, u32) = (4242, 4243);
const MODE: &str = "/run/arxcovo-harness/probe-mode";

fn field<'a>(status: &'a str, name: &str) -> Option<&'a str> {
    let mut values = status.lines().filter_map(|line| line.strip_prefix(name));
    let value = values.next()?.trim();
    values.next().is_none().then_some(value)
}

fn checks() -> Result<(), i32> {
    let argv: Vec<String> = std::env::args().collect();
    if argv != ["arxd", "b1-actor", "--unit-abi=d2-2"] {
        return Err(10);
    }
    if std::env::vars_os().next().is_some() {
        return Err(11);
    }
    let status = std::fs::read_to_string("/proc/self/status").map_err(|_| 12)?;
    for set in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        if field(&status, set) != Some("0000000000000000") {
            return Err(13);
        }
    }
    let ids = |id: u32| format!("{id}\t{id}\t{id}\t{id}");
    if field(&status, "Uid:") != Some(ids(OWNER.0).as_str())
        || field(&status, "Gid:") != Some(ids(OWNER.1).as_str())
    {
        return Err(14);
    }
    if field(&status, "Groups:") != Some("") {
        return Err(15);
    }
    if field(&status, "NoNewPrivs:") != Some("1")
        || field(&status, "Seccomp:") != Some("2")
        || field(&status, "Threads:") != Some("1")
    {
        return Err(16);
    }
    let socket = std::fs::read_link("/proc/self/fd/3").map_err(|_| 17)?;
    if !socket.to_string_lossy().starts_with("socket:[") {
        return Err(17);
    }
    // 0-3 and the directory handle reading the list.
    let mut open: Vec<u32> = std::fs::read_dir("/proc/self/fd")
        .map_err(|_| 18)?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    open.sort_unstable();
    if open.len() != 5 || open[..4] != [0, 1, 2, 3] {
        return Err(18);
    }
    Ok(())
}

fn register() -> i32 {
    // SAFETY: fd 3 is the inherited registration socket checked above (or, in the
    // `send` child, inherited from that checked parent); nothing else owns it.
    let mut socket = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(3) });
    if socket.write_all(MARKER).is_ok() {
        0
    } else {
        19
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("send") {
        std::process::exit(register());
    }
    if let Err(code) = checks() {
        std::process::exit(code);
    }
    let mode = std::fs::read_to_string(MODE).unwrap_or_default();
    let code = match mode.as_str() {
        "registered" => register(),
        "silent" => 0,
        // Another task writes the marker: the harness must refuse it by PID.
        "fork" => std::process::Command::new("/proc/self/exe")
            .arg("send")
            .env_clear()
            .status()
            .map_or(20, |status| if status.success() { 0 } else { 21 }),
        _ => 22,
    };
    std::process::exit(code);
}
