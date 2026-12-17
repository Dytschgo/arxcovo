//! R2-07A, R2-08A and R3-05A: root-only Path A recovery operations (ADR 0101 addendum,
//! 2026-12-17).
//!
//! `arxd service sign-activation`, `arxd service sign-revocation` and
//! `arxd service sign-readback` read one exact payload object on stdin, validate it with the
//! same decoder the daemon uses, sign the domain-separated bytes with the installer's recovery
//! seed and print only the signature. `arxd service withdraw-stage` proves every staged unit
//! stopped (ADR 0104), removes the one-use preparation through the installer's own withdrawal
//! and prints a bounded receipt. The daemon (`arxd service run`) never reaches this module: nothing
//! here is a socket, RPC or service privilege, and only these root CLI processes open
//! the seed. No error, receipt or log carries seed bytes.
#![forbid(unsafe_code)]

#[cfg(test)]
#[path = "recovery/tests.rs"]
mod tests;

use super::{
    Dir, Error, File, Layout, Manager, NAMES, Policy, Result, Systemd, checked, flock,
    host_boot_id, lock, named, require_owner, verify_parent,
};
use crate::service::owner_cli::linux_test::{
    ClockReading, LIMIT, Purpose, ReadbackRequest, SignedRecord, Verb,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::Serialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    io::{Read, Write},
    os::fd::AsFd,
};
use zeroize::Zeroizing;

/// Usage exit, as for every `arxd service` verb.
const USAGE: i32 = 2;
/// A refusal before any effect, or a withdrawal whose outcome a re-run settles.
const REFUSED: i32 = 6;
/// The result could not be written to stdout.
const UNCONFIRMED: i32 = 8;
/// Placeholder used only to run the real envelope decoder before the seed is opened.
const PROBE: &str = "01010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101";

/// What a signing verb signs: a final release record, or a recovery readback request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Signed {
    Release(Purpose),
    Readback,
}

impl Signed {
    fn verb(self) -> Verb {
        match self {
            Self::Release(Purpose::Activate) => Verb::Activate,
            Self::Release(Purpose::Revoke) => Verb::Revoke,
            Self::Readback => Verb::Readback,
        }
    }

    /// The daemon's own envelope decoder, size bound and purpose/verb rule.
    fn decode(self, envelope: &[u8]) -> bool {
        match self {
            Self::Release(_) => SignedRecord::parse(envelope).is_ok(),
            Self::Readback => ReadbackRequest::parse(envelope).is_ok(),
        }
    }

    /// The domain-separated bytes the verifier checks.
    fn message(self, payload: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Release(purpose) => purpose.signing_bytes(payload),
            Self::Readback => ReadbackRequest::signing_bytes(payload),
        }
        .ok()
    }

    /// The daemon's real verifier at live clocks, including each verb's expiry rule.
    fn verify(self, envelope: &[u8], public: &[u8; 32], now: ClockReading) -> bool {
        match self {
            Self::Release(purpose) => SignedRecord::parse(envelope)
                .and_then(|record| record.verify(purpose, public, now).map(|_| ())),
            Self::Readback => {
                ReadbackRequest::parse(envelope).and_then(|request| request.verify(public, now))
            }
        }
        .is_ok()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Operation {
    Sign(Signed),
    Withdraw,
}

impl Operation {
    fn word(self) -> &'static str {
        match self {
            Self::Sign(Signed::Release(Purpose::Activate)) => "sign-activation",
            Self::Sign(Signed::Release(Purpose::Revoke)) => "sign-revocation",
            Self::Sign(Signed::Readback) => "sign-readback",
            Self::Withdraw => "withdraw-stage",
        }
    }
}

/// Fixed stderr reasons. None of them is derived from input, paths or key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    Owner,
    Input,
    Seed,
    Record,
    Manager,
    Stage,
}

impl Refusal {
    fn token(self) -> &'static str {
        match self {
            Self::Owner => "owner-required",
            Self::Input => "input",
            Self::Seed => "seed",
            Self::Record => "record",
            Self::Manager => "manager",
            Self::Stage => "stage",
        }
    }
}

/// Host effects, injectable so the exact command paths run unprivileged in tests.
trait Host {
    /// Real and effective uid and gid all 0.
    fn owner(&self) -> Result<()>;
    /// The installer's anchored, single-link, root `0400`, 32-byte nonzero seed.
    fn seed(&self) -> Result<Zeroizing<[u8; 32]>>;
    fn now(&self) -> Result<ClockReading>;
    fn boot(&self) -> Result<[u8; 16]>;
    /// The stopped-state proof and attributable removal; the bytes removed, if any.
    fn withdraw(&self) -> Result<Option<Vec<u8>>>;
}

struct Native;

fn root_dir(file: &File) -> Dir<'_> {
    Dir {
        file,
        #[cfg(test)]
        owner: (0, 0),
    }
}

impl Host for Native {
    fn owner(&self) -> Result<()> {
        require_owner()
    }

    fn seed(&self) -> Result<Zeroizing<[u8; 32]>> {
        let layout = Layout::system()?;
        let path = layout.config().parent().ok_or(Error::Layout)?;
        let parent = checked(path, true, Policy::PrivateDirectory, false)?;
        // A concurrent installer holds LOCK_EX; never read a half-published custody.
        flock(parent.file.as_fd(), libc::LOCK_SH | libc::LOCK_NB).map_err(|_| Error::Layout)?;
        verify_parent(path, &parent)?;
        let seed = root_dir(&parent.file).key()?.ok_or(Error::Config)?;
        verify_parent(path, &parent)?;
        Ok(seed)
    }

    fn now(&self) -> Result<ClockReading> {
        let utc = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Config)?;
        let mono = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        let secs = u64::try_from(mono.tv_sec).map_err(|_| Error::Config)?;
        let nanos = u64::try_from(mono.tv_nsec).map_err(|_| Error::Config)?;
        Ok(ClockReading {
            utc_ms: u64::try_from(utc.as_millis()).map_err(|_| Error::Config)?,
            monotonic_ms: secs
                .checked_mul(1000)
                .and_then(|ms| ms.checked_add(nanos / 1_000_000))
                .ok_or(Error::Config)?,
        })
    }

    fn boot(&self) -> Result<[u8; 16]> {
        host_boot_id().map_err(|_| Error::Config)
    }

    fn withdraw(&self) -> Result<Option<Vec<u8>>> {
        let layout = Layout::system()?;
        let path = layout.config().parent().ok_or(Error::Layout)?;
        let source = path.join("linux-test-input");
        let parent = checked(path, true, Policy::PrivateDirectory, false)?;
        let input = checked(&source, true, Policy::PrivateDirectory, false)?;
        // The installer holds this lock across its whole restart window.
        lock(&input.file)?;
        withdraw(root_dir(&parent.file), &Systemd, || {
            verify_parent(path, &parent)?;
            verify_parent(&source, &input)
        })
    }
}

/// `arxd service sign-activation|sign-revocation|sign-readback|withdraw-stage`, root only, no
/// arguments.
/// Every other argv returns `None`.
pub(in crate::service) fn recovery_entry(args: &[OsString]) -> Option<i32> {
    let [service, verb, rest @ ..] = args else {
        return None;
    };
    if service != "service" {
        return None;
    }
    let operation = match verb.to_str()? {
        "sign-activation" => Operation::Sign(Signed::Release(Purpose::Activate)),
        "sign-revocation" => Operation::Sign(Signed::Release(Purpose::Revoke)),
        "sign-readback" => Operation::Sign(Signed::Readback),
        "withdraw-stage" => Operation::Withdraw,
        _ => return None,
    };
    let mut err = std::io::stderr().lock();
    if !rest.is_empty() {
        let _ = writeln!(err, "arxd: usage: arxd service {}", operation.word());
        return Some(USAGE);
    }
    let mut out = std::io::stdout().lock();
    Some(match operation {
        Operation::Sign(signed) => {
            sign_command(signed, &Native, std::io::stdin().lock(), &mut out, &mut err)
        }
        Operation::Withdraw => withdraw_command(&Native, &mut out, &mut err),
    })
}

fn refuse(err: &mut impl Write, operation: Operation, refusal: Refusal) -> i32 {
    let _ = writeln!(
        err,
        "arxd: service {}: refused: {}",
        operation.word(),
        refusal.token()
    );
    REFUSED
}

/// Prints exactly 128 lowercase hex digits and a newline on success.
fn sign_command(
    signed: Signed,
    host: &impl Host,
    input: impl Read,
    out: &mut impl Write,
    err: &mut impl Write,
) -> i32 {
    match sign(signed, host, input) {
        Ok(signature) => {
            if writeln!(out, "{signature}")
                .and_then(|()| out.flush())
                .is_ok()
            {
                0
            } else {
                UNCONFIRMED
            }
        }
        Err(refusal) => refuse(err, Operation::Sign(signed), refusal),
    }
}

/// The exact control request the owner CLI sends: verb, verbatim payload, signature.
fn envelope(signed: Signed, payload: &RawValue, signature: &str) -> Option<Vec<u8>> {
    #[derive(Serialize)]
    struct Wire<'a> {
        verb: Verb,
        payload: &'a RawValue,
        signature: &'a str,
    }
    serde_json::to_vec(&Wire {
        verb: signed.verb(),
        payload,
        signature,
    })
    .ok()
}

/// One payload object. The raw input, including its optional trailing newline, is at most
/// the control limit: reading stops at the first byte past it, which refuses at once. One
/// trailing newline is not part of the payload; any other byte outside the braces refuses.
fn read_payload(input: impl Read) -> Option<Box<RawValue>> {
    let mut bytes = Vec::new();
    input.take(LIMIT as u64 + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() > LIMIT {
        return None;
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if !bytes.starts_with(b"{") || !bytes.ends_with(b"}") {
        return None;
    }
    let raw = RawValue::from_string(String::from_utf8(bytes).ok()?).ok()?;
    raw.get().starts_with('{').then_some(raw)
}

fn sign(
    signed: Signed,
    host: &impl Host,
    input: impl Read,
) -> std::result::Result<String, Refusal> {
    host.owner().map_err(|_| Refusal::Owner)?;
    let payload = read_payload(input).ok_or(Refusal::Input)?;
    // The daemon's own decoder, envelope bound and purpose/verb rule run before any key use.
    let probe = envelope(signed, &payload, PROBE).ok_or(Refusal::Input)?;
    if !signed.decode(&probe) {
        return Err(Refusal::Input);
    }
    let message = signed
        .message(payload.get().as_bytes())
        .ok_or(Refusal::Input)?;
    host.owner().map_err(|_| Refusal::Owner)?;
    let (signature, public) = {
        let seed = host.seed().map_err(|_| Refusal::Seed)?;
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed[..]).map_err(|_| Refusal::Seed)?;
        let public: [u8; 32] = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Refusal::Seed)?;
        (hex::encode(pair.sign(&message).as_ref()), public)
    };
    // Self-check through the real verifier and live clocks: an expired, over-long or otherwise
    // unacceptable record or readback request is refused here rather than handed to the
    // operator.
    let now = host.now().map_err(|_| Refusal::Record)?;
    let wire = envelope(signed, &payload, &signature).ok_or(Refusal::Record)?;
    if !signed.verify(&wire, &public, now) {
        return Err(Refusal::Record);
    }
    Ok(signature)
}

/// The ADR 0104 stopped-state proof, then the installer's attributable withdrawal under the
/// installer's exclusive config lock. Nothing is removed unless every staged unit is
/// inactive, dead and has an empty cgroup. The other four stage records stay: they pin
/// the retained custody and are inert without the one-use preparation.
fn withdraw(
    config: Dir<'_>,
    manager: &impl Manager,
    verify: impl Fn() -> Result<()>,
) -> Result<Option<Vec<u8>>> {
    lock(config.file)?;
    verify()?;
    config.directory(0o700)?;
    manager.stopped()?;
    verify()?;
    let removed = config.withdraw()?;
    if named(config.file, NAMES[4])?.is_some() {
        return Err(Error::Layout);
    }
    verify()?;
    Ok(removed)
}

/// The bounded, non-secret audit receipt (one JSON line).
#[derive(Serialize)]
struct Receipt {
    operation: &'static str,
    status: &'static str,
    file: &'static str,
    length: Option<u64>,
    sha256: Option<String>,
    transaction_id: Option<String>,
    host_boot_id: String,
    utc_ms: u64,
}

fn receipt(removed: Option<&[u8]>, boot: [u8; 16], utc_ms: u64) -> Receipt {
    let transaction = removed
        .and_then(|bytes| super::strict::<super::super::Preparation>(bytes).ok())
        .map(|prep| hex::encode(prep.transaction.0));
    Receipt {
        operation: "withdraw-stage",
        status: if removed.is_some() {
            "withdrawn"
        } else {
            "absent"
        },
        file: "linux-test-preparation.json",
        length: removed.map(|bytes| bytes.len() as u64),
        sha256: removed.map(|bytes| hex::encode(Sha256::digest(bytes))),
        transaction_id: transaction,
        host_boot_id: hex::encode(boot),
        utc_ms,
    }
}

fn withdraw_command(host: &impl Host, out: &mut impl Write, err: &mut impl Write) -> i32 {
    let operation = Operation::Withdraw;
    if host.owner().is_err() {
        return refuse(err, operation, Refusal::Owner);
    }
    let (Ok(boot), Ok(now)) = (host.boot(), host.now()) else {
        return refuse(err, operation, Refusal::Stage);
    };
    let removed = match host.withdraw() {
        Ok(removed) => removed,
        Err(Error::OwnerRequired) => return refuse(err, operation, Refusal::Owner),
        Err(Error::Manager) => return refuse(err, operation, Refusal::Manager),
        Err(_) => return refuse(err, operation, Refusal::Stage),
    };
    let receipt = receipt(removed.as_deref(), boot, now.utc_ms);
    let printed = serde_json::to_writer(&mut *out, &receipt).is_ok()
        && writeln!(out).and_then(|()| out.flush()).is_ok();
    if printed { 0 } else { UNCONFIRMED }
}
