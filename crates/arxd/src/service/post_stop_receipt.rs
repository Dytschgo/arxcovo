//! Activation-bound post-stop completion evidence (ADR 0101, matched-generation
//! upgrade step 2, 2026-12-14).
//!
//! systemd keeps `Result` and `InvocationID` only while the unit stays in
//! memory. Unit garbage collection, `reset-failed` or a reload can turn an
//! unfinished post-stop into a superficially good `inactive`/`success` pair.
//! Those manager properties are necessary, never sufficient, so the service
//! keeps its own evidence in the persistent state root:
//!
//! - `service run` writes `activation.open` after its entry and bootstrap
//!   checks and before its first cleanable effect. A failed write refuses
//!   startup, and a start refused earlier had no cleanable effect, so the
//!   previous pair stays intact.
//! - The pinned `ExecStopPost` (`service stop-cleanup`) writes the
//!   byte-identical `activation.done` only as its last step, after cleanup and
//!   every profile check succeeded, and only when `activation.open` names its
//!   own boot, manager invocation and generation.
//! - The outgoing owner's `service stop` and `service uninstall` accept a
//!   settled unit only with a matching pair bound to their own generation, or
//!   with no pair and no manager invocation at all (never activated).
//!
//! The `generation` is the SHA-256 of the running executable, so an incoming
//! binary can never vouch for the outgoing generation's post-stop.
#![forbid(unsafe_code)]

/// Written by `service run` before its first cleanable effect.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const OPEN: &str = "activation.open";
/// Written by `service stop-cleanup` as its last step.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const DONE: &str = "activation.done";
/// Upper bound of either receipt; the canonical encoding is 164 bytes.
pub(crate) const RECEIPT_MAX: usize = 256;
/// Upper bound of the hashed executable image.
#[cfg(target_os = "linux")]
const IMAGE_MAX: u64 = 256 << 20;

/// One service activation: host boot, manager invocation and generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Activation {
    pub(crate) boot: [u8; 16],
    pub(crate) invocation: [u8; 16],
    pub(crate) generation: [u8; 32],
}

impl Activation {
    /// The only accepted receipt encoding.
    pub(crate) fn encode(&self) -> Vec<u8> {
        format!(
            "v1\nboot_id={}\ninvocation={}\ngeneration={}\n",
            hex::encode(self.boot),
            hex::encode(self.invocation),
            hex::encode(self.generation),
        )
        .into_bytes()
    }

    /// Strict canonical parse: exact field order, lowercase hex, nonzero
    /// values, a final newline and nothing else.
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > RECEIPT_MAX {
            return None;
        }
        let rest = std::str::from_utf8(bytes).ok()?.strip_prefix("v1\n")?;
        let (boot, rest) = field(rest, "boot_id=")?;
        let (invocation, rest) = field(rest, "invocation=")?;
        let (generation, rest) = field(rest, "generation=")?;
        if !rest.is_empty() {
            return None;
        }
        let parsed = Self {
            boot: id(boot)?,
            invocation: id(invocation)?,
            generation: id(generation)?,
        };
        (parsed.encode() == bytes).then_some(parsed)
    }
}

fn field<'a>(text: &'a str, key: &str) -> Option<(&'a str, &'a str)> {
    text.strip_prefix(key)?.split_once('\n')
}

/// Exactly `2 * N` lowercase hex digits that are not all zero, as systemd
/// prints `InvocationID` and as the receipts store every value.
pub(crate) fn id<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut value = [0; N];
    hex::decode_to_slice(text, &mut value).ok()?;
    (value != [0; N]).then_some(value)
}

/// The kernel `boot_id`: one lowercase hyphenated UUID and a newline.
pub(crate) fn boot_id(text: &str) -> Option<[u8; 16]> {
    let uuid = text.strip_suffix('\n')?;
    let bytes = uuid.as_bytes();
    if bytes.len() != 36 || [8, 13, 18, 23].iter().any(|&i| bytes[i] != b'-') {
        return None;
    }
    id(&uuid.replace('-', ""))
}

/// A runtime-directory entry that a completed post-stop never leaves behind.
/// Every `.arxd-` name refuses, not only well-formed activation directories.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn residue(name: &[u8]) -> bool {
    name == b"arxd.sock" || name.starts_with(b".arxd-")
}

/// Why post-stop completion is not proven. Every refusal is final for the
/// operation; recovery is a clean start and stop of the same generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The manager did not report `ActiveState=inactive` with `Result=success`.
    Unsettled,
    /// The runtime directory still holds an activation directory or the socket.
    RuntimeResidue,
    /// The manager reports an invocation, but neither receipt exists.
    MissingEvidence,
    /// Exactly one receipt exists.
    IncompletePair,
    /// A receipt is not canonical.
    Malformed,
    /// `activation.done` does not repeat `activation.open` byte for byte.
    Mismatch,
    /// The receipt belongs to another generation.
    Generation,
    /// The receipt belongs to another manager invocation.
    Invocation,
    /// The receipt belongs to another host boot.
    Boot,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsettled => "post-stop unsettled",
            Self::RuntimeResidue => "post-stop runtime residue",
            Self::MissingEvidence => "post-stop evidence missing",
            Self::IncompletePair => "post-stop receipt pair incomplete",
            Self::Malformed => "post-stop receipt malformed",
            Self::Mismatch => "post-stop receipt mismatch",
            Self::Generation => "post-stop receipt generation",
            Self::Invocation => "post-stop receipt invocation",
            Self::Boot => "post-stop receipt boot",
        })
    }
}

impl std::error::Error for Refusal {}

/// Everything the outgoing owner observed after the stop.
#[derive(Clone, Copy)]
pub(crate) struct Observation<'a> {
    /// `ActiveState=inactive` together with `Result=success`.
    pub(crate) settled: bool,
    /// The manager's non-empty `InvocationID`, if any.
    pub(crate) manager_invocation: Option<[u8; 16]>,
    pub(crate) open: Option<&'a [u8]>,
    pub(crate) done: Option<&'a [u8]>,
    /// The running (outgoing) binary's generation.
    pub(crate) generation: [u8; 32],
    /// No `.arxd-*` entry and no `arxd.sock` in the runtime directory.
    pub(crate) runtime_clean: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// No receipt and no manager invocation since load or boot.
    NeverActivated,
    /// The pinned post-stop of this activation completed.
    Completed(Activation),
}

/// All five post-stop invariants, failing closed on any ambiguity.
pub(crate) fn verify(o: &Observation<'_>) -> Result<Settled, Refusal> {
    if !o.settled {
        return Err(Refusal::Unsettled);
    }
    if !o.runtime_clean {
        return Err(Refusal::RuntimeResidue);
    }
    match (o.open, o.done) {
        (None, None) if o.manager_invocation.is_none() => Ok(Settled::NeverActivated),
        (None, None) => Err(Refusal::MissingEvidence),
        (Some(open), Some(done)) => {
            let opened = Activation::parse(open).ok_or(Refusal::Malformed)?;
            Activation::parse(done).ok_or(Refusal::Malformed)?;
            if open != done {
                return Err(Refusal::Mismatch);
            }
            if opened.generation != o.generation {
                return Err(Refusal::Generation);
            }
            if o.manager_invocation
                .is_some_and(|current| current != opened.invocation)
            {
                return Err(Refusal::Invocation);
            }
            Ok(Settled::Completed(opened))
        }
        _ => Err(Refusal::IncompletePair),
    }
}

/// The `activation.done` bytes for `own`, or why `open` cannot vouch for it.
pub(crate) fn completion(open: &[u8], own: &Activation) -> Result<Vec<u8>, Refusal> {
    let opened = Activation::parse(open).ok_or(Refusal::Malformed)?;
    if opened.generation != own.generation {
        return Err(Refusal::Generation);
    }
    if opened.invocation != own.invocation {
        return Err(Refusal::Invocation);
    }
    if opened.boot != own.boot {
        return Err(Refusal::Boot);
    }
    Ok(opened.encode())
}

/// Service-side receipt storage under a held, already verified state root.
#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use super::{Activation, DONE, IMAGE_MAX, OPEN, RECEIPT_MAX, boot_id, completion, id};
    use anyhow::{Context, Result, ensure};
    use rustix::{
        fs::{self, AtFlags, FileType, Mode, OFlags, PROC_SUPER_MAGIC, fstatfs},
        io::Errno,
    };
    use sha2::{Digest, Sha256};
    use std::{
        fs::File,
        io::{Read, Write},
    };

    /// One receipt in `dir`: no-follow, a single-link regular file of mode
    /// `0600` without ACLs, owned like `dir` on the same device, at most
    /// [`RECEIPT_MAX`] bytes. Absence is `None`; anything else refuses.
    pub(crate) fn read(dir: &File, name: &str) -> Result<Option<Vec<u8>>> {
        let file: File = match fs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
            Mode::empty(),
        ) {
            Ok(fd) => fd.into(),
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let parent = fs::fstat(dir)?;
        let check = |file: &File| -> Result<()> {
            let info = fs::fstat(file)?;
            ensure!(
                FileType::from_raw_mode(info.st_mode) == FileType::RegularFile
                    && info.st_nlink == 1
                    && info.st_mode & 0o7777 == 0o600
                    && (info.st_dev, info.st_uid, info.st_gid)
                        == (parent.st_dev, parent.st_uid, parent.st_gid)
                    && usize::try_from(info.st_size).is_ok_and(|size| size <= RECEIPT_MAX)
                    && fs::fgetxattr_query(file, c"system.posix_acl_access") == Err(Errno::NODATA),
                "post-stop receipt policy"
            );
            Ok(())
        };
        check(&file)?;
        let mut bytes = Vec::new();
        (&file)
            .take(RECEIPT_MAX as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= RECEIPT_MAX, "post-stop receipt bound");
        check(&file)?;
        Ok(Some(bytes))
    }

    /// Atomic replacement: exclusive no-follow `0600` temp, write, flush,
    /// rename, flush `dir`, then a policy readback of the published name.
    pub(crate) fn write(dir: &File, name: &str, bytes: &[u8]) -> Result<()> {
        ensure!(bytes.len() <= RECEIPT_MAX, "post-stop receipt bound");
        let mut random = [0; 16];
        getrandom::fill(&mut random).context("post-stop receipt temp name")?;
        let temp = format!(".{name}-{}.tmp", hex::encode(random));
        let file: File = fs::openat(
            dir,
            temp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?
        .into();
        let published = (|| -> Result<()> {
            fs::fchmod(&file, Mode::RUSR | Mode::WUSR)?;
            (&file).write_all(bytes)?;
            file.sync_all()?;
            fs::renameat(dir, temp.as_str(), dir, name)?;
            dir.sync_all()?;
            Ok(())
        })();
        if published.is_err() {
            // Only our unpredictable, exclusively created temp name.
            let _ = fs::unlinkat(dir, temp.as_str(), AtFlags::empty());
        }
        published?;
        ensure!(
            read(dir, name)?.as_deref() == Some(bytes),
            "post-stop receipt readback"
        );
        Ok(())
    }

    /// `service run`: record this activation before its first cleanable effect.
    pub(crate) fn open_in(dir: &File, activation: &Activation) -> Result<()> {
        write(dir, OPEN, &activation.encode())
    }

    /// `service stop-cleanup`, last step: repeat `activation.open` only when it
    /// names this post-stop's own activation. Any refusal writes nothing.
    pub(crate) fn complete_in(dir: &File, own: &Activation) -> Result<()> {
        let open = read(dir, OPEN)?.context("post-stop without activation.open")?;
        write(dir, DONE, &completion(&open, own)?)
    }

    fn procfs(path: &str, bound: u64) -> Result<String> {
        let file = File::open(path)?;
        ensure!(
            fstatfs(&file)?.f_type == PROC_SUPER_MAGIC,
            "post-stop procfs"
        );
        let mut text = String::new();
        file.take(bound + 1).read_to_string(&mut text)?;
        ensure!(text.len() as u64 <= bound, "post-stop procfs bound");
        Ok(text)
    }

    /// The current kernel boot.
    pub(crate) fn current_boot() -> Result<[u8; 16]> {
        boot_id(&procfs("/proc/sys/kernel/random/boot_id", 64)?).context("kernel boot_id")
    }

    /// SHA-256 of the running executable through `/proc/self/exe`.
    pub(crate) fn running_generation() -> Result<[u8; 32]> {
        let file = File::open("/proc/self/exe")?;
        let mut hasher = Sha256::new();
        let copied = std::io::copy(&mut file.take(IMAGE_MAX + 1), &mut hasher)?;
        ensure!(copied > 0 && copied <= IMAGE_MAX, "running image size");
        Ok(hasher.finalize().into())
    }

    /// This process's own manager activation.
    pub(crate) fn current() -> Result<Activation> {
        Ok(Activation {
            boot: current_boot()?,
            invocation: id(&std::env::var("INVOCATION_ID")?).context("INVOCATION_ID")?,
            generation: running_generation()?,
        })
    }
}

#[cfg(test)]
mod tests;
