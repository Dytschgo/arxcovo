//! Activation-bound post-stop completion evidence (ADR 0101, matched-generation
//! upgrade step 2, 2026-12-14).
//!
//! systemd keeps `Result` and `InvocationID` only while the unit stays in
//! memory. Unit garbage collection, `reset-failed` or a reload can turn an
//! unfinished post-stop into a superficially good `inactive`/`success` pair.
//! Those manager properties are necessary, never sufficient, so the service
//! keeps its own evidence: one receipt in the persistent state root, whose
//! every transition is a single atomic rename or unlink.
//!
//! - `service run` publishes an `open` receipt after its entry and bootstrap
//!   checks and before its first cleanable effect. A failed write refuses
//!   startup, and a start refused earlier had no cleanable effect, so the
//!   previous receipt stays intact.
//! - The pinned `ExecStopPost` (`service stop-cleanup`) replaces it with the
//!   `done` receipt of the same activation only as its last step, after
//!   cleanup and every profile check succeeded, and only when the receipt
//!   names its own boot, manager invocation and generation. That rename is
//!   the commit point: every check precedes it. Before it, a private commit
//!   guard (`activation.committing`) is made durable; only after the renamed
//!   `done` receipt is durable is the guard removed again. A failed flush,
//!   a failed restoration of the `open` receipt or an interruption anywhere
//!   in between leaves the guard, and while any object exists at its name
//!   no proof passes. A clean retry of the post-stop, or a clean start (its
//!   durable `open` receipt clears the guard) and stop, recovers.
//! - The outgoing owner's `service stop` and `service uninstall` accept a
//!   settled unit only with a `done` receipt bound to their own generation
//!   and to every manager invocation the operation observed, or with no
//!   receipt and no observed invocation at all (never activated).
//! - The outgoing owner's `service uninstall`, after its proof, removals and
//!   reload, retires the proven receipt with one unlink and a flush of the
//!   state root, so the incoming generation starts from no receipt and can
//!   be uninstalled before its first start (ADR 0014 install → uninstall). A
//!   retry that proves absence flushes the held state root again; a receipt
//!   that this plan proved and that vanished before retirement refuses.
//!
//! The `generation` is the SHA-256 of the running executable, so an incoming
//! binary can never vouch for the outgoing generation's post-stop.
#![forbid(unsafe_code)]

/// The single activation receipt in the state root.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const RECEIPT: &str = "activation.receipt";
/// The commit guard of a `done` publication in the state root. Any object at
/// this name, of any type, means the publication may be incomplete.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const COMMITTING: &str = "activation.committing";
/// Upper bound of the receipt; the canonical encoding is 175 bytes.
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

/// How far an activation got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    /// `service run` passed its entry checks; cleanup is owed.
    Open,
    /// The pinned post-stop of this activation completed.
    Done,
}

/// The canonical receipt: a phase and the activation it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Receipt {
    pub(crate) phase: Phase,
    pub(crate) activation: Activation,
}

impl Activation {
    /// The receipt `service run` publishes.
    pub(crate) fn open(self) -> Vec<u8> {
        Receipt {
            phase: Phase::Open,
            activation: self,
        }
        .encode()
    }

    /// The receipt a completed post-stop publishes.
    pub(crate) fn done(self) -> Vec<u8> {
        Receipt {
            phase: Phase::Done,
            activation: self,
        }
        .encode()
    }
}

impl Receipt {
    /// The only accepted receipt encoding.
    pub(crate) fn encode(&self) -> Vec<u8> {
        format!(
            "v1\nphase={}\nboot_id={}\ninvocation={}\ngeneration={}\n",
            match self.phase {
                Phase::Open => "open",
                Phase::Done => "done",
            },
            hex::encode(self.activation.boot),
            hex::encode(self.activation.invocation),
            hex::encode(self.activation.generation),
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
        let (phase, rest) = field(rest, "phase=")?;
        let (boot, rest) = field(rest, "boot_id=")?;
        let (invocation, rest) = field(rest, "invocation=")?;
        let (generation, rest) = field(rest, "generation=")?;
        if !rest.is_empty() {
            return None;
        }
        let parsed = Self {
            phase: match phase {
                "open" => Phase::Open,
                "done" => Phase::Done,
                _ => return None,
            },
            activation: Activation {
                boot: id(boot)?,
                invocation: id(invocation)?,
                generation: id(generation)?,
            },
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
    /// The commit guard exists: a `done` publication may be incomplete.
    Committing,
    /// The operation observed an invocation, but no receipt exists.
    MissingEvidence,
    /// The receipt is `open`: the post-stop did not complete.
    Incomplete,
    /// The receipt is not canonical.
    Malformed,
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
            Self::Committing => "post-stop commit pending",
            Self::MissingEvidence => "post-stop evidence missing",
            Self::Incomplete => "post-stop incomplete",
            Self::Malformed => "post-stop receipt malformed",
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
    /// The one non-empty `InvocationID` the operation observed, if any. It
    /// survives a later reset that empties the manager's own field.
    pub(crate) manager_invocation: Option<[u8; 16]>,
    pub(crate) receipt: Option<&'a [u8]>,
    /// The running (outgoing) binary's generation.
    pub(crate) generation: [u8; 32],
    /// No `.arxd-*` entry and no `arxd.sock` in the runtime directory.
    pub(crate) runtime_clean: bool,
    /// Some object exists at [`COMMITTING`] in the state root.
    pub(crate) committing: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// No receipt and no manager invocation observed.
    NeverActivated,
    /// The pinned post-stop of this activation completed.
    Completed(Activation),
}

/// All post-stop invariants, failing closed on any ambiguity.
pub(crate) fn verify(o: &Observation<'_>) -> Result<Settled, Refusal> {
    if !o.settled {
        return Err(Refusal::Unsettled);
    }
    if !o.runtime_clean {
        return Err(Refusal::RuntimeResidue);
    }
    if o.committing {
        return Err(Refusal::Committing);
    }
    let Some(bytes) = o.receipt else {
        return match o.manager_invocation {
            None => Ok(Settled::NeverActivated),
            Some(_) => Err(Refusal::MissingEvidence),
        };
    };
    let receipt = Receipt::parse(bytes).ok_or(Refusal::Malformed)?;
    if receipt.phase != Phase::Done {
        return Err(Refusal::Incomplete);
    }
    let done = receipt.activation;
    if done.generation != o.generation {
        return Err(Refusal::Generation);
    }
    if o.manager_invocation
        .is_some_and(|current| current != done.invocation)
    {
        return Err(Refusal::Invocation);
    }
    Ok(Settled::Completed(done))
}

/// The `done` receipt for `own`, or why the current receipt cannot vouch for
/// it. A repeated post-stop of the same activation keeps the same bytes.
pub(crate) fn completion(current: &[u8], own: &Activation) -> Result<Vec<u8>, Refusal> {
    let opened = Receipt::parse(current)
        .ok_or(Refusal::Malformed)?
        .activation;
    if opened.generation != own.generation {
        return Err(Refusal::Generation);
    }
    if opened.invocation != own.invocation {
        return Err(Refusal::Invocation);
    }
    if opened.boot != own.boot {
        return Err(Refusal::Boot);
    }
    Ok(opened.done())
}

/// Where a receipt publication can fail. Tests inject faults here.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Verifying the flushed temp before the commit rename.
    Readback,
    /// Flushing the state root after the commit guard rename.
    Guard,
    /// Right after the commit rename. A fault here returns at once, as an
    /// interruption would: no restoration, no guard removal, no cleanup.
    Committed,
    /// Flushing the state root after the commit rename.
    Flush,
    /// Restoring the previous receipt after a failed flush.
    Restore,
    /// Flushing the state root after the guard removal.
    Clear,
}

/// A test fault injector; production passes none and never fails a step on
/// its own.
#[cfg(target_os = "linux")]
pub(crate) type Fault = Option<FaultAt>;
/// One injected step fault.
#[cfg(target_os = "linux")]
pub(crate) type FaultAt = fn(Step) -> std::io::Result<()>;

#[cfg(target_os = "linux")]
fn inject(fault: Fault, step: Step) -> std::io::Result<()> {
    fault.map_or(Ok(()), |fail| fail(step))
}

/// Service-side receipt storage under a held, already verified state root.
#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use super::{
        Activation, COMMITTING, Fault, IMAGE_MAX, RECEIPT, RECEIPT_MAX, Step, boot_id, completion,
    };
    use super::{id, inject};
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

    /// A no-follow, single-link regular file of mode `0600` without ACLs,
    /// owned like `dir` on the same device, at most [`RECEIPT_MAX`] bytes,
    /// with its bytes. Absence is `None`; anything else refuses.
    fn open_checked(dir: &File, name: &str) -> Result<Option<(File, Vec<u8>)>> {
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
        Ok(Some((file, bytes)))
    }

    /// One receipt in `dir`, under the policy of [`open_checked`].
    pub(crate) fn read(dir: &File, name: &str) -> Result<Option<Vec<u8>>> {
        Ok(open_checked(dir, name)?.map(|(_, bytes)| bytes))
    }

    /// Our exclusively created temp name only.
    fn discard(dir: &File, temp: &str) {
        let _ = fs::unlinkat(dir, temp, AtFlags::empty());
    }

    /// An exclusive no-follow `0600` temp holding `bytes`, flushed and read
    /// back by name under the receipt policy as the very inode written.
    fn stage(dir: &File, bytes: &[u8], fault: Fault) -> Result<String> {
        ensure!(bytes.len() <= RECEIPT_MAX, "post-stop receipt bound");
        let mut random = [0; 16];
        getrandom::fill(&mut random).context("post-stop receipt temp name")?;
        let temp = format!(".{RECEIPT}-{}.tmp", hex::encode(random));
        let file: File = fs::openat(
            dir,
            temp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?
        .into();
        let staged = (|| -> Result<()> {
            fs::fchmod(&file, Mode::RUSR | Mode::WUSR)?;
            (&file).write_all(bytes)?;
            file.sync_all()?;
            inject(fault, Step::Readback)?;
            let (copy, read) = open_checked(dir, &temp)?.context("post-stop receipt temp")?;
            let (written, reread) = (fs::fstat(&file)?, fs::fstat(&copy)?);
            ensure!(
                read == bytes && (written.st_dev, written.st_ino) == (reread.st_dev, reread.st_ino),
                "post-stop receipt readback"
            );
            Ok(())
        })();
        if let Err(error) = staged {
            discard(dir, &temp);
            return Err(error);
        }
        Ok(temp)
    }

    /// Atomically replace the receipt with `bytes` and flush the root. Every
    /// check precedes the rename; nothing is restored on failure.
    fn publish(dir: &File, bytes: &[u8]) -> Result<()> {
        let staged = stage(dir, bytes, None)?;
        if let Err(error) = fs::renameat(dir, staged.as_str(), dir, RECEIPT) {
            discard(dir, &staged);
            return Err(error.into());
        }
        dir.sync_all().context("post-stop receipt flush")
    }

    /// Durably record that a `done` publication is in progress: the guard,
    /// holding the bytes being committed, is renamed into place and the root
    /// flushed before the commit rename. A guard of an earlier attempt must
    /// still meet the receipt policy; anything else at its name refuses.
    fn guard(dir: &File, bytes: &[u8], fault: Fault) -> Result<()> {
        open_checked(dir, COMMITTING).context("post-stop commit guard")?;
        let staged = stage(dir, bytes, None)?;
        if let Err(error) = fs::renameat(dir, staged.as_str(), dir, COMMITTING) {
            discard(dir, &staged);
            return Err(error.into());
        }
        inject(fault, Step::Guard)
            .and_then(|()| dir.sync_all())
            .context("post-stop commit guard flush")
    }

    /// Remove the guard and flush the root, once the receipt it covers is
    /// durable. A directory at the guard name refuses.
    fn clear(dir: &File, fault: Fault) -> Result<()> {
        match fs::unlinkat(dir, COMMITTING, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(error) => {
                return Err(std::io::Error::from(error)).context("post-stop commit guard clear");
            }
        }
        inject(fault, Step::Clear)
            .and_then(|()| dir.sync_all())
            .context("post-stop commit guard clear")
    }

    /// The guarded `done` commit (ADR 0101 step 2). Both temps are staged
    /// and read back and the guard is durable before the commit rename; the
    /// guard is removed only after the committed receipt is durable. A
    /// failed flush, a failed restoration or an interruption anywhere in
    /// between leaves the guard, which alone refuses every proof. The
    /// pre-staged `restore` bytes take the name back after a failed flush,
    /// best effort only.
    fn commit(dir: &File, bytes: &[u8], restore: &[u8], fault: Fault) -> Result<()> {
        let staged = stage(dir, bytes, fault)?;
        let rollback = match stage(dir, restore, None) {
            Ok(temp) => temp,
            Err(error) => {
                discard(dir, &staged);
                return Err(error);
            }
        };
        let committed = guard(dir, bytes, fault).and_then(|()| {
            fs::renameat(dir, staged.as_str(), dir, RECEIPT)?;
            Ok(())
        });
        if let Err(error) = committed {
            discard(dir, &staged);
            discard(dir, &rollback);
            return Err(error);
        }
        inject(fault, Step::Committed).context("post-stop receipt interrupted")?;
        if let Err(error) = inject(fault, Step::Flush).and_then(|()| dir.sync_all()) {
            let restored = inject(fault, Step::Restore)
                .and_then(|()| Ok(fs::renameat(dir, rollback.as_str(), dir, RECEIPT)?))
                .and_then(|()| dir.sync_all());
            if restored.is_err() {
                discard(dir, &rollback);
            }
            return Err(error).context("post-stop receipt flush");
        }
        discard(dir, &rollback);
        clear(dir, fault)
    }

    /// Replace the receipt with `bytes`; nothing is restored on failure.
    #[cfg(test)]
    pub(crate) fn write(dir: &File, bytes: &[u8]) -> Result<()> {
        publish(dir, bytes)
    }

    /// Whether any object exists at the guard name; only `ENOENT` is none.
    #[cfg(test)]
    pub(crate) fn pending(dir: &File) -> Result<bool> {
        match fs::statat(dir, COMMITTING, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// `service run`: record this activation before its first cleanable
    /// effect. A failure refuses startup; an `open` receipt never proves.
    /// A guard left by an interrupted completion is removed only after the
    /// new `open` receipt is durable, so a clean start and stop recovers.
    pub(crate) fn open_in(dir: &File, activation: &Activation) -> Result<()> {
        publish(dir, &activation.open())?;
        clear(dir, None)
    }

    /// `service stop-cleanup`, last step: complete the receipt only when it
    /// names this post-stop's own activation. Any refusal writes nothing.
    pub(crate) fn complete_in(dir: &File, own: &Activation) -> Result<()> {
        complete_with(dir, own, None)
    }

    /// [`complete_in`] with an injected fault.
    pub(crate) fn complete_with(dir: &File, own: &Activation, fault: Fault) -> Result<()> {
        let current = read(dir, RECEIPT)?.context("post-stop without an open receipt")?;
        commit(dir, &completion(&current, own)?, &current, fault)
    }

    /// The mounted procfs root, opened without following a link.
    fn procfs() -> Result<File> {
        let proc: File = fs::openat(
            fs::CWD,
            "/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        ensure!(
            fstatfs(&proc)?.f_type == PROC_SUPER_MAGIC,
            "post-stop procfs"
        );
        Ok(proc)
    }

    /// The current kernel boot.
    pub(crate) fn current_boot() -> Result<[u8; 16]> {
        let file: File = fs::openat(
            &procfs()?,
            "sys/kernel/random/boot_id",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        ensure!(
            fstatfs(&file)?.f_type == PROC_SUPER_MAGIC,
            "post-stop procfs"
        );
        let mut text = String::new();
        (&file).take(65).read_to_string(&mut text)?;
        ensure!(text.len() <= 64, "post-stop procfs bound");
        boot_id(&text).context("kernel boot_id")
    }

    /// SHA-256 of the running executable through procfs: `self` resolves to
    /// this process's own procfs directory, and its `exe` to the image.
    pub(crate) fn running_generation() -> Result<[u8; 32]> {
        let own: File = fs::openat(
            &procfs()?,
            "self",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        ensure!(
            fstatfs(&own)?.f_type == PROC_SUPER_MAGIC,
            "post-stop procfs"
        );
        let image: File =
            fs::openat(&own, "exe", OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?.into();
        ensure!(
            FileType::from_raw_mode(fs::fstat(&image)?.st_mode) == FileType::RegularFile,
            "running image type"
        );
        let mut hasher = Sha256::new();
        let copied = std::io::copy(&mut (&image).take(IMAGE_MAX + 1), &mut hasher)?;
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

/// Named publication faults shared by the receipt and owner tests.
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod faults {
    use super::Step;
    use std::io::{Error, Result};
    fn at(step: Step, steps: &[Step]) -> Result<()> {
        if steps.contains(&step) {
            Err(Error::other(format!("injected {step:?}")))
        } else {
            Ok(())
        }
    }
    pub(crate) fn readback(step: Step) -> Result<()> {
        at(step, &[Step::Readback])
    }
    pub(crate) fn guard(step: Step) -> Result<()> {
        at(step, &[Step::Guard])
    }
    pub(crate) fn interrupted(step: Step) -> Result<()> {
        at(step, &[Step::Committed])
    }
    pub(crate) fn flush(step: Step) -> Result<()> {
        at(step, &[Step::Flush])
    }
    pub(crate) fn flush_and_restore(step: Step) -> Result<()> {
        at(step, &[Step::Flush, Step::Restore])
    }
    pub(crate) fn clear(step: Step) -> Result<()> {
        at(step, &[Step::Clear])
    }
    /// Each fault, whether the visible receipt is then `done`, and whether
    /// the guard remains. A failed flush after the guard removal leaves a
    /// durable `done` whose removed guard may only reappear after a crash.
    pub(crate) const ALL: [(&str, super::FaultAt, bool, bool); 6] = [
        ("readback", readback, false, false),
        ("guard flush", guard, false, true),
        ("interrupted after commit", interrupted, true, true),
        ("flush", flush, false, true),
        ("flush and restore", flush_and_restore, true, true),
        ("guard clear", clear, true, false),
    ];
}

#[cfg(test)]
mod tests;
