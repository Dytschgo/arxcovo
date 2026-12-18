//! The production `QualifierCustody` (ADR 0100 Step 3c-2 and its 2026-12-17 X05 addendum).
//!
//! Every journal permit rechecks the service's held `linux-test-qualifier` directory (name,
//! inode and mount). It also rechecks that this incarnation's current writer session still
//! passes its store check. The QEMU and SeaBIOS assets are held beneath P0's held
//! `guest.asset_anchor` descriptor, whose full pin (mount, device and inode) it carries. The
//! pinned local path, which `arxd` reopens in its own mount namespace, must name the same
//! device and inode. Each asset is verified against its pins (size, full SHA-256 and fs-verity).
//! The charge and limits are the staged `qualifier` record, which must equal the budget
//! derived from the reviewed paused-qualifier argv. All three generations are the stage's
//! `enrollment_generation`. Every plan rechecks the writer and the held assets, then mints a
//! fresh attempt, claim and challenge. Any mismatch refuses, so qualification journals and
//! spawns nothing.
//!
//! ADR 0100 X06 addendum: the bootstrap leaf is held beside QEMU and SeaBIOS, and hold refuses
//! unless `qualifier_closure` equals the QEMU pin (contracts 0 and 1). Every guard takes the
//! shared side of the writer turnover gate and binds the run's writer (contract 3). The asset
//! answer serves only the single active plan and commits the `issued` anchor row before any
//! descriptor leaves; reconcile and release decide durable absence (contract 4). Linux paths
//! are **unverified on real hardware**.
#![forbid(unsafe_code)]

use super::{
    InstalledStorageCustody, UNCONFIRMED, descriptors,
    pins::DirectoryPins,
    session::{GateClosed, WriterBinding},
};
use crate::{
    store::vm::linux_test::qualifier_anchor::{self as anchors, QualifierAnchor},
    vm::{
        linux_installed::{
            ActivePlan, AnchorRoute, AssetReply, Peer, QualifierCustody, QualifierTurnoverGuard,
            RunBinding, proven_teardown,
        },
        linux_kvm_seccomp::QUALIFIER_POLICY_SHA256,
        linux_kvm_worker::{Asset, AttemptId, FileKey, Limits, Plan, Scope, component},
        linux_storage::{DirectoryIdentity, native::directory_identity},
        paths::ArtifactPin,
        qemu_distribution::EnrolledLinuxDistribution,
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, ResolveFlags, StatxFlags, fstat, openat, openat2, statx,
};
use sha2::{Digest as _, Sha256};
use std::{
    fs::File,
    io::{Seek, SeekFrom},
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError, Weak},
    time::Instant,
};

/// Memory the paused-qualifier leaf allows above the guest RAM that its reviewed argv
/// requests. It covers QEMU's own process, its loaded closure and the SeaBIOS mapping.
pub(crate) const QUALIFIER_OVERHEAD_BYTES: u64 = 256 << 20;
/// Tasks the paused-qualifier leaf allows: QEMU's main, vCPU, RCU and I/O threads with
/// headroom.
pub(crate) const QUALIFIER_PIDS: u64 = 64;
/// The largest held QEMU and SeaBIOS images, as `Plan::valid` bounds them.
const QEMU_MAX: u64 = 512 << 20;
const BIOS_MAX: u64 = 16 << 20;
/// The largest held bootstrap image, the actor's `MAX_IMAGE`.
const BOOTSTRAP_MAX: u64 = 512 << 20;
/// ADR 0101's verified predecessor exit for this activation (absence case (c) of X06
/// contract 4). No producer reports it in v1, so the case fails closed: a same-boot
/// predecessor's row stays `issued` and TEST stays closed, as ADR 0101 requires when the exit
/// evidence is unavailable.
const PREDECESSOR_EXIT_VERIFIED: bool = false;
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

/// The paused qualifier's charge and cgroup limits: either the staged `qualifier` record or the
/// budget derived from the reviewed argv.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QualifierBudget {
    pub(crate) charge_bytes: u64,
    pub(crate) pids: u64,
    pub(crate) memory: u64,
    pub(crate) swap: u64,
}

/// The budget derived from `KVM_PAUSED_ARGS`: its single `-m` guest RAM plus
/// [`QUALIFIER_OVERHEAD_BYTES`], no swap, [`QUALIFIER_PIDS`] tasks and a charge of exactly
/// memory plus swap. Returns `None` unless the argv names exactly one whole-MiB `-m` and the
/// charge fits `i64`.
pub(crate) fn derived_budget() -> Option<QualifierBudget> {
    let args = crate::vm::qemu_args::KVM_PAUSED_ARGS;
    let mut flags = args.iter().enumerate().filter(|(_, arg)| **arg == "-m");
    let (at, _) = flags.next()?;
    if flags.next().is_some() {
        return None;
    }
    let mib = args.get(at + 1)?.strip_suffix('M')?;
    if mib.is_empty() || !mib.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let memory = mib
        .parse::<u64>()
        .ok()?
        .checked_mul(1 << 20)?
        .checked_add(QUALIFIER_OVERHEAD_BYTES)?;
    let swap = 0;
    let charge_bytes = memory.checked_add(swap)?;
    if i64::try_from(charge_bytes).is_err() {
        return None;
    }
    Some(QualifierBudget {
        charge_bytes,
        pids: QUALIFIER_PIDS,
        memory,
        swap,
    })
}

/// One stage-pinned qualifier asset: its leaf beneath the anchor, its full pin and its fs-verity
/// digest.
pub(crate) type AssetLeaf = (String, ArtifactPin, [u8; 32]);

/// A test stand-in for the fs-verity measurement of a held file.
#[cfg(test)]
pub(crate) type VerityMeasure = fn(&File) -> Option<[u8; 32]>;

/// Stage-authenticated inputs of the production qualifier plan (ADR 0100 X05 addendum).
pub(crate) struct QualifierPins {
    /// Replaces the fs-verity measurement in tests, because hosted CI file systems lack it.
    #[cfg(test)]
    pub(crate) test_measure: Option<VerityMeasure>,
    /// `guest.asset_anchor`.
    pub(crate) asset_root: DirectoryPins,
    /// `guest.leaves.qemu` with `assets.qemu`.
    pub(crate) qemu: AssetLeaf,
    /// `guest.leaves.seabios` with `assets.seabios`.
    pub(crate) seabios: AssetLeaf,
    /// `guest.leaves.bootstrap` with `assets.bootstrap` (X06 contract 0).
    pub(crate) bootstrap: AssetLeaf,
    /// `assets.qualifier_closure`, which must equal the QEMU pin (X06 contract 1).
    pub(crate) qualifier_closure: [u8; 32],
    /// The service's authenticated distribution, named in every asset answer.
    pub(crate) distribution: EnrolledLinuxDistribution,
    /// `HostRecord.enrollment_generation`.
    pub(crate) enrollment_generation: u64,
    /// The staged `qualifier` record.
    pub(crate) budget: QualifierBudget,
}

impl QualifierPins {
    fn measure(&self, file: &File) -> Option<[u8; 32]> {
        #[cfg(test)]
        if let Some(measure) = self.test_measure {
            return measure(file);
        }
        crate::vm::measure_verity(file)
    }
}

/// `(mount, inode)` of a held directory.
fn identity(directory: &File) -> Result<(u64, u64)> {
    let st = statx(
        directory,
        "",
        AtFlags::EMPTY_PATH,
        StatxFlags::TYPE | StatxFlags::INO | StatxFlags::MNT_ID,
    )?;
    let mask = StatxFlags::from_bits_retain(st.stx_mask);
    ensure!(
        mask.contains(StatxFlags::TYPE | StatxFlags::INO | StatxFlags::MNT_ID)
            && u32::from(st.stx_mode) & libc::S_IFMT == libc::S_IFDIR
            && st.stx_mnt_id != 0
            && st.stx_ino != 0,
        "qualifier directory identity"
    );
    Ok((st.stx_mnt_id, st.stx_ino))
}

/// The directory named by absolute `path`, opened without following a final symlink.
fn open_directory(path: &Path) -> Result<File> {
    ensure!(path.is_absolute(), "qualifier directory must be absolute");
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(openat(rustix::fs::CWD, path, flags, Mode::empty())?.into())
}

/// Whether a held anchor and its named path are the pinned directory. The held descriptor must
/// carry the full pin, its mount included. `arxd` reopens the path in its own private mount
/// namespace, where the mount ID differs, so the named directory must match by device and
/// inode only.
fn accepted(pin: DirectoryIdentity, held: DirectoryIdentity, named: DirectoryIdentity) -> bool {
    held == pin && (named.device, named.inode) == (pin.device, pin.inode)
}

/// The pinned asset anchor beneath P0's `held` descriptor. It reopens `.` beneath that
/// descriptor and checks the full pin on it. It then opens the pinned absolute path without
/// following any symlink and checks that it names the same device and inode. Returns the
/// verified reopen of the held directory.
fn verified_anchor(held: BorrowedFd<'_>, pin: &DirectoryPins) -> Result<File> {
    ensure!(
        pin.path.is_absolute(),
        "qualifier asset anchor must be absolute"
    );
    let root: File = openat2(
        held,
        ".",
        READ | OFlags::DIRECTORY,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )?
    .into();
    let named: File = openat2(
        rustix::fs::CWD,
        &pin.path,
        READ | OFlags::DIRECTORY,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?
    .into();
    let observed = |file: &File| {
        directory_identity(file.as_fd()).map_err(|_| anyhow!("qualifier asset anchor identity"))
    };
    ensure!(
        accepted(
            descriptors::directory(pin),
            observed(&root)?,
            observed(&named)?
        ),
        "qualifier asset anchor substituted"
    );
    Ok(root)
}

/// `name`, one component beneath `anchor`, opened with `flags` as a single-link regular file.
/// The open follows no symlink and crosses no mount. Returns the file and its
/// `(st_dev, st_ino)`.
fn open_leaf(anchor: &File, name: &str, flags: OFlags) -> Result<(File, FileKey)> {
    ensure!(component(name), "qualifier asset leaf");
    let how = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV;
    let file: File = openat2(anchor, name, flags, Mode::empty(), how)?.into();
    let st = fstat(&file)?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
            && st.st_nlink == 1
            && st.st_ino != 0,
        "qualifier asset is not a single-link regular file"
    );
    Ok((
        file,
        FileKey {
            device: st.st_dev,
            inode: st.st_ino,
        },
    ))
}

/// One held qualifier asset, verified against its pins.
struct HeldAsset {
    name: String,
    file: File,
    asset: Asset,
}

impl HeldAsset {
    fn hold(anchor: &File, leaf: &AssetLeaf, max: u64, pins: &QualifierPins) -> Result<Self> {
        let (name, pin, verity) = leaf;
        ensure!(
            (1..=max).contains(&pin.size) && pin.sha256 != [0; 32] && *verity != [0; 32],
            "qualifier asset pin"
        );
        let (file, key) = open_leaf(anchor, name, READ)?;
        ensure!(
            u64::try_from(fstat(&file)?.st_size).ok() == Some(pin.size),
            "qualifier asset size"
        );
        ensure!(pin.verify(&file, max)?, "qualifier asset digest");
        (&file).seek(SeekFrom::Start(0))?;
        ensure!(
            pins.measure(&file) == Some(*verity),
            "qualifier asset fs-verity"
        );
        Ok(Self {
            name: name.clone(),
            file,
            asset: Asset {
                file: key,
                size: pin.size,
                sha256: pin.sha256,
                verity_sha256: *verity,
            },
        })
    }

    /// The held descriptor is still the planned single-link inode of the planned size.
    fn unchanged(&self) -> Result<()> {
        let st = fstat(&self.file)?;
        ensure!(
            FileKey {
                device: st.st_dev,
                inode: st.st_ino,
            } == self.asset.file
                && st.st_nlink == 1
                && u64::try_from(st.st_size).ok() == Some(self.asset.size),
            "held qualifier asset changed"
        );
        Ok(())
    }

    /// A fresh read-only open file description of the held inode, reopened through the held
    /// descriptor and checked against its `(st_dev, st_ino)`. Never a `dup` that shares the
    /// held offset (X06 contract 0, step 5).
    fn reopen(&self) -> Result<OwnedFd> {
        let path = format!("/proc/self/fd/{}", self.file.as_raw_fd());
        let fresh = rustix::fs::open(
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )?;
        let st = fstat(&fresh)?;
        ensure!(
            FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                && FileKey {
                    device: st.st_dev,
                    inode: st.st_ino,
                } == self.asset.file,
            "reopened qualifier asset differs from the held inode"
        );
        Ok(fresh)
    }
}

/// The held B3 qualifier assets and the designated qualifier's charge and limits that a plan
/// binds.
#[derive(Clone)]
pub(super) struct HeldPlanInputs {
    pub(super) qemu: Asset,
    pub(super) bios: Asset,
    pub(super) runtime_generation: u64,
    pub(super) firmware_generation: u64,
    pub(super) worker_generation: u64,
    pub(super) charge: u64,
    pub(super) limits: Limits,
}

/// P0's held asset anchor, the three held assets, the plan inputs they produce and the
/// stage values every asset answer carries.
struct HeldAssets {
    root: DirectoryPins,
    anchor: OwnedFd,
    qemu: HeldAsset,
    bios: HeldAsset,
    bootstrap: HeldAsset,
    inputs: HeldPlanInputs,
    qualifier_closure: [u8; 32],
    distribution: EnrolledLinuxDistribution,
}

impl HeldAssets {
    /// Holds and verifies the staged assets beneath P0's held `anchor`. Refuses unless the
    /// staged budget equals the derived one, the enrollment generation is nonzero and the QEMU
    /// closure equals the QEMU pin.
    fn hold(anchor: OwnedFd, pins: QualifierPins) -> Result<Self> {
        let derived = derived_budget().context("paused-qualifier argv budget")?;
        ensure!(
            pins.budget == derived,
            "staged qualifier budget differs from the reviewed paused-qualifier argv"
        );
        let generation = pins.enrollment_generation;
        ensure!(generation != 0, "qualifier enrollment generation");
        let root = verified_anchor(anchor.as_fd(), &pins.asset_root)?;
        let qemu = HeldAsset::hold(&root, &pins.qemu, QEMU_MAX, &pins)?;
        let bios = HeldAsset::hold(&root, &pins.seabios, BIOS_MAX, &pins)?;
        let bootstrap = HeldAsset::hold(&root, &pins.bootstrap, BOOTSTRAP_MAX, &pins)?;
        ensure!(
            pins.qualifier_closure == qemu.asset.sha256 && bootstrap.asset.sha256 != [0; 32],
            "staged qualifier closure differs from the held QEMU pin"
        );
        ensure!(
            qemu.asset.file != bios.asset.file
                && bootstrap.asset.file != qemu.asset.file
                && bootstrap.asset.file != bios.asset.file,
            "qualifier assets share a file"
        );
        let inputs = HeldPlanInputs {
            qemu: qemu.asset,
            bios: bios.asset,
            runtime_generation: generation,
            firmware_generation: generation,
            worker_generation: generation,
            charge: derived.charge_bytes,
            limits: Limits {
                pids: derived.pids,
                memory: derived.memory,
                swap: derived.swap,
            },
        };
        Ok(Self {
            root: pins.asset_root,
            anchor,
            qemu,
            bios,
            bootstrap,
            inputs,
            qualifier_closure: pins.qualifier_closure,
            distribution: pins.distribution,
        })
    }

    /// Rechecks three things. P0's held anchor keeps its full pin and the pinned path still
    /// names it. Each of the three leaves beneath it is still its held, unchanged inode.
    fn recheck(&self) -> Result<()> {
        let root = verified_anchor(self.anchor.as_fd(), &self.root)?;
        for held in [&self.qemu, &self.bios, &self.bootstrap] {
            held.unchanged()?;
            let path = OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW;
            let (_, key) = open_leaf(&root, &held.name, path)?;
            ensure!(key == held.asset.file, "qualifier asset substituted");
        }
        Ok(())
    }
}

/// A fresh nonzero token.
fn fresh() -> Result<[u8; 16]> {
    let mut token = [0; 16];
    getrandom::fill(&mut token).map_err(|e| anyhow!("random: {e}"))?;
    token[0] |= 1;
    Ok(token)
}

/// One paused-qualifier plan from `held`, with a fresh attempt, claim and challenge.
pub(super) fn mint(held: &HeldPlanInputs) -> Result<Plan> {
    let plan = Plan {
        attempt: AttemptId(fresh()?),
        claim: fresh()?,
        charge: held.charge,
        limits: held.limits,
        qemu: held.qemu,
        bios: held.bios,
        runtime_generation: held.runtime_generation,
        firmware_generation: held.firmware_generation,
        policy_sha256: QUALIFIER_POLICY_SHA256,
        worker_generation: held.worker_generation,
        challenge: fresh()?,
    };
    Ok(plan)
}

/// The run binding of `binding`: a digest of its identity, epoch, journal and boot.
fn run_binding(binding: &WriterBinding) -> RunBinding {
    let mut digest = Sha256::new();
    digest.update(binding.identity);
    digest.update(binding.epoch.binding);
    digest.update(binding.epoch.number.to_be_bytes());
    digest.update(binding.journal);
    digest.update(binding.boot);
    RunBinding::new(digest.finalize().into(), binding.boot)
}

fn key(file: FileKey) -> (u64, u64) {
    (file.device, file.inode)
}

/// The row's journal identity equals the supervisor's journal `original` scope and `plan`
/// (X06 contract 4).
fn journal_identity(row: &QualifierAnchor, original: &Scope, plan: &Plan) -> bool {
    (row.host, row.boot, row.invocation) == (original.host, original.boot, original.invocation)
        && row.attempt == plan.attempt.0
        && row.claim == plan.claim
        && row.challenge == plan.challenge
        && row.worker_generation == plan.worker_generation
        && row.qemu == key(plan.qemu.file)
        && row.bios == key(plan.bios.file)
}

/// Durable absence of an existing row's descriptors (X06 contract 4). `proven` is the row
/// peer's proven teardown in this service invocation (case (b)); `predecessor_exit` is ADR
/// 0101's verified predecessor exit (case (c)).
fn absent(
    row: &QualifierAnchor,
    current: &Scope,
    route: AnchorRoute,
    proven: bool,
    predecessor_exit: bool,
) -> bool {
    if row.released_boot.is_some() {
        return true;
    }
    if row.boot != current.boot {
        // A new boot is decided only while P3 step 2 replays the open attempt, or by the P3
        // terminal settlement.
        return matches!(
            route,
            AnchorRoute::Terminal
                | AnchorRoute::Step {
                    open_replay: true,
                    ..
                }
        );
    }
    let predecessor = row.invocation != current.invocation && predecessor_exit;
    match route {
        AnchorRoute::Match => false,
        AnchorRoute::Terminal => predecessor,
        AnchorRoute::Step {
            peer, holds_none, ..
        } => {
            let row_peer = Peer {
                registration: row.peer_registration,
                generation: row.peer_generation,
            };
            (holds_none && peer == Some(row_peer)) || proven || predecessor
        }
    }
}

/// The anchor decision for any row of `plan.attempt`: no row is absent; an existing row must
/// match its journal record and be absent.
fn decide(
    row: Option<&QualifierAnchor>,
    original: &Scope,
    current: &Scope,
    plan: &Plan,
    route: AnchorRoute,
    predecessor_exit: bool,
) -> Result<()> {
    ensure!(
        current.valid() && current.host == original.host,
        "qualifier anchor scope"
    );
    let Some(row) = row else {
        return Ok(());
    };
    ensure!(
        journal_identity(row, original, plan),
        "qualifier anchor differs from its journal record"
    );
    let proven = proven_teardown(Peer {
        registration: row.peer_registration,
        generation: row.peer_generation,
    });
    ensure!(
        absent(row, current, route, proven, predecessor_exit),
        "qualifier anchor absence is not proven"
    );
    Ok(())
}

/// The service's qualifier custody over one held directory, one P1 writer incarnation and the
/// held qualifier assets.
pub(super) struct CustodyQualifier {
    custody: Weak<InstalledStorageCustody>,
    path: PathBuf,
    held: File,
    identity: (u64, u64),
    writer: [u8; 32],
    assets: HeldAssets,
    /// The single active plan, while its [`ActivePlan`] is held (X06 contract 0).
    active: Mutex<Option<(Plan, Weak<()>)>>,
    #[cfg(test)]
    verified_exit: Option<[u8; 16]>,
}

fn check_cutoff(cutoff: Instant) -> Result<()> {
    ensure!(Instant::now() < cutoff, "qualifier anchor cutoff elapsed");
    Ok(())
}

impl CustodyQualifier {
    fn predecessor_exit(&self, _original: &Scope) -> bool {
        #[cfg(test)]
        if self.verified_exit == Some(_original.invocation) {
            return true;
        }
        PREDECESSOR_EXIT_VERIFIED
    }
    /// The production constructor. Holds `directory` for `custody`'s P1 `writer`, and the
    /// staged QEMU and SeaBIOS assets beneath P0's held asset `anchor` for its plans. Refuses
    /// on any unverified pin or a staged budget that differs from the derived one.
    pub(super) fn hold(
        custody: Weak<InstalledStorageCustody>,
        directory: &Path,
        writer: [u8; 32],
        anchor: OwnedFd,
        pins: QualifierPins,
    ) -> Result<Self> {
        let held = open_directory(directory)?;
        let identity = identity(&held)?;
        let assets = HeldAssets::hold(anchor, pins)?;
        Ok(Self {
            custody,
            path: directory.to_path_buf(),
            held,
            identity,
            writer,
            assets,
            active: Mutex::new(None),
            #[cfg(test)]
            verified_exit: None,
        })
    }

    /// The named directory is still the held one, and the held one is unchanged.
    fn directory(&self, directory: &Path) -> Result<()> {
        ensure!(directory == self.path, "not the held qualifier directory");
        let named = open_directory(directory)?;
        ensure!(
            identity(&named)? == self.identity && identity(&self.held)? == self.identity,
            "qualifier directory substituted"
        );
        Ok(())
    }

    /// This incarnation's custody is live and its current writer session passes its store
    /// check.
    fn current_writer(&self) -> Result<()> {
        self.binding().map(drop)
    }

    fn custody(&self) -> Result<Arc<InstalledStorageCustody>> {
        self.custody.upgrade().context("storage custody retired")
    }

    /// The current writer passes its store check, and its binding.
    fn binding(&self) -> Result<(Arc<InstalledStorageCustody>, WriterBinding)> {
        let custody = self.custody()?;
        let bound = custody.bound.get().ok_or(UNCONFIRMED)?;
        ensure!(
            bound.writer.bootstrap_identity() == Some(self.writer),
            GateClosed
        );
        let binding = bound.writer.qualifier_binding()?;
        let checked = bound.store.read_only(|db| binding.check(db));
        ensure!(bound.writer.qualifier_binding()? == binding, GateClosed);
        checked?;
        Ok((custody, binding))
    }

    /// The active plan for `attempt`, while its holder keeps it active.
    fn active_plan(&self, attempt: AttemptId) -> Result<Plan> {
        let active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        match active.as_ref() {
            Some((plan, holder)) if holder.strong_count() > 0 && plan.attempt == attempt => {
                Ok(plan.clone())
            }
            _ => Err(anyhow!("no active qualifier plan for this attempt")),
        }
    }

    /// The asset answer's checks and the anchor row, in the contract 0 order.
    fn issue(
        &self,
        attempt: AttemptId,
        scope: &Scope,
        peer: Peer,
        cutoff: Instant,
    ) -> Result<AssetReply> {
        let plan = self.active_plan(attempt)?;
        self.assets.recheck()?;
        ensure!(
            self.assets.qemu.asset.file == plan.qemu.file
                && self.assets.bios.asset.file == plan.bios.file,
            "held qualifier assets differ from the active plan"
        );
        let generation = self.assets.inputs.worker_generation;
        ensure!(
            [
                plan.runtime_generation,
                plan.firmware_generation,
                plan.worker_generation
            ] == [generation; 3],
            "qualifier plan generation differs from the enrollment generation"
        );
        ensure!(scope.valid(), "qualifier asset scope");
        let (custody, writer) = self.binding()?;
        let row = QualifierAnchor {
            attempt: attempt.0,
            host: scope.host,
            boot: scope.boot,
            invocation: scope.invocation,
            claim: plan.claim,
            challenge: plan.challenge,
            worker_generation: plan.worker_generation,
            qemu: key(plan.qemu.file),
            bios: key(plan.bios.file),
            bootstrap: key(self.assets.bootstrap.asset.file),
            peer_registration: peer.registration,
            peer_generation: peer.generation,
            writer_journal: writer.journal,
            writer_binding: writer.epoch.binding,
            writer_epoch: u64::try_from(writer.epoch.number)?,
            released_boot: None,
        };
        let store = &custody.bound.get().ok_or(UNCONFIRMED)?.store;
        check_cutoff(cutoff)?;
        store.transact_exclusive(|db| {
            check_cutoff(cutoff)?;
            anchors::issue(db, &row)?;
            check_cutoff(cutoff)
        })?;
        let bootstrap = &self.assets.bootstrap.asset;
        Ok(AssetReply {
            attempt,
            bootstrap_closure: bootstrap.sha256,
            qemu_closure: self.assets.qualifier_closure,
            enrollment_generation: generation,
            distribution: self.assets.distribution.pin().distribution.to_owned(),
            bootstrap_length: bootstrap.size,
            bootstrap_verity_sha256: bootstrap.verity_sha256,
        })
    }
}

impl QualifierCustody for CustodyQualifier {
    fn journal_permit(&self, directory: &Path) -> Result<()> {
        self.directory(directory)?;
        self.current_writer()
    }

    fn plan(&self) -> Result<ActivePlan> {
        self.current_writer()?;
        self.assets.recheck()?;
        let plan = mint(&self.assets.inputs)?;
        let json = serde_json::to_vec(&plan)?;
        let active = Arc::new(());
        *self.active.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((plan, Arc::downgrade(&active)));
        Ok(ActivePlan {
            json,
            _active: active,
        })
    }

    fn writer_permit(&self, guard: &QualifierTurnoverGuard) -> Result<()> {
        let (_, binding) = self.binding()?;
        ensure!(run_binding(&binding) == guard.binding(), GateClosed);
        Ok(())
    }

    fn turnover_guard(&self, expected: Option<RunBinding>) -> Result<QualifierTurnoverGuard> {
        let custody = self.custody()?;
        let shared = custody
            .bound
            .get()
            .ok_or(UNCONFIRMED)?
            .writer
            .qualifier_shared()?;
        let (_, binding) = self.binding()?;
        let binding = run_binding(&binding);
        ensure!(expected.is_none_or(|run| run == binding), GateClosed);
        Ok(QualifierTurnoverGuard::new(shared, binding))
    }

    fn qualifier_assets(
        &self,
        attempt: AttemptId,
        scope: &Scope,
        peer: Peer,
        cutoff: Instant,
    ) -> Result<(Vec<u8>, Vec<OwnedFd>)> {
        let reply = self.issue(attempt, scope, peer, cutoff)?;
        check_cutoff(cutoff)?;
        let rights = [&self.assets.qemu, &self.assets.bios, &self.assets.bootstrap]
            .into_iter()
            .map(HeldAsset::reopen)
            .collect::<Result<Vec<_>>>()?;
        Ok((serde_json::to_vec(&reply)?, rights))
    }

    fn reconcile_anchors(
        &self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        route: AnchorRoute,
    ) -> Result<()> {
        let (custody, _) = self.binding()?;
        let store = &custody.bound.get().ok_or(UNCONFIRMED)?.store;
        let row = store.read_only(|db| anchors::get(db, plan.attempt.0))?;
        if matches!(route, AnchorRoute::Match) {
            ensure!(
                row.is_some_and(
                    |row| row.released_boot.is_none() && journal_identity(&row, original, plan)
                ),
                "issued anchor journal mismatch"
            );
            return Ok(());
        }
        decide(
            row.as_ref(),
            original,
            current,
            plan,
            route,
            self.predecessor_exit(original),
        )
    }

    fn release_anchors(
        &self,
        original: &Scope,
        current: &Scope,
        plan: &Plan,
        route: AnchorRoute,
        cutoff: Instant,
    ) -> Result<()> {
        let (custody, _) = self.binding()?;
        let store = &custody.bound.get().ok_or(UNCONFIRMED)?.store;
        ensure!(
            !matches!(route, AnchorRoute::Match),
            "read-only anchor match"
        );
        check_cutoff(cutoff)?;
        store.transact_exclusive(|db| {
            check_cutoff(cutoff)?;
            let row = anchors::get(db, plan.attempt.0)?;
            if matches!(route, AnchorRoute::Terminal) {
                ensure!(row.is_some(), "terminal anchor disappeared");
            }
            decide(
                row.as_ref(),
                original,
                current,
                plan,
                route,
                self.predecessor_exit(original),
            )?;
            if row.is_some_and(|row| row.released_boot.is_none()) {
                check_cutoff(cutoff)?;
                ensure!(
                    anchors::release(db, plan.attempt.0, current.boot)?,
                    "qualifier anchor release"
                );
            }
            check_cutoff(cutoff)
        })
    }
}

#[cfg(test)]
#[path = "qualifier/tests.rs"]
mod tests;
