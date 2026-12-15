//! The production `QualifierCustody` (ADR 0100 Step 3c-2, L1142–1152). Every journal permit
//! re-checks the service's held `linux-test-qualifier` directory (name, inode and mount) and
//! that this incarnation's current writer session still passes its store check; every plan
//! is minted afresh (attempt, claim and challenge) from held qualifier assets.
//!
//! The `qemu` and `SeaBIOS` assets are B3 inputs held under the stage's guest asset anchor. Stage
//! v3 custody pins carry no held asset digests or worker generations yet, so production
//! custody holds no assets and `plan()` refuses (fail closed) until that custody exists;
//! qualification then journals and spawns nothing. Linux paths are **unverified on real
//! hardware**.
#![forbid(unsafe_code)]

use super::InstalledStorageCustody;
use crate::vm::{
    linux_installed::QualifierCustody,
    linux_kvm_seccomp::QUALIFIER_POLICY_SHA256,
    linux_kvm_worker::{Asset, AttemptId, Limits, Plan},
};
use anyhow::{Context, Result, anyhow, ensure};
use rustix::fs::{AtFlags, Mode, OFlags, StatxFlags, openat, statx};
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::Weak,
};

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

/// The held B3 qualifier assets and the designated probe's charge and limits a plan binds.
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

/// A fresh nonzero token.
fn fresh() -> Result<[u8; 16]> {
    let mut token = [0; 16];
    getrandom::fill(&mut token).map_err(|e| anyhow!("random: {e}"))?;
    token[0] |= 1;
    Ok(token)
}

/// One paused-qualifier plan from `held`, with a fresh attempt, claim and challenge.
pub(super) fn mint(held: &HeldPlanInputs) -> Result<Vec<u8>> {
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
    Ok(serde_json::to_vec(&plan)?)
}

/// The service's qualifier custody over one held directory and one P1 writer incarnation.
pub(super) struct CustodyQualifier {
    custody: Weak<InstalledStorageCustody>,
    path: PathBuf,
    held: File,
    identity: (u64, u64),
    writer: [u8; 32],
    assets: Option<HeldPlanInputs>,
}

impl CustodyQualifier {
    /// Holds `directory` for `custody`'s P1 `writer`. Production custody holds no qualifier
    /// assets yet (B3), so its plans refuse.
    pub(super) fn hold(
        custody: Weak<InstalledStorageCustody>,
        directory: &Path,
        writer: [u8; 32],
    ) -> Result<Self> {
        Self::with_assets(custody, directory, writer, None)
    }

    pub(super) fn with_assets(
        custody: Weak<InstalledStorageCustody>,
        directory: &Path,
        writer: [u8; 32],
        assets: Option<HeldPlanInputs>,
    ) -> Result<Self> {
        let held = open_directory(directory)?;
        let identity = identity(&held)?;
        Ok(Self {
            custody,
            path: directory.to_path_buf(),
            held,
            identity,
            writer,
            assets,
        })
    }

    /// The named directory is still the held one, and the held one unchanged.
    fn directory(&self, directory: &Path) -> Result<()> {
        ensure!(directory == self.path, "not the held qualifier directory");
        let named = open_directory(directory)?;
        ensure!(
            identity(&named)? == self.identity && identity(&self.held)? == self.identity,
            "qualifier directory substituted"
        );
        Ok(())
    }
}

impl QualifierCustody for CustodyQualifier {
    fn journal_permit(&self, directory: &Path) -> Result<()> {
        self.directory(directory)?;
        self.custody
            .upgrade()
            .context("storage custody retired")?
            .current_writer(self.writer)
    }

    fn plan(&self) -> Result<Vec<u8>> {
        let held = self
            .assets
            .as_ref()
            .context("qualifier assets are not held in custody until B3")?;
        self.custody
            .upgrade()
            .context("storage custody retired")?
            .current_writer(self.writer)?;
        mint(held)
    }
}

#[cfg(test)]
#[path = "qualifier/tests.rs"]
mod tests;
