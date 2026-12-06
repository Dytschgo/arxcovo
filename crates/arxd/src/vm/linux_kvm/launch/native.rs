use super::{
    Accelerator, DirectoryEntry, LaunchError, Owner, PrivateEndpoints, TestBoot, checked_path,
    trusted_ancestors,
};
use crate::vm::{
    ArtifactEvidence, VmPolicy, linux_kvm::KvmDeviceEvidence, linux_storage::BootFiles,
    paths::ArtifactPin, qemu_img::CLUSTER, runtime::linux_test::check_preflight,
    template::linux_prepare::linked_media_fits,
};
use anyhow::{Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Seek},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::Path,
    time::Instant,
};

pub(in crate::vm) struct AssetPins {
    pub image: ArtifactPin,
    pub code: ArtifactPin,
}

/// This recipe is a diagnostic product of preflight. It carries no child
/// dispatch or lease authority.
pub(in crate::vm) struct PreparedTest {
    pub image: String,
    pub argv: Vec<String>,
    endpoints: PrivateEndpoints,
}

impl PreparedTest {
    pub(in crate::vm) fn qmp_path(&self) -> &str {
        &self.endpoints.qmp
    }

    pub(in crate::vm) fn guest_path(&self) -> &str {
        &self.endpoints.guest
    }
}

pub(in crate::vm) struct BootInputs<'a> {
    pub anchor: &'a Path,
    pub owner: Owner,
    pub kvm: &'a KvmDeviceEvidence,
    pub boot: TestBoot<'a>,
    pub pins: AssetPins,
}

#[derive(Clone, Copy)]
pub(in crate::vm) struct RecipeMedia<'a> {
    pub slot: &'a Path,
    pub files: &'a BootFiles,
    pub golden_path: &'a Path,
    pub golden: ArtifactEvidence,
    pub image_budget: u64,
}

impl BootInputs<'_> {
    pub(in crate::vm) fn prepare(
        &self,
        policy: VmPolicy,
        media: RecipeMedia<'_>,
    ) -> Result<PreparedTest> {
        self.prepare_observing(
            policy,
            media,
            &inspect,
            &std::convert::identity,
            Instant::now,
        )
    }

    fn prepare_observing(
        &self,
        policy: VmPolicy,
        media: RecipeMedia<'_>,
        inspect: &impl Fn(&str) -> Result<Option<DirectoryEntry>, LaunchError>,
        observed_uid: &impl Fn(u32) -> u32,
        now: impl Fn() -> Instant,
    ) -> Result<PreparedTest> {
        let RecipeMedia {
            slot,
            files,
            golden_path,
            golden,
            image_budget,
        } = media;
        let owner = self.owner;
        check_preflight(self.kvm, owner, now())?;
        let boot = &self.boot;
        let endpoints = boot.validate_paths(policy).map_err(recipe_error)?;
        endpoints.check(owner, inspect).map_err(recipe_error)?;
        check_media_paths(boot, slot, golden_path).map_err(recipe_error)?;

        let mut image =
            open_asset(boot.image, owner, inspect, observed_uid).map_err(recipe_error)?;
        let mut code = open_asset(boot.code, owner, inspect, observed_uid).map_err(recipe_error)?;
        for (asset, file, pin, ceiling) in [
            ("executable", &mut image, self.pins.image, 512 * 1024 * 1024),
            ("firmware", &mut code, self.pins.code, 16 * 1024 * 1024),
        ] {
            verify_pin(file, pin, ceiling)
                .map_err(|error| anyhow::anyhow!("Linux TEST {asset} pin refused: {error:?}"))?;
        }
        let name = golden_path
            .to_str()
            .ok_or_else(|| recipe_error(LaunchError::Path))?;
        let file = open_asset(name, owner, inspect, observed_uid).map_err(recipe_error)?;
        let meta = file.metadata()?;
        ensure!(
            meta.dev() == golden.identity.volume
                && u128::from(meta.ino()).to_le_bytes() == golden.identity.file,
            "Linux TEST golden descriptor changed"
        );
        // Enrollment already verified the exact sealed golden's content.
        let virtual_bytes = boot
            .check_disks(
                &read_header(&files.disk)?,
                Some(&read_header(&file)?),
                policy,
            )
            .map_err(recipe_error)?;
        ensure!(
            linked_media_fits(virtual_bytes, files.vars.metadata()?.len(), image_budget),
            "Linux TEST media exceed the retained image budget"
        );
        check_preflight(self.kvm, owner, now())?;
        Ok(PreparedTest {
            image: boot.image.to_owned(),
            argv: boot.argv(&endpoints, Accelerator::Kvm),
            endpoints,
        })
    }
}

fn check_media_paths(boot: &TestBoot<'_>, slot: &Path, golden: &Path) -> Result<(), LaunchError> {
    for (display, leaf) in [
        (boot.disk, "disk.qcow2"),
        (boot.vars, "vars.fd"),
        (boot.seed, "cidata.iso"),
    ] {
        if Path::new(display) != slot.join(leaf) {
            return Err(LaunchError::Path);
        }
    }
    if boot.golden.map(Path::new) != Some(golden) {
        return Err(LaunchError::Path);
    }
    Ok(())
}

fn recipe_error(error: LaunchError) -> anyhow::Error {
    anyhow::anyhow!("Linux TEST recipe refused: {error:?}")
}

fn verify_pin(file: &mut File, pin: ArtifactPin, limit: u64) -> Result<(), LaunchError> {
    if !pin
        .verify(&mut *file, limit)
        .map_err(|_| LaunchError::Asset)?
    {
        return Err(LaunchError::Asset);
    }
    file.rewind().map_err(|_| LaunchError::Asset)
}

fn inspect(path: &str) -> Result<Option<DirectoryEntry>, LaunchError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(DirectoryEntry {
            directory: meta.is_dir(),
            uid: meta.uid(),
            mode: meta.mode(),
        })),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(LaunchError::Path),
    }
}

fn open_asset(
    path: &str,
    owner: Owner,
    inspect: &impl Fn(&str) -> Result<Option<DirectoryEntry>, LaunchError>,
    observed_uid: &impl Fn(u32) -> u32,
) -> Result<File, LaunchError> {
    checked_path(path)?;
    trusted_ancestors(path, owner, inspect)?;
    let named = fs::symlink_metadata(path).map_err(|_| LaunchError::Asset)?;
    if !named.is_file() {
        return Err(LaunchError::Asset);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|_| LaunchError::Asset)?;
    let held = file.metadata().map_err(|_| LaunchError::Asset)?;
    let held_uid = observed_uid(held.uid());
    if !held.is_file()
        || held.dev() != named.dev()
        || held.ino() != named.ino()
        || held.mode() & 0o6022 != 0
        || (held_uid != 0 && held_uid != owner.uid)
    {
        return Err(LaunchError::Asset);
    }
    Ok(file)
}

fn read_header(file: &File) -> io::Result<Vec<u8>> {
    let mut cluster = vec![0; CLUSTER];
    file.read_exact_at(&mut cluster, 0)?;
    Ok(cluster)
}

#[cfg(test)]
#[path = "native_tests.rs"]
pub(in crate::vm) mod tests;
