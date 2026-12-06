use super::{
    Accelerator, DirectoryEntry, LaunchError, Owner, PrivateEndpoints, TestBoot, checked_path,
    trusted_ancestors,
};
use crate::vm::{
    ArtifactEvidence, VmPolicy, linux_kvm::KvmDeviceEvidence, linux_storage::BootFiles,
    paths::ArtifactPin, qemu_img::CLUSTER, runtime::linux_test::check_preflight,
};
use anyhow::{Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Seek},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::Path,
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

impl BootInputs<'_> {
    pub(in crate::vm) fn prepare(
        &self,
        policy: VmPolicy,
        slot: &Path,
        files: &BootFiles,
        golden_path: &Path,
        golden: ArtifactEvidence,
        image_budget: u64,
    ) -> Result<PreparedTest> {
        let owner = self.owner;
        check_preflight(self.kvm, owner)?;
        let boot = &self.boot;
        let endpoints = boot.validate_paths(policy).map_err(recipe_error)?;
        endpoints.check(owner, &inspect).map_err(recipe_error)?;
        check_media_paths(boot, slot, golden_path).map_err(recipe_error)?;

        let mut image = open_asset(boot.image, owner).map_err(recipe_error)?;
        let mut code = open_asset(boot.code, owner).map_err(recipe_error)?;
        for (file, pin, ceiling) in [
            (&mut image, self.pins.image, 512 * 1024 * 1024),
            (&mut code, self.pins.code, 16 * 1024 * 1024),
        ] {
            verify_pin(file, pin, ceiling).map_err(recipe_error)?;
        }
        let name = golden_path
            .to_str()
            .ok_or_else(|| recipe_error(LaunchError::Path))?;
        let file = open_asset(name, owner).map_err(recipe_error)?;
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
            virtual_bytes
                .checked_add(files.vars.metadata()?.len())
                .is_some_and(|bytes| bytes <= image_budget),
            "Linux TEST media exceed the retained image budget"
        );
        check_preflight(self.kvm, owner)?;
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

fn open_asset(path: &str, owner: Owner) -> Result<File, LaunchError> {
    checked_path(path)?;
    trusted_ancestors(path, owner, &inspect)?;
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
    if !held.is_file()
        || held.dev() != named.dev()
        || held.ino() != named.ino()
        || held.mode() & 0o6022 != 0
        || (held.uid() != 0 && held.uid() != owner.uid)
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
mod tests {
    use super::*;

    #[test]
    fn requires_all_three_names_below_the_exact_preparation_slot() {
        let mut boot = super::super::tests::boot();
        let slot = Path::new("/srv/quota/prepare-01010101010101010101010101010101");
        let golden = Path::new(boot.golden.unwrap());
        boot.disk = "/srv/quota/prepare-01010101010101010101010101010101/disk.qcow2";
        boot.vars = "/srv/quota/prepare-01010101010101010101010101010101/vars.fd";
        boot.seed = "/srv/quota/prepare-01010101010101010101010101010101/cidata.iso";
        assert_eq!(check_media_paths(&boot, slot, golden), Ok(()));
        assert_eq!(
            check_media_paths(&boot, Path::new("/srv/quota"), golden),
            Err(LaunchError::Path)
        );
        boot.seed = boot.vars;
        assert_eq!(
            check_media_paths(&boot, slot, golden),
            Err(LaunchError::Path)
        );
    }
}
