//! Sealed seed, VARS and linked image from the protected provisioning endpoint.
#![forbid(unsafe_code)]

use super::{UNCONFIRMED, operations, resource::Ticket};
use crate::vm::{
    InstalledCreatePlan,
    linux_storage::clone::writer::Allocation,
    paths::ArtifactPin,
    qemu_img::{CLUSTER, inspect_header_name},
    template::linux_prepare::linked_media_fits,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    os::{fd::OwnedFd, unix::fs::FileExt},
    path::Path,
    time::Instant,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    pub(super) ticket: Ticket,
    pub(super) allocation: Allocation,
    pub(super) golden: [ArtifactPin; 2],
    pub(super) pins: [ArtifactPin; 3],
}

pub(in super::super) struct Inputs {
    pub(in super::super) golden: [ArtifactPin; 2],
    pub(in super::super) pins: [ArtifactPin; 3],
    pub(in super::super) files: [OwnedFd; 3],
}

impl Inputs {
    pub(in super::super) fn check(
        &self,
        plan: &InstalledCreatePlan,
        golden: [ArtifactPin; 2],
        backing: &Path,
        by: Instant,
    ) -> Result<()> {
        let [seed, vars, disk] = self.pins;
        ensure!(
            self.golden == golden
                && seed.size <= 64 * 1024 * 1024
                && vars.size <= 64 * 1024 * 1024
                && vars == golden[1]
                && disk
                    .size
                    .checked_add(vars.size)
                    .is_some_and(|size| size <= plan.disk.images)
                && seed
                    .size
                    .checked_add(vars.size)
                    .and_then(|size| size.checked_add(disk.size))
                    .is_some_and(|size| Some(size) <= plan.disk.total()),
            UNCONFIRMED
        );
        for (fd, pin) in self.files.iter().zip(self.pins) {
            ensure!(pin.size > 0 && pin.sha256 != [0; 32], UNCONFIRMED);
            operations::validate_sealed(fd, pin.size)?;
            operations::check_digest(&File::from(fd.try_clone()?), pin.size, pin.sha256, by)?;
        }
        let mut header = vec![0; CLUSTER];
        File::from(self.files[2].try_clone()?).read_exact_at(&mut header, 0)?;
        let virtual_bytes =
            inspect_header_name(&header, Some(backing.to_str().ok_or(UNCONFIRMED)?))
                .map_err(|_| UNCONFIRMED)?;
        ensure!(
            virtual_bytes.is_multiple_of(512)
                && linked_media_fits(virtual_bytes, vars.size, plan.disk.images),
            UNCONFIRMED
        );
        Ok(())
    }
}
