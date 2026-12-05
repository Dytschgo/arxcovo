use std::{
    fs::File,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};

use super::{ArtifactPin, AssetEvidence, Failure, FileIdentity, PinnedAssets};

/// Expected pins and a live identity anchor supplied by protected enrollment.
/// The anchor must have been opened beneath the trusted asset root. Keeping it
/// open through this check prevents inode reuse between enrollment and handoff.
pub(in crate::vm) struct EnrolledAsset<'a> {
    pub(in crate::vm) anchor: &'a File,
    pub(in crate::vm) pin: ArtifactPin,
    pub(in crate::vm) verity_sha256: [u8; 32],
}

impl EnrolledAsset<'_> {
    fn evidence(&self) -> Option<AssetEvidence> {
        Some(AssetEvidence {
            identity: identity(self.anchor)?,
            verity_sha256: self.verity_sha256,
        })
    }
}

impl PinnedAssets<File> {
    /// Prepare both original handles before starting the qualification clock.
    /// Refuse if the kernel cannot prove fs-verity on either descriptor.
    pub(in crate::vm) fn verify_held(
        (image, expected_image): (File, EnrolledAsset<'_>),
        (firmware, expected_firmware): (File, EnrolledAsset<'_>),
    ) -> Result<Self, Failure> {
        Self::verify(
            (
                image,
                expected_image.pin,
                expected_image.evidence().ok_or(Failure::ImageCustody)?,
            ),
            (
                firmware,
                expected_firmware.pin,
                expected_firmware
                    .evidence()
                    .ok_or(Failure::FirmwareCustody)?,
            ),
            inspect,
        )
    }
}

fn identity(file: &File) -> Option<FileIdentity> {
    let metadata = file.metadata().ok()?;
    metadata.is_file().then(|| FileIdentity {
        volume: metadata.dev(),
        file: u128::from(metadata.ino()).to_le_bytes(),
    })
}

fn inspect(file: &File) -> Option<AssetEvidence> {
    let identity = identity(file)?;
    let fd = file.as_raw_fd();
    // SAFETY: file holds fd open and F_GETFL takes no additional argument.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || flags & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY {
        return None;
    }

    #[repr(C)]
    struct VerityDigest {
        header: [u16; 2],
        bytes: [u8; 32],
    }
    // linux/fsverity.h encodes only the fixed, two-u16 header in the request.
    const MEASURE_VERITY: libc::Ioctl = libc::_IOWR::<[u16; 2]>(b'f' as u32, 134);
    const SHA256: u16 = 1;
    const SHA256_SIZE: u16 = 32;
    let mut digest = VerityDigest {
        header: [0, SHA256_SIZE],
        bytes: [0; SHA256_SIZE as usize],
    };
    // SAFETY: fd is live and digest has writable storage for the fixed header
    // and the 32 bytes advertised in its size field.
    if unsafe { libc::ioctl(fd, MEASURE_VERITY, &raw mut digest) } != 0
        || digest.header != [SHA256, SHA256_SIZE]
    {
        return None;
    }
    Some(AssetEvidence {
        identity,
        verity_sha256: digest.bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    #[test]
    fn read_only_descriptor_with_matching_identity_and_bytes_still_needs_verity() {
        fn asset(bytes: &[u8]) -> (tempfile::NamedTempFile, ArtifactPin) {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            file.write_all(bytes).unwrap();
            let pin = ArtifactPin {
                size: bytes.len().try_into().unwrap(),
                sha256: Sha256::digest(bytes).into(),
            };
            (file, pin)
        }

        let (image, image_pin) = asset(b"test executable");
        let (firmware, firmware_pin) = asset(b"test firmware");
        let held_image = File::open(image.path()).unwrap();
        let held_firmware = File::open(firmware.path()).unwrap();
        assert_eq!(identity(image.as_file()), identity(&held_image));
        assert!(image_pin.verify(&held_image, image_pin.size).unwrap());
        let result = PinnedAssets::verify_held(
            (
                held_image,
                EnrolledAsset {
                    anchor: image.as_file(),
                    pin: image_pin,
                    verity_sha256: image_pin.sha256,
                },
            ),
            (
                held_firmware,
                EnrolledAsset {
                    anchor: firmware.as_file(),
                    pin: firmware_pin,
                    verity_sha256: firmware_pin.sha256,
                },
            ),
        );
        assert_eq!(result.err(), Some(Failure::ImageCustody));
    }
}
