use std::{
    fs::File,
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt},
    },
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
        let image_identity = check_held(&image, &expected_image).ok_or(Failure::ImageCustody)?;
        let firmware_identity =
            check_held(&firmware, &expected_firmware).ok_or(Failure::FirmwareCustody)?;
        if firmware_identity == image_identity {
            return Err(Failure::FirmwareCustody);
        }
        if !expected_image
            .pin
            .verify(from_start(&image), super::MAX_IMAGE)
            .unwrap_or(false)
        {
            return Err(Failure::ImagePin);
        }
        if !expected_firmware
            .pin
            .verify(from_start(&firmware), super::MAX_FIRMWARE)
            .unwrap_or(false)
        {
            return Err(Failure::FirmwarePin);
        }
        Ok(Self {
            image,
            firmware,
            image_identity,
        })
    }
}

pub(super) fn check_held(file: &File, expected: &EnrolledAsset<'_>) -> Option<FileIdentity> {
    let measured = inspect(file)?;
    (measured == expected.evidence()?).then_some(measured.identity)
}

struct AtOffset<'a> {
    file: &'a File,
    offset: u64,
}

impl Read for AtOffset<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.file.read_at(buf, self.offset)?;
        self.offset = self
            .offset
            .checked_add(u64::try_from(count).map_err(io::Error::other)?)
            .ok_or_else(|| io::Error::other("asset offset overflow"))?;
        Ok(count)
    }
}

/// Reads an anchored file without affecting the open description shared
/// with the child.
pub(in crate::vm) fn from_start(file: &File) -> impl Read + '_ {
    AtOffset { file, offset: 0 }
}

fn identity(file: &File) -> Option<FileIdentity> {
    let metadata = file.metadata().ok()?;
    metadata.is_file().then(|| FileIdentity {
        volume: metadata.dev(),
        file: u128::from(metadata.ino()).to_le_bytes(),
    })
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

/// The fs-verity SHA-256 digest of a held read-only regular file, for the D2-2 launch
/// controller's B1 asset pin. `None` when the file has no fs-verity or is not read-only.
pub(crate) fn measure_verity(file: &File) -> Option<[u8; 32]> {
    inspect(file).map(|evidence| evidence.verity_sha256)
}

fn inspect(file: &File) -> Option<AssetEvidence> {
    let identity = identity(file)?;
    let fd = file.as_raw_fd();
    // SAFETY: file holds fd open and F_GETFL takes no additional argument.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || flags & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY {
        return None;
    }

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
    use std::io::{Seek, SeekFrom, Write};

    #[test]
    fn held_asset_reads_start_at_zero_without_disturbing_the_child_offset() {
        let mut original = tempfile::tempfile().unwrap();
        original.write_all(b"firmware").unwrap();
        original.seek(SeekFrom::Start(5)).unwrap();
        let mut inherited = original.try_clone().unwrap();
        let mut asset = Vec::new();
        from_start(&original).read_to_end(&mut asset).unwrap();
        assert_eq!(asset, b"firmware");
        assert_eq!(inherited.stream_position().unwrap(), 5);
    }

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
