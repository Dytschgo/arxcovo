//! Byte pins for reviewed QEMU distribution candidates. Validation of these
//! bytes does not confer authority or prove what a child loaded or opened.
//! The enrolled Arch profile and distribution-aware QMP handshakes are
//! inputs to Linux lifecycle integration, including pause-only qualification.

use super::{
    paths::ArtifactPin,
    public_egress::{STOCK_QEMU_1113, STOCK_RECEIPT_1113_SHA256, hex32},
};
use std::{collections::BTreeMap, io::Read};

const MAX_PAYLOAD_FILE: u64 = 512 * 1024 * 1024;

pub const STOCK_ID: &str = "qemu-11.1.3-windows-x64";
pub const WITNESSED_ID: &str = "qemu-11.1.3-arx-witness-1-windows-x64";
pub const WIRE_VERSION: u16 = 1;
pub const OPEN_TABLE_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DistributionPin {
    pub receipt: ArtifactPin,
    pub manifest: ArtifactPin,
    pub system: ArtifactPin,
    pub image: ArtifactPin,
    pub payload_files: usize,
}

pub const STOCK: DistributionPin = DistributionPin {
    receipt: ArtifactPin {
        size: 7_438,
        sha256: STOCK_RECEIPT_1113_SHA256,
    },
    manifest: ArtifactPin {
        size: 11_915,
        sha256: hex32("f1cf73c8ecae163e31467a3985fc13749aee1f12a8747756eb136108a1015759"),
    },
    system: STOCK_QEMU_1113,
    image: ArtifactPin {
        size: 2_520_350,
        sha256: hex32("0765417c097a7d9d7ddf5b0bf7cdb4ab033d11767d3839005111e367862a0f9f"),
    },
    payload_files: 136,
};

pub const WITNESSED: DistributionPin = DistributionPin {
    receipt: ArtifactPin {
        size: 2_654,
        sha256: hex32("c973a55e5b95c2566dad90c40c41df0bcb2125bb20b28988d78548c24d4290aa"),
    },
    manifest: ArtifactPin {
        size: 12_688,
        sha256: hex32("e92ea4db73882d24012b78738d92e1ba3322dcdd990b26bdc7724fbe22e7e2a5"),
    },
    system: ArtifactPin {
        size: 26_738_700,
        sha256: hex32("d8f79194626a610a463eb41ca4615b570d00fb56f46ba5904bb6eab818aa5b4d"),
    },
    image: ArtifactPin {
        size: 2_522_341,
        sha256: hex32("69311654a4c66ce4e2c8cc6cec71e7a84b63d15b738b2bfc4a19c85193224fe1"),
    },
    payload_files: 135,
};

#[must_use]
pub const fn distribution_pin(id: &str) -> Option<DistributionPin> {
    match id.as_bytes() {
        // Keep identification exact. Production still selects its own profile.
        b"qemu-11.1.3-windows-x64" => Some(STOCK),
        b"qemu-11.1.3-arx-witness-1-windows-x64" => Some(WITNESSED),
        _ => None,
    }
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxDistributionPin {
    pub distribution: &'static str,
    pub package: &'static str,
    pub package_release: &'static str,
    pub machine: &'static str,
    pub accelerator: &'static str,
    pub qmp_version: [u16; 3],
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
pub const ARCH_LINUX_X86_64_KVM: LinuxDistributionPin = LinuxDistributionPin {
    distribution: "qemu-11.1.4-1-arch-linux-x86_64",
    package: "qemu-system-x86",
    package_release: "11.1.4-1",
    machine: "pc-q35-11.1",
    accelerator: "kvm",
    qmp_version: [11, 1, 4],
};

/// Arch Linux Archive snapshot `2026-10-22` `qemu-system-x86 11.1.2-1`.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
pub const ARCH_LINUX_X86_64_KVM_11_1_2: LinuxDistributionPin = LinuxDistributionPin {
    distribution: "qemu-11.1.2-1-arch-linux-x86_64",
    package: "qemu-system-x86",
    package_release: "11.1.2-1",
    machine: "pc-q35-11.1",
    accelerator: "kvm",
    qmp_version: [11, 1, 2],
};

/// Reviewed bytes of `qemu-system-x86-11.1.2-1-x86_64.pkg.tar.zst` from the
/// Arch Linux Archive `2026-10-22` snapshot. Enrollment review evidence only:
/// the enrolled receipt digest and held asset custody remain the runtime
/// authority.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
pub const ARCH_LINUX_X86_64_KVM_11_1_2_PACKAGE: ArtifactPin = ArtifactPin {
    size: 6_805_790,
    sha256: hex32("4207178fd53c7cb134d2d11639b873fdd3f8cc5d06aec67816d842a549752a1e"),
};

/// Reviewed `usr/bin/qemu-system-x86_64` extracted from
/// [`ARCH_LINUX_X86_64_KVM_11_1_2_PACKAGE`].
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
pub const ARCH_LINUX_X86_64_KVM_11_1_2_SYSTEM: ArtifactPin = ArtifactPin {
    size: 28_944_632,
    sha256: hex32("a2250f5e2b3b07c754473c0817df1cccf6c3c2443fc616dc474c4c311fa6ef1c"),
};

/// The exact enrolled Linux distributions. Nothing outside this list is
/// accepted, including other Arch package releases of the same upstream.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
const ENROLLED_LINUX: [LinuxDistributionPin; 2] =
    [ARCH_LINUX_X86_64_KVM, ARCH_LINUX_X86_64_KVM_11_1_2];

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
fn enrolled_linux(distribution: &str) -> Option<LinuxDistributionPin> {
    ENROLLED_LINUX
        .into_iter()
        .find(|pin| pin.distribution == distribution)
}

/// A profile selected by matching the owner-enrolled distribution receipt.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnrolledLinuxDistribution(LinuxDistributionPin);

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
impl EnrolledLinuxDistribution {
    /// The authenticated service has already matched its enrolled receipt. Only
    /// an exact supported profile may be returned to its installed actor.
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(in crate::vm) fn from_service_profile(
        profile: &super::linux_installed::ServiceProfile,
    ) -> Option<Self> {
        enrolled_linux(profile.name()).map(Self)
    }

    /// Match the complete receipt to the size and digest from trusted
    /// enrollment, then check its distribution, package, release, machine
    /// and accelerator fields. Additional receipt fields are covered by
    /// the digest. The caller verifies custody of the installed assets.
    #[must_use]
    pub fn from_receipt(approved_receipt: Option<ArtifactPin>, receipt: &[u8]) -> Option<Self> {
        #[derive(serde::Deserialize)]
        struct Receipt<'a> {
            distribution: &'a str,
            package: &'a str,
            package_release: &'a str,
            machine: &'a str,
            accelerator: &'a str,
        }

        let approved = approved_receipt?;
        if !approved.verify(receipt, approved.size).ok()?
            || receipt.trim_ascii_start().first() != Some(&b'{')
        {
            return None;
        }
        let actual: Receipt<'_> = serde_json::from_slice(receipt).ok()?;
        let pin = enrolled_linux(actual.distribution)?;
        (actual.package == pin.package
            && actual.package_release == pin.package_release
            && actual.machine == pin.machine
            && actual.accelerator == pin.accelerator)
            .then_some(Self(pin))
    }

    #[must_use]
    pub const fn pin(self) -> LinuxDistributionPin {
        self.0
    }
}

/// Validate both metadata files before interpreting manifest rows. Names in
/// this version come exclusively from the pinned manifest. The caller is
/// responsible for a held relative open and exhaustive directory inventory.
#[must_use]
pub fn witnessed_payload<'a>(
    receipt: &[u8],
    manifest: &'a [u8],
) -> Option<BTreeMap<&'a str, ArtifactPin>> {
    witness_metadata(WITNESSED, receipt, manifest)
}

fn witness_metadata<'a>(
    pin: DistributionPin,
    receipt: &[u8],
    manifest: &'a [u8],
) -> Option<BTreeMap<&'a str, ArtifactPin>> {
    if !pin.receipt.verify(receipt, pin.receipt.size).ok()?
        || !pin.manifest.verify(manifest, pin.manifest.size).ok()?
    {
        return None;
    }

    let mut files = BTreeMap::new();
    for line in std::str::from_utf8(manifest).ok()?.lines() {
        let (fields, path) = line.split_once("  ")?;
        let (size, digest) = fields.split_once(' ')?;
        let size = size.parse().ok()?;
        if !(1..=MAX_PAYLOAD_FILE).contains(&size) {
            return None;
        }
        let mut sha256 = [0; 32];
        hex::decode_to_slice(digest, &mut sha256).ok()?;
        if files.insert(path, ArtifactPin { size, sha256 }).is_some() {
            return None;
        }
    }
    if files.len() != pin.payload_files
        || files.get("qemu-system-x86_64.exe") != Some(&pin.system)
        || files.get("qemu-img.exe") != Some(&pin.image)
    {
        return None;
    }

    Some(files)
}

/// Verify each manifest member using a caller-supplied held reader.
pub fn verify_payload<R: Read>(
    files: &BTreeMap<&str, ArtifactPin>,
    mut held_file: impl FnMut(&str) -> Option<R>,
) -> bool {
    files.iter().all(|(name, pin)| {
        held_file(name).is_some_and(|file| matches!(pin.verify(file, MAX_PAYLOAD_FILE), Ok(true)))
    })
}

#[cfg(test)]
pub(super) fn test_linux_distribution() -> EnrolledLinuxDistribution {
    use sha2::{Digest, Sha256};

    const RECEIPT: &[u8] = br#"{
        "distribution":"qemu-11.1.4-1-arch-linux-x86_64",
        "package":"qemu-system-x86","package_release":"11.1.4-1",
        "machine":"pc-q35-11.1","accelerator":"kvm"
    }"#;
    EnrolledLinuxDistribution::from_receipt(
        Some(ArtifactPin {
            size: RECEIPT.len().try_into().unwrap(),
            sha256: Sha256::digest(RECEIPT).into(),
        }),
        RECEIPT,
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn bytes_pin(bytes: &[u8]) -> ArtifactPin {
        ArtifactPin {
            size: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        }
    }

    #[test]
    fn metadata_and_payload_require_exact_bytes() {
        let receipt = b"fixture receipt";
        let system = &b"fixture system"[..];
        let image = &b"fixture image"[..];
        let firmware = &b"fixture rom"[..];
        let entries = [
            ("qemu-system-x86_64.exe", system),
            ("qemu-img.exe", image),
            ("share/QEMU,tcx.bin", firmware),
        ];
        let mut manifest = String::new();
        for (name, bytes) in entries {
            let _ = std::fmt::Write::write_fmt(
                &mut manifest,
                format_args!(
                    "{} {}  {name}\n",
                    bytes.len(),
                    hex::encode(Sha256::digest(bytes))
                ),
            );
        }
        let manifest = manifest.as_bytes();
        let pin = DistributionPin {
            receipt: bytes_pin(receipt),
            manifest: bytes_pin(manifest),
            system: bytes_pin(system),
            image: bytes_pin(image),
            payload_files: 3,
        };
        let files = witness_metadata(pin, receipt, manifest).unwrap();
        assert!(witness_metadata(STOCK, receipt, manifest).is_none());
        assert!(witness_metadata(pin, b"fixture receipT", manifest).is_none());
        assert!(witness_metadata(pin, &receipt[1..], manifest).is_none());
        assert!(witness_metadata(pin, receipt, &manifest[1..]).is_none());
        let mut wrong = manifest.to_vec();
        wrong[0] ^= 1;
        assert!(witness_metadata(pin, receipt, &wrong).is_none());

        assert!(verify_payload(&files, |name| {
            entries
                .iter()
                .find(|entry| entry.0 == name)
                .map(|entry| entry.1)
        }));
        assert!(!verify_payload(&files, |name| match name {
            "qemu-system-x86_64.exe" => Some(system),
            "qemu-img.exe" => Some(image),
            _ => None,
        }));
        for wrong in [&firmware[1..], &b"fixture roM"[..]] {
            assert!(!verify_payload(&files, |name| match name {
                "qemu-system-x86_64.exe" => Some(system),
                "qemu-img.exe" => Some(image),
                "share/QEMU,tcx.bin" => Some(wrong),
                _ => None,
            }));
        }
    }

    #[test]
    fn stock_witnessed_and_egress_have_separate_identifiers() {
        assert_eq!(distribution_pin(STOCK_ID), Some(STOCK));
        assert_eq!(distribution_pin(WITNESSED_ID), Some(WITNESSED));
        assert_ne!(STOCK.receipt, WITNESSED.receipt);
        assert_ne!(STOCK.system, WITNESSED.system);
        assert_eq!(
            distribution_pin(super::super::public_egress::EGRESS_MANIFEST),
            None
        );
        assert_eq!(distribution_pin("11.1.3"), None);
    }

    #[test]
    fn shipped_receipt_binds_review_artifacts_and_protocol() {
        const RECEIPT: &[u8] = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/qemu/witness-receipt.json"
        ));
        const MANIFEST: &[u8] = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/qemu/witness-payload.sha256"
        ));
        const PATCH: &[u8] = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/qemu/arxcovo-witness.patch"
        ));
        const TOOLCHAIN: &[u8] = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/qemu/witness-toolchain.sha256"
        ));
        const PACKAGING: &[u8] = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/qemu/package-witness.ps1"
        ));
        let files = witnessed_payload(RECEIPT, MANIFEST).unwrap();
        assert_eq!(files.len(), WITNESSED.payload_files);
        assert!(files.contains_key("share/QEMU,tcx.bin"));
        assert!(files.contains_key("share/bios-256k.bin"));
        assert!(files.contains_key("share/kvmvapic.bin"));
        assert!(witness_metadata(STOCK, RECEIPT, MANIFEST).is_none());

        let receipt: serde_json::Value = serde_json::from_slice(RECEIPT).unwrap();
        assert_eq!(receipt["distribution"], WITNESSED_ID);
        assert_eq!(
            receipt["upstream_version"],
            super::super::qemu_args::QEMU_VERSION
        );
        assert_eq!(receipt["wire_version"], WIRE_VERSION);
        assert_eq!(receipt["open_table_version"], OPEN_TABLE_VERSION);
        assert_eq!(receipt["payload_file_count"], WITNESSED.payload_files);
        for (record, pin) in [
            (&receipt["patch"], bytes_pin(PATCH)),
            (&receipt["packaging"], bytes_pin(PACKAGING)),
            (&receipt["toolchain"]["input_lock"], bytes_pin(TOOLCHAIN)),
            (&receipt["payload_manifest"], WITNESSED.manifest),
            (
                &receipt["executables"]["qemu-system-x86_64.exe"],
                WITNESSED.system,
            ),
            (&receipt["executables"]["qemu-img.exe"], WITNESSED.image),
        ] {
            assert_eq!(record["size"], pin.size);
            assert_eq!(record["sha256"], hex::encode(pin.sha256));
        }
    }

    const LINUX_RECEIPT: &[u8] = br#"{
        "distribution": "qemu-11.1.4-1-arch-linux-x86_64",
        "package": "qemu-system-x86",
        "package_release": "11.1.4-1",
        "machine": "pc-q35-11.1",
        "accelerator": "kvm",
        "closure": "fixture-a"
    }"#;

    #[test]
    fn linux_receipt_requires_an_enrolled_byte_pin_and_object() {
        let receipt = LINUX_RECEIPT;
        let approved = Some(bytes_pin(receipt));
        assert_eq!(
            EnrolledLinuxDistribution::from_receipt(approved, receipt)
                .map(EnrolledLinuxDistribution::pin),
            Some(ARCH_LINUX_X86_64_KVM),
        );
        assert_eq!(EnrolledLinuxDistribution::from_receipt(None, receipt), None);

        // An extra field is covered by the digest even though profile selection ignores it.
        let changed = std::str::from_utf8(receipt)
            .unwrap()
            .replace("fixture-a", "fixture-b");
        assert_eq!(changed.len(), receipt.len());
        assert_eq!(
            EnrolledLinuxDistribution::from_receipt(approved, changed.as_bytes()),
            None,
        );

        // A sequence of the expected fields is not a receipt object, even with its own pin.
        let sequence =
            br#"["qemu-11.1.4-1-arch-linux-x86_64","qemu-system-x86","11.1.4-1","pc-q35-11.1","kvm"]"#;
        assert_eq!(
            EnrolledLinuxDistribution::from_receipt(Some(bytes_pin(sequence)), sequence),
            None,
        );
    }

    #[test]
    fn linux_receipt_binds_each_reviewed_profile_field() {
        let receipt: serde_json::Value = serde_json::from_slice(LINUX_RECEIPT).unwrap();
        for (field, wrong) in [
            ("distribution", "qemu-11.1.4-2-arch-linux-x86_64"),
            ("package", "qemu-system-aarch64"),
            ("package_release", "11.1.4-2"),
            ("machine", "pc-q35-11.0"),
            ("accelerator", "tcg"),
        ] {
            let mut changed = receipt.clone();
            changed[field] = serde_json::Value::from(wrong);
            let bytes = serde_json::to_vec(&changed).unwrap();
            assert_eq!(
                EnrolledLinuxDistribution::from_receipt(Some(bytes_pin(&bytes)), &bytes),
                None,
                "a matching byte pin must still reject {field}={wrong}",
            );
        }
    }

    fn linux_receipt(release: &str) -> Vec<u8> {
        let mut receipt: serde_json::Value = serde_json::from_slice(LINUX_RECEIPT).unwrap();
        receipt["distribution"] = format!("qemu-{release}-arch-linux-x86_64").into();
        receipt["package_release"] = release.into();
        serde_json::to_vec(&receipt).unwrap()
    }

    fn enrolled_pin(bytes: &[u8]) -> Option<LinuxDistributionPin> {
        EnrolledLinuxDistribution::from_receipt(Some(bytes_pin(bytes)), bytes)
            .map(EnrolledLinuxDistribution::pin)
    }

    #[test]
    fn linux_allowlist_is_exactly_the_two_reviewed_arch_releases() {
        assert_eq!(
            ENROLLED_LINUX,
            [ARCH_LINUX_X86_64_KVM, ARCH_LINUX_X86_64_KVM_11_1_2]
        );
        assert_eq!(
            ARCH_LINUX_X86_64_KVM_11_1_2,
            LinuxDistributionPin {
                distribution: "qemu-11.1.2-1-arch-linux-x86_64",
                package: "qemu-system-x86",
                package_release: "11.1.2-1",
                machine: "pc-q35-11.1",
                accelerator: "kvm",
                qmp_version: [11, 1, 2],
            }
        );
        assert_eq!(ARCH_LINUX_X86_64_KVM.qmp_version, [11, 1, 4]);
        for pin in ENROLLED_LINUX {
            assert_eq!(enrolled_linux(pin.distribution), Some(pin));
            // Release strings and Windows identifiers never select a Linux profile.
            assert_eq!(distribution_pin(pin.distribution), None);
            assert_eq!(enrolled_linux(pin.package_release), None);
        }
        for refused in [
            "qemu-11.1.2-2-arch-linux-x86_64",
            "qemu-11.1.3-1-arch-linux-x86_64",
            "qemu-11.1.4-2-arch-linux-x86_64",
            "qemu-11.1.5-1-arch-linux-x86_64",
            "qemu-11.1.2-1-arch-linux-x86_64 ",
            "QEMU-11.1.2-1-arch-linux-x86_64",
            STOCK_ID,
            WITNESSED_ID,
            "",
        ] {
            assert_eq!(enrolled_linux(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn arch_11_1_2_archive_bytes_are_pinned_exactly() {
        assert_eq!(
            ARCH_LINUX_X86_64_KVM_11_1_2_PACKAGE,
            ArtifactPin {
                size: 6_805_790,
                sha256: hex32("4207178fd53c7cb134d2d11639b873fdd3f8cc5d06aec67816d842a549752a1e"),
            }
        );
        assert_eq!(
            ARCH_LINUX_X86_64_KVM_11_1_2_SYSTEM,
            ArtifactPin {
                size: 28_944_632,
                sha256: hex32("a2250f5e2b3b07c754473c0817df1cccf6c3c2443fc616dc474c4c311fa6ef1c"),
            }
        );
        assert_ne!(
            ARCH_LINUX_X86_64_KVM_11_1_2_PACKAGE,
            ARCH_LINUX_X86_64_KVM_11_1_2_SYSTEM
        );
        // The archive pins are review evidence, never an enrollment receipt.
        for pin in [
            ARCH_LINUX_X86_64_KVM_11_1_2_PACKAGE,
            ARCH_LINUX_X86_64_KVM_11_1_2_SYSTEM,
        ] {
            assert_eq!(
                EnrolledLinuxDistribution::from_receipt(Some(pin), &linux_receipt("11.1.2-1")),
                None
            );
        }
    }

    #[test]
    fn linux_receipt_selects_each_reviewed_release_by_its_own_fields() {
        assert_eq!(
            enrolled_pin(&linux_receipt("11.1.4-1")),
            Some(ARCH_LINUX_X86_64_KVM)
        );
        assert_eq!(
            enrolled_pin(&linux_receipt("11.1.2-1")),
            Some(ARCH_LINUX_X86_64_KVM_11_1_2)
        );
        for release in ["11.1.2-2", "11.1.3-1", "11.1.4-2", "11.1.5-1", "11.1.2"] {
            assert_eq!(enrolled_pin(&linux_receipt(release)), None, "{release}");
        }

        // Mixed fields: one reviewed distribution with the other's release refuses.
        for (distribution, release) in [
            ("qemu-11.1.2-1-arch-linux-x86_64", "11.1.4-1"),
            ("qemu-11.1.4-1-arch-linux-x86_64", "11.1.2-1"),
        ] {
            let mut receipt: serde_json::Value = serde_json::from_slice(LINUX_RECEIPT).unwrap();
            receipt["distribution"] = distribution.into();
            receipt["package_release"] = release.into();
            let bytes = serde_json::to_vec(&receipt).unwrap();
            assert_eq!(enrolled_pin(&bytes), None, "{distribution} with {release}");
        }

        // Every other reviewed field still binds for the 11.1.2-1 profile.
        let receipt: serde_json::Value =
            serde_json::from_slice(&linux_receipt("11.1.2-1")).unwrap();
        for (field, wrong) in [
            ("distribution", "qemu-11.1.2-2-arch-linux-x86_64"),
            ("package", "qemu-system-aarch64"),
            ("package_release", "11.1.2-2"),
            ("machine", "pc-q35-11.0"),
            ("accelerator", "tcg"),
        ] {
            let mut changed = receipt.clone();
            changed[field] = serde_json::Value::from(wrong);
            let bytes = serde_json::to_vec(&changed).unwrap();
            assert_eq!(enrolled_pin(&bytes), None, "{field}={wrong}");
        }

        // The approved digest still binds the 11.1.2-1 receipt bytes.
        let bytes = linux_receipt("11.1.2-1");
        assert_eq!(
            EnrolledLinuxDistribution::from_receipt(
                Some(bytes_pin(&linux_receipt("11.1.4-1"))),
                &bytes
            ),
            None
        );
        assert_eq!(EnrolledLinuxDistribution::from_receipt(None, &bytes), None);
    }

    #[test]
    fn witnessed_manifest_binds_the_file_count_and_each_executable() {
        let receipt = b"fixture receipt";
        let system = bytes_pin(b"fixture system");
        let image = bytes_pin(b"fixture image");
        let manifest = format!(
            "{} {}  qemu-system-x86_64.exe\n{} {}  qemu-img.exe\n",
            system.size,
            hex::encode(system.sha256),
            image.size,
            hex::encode(image.sha256),
        );
        let manifest = manifest.as_bytes();
        let pin = DistributionPin {
            receipt: bytes_pin(receipt),
            manifest: bytes_pin(manifest),
            system,
            image,
            payload_files: 2,
        };
        let files = witness_metadata(pin, receipt, manifest).unwrap();
        assert_eq!(files["qemu-system-x86_64.exe"], system);
        assert_eq!(files["qemu-img.exe"], image);

        for (changed, field) in [
            (
                DistributionPin {
                    payload_files: 3,
                    ..pin
                },
                "file count",
            ),
            (
                DistributionPin {
                    system: bytes_pin(b"fixture systeM"),
                    ..pin
                },
                "qemu-system-x86_64.exe digest",
            ),
            (
                DistributionPin {
                    image: ArtifactPin {
                        size: image.size + 1,
                        ..image
                    },
                    ..pin
                },
                "qemu-img.exe size",
            ),
        ] {
            assert!(
                witness_metadata(changed, receipt, manifest).is_none(),
                "the manifest must agree with the reviewed {field}",
            );
        }
    }
}
