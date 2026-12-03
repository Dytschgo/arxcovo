use super::{TestQualificationSelection, VmRuntimeProfile, local_account_sid, present};
use anyhow::{Result, bail};
use serde::Deserialize;

/// The serde shape of a profile. Private: only `parse` may lift it into a
/// [`VmRuntimeProfile`], after validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawVmRuntimeProfile {
    pub(super) enabled: bool,
    pub(super) owner_sid: String,
    pub(super) supervisor_sid: String,
    bundle: String,
    volume: String,
    state: String,
    pub(super) disk_ceiling_bytes: u64,
    manifest: VmManifest,
    /// ADR 0029's execution account for native work. Profiles written before
    /// the TEST opt-in omit it and keep their dedicated-account meaning.
    #[serde(default)]
    execution_profile: VmExecutionProfile,
    /// The explicit native TEST opt-in (ADR 0054). It requires an enabled
    /// `current_user` profile and pins the exact sealed dossier and scope.
    #[serde(default, deserialize_with = "present")]
    test_qualification: Option<Box<RawTestQualification>>,
    #[serde(default, deserialize_with = "present")]
    public_egress: Option<Box<PublicEgressProfile>>,
}

#[derive(Clone, Copy, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum VmExecutionProfile {
    #[default]
    DedicatedAccount,
    CurrentUser,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTestQualification {
    #[serde(default)]
    aggregate_backing_cap_bytes: crate::vm::qualification_record::AggregateBackingCap,
    enrollment: String,
    dossier: String,
    sha256: String,
    scope: String,
}

impl RawTestQualification {
    fn checked(&self, owner_sid: &str) -> Option<TestQualificationSelection> {
        use crate::vm::paths::LocalPath;
        let digest = |value: &str| {
            let mut bytes = [0; 32];
            (value.len() == 64
                && value
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                && hex::decode_to_slice(value, &mut bytes).is_ok()
                && bytes != [0; 32])
                .then_some(bytes)
        };
        let enrollment = LocalPath::parse(&self.enrollment).ok()?;
        let dossier = LocalPath::parse(&self.dossier).ok()?;
        if enrollment.overlaps(&dossier) {
            return None;
        }
        Some(TestQualificationSelection {
            aggregate_backing_cap_bytes: self.aggregate_backing_cap_bytes,
            enrollment,
            dossier,
            selection: crate::vm::qualification_record::Selection {
                seal_sha256: digest(&self.sha256)?,
                scope: digest(&self.scope)?,
            },
            owner_sid: owner_sid.to_owned(),
        })
    }
}

#[derive(Deserialize)]
enum VmManifest {
    #[serde(rename = "qemu-11.1.3-windows-x64")]
    Qemu1113WindowsX64,
}

/// ADR 0064: the separately pinned patched QEMU/libslirp manifest for a
/// public-egress static boot, plus the enrolled policy artifact's pin. It
/// never replaces the stock `manifest`, which TEST VMs keep. Admission still
/// refuses these pins until a reviewed receipt qualifies them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicEgressProfile {
    manifest: EgressManifest,
    /// The console executable, which statically links patched libslirp.
    qemu: PinSpec,
    receipt: PinSpec,
    policy: PinSpec,
}

#[derive(Deserialize)]
enum EgressManifest {
    #[serde(rename = "qemu-11.1.3-arx-public-egress-windows-x64")]
    Qemu1113PublicEgressWindowsX64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinSpec {
    length: u64,
    sha256: String,
}

impl PinSpec {
    fn pin(&self, limit: u64) -> Option<crate::vm::paths::ArtifactPin> {
        let mut sha256 = [0; 32];
        (self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && (1..=limit).contains(&self.length)
            && hex::decode_to_slice(&self.sha256, &mut sha256).is_ok())
        .then_some(crate::vm::paths::ArtifactPin {
            size: self.length,
            sha256,
        })
    }
}

impl PublicEgressProfile {
    fn binary(&self) -> Option<crate::vm::public_egress::EgressBinaryPin> {
        const EXECUTABLE_LIMIT: u64 = 512 * 1024 * 1024;
        const RECEIPT_LIMIT: u64 = 1024 * 1024;
        Some(crate::vm::public_egress::EgressBinaryPin {
            qemu: self.qemu.pin(EXECUTABLE_LIMIT)?,
            receipt: self.receipt.pin(RECEIPT_LIMIT)?,
        })
    }

    fn policy(&self) -> Option<crate::vm::paths::ArtifactPin> {
        self.policy.pin(crate::vm::public_egress::MAX_POLICY_BYTES)
    }
}

#[derive(Debug)]
pub struct InvalidVmProfile;

impl std::fmt::Display for InvalidVmProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid VM profile")
    }
}

impl std::error::Error for InvalidVmProfile {}

impl VmRuntimeProfile {
    /// # Errors
    ///
    /// The bytes exceed 16 KiB, are not the validated profile shape, or name
    /// a path the profile grammar refuses.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 16_384 {
            bail!("VM profile too large");
        }
        let raw: RawVmRuntimeProfile =
            serde_json::from_slice(bytes).map_err(|_| InvalidVmProfile)?;
        if raw
            .public_egress
            .as_ref()
            .is_some_and(|egress| egress.binary().is_none() || egress.policy().is_none())
        {
            bail!(InvalidVmProfile);
        }
        if let Some(selection) = &raw.test_qualification
            && (!raw.enabled
                || raw.execution_profile != VmExecutionProfile::CurrentUser
                || selection.checked(&raw.owner_sid).is_none())
        {
            bail!(InvalidVmProfile);
        }
        raw.validate_paths()?;
        Ok(Self(Box::new(raw)))
    }

    pub(super) fn validate_paths(&self) -> Result<crate::vm::paths::LocalPath> {
        self.0.validate_paths()
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        self.0.enabled
    }

    /// The validated TEST opt-in, if configured. `parse` refused any other
    /// shape, so a present value is always exact.
    #[cfg_attr(
        not(any(test, all(windows, target_arch = "x86_64"))),
        allow(dead_code, reason = "the native TEST issuer is Windows x64 only")
    )]
    pub(crate) fn test_qualification(&self) -> Option<TestQualificationSelection> {
        self.0
            .test_qualification
            .as_ref()?
            .checked(&self.0.owner_sid)
    }

    #[must_use]
    pub fn manifest_id(&self) -> &'static str {
        match self.0.manifest {
            VmManifest::Qemu1113WindowsX64 => "qemu-11.1.3-windows-x64",
        }
    }

    /// The patched build's manifest identifier, when one is configured.
    #[must_use]
    pub fn public_egress_manifest_id(&self) -> Option<&'static str> {
        self.0
            .public_egress
            .as_ref()
            .map(|egress| match egress.manifest {
                EgressManifest::Qemu1113PublicEgressWindowsX64 => {
                    crate::vm::public_egress::EGRESS_MANIFEST
                }
            })
    }

    /// The configured patched-binary pin. Present is not qualified: admission
    /// still requires a reviewed receipt.
    #[must_use]
    pub fn public_egress_binary(&self) -> Option<crate::vm::public_egress::EgressBinaryPin> {
        self.0.public_egress.as_ref()?.binary()
    }

    /// The enrolled policy artifact's pin.
    #[must_use]
    pub fn public_egress_policy_pin(&self) -> Option<crate::vm::paths::ArtifactPin> {
        self.0.public_egress.as_ref()?.policy()
    }
}

impl RawVmRuntimeProfile {
    fn validate_paths(&self) -> Result<crate::vm::paths::LocalPath> {
        use crate::vm::paths::LocalPath;

        let invalid_path = |_| anyhow::anyhow!("invalid VM profile path");
        let bundle = LocalPath::parse(&self.bundle).map_err(invalid_path)?;
        let volume = LocalPath::parse(&self.volume).map_err(invalid_path)?;
        let state = LocalPath::parse(&self.state).map_err(invalid_path)?;
        // The native reader canonicalizes a current-user SID and checks it
        // against the live, non-elevated primary token.
        let identities = match self.execution_profile {
            VmExecutionProfile::DedicatedAccount => {
                local_account_sid(&self.owner_sid)
                    && local_account_sid(&self.supervisor_sid)
                    && self.owner_sid != self.supervisor_sid
            }
            VmExecutionProfile::CurrentUser => {
                self.owner_sid == self.supervisor_sid && sid_spelling(&self.owner_sid)
            }
        };
        if !identities
            || !volume.is_drive_root()
            || state.is_drive_root()
            || bundle.is_drive_root()
            || !volume.contains(&state)
            || volume.overlaps(&bundle)
            || !(1..=crate::vm::VmPolicy::default().disk_cap).contains(&self.disk_ceiling_bytes)
        {
            bail!(InvalidVmProfile);
        }
        Ok(state)
    }
}

/// Canonical user-SID spelling: revision 1, a 48-bit authority and one to
/// fifteen 32-bit subauthorities, without signs or leading zeros.
fn sid_spelling(sid: &str) -> bool {
    let Some(parts) = sid.strip_prefix("S-1-") else {
        return false;
    };
    let mut values = parts.split('-');
    let canonical = |value: &str, max: u64| {
        value
            .parse::<u64>()
            .is_ok_and(|n| n <= max && n.to_string() == value)
    };
    if !values
        .next()
        .is_some_and(|authority| canonical(authority, (1 << 48) - 1))
    {
        return false;
    }
    let count = values.clone().count();
    (1..=15).contains(&count) && values.all(|value| canonical(value, u32::MAX.into()))
}

/// The foreground file's runtime section goes through
/// [`VmRuntimeProfile::parse`], with its size limit and semantic validation,
/// like every other profile. JSON `null` is refused.
pub(super) fn validated_runtime<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<VmRuntimeProfile>, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    let bytes = serde_json::to_vec(&value).map_err(serde::de::Error::custom)?;
    VmRuntimeProfile::parse(&bytes)
        .map(Some)
        .map_err(|_| serde::de::Error::custom("invalid VM profile"))
}
