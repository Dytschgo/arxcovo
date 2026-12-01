use super::{ExpectedVmStore, present};
use crate::vm::public_egress::qualification::SealProfile;
use anyhow::Result;
use serde::Deserialize;

#[cfg(all(windows, target_arch = "x86_64"))]
use super::{
    ComposeRoot, RootPin, StaticComposeCustodyRefusal, held_volume_path, vm_path,
    windows_path_contains,
};
#[cfg(all(windows, target_arch = "x86_64"))]
use crate::vm::{
    paths::LocalPath,
    qualification::{DossierHoldRefusal, PreparedStaticDossier, require_held_private_protected},
};
#[cfg(all(windows, target_arch = "x86_64"))]
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StaticComposeProfile {
    selection: StaticComposeSelection,
    #[serde(default, deserialize_with = "present")]
    additional_selection: Option<StaticComposeSelection>,
    #[serde(default, deserialize_with = "present")]
    pub(super) backup: Option<StaticComposeBackup>,
    #[serde(default, deserialize_with = "present")]
    pub(super) private_routes: Option<crate::vm::compose::PrivateRoutes>,
    /// ADR 0087 PR 4a: the host registry's held content store, an enrolled
    /// owner-private root like the backup root.
    #[serde(default, deserialize_with = "present")]
    registry: Option<StaticComposeRegistry>,
    /// ADR 0087: each owner static VM's egress, by VM ID. Unlisted Compose
    /// VMs are open and unlisted Web VMs keep the restricted network.
    #[serde(default)]
    pub(super) egress: crate::vm::public_egress::EgressSelection,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticComposeSelection {
    enrollment: String,
    dossier: String,
    expected_dossier_root: ExpectedVmStore,
    seal_sha256: String,
    scope: String,
    #[serde(default, deserialize_with = "present")]
    seal_profile: Option<SealProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticComposeRegistry {
    root: String,
    expected_root: ExpectedVmStore,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StaticComposeBackup {
    root: String,
    expected_root: ExpectedVmStore,
    pub(super) targets: Vec<crate::vm::compose_backup::TargetEnrollment>,
}

impl StaticComposeProfile {
    fn selections(&self) -> impl Iterator<Item = &StaticComposeSelection> {
        std::iter::once(&self.selection).chain(&self.additional_selection)
    }

    pub(super) fn validate(&self) -> Result<()> {
        let path = |raw: &str| {
            let path = crate::vm::paths::LocalPath::parse(raw)
                .map_err(|_| anyhow::anyhow!("invalid static Compose path"))?;
            anyhow::ensure!(!path.is_drive_root(), "invalid static Compose path");
            Ok(path)
        };
        let mut paths = Vec::new();
        for selection in self.selections() {
            let enrollment = path(&selection.enrollment)?;
            let dossier = path(&selection.dossier)?;
            anyhow::ensure!(
                !enrollment.overlaps(&dossier)
                    && paths
                        .iter()
                        .all(|other| !enrollment.overlaps(other) && !dossier.overlaps(other)),
                "static Compose path overlap"
            );
            paths.extend([enrollment, dossier]);
            selection.pins()?;
            selection.expected_dossier_root.identity()?;
        }
        self.egress
            .validate()
            .map_err(|_| anyhow::anyhow!("invalid static VM egress selection"))?;
        if let Some(backup) = &self.backup {
            let root = path(&backup.root)?;
            anyhow::ensure!(
                root.as_str().as_bytes()[0].eq_ignore_ascii_case(&b'D')
                    && !backup.targets.is_empty(),
                "invalid static Compose backup profile"
            );
            backup.expected_root.identity()?;
            crate::vm::compose_backup::validate_targets(&backup.targets)?;
        }
        if let Some(registry) = &self.registry {
            let root = path(&registry.root)?;
            anyhow::ensure!(
                paths.iter().all(|other| !root.overlaps(other)),
                "static Compose path overlap"
            );
            registry.expected_root.identity()?;
        }
        Ok(())
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StaticRoot {
    State,
    Secret,
    Backup,
    Registry,
    Dossier,
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum StaticRootCheck {
    ConfiguredPath,
    EnrolledPin,
    Identity,
    MountedName,
    PrivateAcl,
}

/// Diagnostics from acquisition contain only check names and root roles.
/// The foreground config boundary still emits `StaticComposeCustodyRefusal`.
#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum StaticComposeAcquireRefusal {
    Root(StaticRoot, StaticRootCheck),
    HeldDirectoryDisjointness(StaticRoot, StaticRoot),
    EnrollmentPath,
    EnrollmentParent,
    EnrollmentParentPin,
    EnrollmentParentMountedName,
    EnrollmentParentHeldPath,
    OverlapRootPath(StaticRoot),
    OverlapRootHeldPath(StaticRoot),
    EnrollmentOverlap(StaticRoot),
    SelectionPins,
    Dossier(DossierHoldRefusal),
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl std::fmt::Display for StaticComposeAcquireRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&StaticComposeCustodyRefusal, f)
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl std::error::Error for StaticComposeAcquireRefusal {}

#[cfg(all(windows, target_arch = "x86_64"))]
impl RootPin {
    fn check_static_root(&self, configured: &Path) -> Result<(), StaticRootCheck> {
        self.verify(configured)
            .map_err(|_| StaticRootCheck::Identity)?;
        self.verify_mounted_name(configured)
            .map_err(|_| StaticRootCheck::MountedName)?;
        require_held_private_protected(&self.leaf).map_err(|_| StaticRootCheck::PrivateAcl)
    }

    pub(super) fn verify_static_root(&self, configured: &Path) -> Result<()> {
        self.check_static_root(configured)
            .map_err(|_| StaticComposeCustodyRefusal.into())
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) struct StaticComposeCustody {
    pub(super) backup: Option<ComposeRoot>,
    pub(super) registry: Option<ComposeRoot>,
    dossiers: Vec<ComposeRoot>,
    pub(super) qualifications: Vec<PreparedStaticDossier>,
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl StaticComposeCustody {
    pub(super) fn acquire(
        profile: &StaticComposeProfile,
        state_path: &Path,
        state: &RootPin,
        secret: Option<&ComposeRoot>,
    ) -> Result<Self, StaticComposeAcquireRefusal> {
        use StaticComposeAcquireRefusal as Refusal;
        state
            .check_static_root(state_path)
            .map_err(|check| Refusal::Root(StaticRoot::State, check))?;
        if let Some(root) = secret {
            root.pin
                .check_static_root(&root.configured)
                .map_err(|check| Refusal::Root(StaticRoot::Secret, check))?;
        }
        let backup = profile
            .backup
            .as_ref()
            .map(|backup| Self::hold_root(StaticRoot::Backup, &backup.root, &backup.expected_root))
            .transpose()?;
        let registry = profile
            .registry
            .as_ref()
            .map(|registry| {
                Self::hold_root(
                    StaticRoot::Registry,
                    &registry.root,
                    &registry.expected_root,
                )
            })
            .transpose()?;
        let dossiers = profile
            .selections()
            .map(|selected| {
                Self::hold_root(
                    StaticRoot::Dossier,
                    &selected.dossier,
                    &selected.expected_dossier_root,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut roots = vec![(StaticRoot::State, state_path, state)];
        roots.extend(
            [
                (StaticRoot::Secret, secret),
                (StaticRoot::Backup, backup.as_ref()),
                (StaticRoot::Registry, registry.as_ref()),
            ]
            .into_iter()
            .filter_map(|(role, root)| root.map(|root| (role, root)))
            .chain(dossiers.iter().map(|root| (StaticRoot::Dossier, root)))
            .map(|(role, root)| (role, root.configured.as_path(), &root.pin)),
        );
        for (index, (role, _, root)) in roots.iter().enumerate() {
            for (other_role, _, other) in &roots[..index] {
                root.require_disjoint(other)
                    .map_err(|_| Refusal::HeldDirectoryDisjointness(*role, *other_role))?;
            }
        }
        let qualifications = profile
            .selections()
            .map(|selected| Self::hold_selection(selected, &roots))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            backup,
            registry,
            dossiers,
            qualifications,
        })
    }

    fn hold_root(
        role: StaticRoot,
        raw: &str,
        expected: &ExpectedVmStore,
    ) -> Result<ComposeRoot, StaticComposeAcquireRefusal> {
        use StaticComposeAcquireRefusal as Refusal;
        let invalid_path = || Refusal::Root(role, StaticRootCheck::ConfiguredPath);
        let parsed = LocalPath::parse(raw).map_err(|_| invalid_path())?;
        let configured = PathBuf::from(parsed.as_str());
        let path = vm_path(&configured).map_err(|_| invalid_path())?;
        let pin = RootPin::acquire_enrolled(&path, expected)
            .map_err(|_| Refusal::Root(role, StaticRootCheck::EnrolledPin))?;
        pin.check_static_root(&configured)
            .map_err(|check| Refusal::Root(role, check))?;
        Ok(ComposeRoot { configured, pin })
    }

    fn hold_selection(
        selected: &StaticComposeSelection,
        roots: &[(StaticRoot, &Path, &RootPin)],
    ) -> Result<PreparedStaticDossier, StaticComposeAcquireRefusal> {
        use StaticComposeAcquireRefusal as Refusal;
        let enrollment =
            LocalPath::parse(&selected.enrollment).map_err(|_| Refusal::EnrollmentPath)?;
        // Check both path spellings and held identities for every root.
        let enrollment_path =
            vm_path(Path::new(enrollment.as_str())).map_err(|_| Refusal::EnrollmentPath)?;
        let enrollment_parent = enrollment_path.parent().ok_or(Refusal::EnrollmentParent)?;
        let parent =
            RootPin::acquire(enrollment_parent).map_err(|_| Refusal::EnrollmentParentPin)?;
        parent
            .verify_mounted_name(enrollment_parent)
            .map_err(|_| Refusal::EnrollmentParentMountedName)?;
        let parent_path =
            held_volume_path(&parent.leaf).map_err(|_| Refusal::EnrollmentParentHeldPath)?;
        for (role, name, root) in roots {
            let name = name.to_str().ok_or(Refusal::OverlapRootPath(*role))?;
            let local = LocalPath::parse(name).map_err(|_| Refusal::OverlapRootPath(*role))?;
            if local.overlaps(&enrollment)
                || windows_path_contains(
                    &held_volume_path(&root.leaf)
                        .map_err(|_| Refusal::OverlapRootHeldPath(*role))?,
                    &parent_path,
                )
            {
                return Err(Refusal::EnrollmentOverlap(*role));
            }
        }
        let dossier = LocalPath::parse(&selected.dossier)
            .map_err(|_| Refusal::Root(StaticRoot::Dossier, StaticRootCheck::ConfiguredPath))?;
        PreparedStaticDossier::hold(
            &dossier,
            &selected.expected_dossier_root,
            &enrollment,
            selected.pins().map_err(|_| Refusal::SelectionPins)?,
        )
        .map_err(Refusal::Dossier)
    }

    pub(super) fn verify(&self) -> Result<()> {
        for root in self
            .backup
            .iter()
            .chain(&self.registry)
            .chain(&self.dossiers)
        {
            root.pin.verify_static_root(&root.configured)?;
        }
        for qualification in &self.qualifications {
            qualification
                .verify()
                .map_err(|_| StaticComposeCustodyRefusal)?;
        }
        Ok(())
    }
}

impl StaticComposeSelection {
    fn pins(
        &self,
    ) -> Result<(
        crate::vm::qualification_record::DockerSelection,
        Option<SealProfile>,
    )> {
        let hash = |text: &str| {
            let mut bytes = [0; 32];
            anyhow::ensure!(
                text.len() == 64
                    && text
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    && hex::decode_to_slice(text, &mut bytes).is_ok()
                    && bytes != [0; 32],
                "invalid static Compose selection"
            );
            Ok(bytes)
        };
        let pins = crate::vm::qualification_record::DockerSelection {
            seal_sha256: hash(&self.seal_sha256)?,
            scope: hash(&self.scope)?,
        };
        Ok((pins, self.seal_profile))
    }
}

#[cfg(test)]
#[test]
fn second_mode_requires_distinct_pinned_dossier_and_enrollment() {
    let entry = |name| {
        serde_json::json!({
            "enrollment": format!("D:/qual/{name}.json"),
            "dossier": format!("D:/qual/{name}"),
            "expected_dossier_root": {
                "volume_guid": r"\\?\Volume{a0b1c2d3-aaaa-bbbb-cccc-a0b1c2d3e4f5}\",
                "volume_serial": "ab".repeat(8),
                "directory_file_id": "cd".repeat(16)
            },
            "seal_sha256": "aa".repeat(32),
            "scope": "bb".repeat(32)
        })
    };
    let valid = |value| {
        serde_json::from_value::<StaticComposeProfile>(value)
            .is_ok_and(|profile| profile.validate().is_ok())
    };
    let mut profile = serde_json::json!({
        "selection": entry("public"),
        "additional_selection": entry("open")
    });
    assert!(valid(profile.clone()));
    profile["additional_selection"]["dossier"] = serde_json::json!("D:/qual/public");
    assert!(!valid(profile.clone()));
    profile["additional_selection"] = entry("open");
    profile["additional_selection"]["enrollment"] = serde_json::json!("D:/qual/public/extra.json");
    assert!(!valid(profile.clone()));
    // ADR 0087 PR 4a: the registry store is an enrolled root of its own.
    profile["additional_selection"] = entry("open");
    let registry = |root: &str| {
        serde_json::json!({
            "root": root,
            "expected_root": entry("store")["expected_dossier_root"].clone(),
        })
    };
    profile["registry"] = registry("D:/registry");
    assert!(valid(profile.clone()));
    for refused in ["D:/", "D:/qual/open/store", "relative"] {
        profile["registry"] = registry(refused);
        assert!(!valid(profile.clone()), "{refused}");
    }
    profile["registry"] = serde_json::Value::Null;
    assert!(!valid(profile.clone()));
    profile["registry"] = registry("D:/registry");
    profile["registry"]["extra"] = serde_json::json!(true);
    assert!(!valid(profile));
}
