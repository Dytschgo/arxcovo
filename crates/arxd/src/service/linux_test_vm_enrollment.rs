//! Slice C supplies the validated Linux standalone TEST enrollment contract
//! and the strict local wire-intake binder (ADR 0092).
//! Slice F owns loading the protected enrollment at installed daemon startup
//! and wiring the TEST VM dispatch.
#![cfg(any(target_os = "linux", test))]

use super::{
    cluster_install::posix_path,
    config::{MAX_CONFIG_BYTES, Profile, Resolver, ServiceConfig, valid_principal},
    layout::{Layout, Platform},
};

/// Decode only bytes supplied by the protected installed configuration path.
#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(dead_code, reason = "protected startup composition follows in LH-05")]
pub(crate) struct LinuxTestVmEnrollment {
    enabled: bool,
    owner_uid: u32,
    owner_primary_gid: u32,
    client_uid: u32,
    client_primary_gid: u32,
    principal: String,
    test_root: String,
    golden_path: String,
    allow_publishing: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code, reason = "protected startup composition follows in LH-05")]
pub(crate) enum EnrollmentError {
    Config,
    Profile,
    Identity,
    Principal,
    Path,
    Publishing,
}

impl std::fmt::Display for EnrollmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Config => "linux-test-enrollment-config",
            Self::Profile => "linux-test-enrollment-profile",
            Self::Identity => "linux-test-enrollment-identity",
            Self::Principal => "linux-test-enrollment-principal",
            Self::Path => "linux-test-enrollment-path",
            Self::Publishing => "linux-test-enrollment-publishing",
        })
    }
}

impl std::error::Error for EnrollmentError {}

/// The verified configuration binding for a single installed TEST principal.
/// Native asset custody and VM launch evidence are checked by the runtime.
pub(crate) struct ValidatedLinuxTestVmEnrollment {
    uid: u32,
    primary_gid: u32,
    principal: String,
    test_root: String,
    golden_path: String,
}

impl ValidatedLinuxTestVmEnrollment {
    pub(crate) fn uid(&self) -> u32 {
        self.uid
    }

    #[cfg_attr(not(test), allow(dead_code, reason = "consumed by F-2b Part 2"))]
    pub(crate) fn primary_gid(&self) -> u32 {
        self.primary_gid
    }

    #[cfg_attr(not(test), allow(dead_code, reason = "consumed by F-2b Part 2"))]
    pub(crate) fn principal(&self) -> &str {
        &self.principal
    }

    pub(crate) fn matches_peer(&self, uid: u32, gid: u32, principal: &str) -> bool {
        (uid, gid) == (self.uid, self.primary_gid) && principal == self.principal
    }

    #[allow(
        dead_code,
        reason = "installed TEST runtime composition follows in LH-05"
    )]
    pub(crate) fn paths(&self) -> (&str, &str) {
        (&self.test_root, &self.golden_path)
    }
}

#[allow(dead_code, reason = "protected startup composition follows in LH-05")]
impl LinuxTestVmEnrollment {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, EnrollmentError> {
        if bytes.len() > MAX_CONFIG_BYTES
            || bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{')
        {
            return Err(EnrollmentError::Config);
        }
        serde_json::from_slice(bytes).map_err(|_| EnrollmentError::Config)
    }

    /// Validate against the installed profile and a fresh owner account lookup.
    /// Missing or disabled enrollment has no active binding.
    pub(crate) fn validate(
        self,
        layout: &Layout,
        config: &ServiceConfig,
        resolver: &impl Resolver,
    ) -> Result<Option<ValidatedLinuxTestVmEnrollment>, EnrollmentError> {
        if self.allow_publishing {
            return Err(EnrollmentError::Publishing);
        }
        if !self.enabled {
            return Ok(None);
        }
        // The service schema also refuses cluster settings on owner profiles.
        if layout.platform() != Platform::Linux || config.profile() != Profile::OwnerSession {
            return Err(EnrollmentError::Profile);
        }
        if !posix_path(&self.test_root) || !posix_path(&self.golden_path) {
            return Err(EnrollmentError::Path);
        }
        if !valid_principal(&self.principal)
            || !config
                .agents()
                .any(|(principal, _)| principal == self.principal)
        {
            return Err(EnrollmentError::Principal);
        }
        if self.owner_uid == 0
            || self.owner_primary_gid == 0
            || self.client_uid != self.owner_uid
            || self.client_primary_gid != self.owner_primary_gid
            || config.client_identity().parse::<u32>() != Ok(self.client_uid)
        {
            return Err(EnrollmentError::Identity);
        }
        let owner = config
            .linux_owner_preflight(layout, resolver)
            .map_err(|_| EnrollmentError::Identity)?;
        if (owner.uid(), owner.primary_gid()) != (self.owner_uid, self.owner_primary_gid) {
            return Err(EnrollmentError::Identity);
        }
        Ok(Some(ValidatedLinuxTestVmEnrollment {
            uid: owner.uid(),
            primary_gid: owner.primary_gid(),
            principal: self.principal,
            test_root: self.test_root,
            golden_path: self.golden_path,
        }))
    }
}

#[cfg(test)]
pub(crate) mod tests;
