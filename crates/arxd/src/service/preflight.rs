//! Fixed response-only details. Never extend the `SQLite` reason vocabulary.
use crate::store::Reason;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionUnavailable {
    NotConfigured,
    ServiceModeRequired,
    PlatformUnsupported,
    AccountMissing,
    AccountIdentityChanged,
    RightsMismatch,
    AdminUnsupportedOnPlatform,
    BatchRightMissing,
    MechanismUnavailable,
    ServiceReconfigurationRequired,
    PreflightFailed,
    Quarantined,
    Busy,
    Stopping,
    /// No verified executor is attached to the installed owner profile.
    OwnerSessionAbsent,
}
#[cfg(any(test, target_os = "linux"))]
pub(super) fn linux_owner_client(
    config: &super::config::ServiceConfig,
) -> Result<(), ExecutionUnavailable> {
    let Some(owner) = config.owner_identity() else {
        return Err(ExecutionUnavailable::OwnerSessionAbsent);
    };
    if !super::config::owner_linux::linux_owner_uid(owner) {
        return Err(ExecutionUnavailable::PreflightFailed);
    }
    if owner != config.client_identity() {
        return Err(ExecutionUnavailable::AccountIdentityChanged);
    }
    Ok(())
}

impl ExecutionUnavailable {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::ServiceModeRequired => "service_mode_required",
            Self::PlatformUnsupported => "platform_unsupported",
            Self::AccountMissing => "account_missing",
            Self::AccountIdentityChanged => "account_identity_changed",
            Self::RightsMismatch => "rights_mismatch",
            Self::AdminUnsupportedOnPlatform => "admin_unsupported_on_platform",
            Self::BatchRightMissing => "batch_right_missing",
            Self::MechanismUnavailable => "mechanism_unavailable",
            Self::ServiceReconfigurationRequired => "service_reconfiguration_required",
            Self::PreflightFailed => "preflight_failed",
            Self::Quarantined => "quarantined",
            Self::Busy => "busy",
            Self::Stopping => "stopping",
            Self::OwnerSessionAbsent => "owner_session_absent",
        }
    }
    #[must_use]
    pub fn stored_reason(self) -> Reason {
        match self {
            Self::NotConfigured
            | Self::ServiceModeRequired
            | Self::PlatformUnsupported
            | Self::OwnerSessionAbsent => Reason::Unavailable,
            Self::AccountMissing
            | Self::AccountIdentityChanged
            | Self::RightsMismatch
            | Self::AdminUnsupportedOnPlatform
            | Self::BatchRightMissing
            | Self::MechanismUnavailable
            | Self::ServiceReconfigurationRequired
            | Self::PreflightFailed => Reason::PreflightFailed,
            Self::Quarantined => Reason::Quarantined,
            Self::Busy => Reason::Busy,
            Self::Stopping => Reason::Shutdown,
        }
    }
}
