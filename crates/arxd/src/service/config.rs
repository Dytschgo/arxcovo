//! Strict, bounded service-only schema. No foreground or CLI config overrides.
use super::cluster_install::{DAEMON_ACCOUNT, INTENTS, posix_path};
use super::layout::{Error, Layout, Platform};
use super::preflight::ExecutionUnavailable;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
pub const DEFAULT_LIMITS: (u8, u64, u32) = (1, 8_589_934_592, 512);
/// Owner input; deliberately neither Debug nor Clone.
pub struct ConfigureRequest<'a> {
    pub build_account: &'a str,
    pub client_account: &'a str,
    pub rights: Rights,
    pub workspace: &'a str,
    pub environment: &'a [(String, String)],
    pub agents: &'a [(String, String)],
    /// Linux only: the private cluster installation file and launch intent.
    pub cluster: Option<ClusterRequest<'a>>,
}
/// ADR 0086 owner-session profile input (Windows only). The owner is named by
/// SID and verified against the configuring caller's live token, never SAM.
/// There is no build account: the later owner worker replaces it. Deliberately
/// neither Debug nor Clone.
pub struct OwnerConfigureRequest<'a> {
    /// `S-1-5-21-…` (local or domain) or `S-1-12-1-…` (Entra ID) user SID.
    pub owner: &'a str,
    /// The MCP pipe client. It may equal the owner; any other client must be
    /// a local SAM user, as in the dedicated profile.
    pub client_account: &'a str,
    pub workspace: &'a str,
    pub environment: &'a [(String, String)],
    pub agents: &'a [(String, String)],
    pub dashboard: Option<std::net::SocketAddr>,
    pub vm_config: Option<&'a str>,
}
/// Owner input for the optional Linux `cluster` launch setting (ADR 0047).
pub struct ClusterRequest<'a> {
    pub config: &'a str,
    pub intent: &'a str,
}
pub(crate) fn valid_principal(p: &str) -> bool {
    p != "arxd"
        && !p.is_empty()
        && p.len() <= 64
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
pub const MAX_CONFIG_BYTES: usize = 16 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Rights {
    Standard,
    Admin,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Client {
    identity: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildAccount {
    name: String,
    identity: String,
    gid: Option<u32>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Agent {
    principal: String,
    token_sha256: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    max_concurrent_runs: u8,
    memory_bytes: u64,
    pids: u32,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ServiceLaunch {
    pub(super) config: std::path::PathBuf,
    pub(super) intent: String,
    pub(super) daemon_uid: u32,
    pub(super) daemon_gid: u32,
}

/// The owner of the owner-session profile: a Windows user SID (ADR 0086) or a
/// Linux UID (ADR 0091).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    identity: String,
    /// ADR 0094 Linux login and primary group recorded by owner configure.
    #[serde(default, deserialize_with = "crate::config::present")]
    #[serde(skip_serializing_if = "Option::is_none")]
    linux_account: Option<owner_linux::LinuxOwnerBinding>,
    /// ADR 0086 PR 5: the owner's foreground VM config, opened only by the
    /// worker as the owner. The service checks its form and never opens it.
    #[serde(default, deserialize_with = "crate::config::present")]
    #[serde(skip_serializing_if = "Option::is_none")]
    vm_config: Option<String>,
}

/// ADR 0086: the dashboard-capable Windows service profile. Only the loopback
/// listen address is configurable. The UI tree and the credential state are
/// fixed paths in the protected layout, so neither appears here.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceDashboard {
    listen: std::net::SocketAddr,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema: String,
    client: Client,
    /// Dedicated-account profile (ADR 0009/0029). Exactly one of
    /// `build_account` and `owner` is present. A present key must hold a
    /// value: an explicit `null` is refused, never read as absent.
    #[serde(default, deserialize_with = "crate::config::present")]
    #[serde(skip_serializing_if = "Option::is_none")]
    build_account: Option<BuildAccount>,
    /// Owner-session profile: Windows (ADR 0086) or Linux (ADR 0091).
    #[serde(default, deserialize_with = "crate::config::present")]
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<Owner>,
    rights: Rights,
    workspace: String,
    environment: BTreeMap<String, String>,
    limits: Limits,
    agents: Vec<Agent>,
    granted_batch_right: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cluster: Option<ServiceLaunch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dashboard: Option<ServiceDashboard>,
}
/// No Debug implementation: names, paths and hashes must not appear in errors.
#[derive(Clone)]
pub struct ServiceConfig {
    wire: Wire,
    platform: Platform,
    revisions: [Option<String>; 2],
}
/// Which execution identity a service config names (ADR 0086).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// A dedicated SAM/Unix build account, distinct from the client.
    Dedicated,
    /// The owner's own non-elevated session, through the later owner worker.
    OwnerSession,
}
/// The dedicated build account pin.
#[derive(Clone, Copy)]
pub struct Build<'a> {
    pub name: &'a str,
    pub identity: &'a str,
    pub gid: Option<u32>,
}
/// ADR 0086 owner verification from live tokens. Never SAM.
pub trait OwnerTokens {
    /// `TokenUser` of the configuring caller's own process token.
    ///
    /// # Errors
    ///
    /// Fails when the caller's token cannot be queried.
    fn caller(&self) -> Result<String, Error>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountKind {
    User,
    Group,
}
/// Native resolvers must observe current group membership, not trust config claims.
pub struct Account {
    pub identity: String,
    pub gid: Option<u32>,
    pub kind: AccountKind,
    pub administrative: bool,
}
pub trait Resolver {
    /// Internal point-in-time native incarnation evidence; never serialized.
    ///
    /// # Errors
    ///
    /// macOS returns [`Error::Identity`] when the account incarnation cannot be read. The default is [`Ok`].
    fn revision(&self, _value: &str) -> Result<Option<String>, Error> {
        Ok(None)
    }
    /// # Errors
    ///
    /// Returns [`Error::Identity`] for a rejected name, or [`Error::AccountMissing`] when Windows reports the account absent.
    fn account(&self, name_or_identity: &str) -> Result<Account, Error>;
    /// Resolve a Linux owner by login. The native resolver verifies that
    /// protected local passwd and both NSS lookup directions agree.
    ///
    /// # Errors
    ///
    /// Returns an error when the login cannot be verified.
    fn linux_owner_account(&self, login: &str) -> Result<Account, Error> {
        self.account(login)
    }
    /// Each call is a new observation, including the parse immediately after bind.
    /// The installed resolver retains its existing login-only policy.
    ///
    /// # Errors
    ///
    /// Refuses an owner whose current identity cannot be established.
    fn resolve_linux_owner(&self, lookup: LinuxOwnerLookup<'_>) -> Result<Account, Error> {
        self.linux_owner_account(lookup.login())
    }
    /// `arxd.service`'s own resolver only (ADR 0101 D2-2): every Linux owner
    /// must carry its `linux_account` binding, so its startup reaches the
    /// live account agreement. A legacy ADR 0091 UID-only owner then refuses
    /// at the configuration load, before any store, bind or `READY=1`.
    /// Standalone CLI resolvers keep the UID-only load for reconfiguration.
    fn requires_bound_linux_owner(&self) -> bool {
        false
    }
    /// Owner configure only: existing directory, local disk, no symlinks/reparse ancestors.
    /// Service inventory/preflight must never call this method.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Workspace`] when the directory cannot be opened without following reparse points.
    fn workspace_safe(&self, path: &str) -> Result<bool, Error>;
}
/// Platform-only surfaces, refused as `Config` before rights or any account
/// observation, in the same order by both parser entry points.
fn validate_platform_surfaces(wire: &Wire, platform: Platform) -> Result<(), Error> {
    let owner_vm = wire
        .owner
        .as_ref()
        .is_some_and(|owner| owner.vm_config.is_some() && platform != Platform::Windows);
    let linux_account = wire
        .owner
        .as_ref()
        .is_some_and(|owner| owner.linux_account.is_some() && platform != Platform::Linux);
    if (wire.cluster.is_some() && platform != Platform::Linux)
        || (wire.dashboard.is_some() && platform != Platform::Windows)
        || (wire.owner.is_some() && platform == Platform::Macos)
        || owner_vm
        || linux_account
    {
        return Err(Error::Config);
    }
    Ok(())
}
fn validate_platform_rights(platform: Platform, rights: Rights) -> Result<(), Error> {
    if platform == Platform::Macos && rights == Rights::Admin {
        return Err(Error::Rights);
    }
    Ok(())
}
impl ServiceConfig {
    #[cfg(target_os = "linux")]
    pub(super) fn read_service_rights(bytes: &[u8]) -> Result<Rights, Error> {
        serde_json::from_slice::<Wire>(bytes)
            .map(|wire| wire.rights)
            .map_err(|_| Error::Config)
    }

    /// # Errors
    ///
    /// Returns [`Error::Config`], [`Error::Rights`], [`Error::Identity`], [`Error::AccountMissing`], or [`Error::Workspace`] when the request or [`Self::parse`] is refused.
    pub fn from_request(
        r: &ConfigureRequest<'_>,
        l: &Layout,
        res: &impl Resolver,
    ) -> Result<Self, Error> {
        validate_platform_rights(l.platform(), r.rights)?;
        // macOS and Windows refuse any cluster setting before observation.
        if let Some(cluster) = &r.cluster
            && (l.platform() != Platform::Linux || !launch_static(cluster.config, cluster.intent))
        {
            return Err(Error::Config);
        }
        let mut environment = BTreeMap::new();
        for (key, value) in r.environment {
            if environment.insert(key.clone(), value.clone()).is_some() {
                return Err(Error::Config);
            }
        }
        let build = res.account(r.build_account)?;
        if build.kind != AccountKind::User {
            return Err(Error::Identity);
        }
        let client = res.account(r.client_account)?;
        if client.kind != AccountKind::User {
            return Err(Error::Identity);
        }
        let cluster = r
            .cluster
            .as_ref()
            .map(|cluster| {
                let daemon = res.account(DAEMON_ACCOUNT)?;
                let daemon_user_id = daemon
                    .identity
                    .parse::<u32>()
                    .map_err(|_| Error::Identity)?;
                let daemon_group_id = daemon.gid.ok_or(Error::Identity)?;
                if daemon.kind != AccountKind::User
                    || daemon.administrative
                    || daemon.identity == build.identity
                    || daemon.identity == client.identity
                    || [daemon_user_id, daemon_group_id]
                        .iter()
                        .any(|id| *id == 0 || *id == u32::MAX)
                {
                    return Err(Error::Identity);
                }
                Ok(ServiceLaunch {
                    config: cluster.config.into(),
                    intent: cluster.intent.into(),
                    daemon_uid: daemon_user_id,
                    daemon_gid: daemon_group_id,
                })
            })
            .transpose()?;
        let wire = Wire {
            schema: "arxd-service/1".into(),
            client: Client {
                identity: client.identity,
            },
            build_account: Some(BuildAccount {
                name: r.build_account.into(),
                identity: build.identity,
                gid: build.gid,
            }),
            owner: None,
            rights: r.rights,
            workspace: r.workspace.into(),
            environment,
            limits: Limits {
                max_concurrent_runs: DEFAULT_LIMITS.0,
                memory_bytes: DEFAULT_LIMITS.1,
                pids: DEFAULT_LIMITS.2,
            },
            agents: r
                .agents
                .iter()
                .map(|(p, h)| Agent {
                    principal: p.clone(),
                    token_sha256: h.clone(),
                })
                .collect(),
            granted_batch_right: false,
            cluster,
            dashboard: None,
        };
        Self::parse(
            &serde_json::to_vec(&wire).map_err(|_| Error::Config)?,
            l,
            res,
        )
    }

    #[cfg(any(windows, test))]
    pub(super) fn with_dashboard(mut self, listen: std::net::SocketAddr) -> Result<Self, Error> {
        if self.platform != Platform::Windows || !listen.ip().is_loopback() || listen.port() == 0 {
            return Err(Error::Config);
        }
        self.wire.dashboard = Some(ServiceDashboard { listen });
        Ok(self)
    }

    /// ADR 0086 owner-session profile (Windows only). The owner SID must be a
    /// local, domain or Entra ID user SID and must equal the configuring
    /// caller's live `TokenUser`. The owner never goes through the SAM check;
    /// a client other than the owner still does. There is no build account,
    /// and no execution is possible from this profile until a verified owner
    /// worker exists.
    ///
    /// # Errors
    ///
    /// `Config` off Windows or for invalid settings, `Identity` for an owner
    /// SID outside the accepted forms, a caller token that differs from it or
    /// cannot be read, or a distinct client that is not a SAM user.
    pub fn from_owner_request(
        r: &OwnerConfigureRequest<'_>,
        l: &Layout,
        res: &impl Resolver,
        tokens: &impl OwnerTokens,
    ) -> Result<Self, Error> {
        if l.platform() != Platform::Windows {
            return Err(Error::Config);
        }
        if !owner_sid_valid(r.owner) {
            return Err(Error::Identity);
        }
        if tokens.caller().map_err(|_| Error::Identity)? != r.owner {
            return Err(Error::Identity);
        }
        let mut environment = BTreeMap::new();
        for (key, value) in r.environment {
            if environment.insert(key.clone(), value.clone()).is_some() {
                return Err(Error::Config);
            }
        }
        let client = if r.client_account == r.owner {
            r.owner.to_owned()
        } else {
            let client = res.account(r.client_account)?;
            if client.kind != AccountKind::User {
                return Err(Error::Identity);
            }
            client.identity
        };
        let wire = Wire {
            schema: "arxd-service/1".into(),
            client: Client { identity: client },
            build_account: None,
            owner: Some(Owner {
                vm_config: r.vm_config.map(str::to_owned),
                identity: r.owner.into(),
                linux_account: None,
            }),
            rights: Rights::Standard,
            workspace: r.workspace.into(),
            environment,
            limits: Limits {
                max_concurrent_runs: DEFAULT_LIMITS.0,
                memory_bytes: DEFAULT_LIMITS.1,
                pids: DEFAULT_LIMITS.2,
            },
            agents: r
                .agents
                .iter()
                .map(|(p, h)| Agent {
                    principal: p.clone(),
                    token_sha256: h.clone(),
                })
                .collect(),
            granted_batch_right: false,
            cluster: None,
            dashboard: r.dashboard.map(|listen| ServiceDashboard { listen }),
        };
        Self::parse(
            &serde_json::to_vec(&wire).map_err(|_| Error::Config)?,
            l,
            res,
        )
    }

    /// # Errors
    ///
    /// Returns [`Error::Config`] for oversized or invalid JSON, then the errors of [`Self::revalidate`].
    pub fn parse(bytes: &[u8], layout: &Layout, resolver: &impl Resolver) -> Result<Self, Error> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(Error::Config);
        }
        let wire: Wire = serde_json::from_slice(bytes).map_err(|_| Error::Config)?;
        validate_platform_surfaces(&wire, layout.platform())?;
        // Revision resolution is also native account observation.
        validate_platform_rights(layout.platform(), wire.rights)?;
        let revisions = revisions(&wire, resolver)?;
        let config = Self {
            wire,
            platform: layout.platform(),
            revisions,
        };
        config.revalidate(layout, resolver)?;
        Ok(config)
    }
    /// # Errors
    ///
    /// Returns [`Error::Config`], [`Error::Rights`], [`Error::Identity`], or [`Error::Workspace`] when the stored config no longer validates.
    pub fn revalidate(&self, layout: &Layout, resolver: &impl Resolver) -> Result<(), Error> {
        self.validate(layout, resolver)?;
        if self.revisions != revisions(&self.wire, resolver)? {
            return Err(Error::Identity);
        }
        Ok(())
    }
    fn validate(&self, layout: &Layout, resolver: &impl Resolver) -> Result<(), Error> {
        self.validate_inventory(layout, resolver)?;
        // The owner profile has no build account to observe. Its execution
        // is always unavailable here (owner_session_absent), which is not a
        // configuration error.
        if self.profile() == Profile::Dedicated {
            self.execution_preflight(layout, resolver)
                .map_err(|reason| match reason {
                    ExecutionUnavailable::RightsMismatch
                    | ExecutionUnavailable::AdminUnsupportedOnPlatform => Error::Rights,
                    _ => Error::Identity,
                })?;
        }
        if !resolver
            .workspace_safe(&self.wire.workspace)
            .map_err(|_| Error::Workspace)?
        {
            return Err(Error::Workspace);
        }
        Ok(())
    }
    /// Startup validation deliberately makes no build-account observations.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`], [`Error::Rights`], [`Error::Identity`], or [`Error::Workspace`] when the stored bytes are refused.
    pub fn parse_inventory(
        bytes: &[u8],
        layout: &Layout,
        resolver: &impl Resolver,
    ) -> Result<Self, Error> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(Error::Config);
        }
        let wire: Wire = serde_json::from_slice(bytes).map_err(|_| Error::Config)?;
        validate_platform_surfaces(&wire, layout.platform())?;
        validate_platform_rights(layout.platform(), wire.rights)?;
        let config = Self {
            wire,
            platform: layout.platform(),
            revisions: [None, None],
        };
        config.validate_inventory(layout, resolver)?;
        Ok(config)
    }
    fn validate_inventory(&self, layout: &Layout, resolver: &impl Resolver) -> Result<(), Error> {
        let w = &self.wire;
        if self.platform != layout.platform() || w.schema != "arxd-service/1" {
            return Err(Error::Config);
        }
        self.validate_profile()?;
        // Stored `arxd-service/1` launch values keep the reader's existing
        // acceptance, so a flag-free configure can always replace them.
        // New owner input is strict (`from_request`), and `Child::spawn` and
        // the worker vet every launch at start. Only the platform refusal
        // applies here: macOS and Windows never accept a cluster setting.
        if w.cluster.is_some() && self.platform != Platform::Linux {
            return Err(Error::Config);
        }
        // ADR 0086: only the Windows service hosts the dashboard, and only on
        // a fixed loopback port. Checked before any account observation.
        if let Some(dashboard) = &w.dashboard
            && (self.platform != Platform::Windows
                || !dashboard.listen.ip().is_loopback()
                || dashboard.listen.port() == 0)
        {
            return Err(Error::Config);
        }
        self.validate_client(resolver)?;
        if !layout.workspace_disjoint(&w.workspace) {
            return Err(Error::Workspace);
        }
        let allowed: &[&str] = if self.platform == Platform::Windows {
            &[
                "PATH",
                "PATHEXT",
                "SystemRoot",
                "SystemDrive",
                "TEMP",
                "TMP",
                "CARGO_HOME",
                "RUSTUP_HOME",
                "LANG",
                "TZ",
            ]
        } else {
            &[
                "PATH",
                "HOME",
                "TMPDIR",
                "CARGO_HOME",
                "RUSTUP_HOME",
                "LANG",
                "LC_ALL",
                "TZ",
            ]
        };
        if w.environment.len() > 16
            || w.environment
                .iter()
                .any(|(k, v)| !allowed.contains(&k.as_str()) || v.len() > 4096 || v.contains('\0'))
        {
            return Err(Error::Config);
        }
        if !(1..=4).contains(&w.limits.max_concurrent_runs)
            || (self.platform == Platform::Macos && w.limits.max_concurrent_runs != 1)
            || w.limits.memory_bytes == 0
            || w.limits.pids == 0
            || w.agents.is_empty()
            || w.agents.len() > 64
            || (self.platform != Platform::Windows && w.granted_batch_right)
        {
            return Err(Error::Config);
        }
        let mut names = BTreeSet::new();
        let mut hashes = BTreeSet::new();
        if w.agents.iter().any(|a| {
            !valid_principal(&a.principal)
                || !names.insert(&a.principal)
                || a.token_sha256.len() != 64
                || !a.token_sha256.bytes().all(|b| b.is_ascii_hexdigit())
                || !hashes.insert(a.token_sha256.to_ascii_lowercase())
        }) {
            return Err(Error::Config);
        }
        Ok(())
    }
    /// Static profile checks, before any account observation: exactly one of
    /// the dedicated build account and the owner (Windows or Linux).
    fn validate_profile(&self) -> Result<(), Error> {
        let w = &self.wire;
        // Exactly one profile. macOS has no owner profile.
        match (&w.build_account, &w.owner) {
            (Some(build), None) => {
                if build.name.is_empty() || build.name.len() > 256 || build.name.contains('\0') {
                    return Err(Error::Config);
                }
            }
            (None, Some(_)) if self.platform != Platform::Macos => {}
            _ => return Err(Error::Config),
        }
        // A build-UID sweep cannot contain descendants that acquired root.
        // Refuse before resolving accounts or preparing owner operations.
        validate_platform_rights(self.platform, w.rights)?;
        match (&w.build_account, &w.owner) {
            (Some(build), _) => {
                if !identity_valid(&w.client.identity, self.platform)
                    || !identity_valid(&build.identity, self.platform)
                    || w.client.identity == build.identity
                    || service_identity(&w.client.identity, self.platform)
                    || service_identity(&build.identity, self.platform)
                {
                    return Err(Error::Identity);
                }
            }
            (None, Some(owner)) => owner_linux::check_owner(
                self.platform,
                w.rights,
                w.granted_batch_right,
                w.cluster.is_some(),
                &w.client.identity,
                owner,
            )?,
            (None, None) => return Err(Error::Config),
        }
        Ok(())
    }
    /// The client is a local user unless it is the Windows owner. A Linux
    /// owner is always resolved, including when the client is the same user.
    fn validate_client(&self, resolver: &impl Resolver) -> Result<(), Error> {
        let w = &self.wire;
        // ADR 0086: the Windows owner is never a SAM observation. ADR 0091:
        // the Linux owner is a local user, and wheel membership is allowed.
        if self.platform == Platform::Linux
            && let Some(owner) = &w.owner
        {
            owner_linux::validate_linux_owner(resolver, owner)?;
        }
        if w.owner
            .as_ref()
            .is_none_or(|owner| owner.identity != w.client.identity)
        {
            let client = resolver
                .account(&w.client.identity)
                .map_err(|_| Error::Identity)?;
            if client.kind != AccountKind::User || client.identity != w.client.identity {
                return Err(Error::Identity);
            }
        }
        if self.platform == Platform::Windows
            && w.build_account.as_ref().is_some_and(|b| b.gid.is_some())
        {
            return Err(Error::Identity);
        }
        Ok(())
    }
    /// Dynamic execution facts are independent of inventory availability.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionUnavailable`] when rights, the owner session, or the build account cannot be admitted.
    pub fn execution_preflight(
        &self,
        layout: &Layout,
        resolver: &impl Resolver,
    ) -> Result<(), ExecutionUnavailable> {
        validate_platform_rights(self.platform, self.wire.rights)
            .map_err(|_| ExecutionUnavailable::AdminUnsupportedOnPlatform)?;
        // Owner credentials alone do not qualify an execution backend.
        let Some(configured) = &self.wire.build_account else {
            return Err(ExecutionUnavailable::OwnerSessionAbsent);
        };
        let build = resolver
            .account(&configured.name)
            .map_err(|error| match error {
                Error::AccountMissing => ExecutionUnavailable::AccountMissing,
                _ => ExecutionUnavailable::PreflightFailed,
            })?;
        if build.kind != AccountKind::User {
            return Err(ExecutionUnavailable::PreflightFailed);
        }
        if build.identity != configured.identity || build.gid != configured.gid {
            return Err(ExecutionUnavailable::AccountIdentityChanged);
        }
        if build.administrative != (self.wire.rights == Rights::Admin) {
            return Err(ExecutionUnavailable::RightsMismatch);
        }
        if !layout.workspace_disjoint(&self.wire.workspace) {
            return Err(ExecutionUnavailable::PreflightFailed);
        }
        // Workspace/PATH observation belongs after switching identity. Until
        // that backend exists, the caller always reports execution unavailable.
        Ok(())
    }
    #[cfg(target_os = "linux")]
    pub(super) fn cluster(&self) -> Option<&ServiceLaunch> {
        self.wire.cluster.as_ref()
    }

    /// ADR 0086: the loopback dashboard address, when the profile is enabled.
    #[must_use]
    pub fn dashboard_listen(&self) -> Option<std::net::SocketAddr> {
        self.wire
            .dashboard
            .as_ref()
            .map(|dashboard| dashboard.listen)
    }
    #[must_use]
    pub fn client_identity(&self) -> &str {
        &self.wire.client.identity
    }
    /// The profile of a validated config. Validation guarantees exactly one
    /// of the build account and the owner.
    #[must_use]
    pub fn profile(&self) -> Profile {
        if self.wire.owner.is_some() {
            Profile::OwnerSession
        } else {
            Profile::Dedicated
        }
    }
    /// The dedicated build account pin; `None` in the owner profile.
    #[must_use]
    pub fn build(&self) -> Option<Build<'_>> {
        self.wire.build_account.as_ref().map(|b| Build {
            name: &b.name,
            identity: &b.identity,
            gid: b.gid,
        })
    }
    /// Configured owner UID (Linux) or SID (Windows); absent in the dedicated profile.
    #[must_use]
    pub fn owner_identity(&self) -> Option<&str> {
        self.wire.owner.as_ref().map(|o| o.identity.as_str())
    }
    /// ADR 0086 PR 5: the owner VM config path, for the worker only.
    #[must_use]
    pub fn owner_vm_config(&self) -> Option<&str> {
        self.wire.owner.as_ref()?.vm_config.as_deref()
    }
    #[must_use]
    pub fn workspace(&self) -> &str {
        &self.wire.workspace
    }
    #[must_use]
    pub fn environment(&self) -> &BTreeMap<String, String> {
        &self.wire.environment
    }
    pub fn agents(&self) -> impl Iterator<Item = (&str, &str)> {
        self.wire
            .agents
            .iter()
            .map(|a| (a.principal.as_str(), a.token_sha256.as_str()))
    }
    #[must_use]
    pub fn limits(&self) -> (u8, u64, u32) {
        (
            self.wire.limits.max_concurrent_runs,
            self.wire.limits.memory_bytes,
            self.wire.limits.pids,
        )
    }
    #[must_use]
    pub fn rights(&self) -> Rights {
        self.wire.rights
    }
    #[must_use]
    pub fn granted_batch_right(&self) -> bool {
        self.wire.granted_batch_right
    }
    pub(crate) fn serialized(&self, granted: bool) -> Result<Vec<u8>, Error> {
        let mut w = self.wire.clone();
        w.granted_batch_right = granted;
        let bytes = serde_json::to_vec(&w).map_err(|_| Error::Config)?;
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(Error::Config);
        }
        Ok(bytes)
    }
}
/// Native revision evidence for the build account (dedicated profile) and the
/// client. The owner profile has no build account to observe.
fn revisions(wire: &Wire, resolver: &impl Resolver) -> Result<[Option<String>; 2], Error> {
    Ok([
        match &wire.build_account {
            Some(build) => resolver.revision(&build.name)?,
            None => None,
        },
        resolver.revision(&wire.client.identity)?,
    ])
}
#[path = "config_owner_linux.rs"]
pub(crate) mod owner_linux;
pub use super::lookup_site::LinuxOwnerLookup;
pub use owner_linux::LinuxOwnerCredential;
pub(crate) use owner_linux::owner_sid_valid;
/// Strict static facts for new owner input, checked before any observation.
/// `Child::spawn` and the worker still vet the file, layout and accounts.
fn launch_static(config: &str, intent: &str) -> bool {
    posix_path(config) && INTENTS.contains(&intent)
}
fn service_identity(s: &str, os: Platform) -> bool {
    if os == Platform::Windows {
        matches!(s, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
            || s.starts_with("S-1-5-80-")
            || s.starts_with("S-1-5-82-")
    } else {
        s == "0"
    }
}
fn identity_valid(s: &str, os: Platform) -> bool {
    if os == Platform::Windows {
        let parts: Vec<_> = s.split('-').collect();
        parts.len() >= 4
            && parts.len() <= 18
            && parts[0] == "S"
            && parts[1] == "1"
            && parts[2..].iter().all(|p| {
                !p.is_empty()
                    && (p.len() == 1 || !p.starts_with('0'))
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && p.parse::<u32>().is_ok()
            })
    } else {
        !s.is_empty()
            && (s.len() == 1 || !s.starts_with('0'))
            && s.bytes().all(|b| b.is_ascii_digit())
            && s.parse::<u32>().is_ok()
    }
}

// ADR 0086 PR 2: the owner-session profile.
#[cfg(test)]
#[path = "config_owner_tests.rs"]
pub(crate) mod owner_tests;
#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
#[path = "config_revision_tests.rs"]
mod revision_tests;

#[cfg(test)]
#[path = "config_inventory_tests.rs"]
mod inventory_tests;
#[cfg(test)]
mod service_boundary_tests;

#[cfg(test)]
mod request_tests;

#[cfg(test)]
mod cluster_launch_tests;
