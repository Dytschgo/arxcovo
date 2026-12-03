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

/// ADR 0086: the owner of the owner-session profile, by user SID only.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    identity: String,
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
    /// ADR 0086 owner-session profile (Windows only).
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
    if (wire.cluster.is_some() && platform != Platform::Linux)
        || ((wire.dashboard.is_some() || wire.owner.is_some()) && platform != Platform::Windows)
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
                let daemon_uid = daemon
                    .identity
                    .parse::<u32>()
                    .map_err(|_| Error::Identity)?;
                let daemon_gid = daemon.gid.ok_or(Error::Identity)?;
                if daemon.kind != AccountKind::User
                    || daemon.administrative
                    || daemon.identity == build.identity
                    || daemon.identity == client.identity
                    || [daemon_uid, daemon_gid]
                        .iter()
                        .any(|id| *id == 0 || *id == u32::MAX)
                {
                    return Err(Error::Identity);
                }
                Ok(ServiceLaunch {
                    config: cluster.config.into(),
                    intent: cluster.intent.into(),
                    daemon_uid,
                    daemon_gid,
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
    /// Returns [`Error::Config`], [`Error::Rights`], [`Error::Identity`], [`Error::AccountMissing`], or [`Error::Workspace`] when the stored config no longer validates.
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
    /// Returns [`Error::Config`], [`Error::Rights`], [`Error::Identity`], [`Error::AccountMissing`], or [`Error::Workspace`] when the stored bytes are refused.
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
    /// the dedicated build account and the ADR 0086 owner (Windows only).
    fn validate_profile(&self) -> Result<(), Error> {
        let w = &self.wire;
        // Exactly one profile. The owner profile exists only on Windows.
        match (&w.build_account, &w.owner) {
            (Some(build), None) => {
                if build.name.is_empty() || build.name.len() > 256 || build.name.contains('\0') {
                    return Err(Error::Config);
                }
            }
            (None, Some(_)) if self.platform == Platform::Windows => {}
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
            (None, Some(owner)) => {
                // The owner worker runs non-elevated (ADR 0086), so the
                // profile states standard rights and holds no batch right.
                if w.rights != Rights::Standard {
                    return Err(Error::Rights);
                }
                if w.granted_batch_right {
                    return Err(Error::Config);
                }
                if !owner_sid_valid(&owner.identity)
                    || owner
                        .vm_config
                        .as_deref()
                        .is_some_and(|p| !owner_vm_config_valid(p))
                    || !identity_valid(&w.client.identity, self.platform)
                    || service_identity(&w.client.identity, self.platform)
                {
                    return Err(Error::Identity);
                }
            }
            (None, None) => return Err(Error::Config),
        }
        Ok(())
    }
    /// The client is a SAM user unless it is the ADR 0086 owner.
    fn validate_client(&self, resolver: &impl Resolver) -> Result<(), Error> {
        let w = &self.wire;
        // ADR 0086: the owner is never a SAM observation; live tokens verify
        // it (at configure time, and at worker launch from PR 3). A client
        // equal to the owner inherits that check; any other client stays a
        // SAM user.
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
        // ADR 0086: owner execution needs a verified owner worker, which this
        // service does not launch yet. Never fall back to the service identity.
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
    /// ADR 0086: the owner SID the later worker launcher verifies against a
    /// live session token; `None` in the dedicated profile.
    #[must_use]
    pub fn owner_identity(&self) -> Option<&str> {
        self.wire.owner.as_ref().map(|o| o.identity.as_str())
    }
    /// ADR 0086 PR 5: the owner VM config path, for the worker only.
    #[must_use]
    pub fn owner_vm_config(&self) -> Option<&str> {
        self.wire.owner.as_ref()?.vm_config.as_deref()
    }
    pub fn workspace(&self) -> &str {
        &self.wire.workspace
    }
    pub fn environment(&self) -> &BTreeMap<String, String> {
        &self.wire.environment
    }
    pub fn agents(&self) -> impl Iterator<Item = (&str, &str)> {
        self.wire
            .agents
            .iter()
            .map(|a| (a.principal.as_str(), a.token_sha256.as_str()))
    }
    pub fn limits(&self) -> (u8, u64, u32) {
        (
            self.wire.limits.max_concurrent_runs,
            self.wire.limits.memory_bytes,
            self.wire.limits.pids,
        )
    }
    pub fn rights(&self) -> Rights {
        self.wire.rights
    }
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
/// ADR 0086 owner SIDs: a local or domain user (`S-1-5-21-` + three domain
/// sub-authorities + a RID of at least 1000, which excludes the well-known
/// accounts and groups such as Administrator, Guest and Domain Users) or an
/// Entra ID user (`S-1-12-1-` + four sub-authorities). Service, virtual and
/// well-known SIDs never match. A group SID sharing one of these shapes is
/// refused by the live token checks, because a group is never a token's
/// `TokenUser`.
pub(crate) fn owner_sid_valid(s: &str) -> bool {
    if !identity_valid(s, Platform::Windows) {
        return false;
    }
    let parts: Vec<&str> = s.split('-').collect();
    match parts.as_slice() {
        ["S", "1", "5", "21", _, _, _, rid] => rid.parse::<u32>().is_ok_and(|rid| rid >= 1000),
        ["S", "1", "12", "1", _, _, _, _] => true,
        _ => false,
    }
}
/// ADR 0086 PR 5: an owner VM config is a plain absolute drive path, checked
/// by form only. The service never opens it; the worker loads it as the owner
/// with the foreground loader's ownership, privacy and reparse checks.
pub(crate) fn owner_vm_config_valid(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.len() <= 1024
        && bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && &bytes[1..3] == b":\\"
        && path[3..].split('\\').all(|part| {
            !matches!(part, "" | "." | "..")
                && !part.ends_with(['.', ' '])
                && part
                    .chars()
                    .all(|c| !c.is_control() && !"/:*?\"<>|".contains(c))
        })
}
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
pub(crate) mod tests {
    use super::*;
    pub struct FakeResolver {
        pub admin: bool,
        pub group: bool,
        pub changed: bool,
        pub safe: bool,
    }
    impl Default for FakeResolver {
        fn default() -> Self {
            Self {
                admin: false,
                group: false,
                changed: false,
                safe: true,
            }
        }
    }
    impl Resolver for FakeResolver {
        fn account(&self, n: &str) -> Result<Account, Error> {
            Ok(Account {
                identity: if n == "builder" {
                    if self.changed { "1003" } else { "1002" }
                } else {
                    n
                }
                .into(),
                gid: Some(1002),
                kind: if self.group {
                    AccountKind::Group
                } else {
                    AccountKind::User
                },
                administrative: self.admin,
            })
        }
        fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
            Ok(self.safe)
        }
    }
    pub fn fixture() -> serde_json::Value {
        serde_json::json!({"schema":"arxd-service/1","client":{"identity":"1001"},"build_account":{"name":"builder","identity":"1002","gid":1002},"rights":"standard","workspace":"/work","environment":{"PATH":"/usr/bin"},"limits":{"max_concurrent_runs":1,"memory_bytes":1024,"pids":32},"agents":[{"principal":"test","token_sha256":"a".repeat(64)}],"granted_batch_right":false})
    }
    pub fn parse(v: serde_json::Value, r: &FakeResolver) -> Result<ServiceConfig, Error> {
        ServiceConfig::parse(
            &serde_json::to_vec(&v).unwrap(),
            &Layout::for_test(Platform::Linux),
            r,
        )
    }
    /// A Windows inventory config whose identities the fake resolver echoes.
    pub fn windows_fixture() -> serde_json::Value {
        let mut v = fixture();
        v["client"]["identity"] = "S-1-5-21-1-2-3-1001".into();
        v["build_account"] =
            serde_json::json!({"name":"builder","identity":"S-1-5-21-1-2-3-1002","gid":null});
        v["workspace"] = r"D:\work".into();
        v["environment"] = serde_json::json!({"PATH": r"C:\Windows"});
        v
    }
    #[test]
    fn dashboard_profile_is_windows_loopback_only_and_names_no_paths() {
        let r = FakeResolver::default();
        let inventory = |v: &serde_json::Value, platform| {
            ServiceConfig::parse_inventory(
                &serde_json::to_vec(v).unwrap(),
                &Layout::for_test(platform),
                &r,
            )
        };
        let plain = inventory(&windows_fixture(), Platform::Windows).unwrap();
        assert_eq!(plain.dashboard_listen(), None);
        let bytes = String::from_utf8(plain.serialized(false).unwrap()).unwrap();
        assert!(!bytes.contains("dashboard"), "absent profile adds no key");
        assert!(
            plain
                .clone()
                .with_dashboard("0.0.0.0:1".parse().unwrap())
                .is_err()
        );
        let addr = "[::1]:47613".parse().unwrap();
        assert_eq!(
            plain.with_dashboard(addr).unwrap().dashboard_listen(),
            Some(addr)
        );
        for listen in ["127.0.0.1:47613", "[::1]:47613", "127.0.0.2:8080"] {
            let mut v = windows_fixture();
            v["dashboard"] = serde_json::json!({ "listen": listen });
            let config = inventory(&v, Platform::Windows).unwrap();
            assert_eq!(config.dashboard_listen(), Some(listen.parse().unwrap()));
            let again: serde_json::Value =
                serde_json::from_slice(&config.serialized(false).unwrap()).unwrap();
            assert_eq!(
                again["dashboard"], v["dashboard"],
                "profile survives rewrite"
            );
            assert_eq!(
                inventory(&again, Platform::Windows)
                    .unwrap()
                    .dashboard_listen(),
                config.dashboard_listen()
            );
        }
        for listen in [
            "0.0.0.0:47613",
            "192.168.1.10:47613",
            "[::]:47613",
            "[::ffff:127.0.0.1]:47613",
            "127.0.0.1:0",
            "localhost:47613",
        ] {
            let mut v = windows_fixture();
            v["dashboard"] = serde_json::json!({ "listen": listen });
            assert!(
                matches!(inventory(&v, Platform::Windows), Err(Error::Config)),
                "{listen} must be refused"
            );
        }
        // The UI tree, TLS and VM state are layout-fixed or out of profile.
        for (key, value) in [
            ("dist", serde_json::json!(r"C:\ui")),
            ("tls", serde_json::json!({})),
            ("vm_state", serde_json::json!(r"D:\vm")),
        ] {
            let mut v = windows_fixture();
            v["dashboard"] = serde_json::json!({ "listen": "127.0.0.1:47613" });
            v["dashboard"][key] = value;
            assert!(matches!(
                inventory(&v, Platform::Windows),
                Err(Error::Config)
            ));
        }
        // Only the Windows service hosts the dashboard, refused before the
        // full parser observes any account revision.
        let mut v = fixture();
        v["dashboard"] = serde_json::json!({ "listen": "127.0.0.1:47613" });
        assert!(matches!(parse(v.clone(), &r), Err(Error::Config)));
        for platform in [Platform::Linux, Platform::Macos] {
            assert!(matches!(inventory(&v, platform), Err(Error::Config)));
        }
    }

    #[test]
    fn dashboard_paths_are_fixed_inside_the_protected_layout() {
        for platform in [Platform::Windows, Platform::Linux, Platform::Macos] {
            let layout = Layout::for_test(platform);
            assert_eq!(
                layout.dashboard_dist(),
                layout.binary().parent().unwrap().join("dashboard")
            );
            assert_eq!(layout.dashboard_state(), layout.state().join("dashboard"));
            for path in [layout.dashboard_dist(), layout.dashboard_state()] {
                assert!(!layout.workspace_disjoint(&path.to_string_lossy()));
            }
        }
    }
    #[test]
    fn macos_admin_refuses_before_observation_or_owner_operations() {
        use std::cell::Cell;
        struct CountingResolver {
            platform: Platform,
            admin: bool,
            calls: Cell<usize>,
            revision_calls: Cell<usize>,
        }
        impl Resolver for CountingResolver {
            fn revision(&self, _: &str) -> Result<Option<String>, Error> {
                self.revision_calls.set(self.revision_calls.get() + 1);
                Ok(None)
            }
            fn account(&self, value: &str) -> Result<Account, Error> {
                self.calls.set(self.calls.get() + 1);
                Ok(Account {
                    identity: if value == "builder" {
                        if self.platform == Platform::Windows {
                            "S-1-5-21-100-200-300-1002".into()
                        } else {
                            "1002".into()
                        }
                    } else {
                        value.into()
                    },
                    gid: (self.platform != Platform::Windows).then_some(1002),
                    kind: AccountKind::User,
                    administrative: self.admin,
                })
            }
            fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
                Ok(true)
            }
        }
        for platform in [Platform::Macos, Platform::Linux, Platform::Windows] {
            let layout = Layout::for_test(platform);
            for rights in [Rights::Admin, Rights::Standard] {
                for admin in [false, true] {
                    let resolver = CountingResolver {
                        platform,
                        admin,
                        calls: Cell::new(0),
                        revision_calls: Cell::new(0),
                    };
                    let mut value = fixture();
                    value["rights"] = serde_json::to_value(rights).unwrap();
                    if platform == Platform::Windows {
                        value["client"]["identity"] = "S-1-5-21-100-200-300-1001".into();
                        value["build_account"]["identity"] = "S-1-5-21-100-200-300-1002".into();
                        value["build_account"]["gid"] = serde_json::Value::Null;
                        value["workspace"] = r"D:\work".into();
                    }
                    let result = ServiceConfig::parse(
                        &serde_json::to_vec(&value).unwrap(),
                        &layout,
                        &resolver,
                    );
                    if platform == Platform::Macos && rights == Rights::Admin {
                        assert_eq!(result.err(), Some(Error::Rights));
                        assert_eq!(resolver.calls.get(), 0);
                        assert_eq!(resolver.revision_calls.get(), 0);
                        // Model an old validated config reaching a newer
                        // configure path: revalidation must refuse it too.
                        let previous = ServiceConfig {
                            wire: serde_json::from_value(value).unwrap(),
                            platform,
                            revisions: [None, None],
                        };
                        let context = super::super::owner_plan::OwnerContext {
                            admin: true,
                            running_binary: layout.binary(),
                        };
                        let plan = super::super::owner_plan::configure_plan(
                            &layout, &context, &previous, None, None, &resolver,
                        );
                        assert_eq!(plan.as_ref().err(), Some(&Error::Rights));
                        assert_eq!(plan.as_ref().map_or(0, |p| p.operations().len()), 0);
                        assert_eq!(resolver.calls.get(), 0);
                        assert_eq!(resolver.revision_calls.get(), 0);
                    } else {
                        assert_eq!(resolver.calls.get(), 2);
                        if admin == (rights == Rights::Admin) {
                            assert!(result.is_ok());
                        } else {
                            assert_eq!(result.err(), Some(Error::Rights));
                        }
                    }
                }
            }
        }
    }
    #[test]
    fn distinct_principals_require_distinct_decoded_credentials() {
        for hash in ["a".repeat(64), "A".repeat(64)] {
            let mut value = fixture();
            value["agents"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                    "principal": "second",
                    "token_sha256": hash,
                }));
            assert_eq!(
                parse(value.clone(), &FakeResolver::default()).err(),
                Some(Error::Config)
            );
            assert_eq!(
                ServiceConfig::parse_inventory(
                    &serde_json::to_vec(&value).unwrap(),
                    &Layout::for_test(Platform::Linux),
                    &FakeResolver::default(),
                )
                .err(),
                Some(Error::Config),
            );
        }
        let mut value = fixture();
        value["agents"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "principal": "second",
                "token_sha256": "b".repeat(64),
            }));
        assert!(parse(value.clone(), &FakeResolver::default()).is_ok());
        assert!(
            ServiceConfig::parse_inventory(
                &serde_json::to_vec(&value).unwrap(),
                &Layout::for_test(Platform::Linux),
                &FakeResolver::default(),
            )
            .is_ok()
        );
    }
    #[test]
    fn strict_schema_and_redacted_errors() {
        assert!(parse(fixture(), &FakeResolver::default()).is_ok());
        for key in ["mode", "dev_execution", "listen", "local", "secret-marker"] {
            let mut v = fixture();
            v[key] = "secret-marker".into();
            let e = parse(v, &FakeResolver::default()).err().unwrap();
            assert_eq!(e, Error::Config);
            assert!(!format!("{e:?} {e}").contains("secret-marker"));
        }
        let mut v = fixture();
        v["client"]["extra"] = "secret-marker".into();
        assert!(parse(v, &FakeResolver::default()).is_err());
        assert!(
            ServiceConfig::parse(
                &vec![b' '; MAX_CONFIG_BYTES + 1],
                &Layout::for_test(Platform::Linux),
                &FakeResolver::default()
            )
            .is_err()
        );
        assert!(
            parse(
                fixture(),
                &FakeResolver {
                    changed: true,
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert!(
            parse(
                fixture(),
                &FakeResolver {
                    group: true,
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert_eq!(
            parse(
                fixture(),
                &FakeResolver {
                    admin: true,
                    ..Default::default()
                }
            )
            .err(),
            Some(Error::Rights)
        );
        assert_eq!(
            parse(
                fixture(),
                &FakeResolver {
                    safe: false,
                    ..Default::default()
                }
            )
            .err(),
            Some(Error::Workspace)
        );
    }
    #[test]
    fn rejects_unsafe_config_values() {
        for (pointer, value) in [
            ("/agents/0/principal", serde_json::json!("arxd")),
            ("/agents/0/token_sha256", serde_json::json!("z".repeat(64))),
            ("/rights", serde_json::json!("implicit")),
            ("/build_account/identity", serde_json::json!("1001")),
            ("/client/identity", serde_json::json!("0")),
            ("/workspace", serde_json::json!("/etc/arxcovo/child")),
            ("/environment/PATH", serde_json::json!("bad\u{0}value")),
            ("/environment/PATH", serde_json::json!("x".repeat(4097))),
            ("/limits/max_concurrent_runs", serde_json::json!(5)),
        ] {
            let mut v = fixture();
            *v.pointer_mut(pointer).unwrap() = value;
            assert!(parse(v, &FakeResolver::default()).is_err(), "{pointer}");
        }
        let mut v = fixture();
        v["environment"]["LD_PRELOAD"] = "/bad".into();
        assert!(parse(v, &FakeResolver::default()).is_err());
        let mut v = fixture();
        v["agents"] = serde_json::json!([v["agents"][0], v["agents"][0]]);
        assert!(parse(v, &FakeResolver::default()).is_err());
        let c = parse(fixture(), &FakeResolver::default()).unwrap();
        assert!(
            c.revalidate(
                &Layout::for_test(Platform::Linux),
                &FakeResolver {
                    changed: true,
                    ..Default::default()
                }
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod revision_tests {
    use super::*;
    use std::cell::Cell;
    struct Observations {
        revision: Cell<u8>,
    }
    impl Resolver for Observations {
        fn account(&self, value: &str) -> Result<Account, Error> {
            tests::FakeResolver::default().account(value)
        }
        fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
            Ok(true)
        }
        fn revision(&self, _: &str) -> Result<Option<String>, Error> {
            Ok(Some(self.revision.get().to_string()))
        }
    }
    #[test]
    fn revalidation_refuses_changed_incarnation_even_with_same_numeric_pins() {
        let r = Observations {
            revision: Cell::new(0),
        };
        let layout = Layout::for_test(Platform::Macos);
        let c = ServiceConfig::parse(&serde_json::to_vec(&tests::fixture()).unwrap(), &layout, &r)
            .unwrap();
        assert!(c.revalidate(&layout, &r).is_ok());
        r.revision.set(1);
        assert!(c.revalidate(&layout, &r) == Err(Error::Identity));
    }
}

#[cfg(test)]
#[path = "config_inventory_tests.rs"]
mod inventory_tests;
#[cfg(test)]
mod service_boundary_tests {
    use super::*;
    use std::cell::Cell;
    struct Observe {
        workspace: Cell<usize>,
        safe: bool,
        failure: Option<Error>,
        changed: bool,
        admin: bool,
    }
    impl Resolver for Observe {
        fn account(&self, value: &str) -> Result<Account, Error> {
            if value == "builder"
                && let Some(error) = self.failure
            {
                return Err(error);
            }
            tests::FakeResolver {
                changed: self.changed,
                admin: self.admin,
                ..Default::default()
            }
            .account(value)
        }
        fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
            self.workspace.set(self.workspace.get() + 1);
            assert!(self.safe, "service must not observe workspace");
            Ok(true)
        }
    }
    #[test]
    fn service_never_observes_workspace_and_owner_configure_still_does() {
        let layout = Layout::for_test(Platform::Linux);
        let bytes = serde_json::to_vec(&tests::fixture()).unwrap();
        let mut r = Observe {
            workspace: Cell::new(0),
            safe: false,
            failure: None,
            changed: false,
            admin: false,
        };
        let config = ServiceConfig::parse_inventory(&bytes, &layout, &r).unwrap();
        for _ in 0..3 {
            assert_eq!(config.execution_preflight(&layout, &r), Ok(()));
        }
        assert_eq!(r.workspace.get(), 0);
        for (failure, changed, admin, expected) in [
            (
                Some(Error::AccountMissing),
                false,
                false,
                ExecutionUnavailable::AccountMissing,
            ),
            (
                Some(Error::Identity),
                false,
                false,
                ExecutionUnavailable::PreflightFailed,
            ),
            (
                Some(Error::Permissions),
                false,
                false,
                ExecutionUnavailable::PreflightFailed,
            ),
            (
                None,
                true,
                false,
                ExecutionUnavailable::AccountIdentityChanged,
            ),
            (None, false, true, ExecutionUnavailable::RightsMismatch),
        ] {
            r.failure = failure;
            r.changed = changed;
            r.admin = admin;
            assert_eq!(config.execution_preflight(&layout, &r), Err(expected));
            assert_eq!(r.workspace.get(), 0);
        }
        r.failure = None;
        r.changed = false;
        r.admin = false;
        r.safe = true;
        let owner = ServiceConfig::parse(&bytes, &layout, &r).unwrap();
        assert_eq!(r.workspace.get(), 1);
        let context = super::super::owner_plan::OwnerContext {
            admin: true,
            running_binary: layout.binary(),
        };
        assert!(
            super::super::owner_plan::configure_plan(&layout, &context, &owner, None, None, &r)
                .is_ok()
        );
        assert_eq!(r.workspace.get(), 2);
        assert!(
            ServiceConfig::parse(
                &bytes,
                &layout,
                &tests::FakeResolver {
                    safe: false,
                    ..Default::default()
                }
            )
            .err()
                == Some(Error::Workspace)
        );
    }
    #[test]
    fn macos_legacy_admin_preflight_observes_no_accounts_or_workspace() {
        struct Poison;
        impl Resolver for Poison {
            fn account(&self, _: &str) -> Result<Account, Error> {
                panic!("no account observation")
            }
            fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
                panic!("no workspace observation")
            }
        }
        let mut wire: Wire = serde_json::from_value(tests::fixture()).unwrap();
        wire.rights = Rights::Admin;
        let config = ServiceConfig {
            wire,
            platform: Platform::Macos,
            revisions: [None, None],
        };
        assert_eq!(
            config.execution_preflight(&Layout::for_test(Platform::Macos), &Poison),
            Err(ExecutionUnavailable::AdminUnsupportedOnPlatform)
        );
    }
}

#[cfg(test)]
mod request_tests {
    use super::*;
    use std::cell::RefCell;
    struct Counting {
        platform: Platform,
        calls: RefCell<Vec<String>>,
        group: Option<&'static str>,
        missing: Option<&'static str>,
        safe: bool,
        admin: bool,
        unsafe_workspace: Option<&'static str>,
    }
    impl Counting {
        fn new(platform: Platform) -> Self {
            Self {
                platform,
                calls: RefCell::new(vec![]),
                group: None,
                missing: None,
                safe: true,
                admin: false,
                unsafe_workspace: None,
            }
        }
        fn id(&self, name: &str) -> String {
            let n = if name == "builder" { "1002" } else { "1001" };
            if self.platform == Platform::Windows {
                format!("S-1-5-21-100-200-300-{n}")
            } else {
                n.into()
            }
        }
    }
    impl Resolver for Counting {
        fn revision(&self, n: &str) -> Result<Option<String>, Error> {
            self.calls.borrow_mut().push(format!("revision:{n}"));
            Ok(None)
        }
        fn account(&self, n: &str) -> Result<Account, Error> {
            self.calls.borrow_mut().push(format!("account:{n}"));
            if self.missing == Some(n) {
                return Err(Error::AccountMissing);
            }
            Ok(Account {
                identity: if n == "builder" || n == "client" {
                    self.id(n)
                } else {
                    n.into()
                },
                gid: (self.platform != Platform::Windows).then_some(1002),
                kind: if self.group == Some(n) {
                    AccountKind::Group
                } else {
                    AccountKind::User
                },
                administrative: self.admin,
            })
        }
        fn workspace_safe(&self, p: &str) -> Result<bool, Error> {
            self.calls.borrow_mut().push(format!("workspace:{p}"));
            Ok(self.safe && self.unsafe_workspace != Some(p))
        }
    }
    fn request<'a>(
        env: &'a [(String, String)],
        agents: &'a [(String, String)],
        windows: bool,
    ) -> ConfigureRequest<'a> {
        ConfigureRequest {
            build_account: "builder",
            client_account: "client",
            rights: Rights::Standard,
            workspace: if windows { r"C:\work" } else { "/work" },
            environment: env,
            agents,
            cluster: None,
        }
    }
    #[test]
    fn request_canonical_json_and_full_parse_on_all_platforms() {
        for platform in [Platform::Windows, Platform::Linux, Platform::Macos] {
            let l = Layout::for_test(platform);
            let r = Counting::new(platform);
            let env = vec![("TZ".into(), "UTC".into()), ("PATH".into(), "tools".into())];
            let agents = vec![
                ("second".into(), "b".repeat(64)),
                ("first".into(), "a".repeat(64)),
            ];
            let req = request(&env, &agents, platform == Platform::Windows);
            let c = ServiceConfig::from_request(&req, &l, &r).unwrap();
            let expected = serde_json::json!({"schema":"arxd-service/1", "client":{"identity":r.id("client")}, "build_account":{"name":"builder","identity":r.id("builder"),"gid":if platform == Platform::Windows {None} else {Some(1002)}}, "rights":"standard", "workspace":req.workspace, "environment":{"TZ":"UTC","PATH":"tools"}, "limits":{"max_concurrent_runs":1,"memory_bytes":8_589_934_592_u64,"pids":512}, "agents":[{"principal":"second","token_sha256":"b".repeat(64)},{"principal":"first","token_sha256":"a".repeat(64)}],"granted_batch_right":false});
            let bytes = c.serialized(false).unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                expected
            );
            assert_eq!(bytes, serde_json::to_vec(&c.wire).unwrap());
            assert_eq!(
                ServiceConfig::parse(&bytes, &l, &r)
                    .unwrap()
                    .serialized(false)
                    .unwrap(),
                bytes
            );
            assert_eq!(c.limits(), DEFAULT_LIMITS);
            assert_eq!(
                &r.calls.borrow()[..2],
                ["account:builder", "account:client"]
            );
            assert!(r.calls.borrow().iter().any(|s| s.starts_with("workspace:")));
        }
    }
    #[test]
    fn request_guards_precede_all_resolver_observation() {
        let env = vec![("PATH".into(), "a".into()), ("PATH".into(), "b".into())];
        let r = Counting::new(Platform::Macos);
        let mut req = request(&env, &[], false);
        req.rights = Rights::Admin;
        assert!(matches!(
            ServiceConfig::from_request(&req, &Layout::for_test(Platform::Macos), &r),
            Err(Error::Rights)
        ));
        assert!(r.calls.borrow().is_empty());
        req.rights = Rights::Standard;
        assert!(matches!(
            ServiceConfig::from_request(&req, &Layout::for_test(Platform::Macos), &r),
            Err(Error::Config)
        ));
        assert!(r.calls.borrow().is_empty());
    }
    #[test]
    fn request_group_missing_and_full_validation_refusals() {
        let l = Layout::for_test(Platform::Linux);
        let agents = vec![("test".into(), "a".repeat(64))];
        let req = request(&[], &agents, false);
        for name in ["builder", "client"] {
            let mut r = Counting::new(Platform::Linux);
            r.group = Some(name);
            assert!(matches!(
                ServiceConfig::from_request(&req, &l, &r),
                Err(Error::Identity)
            ));
            assert_eq!(
                r.calls.borrow().len(),
                if name == "builder" { 1 } else { 2 }
            );
            r.group = None;
            r.missing = Some(name);
            assert!(matches!(
                ServiceConfig::from_request(&req, &l, &r),
                Err(Error::AccountMissing)
            ));
        }
        let mut r = Counting::new(Platform::Linux);
        r.safe = false;
        assert!(matches!(
            ServiceConfig::from_request(&req, &l, &r),
            Err(Error::Workspace)
        ));
        r.safe = true;
        r.admin = true;
        assert!(matches!(
            ServiceConfig::from_request(&req, &l, &r),
            Err(Error::Rights)
        ));
        r.admin = false;
        for bad in [
            vec![],
            vec![("arxd".into(), "a".repeat(64))],
            vec![("test".into(), "bad".into())],
            vec![("a".into(), "a".repeat(64)), ("b".into(), "a".repeat(64))],
        ] {
            assert!(matches!(
                ServiceConfig::from_request(&request(&[], &bad, false), &l, &r),
                Err(Error::Config)
            ));
        }
        let env = vec![("UNSAFE".into(), "x".into())];
        assert!(matches!(
            ServiceConfig::from_request(&request(&env, &agents, false), &l, &r),
            Err(Error::Config)
        ));
    }
    #[test]
    fn previous_config_full_validation_and_inventory_boundary_are_preserved() {
        for platform in [Platform::Linux, Platform::Windows, Platform::Macos] {
            let l = Layout::for_test(platform);
            let mut r = Counting::new(platform);
            let agents = vec![("old".into(), "a".repeat(64))];
            let old = ServiceConfig::from_request(
                &request(&[], &agents, platform == Platform::Windows),
                &l,
                &r,
            )
            .unwrap();
            let bytes = old.serialized(false).unwrap();
            r.safe = false;
            assert!(matches!(
                ServiceConfig::parse(&bytes, &l, &r),
                Err(Error::Workspace)
            ));
            assert_eq!(old.revalidate(&l, &r), Err(Error::Workspace));
            r.calls.borrow_mut().clear();
            ServiceConfig::parse_inventory(&bytes, &l, &r).unwrap();
            assert_eq!(*r.calls.borrow(), [format!("account:{}", r.id("client"))]);
            r.safe = true;
            let fresh = vec![("new".into(), "b".repeat(64))];
            let new = ServiceConfig::from_request(
                &request(&[], &fresh, platform == Platform::Windows),
                &l,
                &r,
            )
            .unwrap();
            assert_eq!(
                new.agents().collect::<Vec<_>>(),
                [("new", "b".repeat(64).as_str())]
            );
            r.missing = Some("builder");
            assert!(ServiceConfig::parse(&bytes, &l, &r).is_err());
            assert!(old.revalidate(&l, &r).is_err());
        }
    }
    #[test]
    fn configure_plan_revalidates_old_workspace_and_preserves_exact_previous_bytes() {
        use super::super::owner_plan::{Operation, OwnerContext, configure_plan};
        for platform in [Platform::Linux, Platform::Macos] {
            let layout = Layout::for_test(platform);
            let context = OwnerContext {
                admin: true,
                running_binary: layout.binary(),
            };
            let mut resolver = Counting::new(platform);
            let old_agents = vec![("old".into(), "a".repeat(64))];
            let new_agents = vec![("new".into(), "b".repeat(64))];
            let old =
                ServiceConfig::from_request(&request(&[], &old_agents, false), &layout, &resolver)
                    .unwrap();
            let mut req = request(&[], &new_agents, false);
            req.workspace = "/new-work";
            let new = ServiceConfig::from_request(&req, &layout, &resolver).unwrap();
            resolver.unsafe_workspace = Some("/work");
            resolver.calls.borrow_mut().clear();
            assert!(matches!(
                configure_plan(&layout, &context, &new, Some(&old), None, &resolver),
                Err(Error::Workspace)
            ));
            assert!(resolver.calls.borrow().contains(&"workspace:/work".into()));
            resolver.unsafe_workspace = None;
            let plan =
                configure_plan(&layout, &context, &new, Some(&old), None, &resolver).unwrap();
            let (bytes, expected) = plan
                .operations()
                .iter()
                .find_map(|op| match op {
                    Operation::AtomicConfig {
                        bytes, expected, ..
                    } => Some((bytes, expected)),
                    _ => None,
                })
                .unwrap();
            assert_eq!(expected.as_ref().unwrap(), &old.serialized(false).unwrap());
            assert_eq!(bytes, &new.serialized(false).unwrap());
            assert_eq!(
                ServiceConfig::parse(bytes, &layout, &resolver)
                    .unwrap()
                    .agents()
                    .map(|(p, _)| p.to_owned())
                    .collect::<Vec<_>>(),
                ["new"]
            );
        }
    }
    #[test]
    fn principal_rule_boundaries() {
        for p in ["a", "A09-_", &"a".repeat(64)] {
            assert!(valid_principal(p));
        }
        for p in ["", "arxd", "a.b", "ä", &"a".repeat(65)] {
            assert!(!valid_principal(p));
        }
    }
}

#[cfg(test)]
mod cluster_launch_tests {
    use super::*;
    use std::cell::RefCell;
    struct Accounts {
        platform: Platform,
        calls: RefCell<Vec<String>>,
        daemon: Option<Account>,
    }
    impl Accounts {
        fn new(platform: Platform) -> Self {
            Self {
                platform,
                calls: RefCell::new(vec![]),
                daemon: Some(Account {
                    identity: "1100".into(),
                    gid: Some(1100),
                    kind: AccountKind::User,
                    administrative: false,
                }),
            }
        }
    }
    impl Resolver for Accounts {
        fn account(&self, n: &str) -> Result<Account, Error> {
            self.calls.borrow_mut().push(n.into());
            if n == DAEMON_ACCOUNT {
                return self
                    .daemon
                    .as_ref()
                    .map_or(Err(Error::AccountMissing), |a| {
                        Ok(Account {
                            identity: a.identity.clone(),
                            gid: a.gid,
                            kind: a.kind,
                            administrative: a.administrative,
                        })
                    });
            }
            let id = if n == "builder" { "1002" } else { "1001" };
            Ok(Account {
                identity: if self.platform == Platform::Windows {
                    format!("S-1-5-21-100-200-300-{id}")
                } else {
                    id.into()
                },
                gid: (self.platform != Platform::Windows).then_some(1002),
                kind: AccountKind::User,
                administrative: false,
            })
        }
        fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
            Ok(true)
        }
    }
    fn request<'a>(
        agents: &'a [(String, String)],
        platform: Platform,
        cluster: Option<ClusterRequest<'a>>,
    ) -> ConfigureRequest<'a> {
        ConfigureRequest {
            build_account: "builder",
            client_account: "client",
            rights: Rights::Standard,
            workspace: if platform == Platform::Windows {
                r"C:\work"
            } else {
                "/work"
            },
            environment: &[],
            agents,
            cluster,
        }
    }
    fn launch(intent: &str) -> Option<ClusterRequest<'_>> {
        Some(ClusterRequest {
            config: "/etc/arxcovo-cluster/cluster.json",
            intent,
        })
    }
    fn agents() -> Vec<(String, String)> {
        vec![("test".into(), "a".repeat(64))]
    }

    #[test]
    fn linux_records_each_intent_with_the_resolved_daemon_account() {
        let layout = Layout::for_test(Platform::Linux);
        let agents = agents();
        for intent in INTENTS {
            let r = Accounts::new(Platform::Linux);
            let config = ServiceConfig::from_request(
                &request(&agents, Platform::Linux, launch(intent)),
                &layout,
                &r,
            )
            .unwrap();
            let bytes = config.serialized(false).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                value["cluster"],
                serde_json::json!({
                    "config": "/etc/arxcovo-cluster/cluster.json",
                    "intent": intent,
                    "daemon_uid": 1100,
                    "daemon_gid": 1100,
                })
            );
            assert_eq!(
                &r.calls.borrow()[..3],
                ["builder", "client", DAEMON_ACCOUNT]
            );
            // The written bytes reparse unchanged on Linux.
            let reparsed = ServiceConfig::parse(&bytes, &layout, &r).unwrap();
            assert_eq!(reparsed.serialized(false).unwrap(), bytes);
            #[cfg(target_os = "linux")]
            {
                let launch = reparsed.cluster().unwrap();
                assert_eq!(launch.intent, intent);
                assert_eq!((launch.daemon_uid, launch.daemon_gid), (1100, 1100));
            }
        }
    }

    #[test]
    fn omitted_cluster_options_keep_the_standalone_config_unchanged() {
        for platform in [Platform::Linux, Platform::Macos, Platform::Windows] {
            let layout = Layout::for_test(platform);
            let r = Accounts::new(platform);
            let agents = agents();
            let config =
                ServiceConfig::from_request(&request(&agents, platform, None), &layout, &r)
                    .unwrap();
            let value: serde_json::Value =
                serde_json::from_slice(&config.serialized(false).unwrap()).unwrap();
            assert!(value.get("cluster").is_none());
            assert!(!r.calls.borrow().iter().any(|n| n == DAEMON_ACCOUNT));
        }
    }

    #[test]
    fn macos_and_windows_refuse_cluster_before_any_observation() {
        for platform in [Platform::Macos, Platform::Windows] {
            let layout = Layout::for_test(platform);
            let agents = agents();
            let r = Accounts::new(platform);
            assert!(matches!(
                ServiceConfig::from_request(
                    &request(&agents, platform, launch("join")),
                    &layout,
                    &r
                ),
                Err(Error::Config)
            ));
            assert!(r.calls.borrow().is_empty());
            // A stored cluster setting is refused by full and startup parsing.
            let linux = ServiceConfig::from_request(
                &request(&agents, Platform::Linux, launch("join")),
                &Layout::for_test(Platform::Linux),
                &Accounts::new(Platform::Linux),
            )
            .unwrap();
            let mut value: serde_json::Value =
                serde_json::from_slice(&linux.serialized(false).unwrap()).unwrap();
            if platform == Platform::Windows {
                value["client"]["identity"] = "S-1-5-21-100-200-300-1001".into();
                value["build_account"]["identity"] = "S-1-5-21-100-200-300-1002".into();
                value["build_account"]["gid"] = serde_json::Value::Null;
                value["workspace"] = r"C:\work".into();
            }
            let bytes = serde_json::to_vec(&value).unwrap();
            assert!(matches!(
                ServiceConfig::parse(&bytes, &layout, &r),
                Err(Error::Config)
            ));
            assert!(matches!(
                ServiceConfig::parse_inventory(&bytes, &layout, &r),
                Err(Error::Config)
            ));
            value.as_object_mut().unwrap().remove("cluster");
            assert!(
                ServiceConfig::parse(&serde_json::to_vec(&value).unwrap(), &layout, &r).is_ok()
            );
        }
    }

    #[test]
    fn invalid_launch_requests_refuse_before_any_observation() {
        let layout = Layout::for_test(Platform::Linux);
        let agents = agents();
        for (config, intent) in [
            ("cluster.json", "join"),
            ("/etc/arxcovo-cluster/../cluster.json", "join"),
            ("/etc/arxcovo-cluster/", "join"),
            ("/", "join"),
            ("C:\\cluster.json", "join"),
            ("/etc/arxcovo-cluster/cluster.json", "founder"),
            ("/etc/arxcovo-cluster/cluster.json", "Join"),
            ("/etc/arxcovo-cluster/cluster.json", ""),
        ] {
            let r = Accounts::new(Platform::Linux);
            let cluster = Some(ClusterRequest { config, intent });
            assert!(
                matches!(
                    ServiceConfig::from_request(
                        &request(&agents, Platform::Linux, cluster),
                        &layout,
                        &r
                    ),
                    Err(Error::Config)
                ),
                "{config} {intent}"
            );
            assert!(r.calls.borrow().is_empty());
        }
    }

    #[test]
    fn daemon_account_must_be_a_distinct_standard_user() {
        let layout = Layout::for_test(Platform::Linux);
        let agents = agents();
        let user = |identity: &str, gid, kind, administrative| {
            Some(Account {
                identity: identity.into(),
                gid,
                kind,
                administrative,
            })
        };
        for (daemon, expected) in [
            (None, Error::AccountMissing),
            (
                user("1100", Some(1100), AccountKind::User, true),
                Error::Identity,
            ),
            (
                user("1100", Some(1100), AccountKind::Group, false),
                Error::Identity,
            ),
            (
                user("1100", None, AccountKind::User, false),
                Error::Identity,
            ),
            (
                user("1100", Some(0), AccountKind::User, false),
                Error::Identity,
            ),
            (
                user("0", Some(1100), AccountKind::User, false),
                Error::Identity,
            ),
            (
                user("1002", Some(1100), AccountKind::User, false),
                Error::Identity,
            ),
            (
                user("1001", Some(1100), AccountKind::User, false),
                Error::Identity,
            ),
            (
                user("arxd-cluster", Some(1100), AccountKind::User, false),
                Error::Identity,
            ),
            (
                user("4294967295", Some(1100), AccountKind::User, false),
                Error::Identity,
            ),
        ] {
            let mut r = Accounts::new(Platform::Linux);
            r.daemon = daemon;
            let result = ServiceConfig::from_request(
                &request(&agents, Platform::Linux, launch("join")),
                &layout,
                &r,
            );
            assert!(result.err() == Some(expected));
        }
    }

    #[test]
    fn stored_launch_values_keep_the_existing_reader_acceptance() {
        let layout = Layout::for_test(Platform::Linux);
        let r = tests::FakeResolver::default();
        let stored = |config: &str, intent: &str, uid: u32, gid: u32| {
            let mut value = tests::fixture();
            value["cluster"] = serde_json::json!({
                "config": config,
                "intent": intent,
                "daemon_uid": uid,
                "daemon_gid": gid,
            });
            serde_json::to_vec(&value).unwrap()
        };
        // Forms the start-time component walk handles, or refuses only when
        // the service starts, still parse so configure can replace them.
        for bytes in [
            stored("/etc//arxcovo-cluster/cluster.json", "join", 1100, 1100),
            stored("/etc/arxcovo-cluster/./cluster.json", "join", 1100, 1100),
            stored("/etc/arxcovo-cluster/cluster.json", "recover", 1100, 1100),
            stored("/etc/arxcovo-cluster/cluster.json", "join", 0, 1100),
            stored("/etc/arxcovo-cluster/cluster.json", "join", 1001, 1100),
        ] {
            assert!(ServiceConfig::parse(&bytes, &layout, &r).is_ok());
            assert!(ServiceConfig::parse_inventory(&bytes, &layout, &r).is_ok());
        }
        // The schema itself stays closed.
        let mut value = tests::fixture();
        value["cluster"] = serde_json::json!({
            "config": "/etc/arxcovo-cluster/cluster.json",
            "intent": "join",
            "daemon_uid": 1100,
            "daemon_gid": 1100,
            "extra": 1,
        });
        assert!(tests::parse(value, &r).err() == Some(Error::Config));
    }
}
