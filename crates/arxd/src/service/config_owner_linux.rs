//! Owner-profile checks for Windows (ADR 0086) and Linux (ADR 0091).
//!
//! Windows validation covers the owner SID and the owner VM-config path.
//! Linux validation covers the main-login owner account: a numeric UID, a
//! local user lookup, and no separate build account.
use super::{
    AccountKind, Agent, Client, DEFAULT_LIMITS, Limits, Owner, Resolver, Rights, ServiceConfig,
    Wire,
};
use crate::service::layout::{Error, Layout, Platform};
use std::collections::BTreeMap;

/// Configure input for the Linux owner profile. The owner is a login name,
/// not a Windows SID. Deliberately neither Debug nor Clone.
pub struct LinuxOwnerRequest<'a> {
    /// Local user login recorded as the Linux owner identity.
    pub owner_account: &'a str,
    /// MCP client. It may be the same account as `owner_account`.
    pub client_account: &'a str,
    pub workspace: &'a str,
    pub environment: &'a [(String, String)],
    pub agents: &'a [(String, String)],
}

/// ADR 0086 owner SIDs: a local or domain user (`S-1-5-21-` + three domain
/// sub-authorities + a RID of at least 1000, which excludes the well-known
/// accounts and groups such as Administrator, Guest and Domain Users) or an
/// Entra ID user (`S-1-12-1-` + four sub-authorities). Service, virtual and
/// well-known SIDs never match. A group SID sharing one of these shapes is
/// refused by the live token checks, because a group is never a token's
/// `TokenUser`.
pub(crate) fn owner_sid_valid(value: &str) -> bool {
    if !super::identity_valid(value, Platform::Windows) {
        return false;
    }
    let parts: Vec<&str> = value.split('-').collect();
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

/// A Linux owner UID: decimal, at least 1000, and neither root nor `u32::MAX`.
pub(super) fn linux_owner_uid(identity: &str) -> bool {
    let Ok(uid) = identity.parse::<u32>() else {
        return false;
    };
    super::identity_valid(identity, Platform::Linux)
        && !super::service_identity(identity, Platform::Linux)
        && (1000..u32::MAX).contains(&uid)
}

/// Static owner-profile checks. Linux `vm_config` and `cluster` are config
/// errors. An invalid UID or SID is an identity error. Wheel membership is
/// not decided here.
pub(super) fn check_owner(
    platform: Platform,
    rights: Rights,
    granted_batch_right: bool,
    cluster: bool,
    client: &str,
    owner: &Owner,
) -> Result<(), Error> {
    if rights != Rights::Standard {
        return Err(Error::Rights);
    }
    if granted_batch_right || cluster || (platform == Platform::Linux && owner.vm_config.is_some())
    {
        return Err(Error::Config);
    }
    let identity_ok = match platform {
        Platform::Windows => {
            owner_sid_valid(&owner.identity)
                && owner.vm_config.as_deref().is_none_or(owner_vm_config_valid)
        }
        Platform::Linux => linux_owner_uid(&owner.identity),
        Platform::Macos => false,
    };
    if platform == Platform::Macos || !identity_ok {
        return Err(if platform == Platform::Macos {
            Error::Config
        } else {
            Error::Identity
        });
    }
    if !super::identity_valid(client, platform) || super::service_identity(client, platform) {
        return Err(Error::Identity);
    }
    Ok(())
}

/// Root and `u32::MAX` are not usable primary groups for a Linux owner.
const fn refused_primary_gid(gid: u32) -> bool {
    gid == 0 || gid == u32::MAX
}

/// The Linux owner must be a local non-root user. `administrative` is not a
/// refusal: systemd `NoNewPrivileges` blocks `sudo` and setuid (ADR 0091).
pub(super) fn validate_linux_owner(resolver: &impl Resolver, identity: &str) -> Result<(), Error> {
    let account = resolver.account(identity).map_err(|_| Error::Identity)?;
    if account.kind != AccountKind::User
        || account.identity != identity
        || account.gid.is_none_or(refused_primary_gid)
    {
        return Err(Error::Identity);
    }
    Ok(())
}

impl ServiceConfig {
    /// ADR 0091 Linux owner-account profile.
    ///
    /// Resolves `--owner-account` through [`Resolver`]. Configure runs as root,
    /// so there is no caller-token check. A login whose shell is `nologin` or
    /// `false`, or whose NSS record does not match the local passwd file, is
    /// [`Error::Identity`] from [`Resolver::account`] (see `native_unix::account`).
    /// Wheel or sudo membership is allowed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] off Linux or for duplicate environment keys,
    /// [`Error::AccountMissing`] or [`Error::Identity`] when the owner or client
    /// account is refused, and [`Error::Workspace`] when [`Self::parse`] refuses
    /// the workspace.
    pub fn from_linux_owner_request(
        request: &LinuxOwnerRequest<'_>,
        layout: &Layout,
        resolver: &impl Resolver,
    ) -> Result<Self, Error> {
        if layout.platform() != Platform::Linux {
            return Err(Error::Config);
        }
        let mut environment = BTreeMap::new();
        for (key, value) in request.environment {
            if environment.insert(key.clone(), value.clone()).is_some() {
                return Err(Error::Config);
            }
        }
        let owner = resolver.account(request.owner_account)?;
        if owner.kind != AccountKind::User
            || owner.gid.is_none_or(refused_primary_gid)
            || !linux_owner_uid(&owner.identity)
        {
            return Err(Error::Identity);
        }
        let client = if request.client_account == request.owner_account {
            owner.identity.clone()
        } else {
            let client = resolver.account(request.client_account)?;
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
                identity: owner.identity,
                vm_config: None,
            }),
            rights: Rights::Standard,
            workspace: request.workspace.into(),
            environment,
            limits: Limits {
                max_concurrent_runs: DEFAULT_LIMITS.0,
                memory_bytes: DEFAULT_LIMITS.1,
                pids: DEFAULT_LIMITS.2,
            },
            agents: request
                .agents
                .iter()
                .map(|(principal, hash)| Agent {
                    principal: principal.clone(),
                    token_sha256: hash.clone(),
                })
                .collect(),
            granted_batch_right: false,
            cluster: None,
            dashboard: None,
        };
        Self::parse(
            &serde_json::to_vec(&wire).map_err(|_| Error::Config)?,
            layout,
            resolver,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Account, Profile, tests::fixture};
    use super::*;
    use std::cell::Cell;

    fn owner_value(identity: &str) -> serde_json::Value {
        let mut value = fixture();
        value.as_object_mut().unwrap().remove("build_account");
        value["owner"] = serde_json::json!({ "identity": identity });
        value["client"]["identity"] = identity.into();
        value["workspace"] = "/var/lib/arxcovo-work".into();
        value
    }

    fn both(
        platform: Platform,
        value: &serde_json::Value,
        resolver: &impl Resolver,
    ) -> [Result<(), Error>; 2] {
        let bytes = serde_json::to_vec(value).unwrap();
        let layout = Layout::for_test(platform);
        [
            ServiceConfig::parse(&bytes, &layout, resolver).map(|_| ()),
            ServiceConfig::parse_inventory(&bytes, &layout, resolver).map(|_| ()),
        ]
    }

    struct Script {
        account: fn(&str) -> Result<Account, Error>,
        calls: Cell<usize>,
    }
    impl Script {
        fn new(account: fn(&str) -> Result<Account, Error>) -> Self {
            Self {
                account,
                calls: Cell::new(0),
            }
        }
    }
    impl Resolver for Script {
        fn account(&self, name: &str) -> Result<Account, Error> {
            self.calls.set(self.calls.get() + 1);
            (self.account)(name)
        }
        fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
            Ok(true)
        }
    }

    fn login(name: &str) -> Result<Account, Error> {
        let user = |identity: &str, gid: Option<u32>, administrative: bool, kind: AccountKind| {
            Ok(Account {
                identity: identity.into(),
                gid,
                kind,
                administrative,
            })
        };
        match name {
            "owner" | "1000" => user("1000", Some(1000), true, AccountKind::User),
            "reader" | "1001" => user("1001", Some(1001), false, AccountKind::User),
            "root" | "0" => user("0", Some(0), true, AccountKind::User),
            "sys" | "999" => user("999", Some(999), false, AccountKind::User),
            "max" => user("4294967295", Some(1000), false, AccountKind::User),
            "nogroup" => user("1000", None, false, AccountKind::User),
            "rootgid" => user("1000", Some(0), true, AccountKind::User),
            "maxgid" => user("1000", Some(u32::MAX), false, AccountKind::User),
            "group" => user("1000", Some(1000), false, AccountKind::Group),
            "missing" => Err(Error::AccountMissing),
            _ => Err(Error::Identity),
        }
    }

    fn request<'a>(
        owner: &'a str,
        client: &'a str,
        environment: &'a [(String, String)],
        agents: &'a [(String, String)],
    ) -> LinuxOwnerRequest<'a> {
        LinuxOwnerRequest {
            owner_account: owner,
            client_account: client,
            workspace: "/var/lib/arxcovo-work",
            environment,
            agents,
        }
    }

    #[test]
    fn linux_owner_profile_round_trips_including_wheel_membership() {
        let resolver = Script::new(login);
        let value = owner_value("1000");
        let layout = Layout::for_test(Platform::Linux);
        let bytes = serde_json::to_vec(&value).unwrap();
        for config in [
            ServiceConfig::parse(&bytes, &layout, &resolver).unwrap(),
            ServiceConfig::parse_inventory(&bytes, &layout, &resolver).unwrap(),
        ] {
            assert_eq!(config.profile(), Profile::OwnerSession);
            assert_eq!(config.owner_identity(), Some("1000"));
            assert_eq!(config.client_identity(), "1000");
            assert!(config.build().is_none());
            assert_eq!(config.rights(), Rights::Standard);
            assert!(!config.granted_batch_right());
            assert!(config.owner_vm_config().is_none());
            assert!(config.dashboard_listen().is_none());
            assert!(config.revalidate(&layout, &resolver).is_ok());
            assert_eq!(
                config.execution_preflight(&layout, &resolver),
                Err(crate::service::preflight::ExecutionUnavailable::OwnerSessionAbsent)
            );
            let again: serde_json::Value =
                serde_json::from_slice(&config.serialized(false).unwrap()).unwrap();
            assert!(again.get("build_account").is_none());
            assert!(again.get("dashboard").is_none());
            assert!(again.get("cluster").is_none());
            assert!(again["owner"].get("vm_config").is_none());
            assert_eq!(again, value);
        }
        assert!(resolver.calls.get() >= 2, "the owner user is resolved");
        let mut distinct = owner_value("1000");
        distinct["client"]["identity"] = "1001".into();
        assert_eq!(
            both(Platform::Linux, &distinct, &resolver),
            [Ok(()), Ok(())]
        );
    }

    #[test]
    fn linux_owner_profile_rejects_bad_uids_and_windows_only_fields() {
        let resolver = Script::new(login);
        let identity = [Err(Error::Identity), Err(Error::Identity)];
        let config = [Err(Error::Config), Err(Error::Config)];
        for uid in ["0", "999", "4294967295", "owner", "01000", ""] {
            assert_eq!(
                both(Platform::Linux, &owner_value(uid), &resolver),
                identity,
                "{uid}"
            );
        }
        let mut both_profiles = owner_value("1000");
        both_profiles["build_account"] = fixture()["build_account"].clone();
        assert_eq!(both(Platform::Linux, &both_profiles, &resolver), config);
        for (key, extra) in [
            (
                "vm",
                serde_json::json!({"identity":"1000","vm_config":"/var/lib/vm.json"}),
            ),
            ("dash", serde_json::json!({"listen":"127.0.0.1:47613"})),
        ] {
            let mut value = owner_value("1000");
            if key == "vm" {
                value["owner"] = extra;
            } else {
                value["dashboard"] = extra;
            }
            let before = resolver.calls.get();
            assert_eq!(both(Platform::Linux, &value, &resolver), config, "{key}");
            assert_eq!(
                resolver.calls.get(),
                before,
                "{key} is refused before lookup"
            );
        }
        let mut clustered = owner_value("1000");
        clustered["cluster"] = serde_json::json!({
            "config": "/etc/arxcovo-cluster/cluster.json",
            "intent": "join",
            "daemon_uid": 61001,
            "daemon_gid": 61001
        });
        assert_eq!(both(Platform::Linux, &clustered, &resolver), config);
        let mut admin = owner_value("1000");
        admin["rights"] = "admin".into();
        assert_eq!(
            both(Platform::Linux, &admin, &resolver),
            [Err(Error::Rights), Err(Error::Rights)]
        );
        let mut batch = owner_value("1000");
        batch["granted_batch_right"] = true.into();
        assert_eq!(both(Platform::Linux, &batch, &resolver), config);
        assert_eq!(
            both(Platform::Macos, &owner_value("1000"), &resolver),
            config
        );
        let gid = Script::new(|name| {
            if name == "1000" {
                login("rootgid")
            } else {
                login(name)
            }
        });
        assert_eq!(both(Platform::Linux, &owner_value("1000"), &gid), identity);
        let group = Script::new(|name| {
            if name == "1000" {
                login("group")
            } else {
                login(name)
            }
        });
        assert_eq!(
            both(Platform::Linux, &owner_value("1000"), &group),
            identity
        );
        let missing_group = Script::new(|name| {
            if name == "1000" {
                login("nogroup")
            } else {
                login(name)
            }
        });
        assert_eq!(
            both(Platform::Linux, &owner_value("1000"), &missing_group),
            identity
        );
    }

    #[test]
    fn linux_owner_refuses_a_max_primary_gid() {
        let resolver = Script::new(|name| {
            if name == "1000" {
                login("maxgid")
            } else {
                login(name)
            }
        });
        assert_eq!(
            both(Platform::Linux, &owner_value("1000"), &resolver),
            [Err(Error::Identity), Err(Error::Identity)]
        );
        let layout = Layout::for_test(Platform::Linux);
        let environment = [("PATH".into(), "/usr/bin".into())];
        let agents = [("test".into(), "a".repeat(64))];
        assert_eq!(
            ServiceConfig::from_linux_owner_request(
                &request("maxgid", "maxgid", &environment, &agents),
                &layout,
                &resolver,
            )
            .err(),
            Some(Error::Identity)
        );
    }

    #[test]
    fn from_linux_owner_request_resolves_the_login_and_refuses_root() {
        let resolver = Script::new(login);
        let layout = Layout::for_test(Platform::Linux);
        let environment = [("PATH".into(), "/usr/bin".into())];
        let agents = [("test".into(), "a".repeat(64))];
        let config = ServiceConfig::from_linux_owner_request(
            &request("owner", "owner", &environment, &agents),
            &layout,
            &resolver,
        )
        .unwrap();
        assert_eq!(config.owner_identity(), Some("1000"));
        assert_eq!(config.client_identity(), "1000");
        assert_eq!(config.profile(), Profile::OwnerSession);
        assert!(config.revalidate(&layout, &resolver).is_ok());
        let distinct = ServiceConfig::from_linux_owner_request(
            &request("owner", "reader", &environment, &agents),
            &layout,
            &resolver,
        )
        .unwrap();
        assert_eq!(distinct.client_identity(), "1001");
        assert_eq!(distinct.owner_identity(), Some("1000"));
        let macos = Layout::for_test(Platform::Macos);
        let before = resolver.calls.get();
        assert_eq!(
            ServiceConfig::from_linux_owner_request(
                &request("owner", "owner", &environment, &agents),
                &macos,
                &resolver,
            )
            .err(),
            Some(Error::Config)
        );
        assert_eq!(resolver.calls.get(), before);
        let duplicate = [
            ("PATH".into(), "/usr/bin".into()),
            ("PATH".into(), "/bin".into()),
        ];
        assert_eq!(
            ServiceConfig::from_linux_owner_request(
                &request("owner", "owner", &duplicate, &agents),
                &layout,
                &resolver,
            )
            .err(),
            Some(Error::Config)
        );
        for name in [
            "root",
            "sys",
            "max",
            "nogroup",
            "rootgid",
            "maxgid",
            "group",
            "nologin",
            "bad-shell",
            "nss-mismatch",
        ] {
            assert_eq!(
                ServiceConfig::from_linux_owner_request(
                    &request(name, name, &environment, &agents),
                    &layout,
                    &resolver,
                )
                .err(),
                Some(Error::Identity),
                "{name}"
            );
        }
        assert_eq!(
            ServiceConfig::from_linux_owner_request(
                &request("missing", "missing", &environment, &agents),
                &layout,
                &resolver,
            )
            .err(),
            Some(Error::AccountMissing)
        );
    }
}
