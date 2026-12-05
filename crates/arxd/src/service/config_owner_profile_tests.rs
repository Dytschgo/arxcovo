//! Targeted boundary and invariant tests for `config_owner_linux.rs`
//! (ADR 0086 Windows + ADR 0091 Linux owner-profile identity fence).
use super::super::owner_linux::{
    LinuxOwnerRequest, check_owner, linux_owner_uid, owner_sid_valid, owner_vm_config_valid,
    validate_linux_owner,
};
use super::super::{Account, AccountKind, DEFAULT_LIMITS, Owner, Profile, Resolver, Rights};
use super::super::{Error, Layout, Platform, ServiceConfig};
use std::cell::Cell;

struct StaticResolver {
    account: fn(&str) -> Result<Account, Error>,
    calls: Cell<usize>,
}

impl StaticResolver {
    fn new(account: fn(&str) -> Result<Account, Error>) -> Self {
        Self {
            account,
            calls: Cell::new(0),
        }
    }
}

impl Resolver for StaticResolver {
    fn account(&self, name: &str) -> Result<Account, Error> {
        self.calls.set(self.calls.get() + 1);
        (self.account)(name)
    }

    fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
        Ok(true)
    }
}

fn owner(identity: &str, vm_config: Option<&str>) -> Owner {
    Owner {
        identity: identity.into(),
        linux_account: None,
        vm_config: vm_config.map(str::to_owned),
    }
}

#[test]
fn owner_sid_valid_enforces_local_domain_rid_and_entra_boundaries() {
    for valid in [
        "S-1-5-21-0-0-0-1000",
        "S-1-5-21-1-2-3-1000",
        "S-1-5-21-4294967295-4294967295-4294967295-4294967295",
        "S-1-12-1-0-0-0-0",
        "S-1-12-1-4294967295-4294967295-4294967295-4294967295",
    ] {
        assert!(owner_sid_valid(valid), "expected valid SID: {valid}");
    }

    for invalid in [
        "S-1-5-21-0-0-0-0",
        "S-1-5-21-0-0-0-999",
        "S-1-5-21-1-2-3-01000",
        "S-1-5-21-1-2-3-4294967296",
        "S-1-5-21-1-2-1000",
        "S-1-5-21-1-2-3-4-1000",
        "S-2-5-21-1-2-3-1000",
        "S-1-12-1-01-2-3-4",
        "S-1-12-1-1-2-3-4294967296",
        "S-2-12-1-1-2-3-4",
        "S-1-12-0-1-2-3-4",
        "S-1-12-1-1-2-3",
        "S-1-12-1-1-2-3-4-5",
    ] {
        assert!(!owner_sid_valid(invalid), "expected invalid SID: {invalid}");
    }
}

#[test]
fn owner_vm_config_valid_enforces_exact_length_drive_and_character_fences() {
    let max_valid = format!(r"C:\{}", "a".repeat(1021));
    assert_eq!(max_valid.len(), 1024);
    for valid in [
        r"C:\a",
        r"z:\vm.json",
        r"D:\ArxcovoData\owner-vm.json",
        max_valid.as_str(),
    ] {
        assert!(owner_vm_config_valid(valid), "expected valid path: {valid}");
    }

    let over_max = format!(r"C:\{}", "a".repeat(1022));
    assert_eq!(over_max.len(), 1025);
    for invalid in [
        "",
        "C:",
        r"C:\",
        "123",
        "\u{20ac}",
        r"1:\arx\vm.json",
        r"_:\arx\vm.json",
        "\u{e9}:\\arx\\vm.json",
        r"C:\.",
        r"C:\..",
        r"C:\arx\vm.json ",
        r"C:\arx \vm.json",
        r"C:\arx.\vm.json",
        r"C:\arx\vm/a.json",
        r"C:\arx\vm:a.json",
        r"C:\arx\vm*a.json",
        r"C:\arx\vm?a.json",
        "C:\\arx\\vm\"a.json",
        r"C:\arx\vm<a.json",
        r"C:\arx\vm>a.json",
        r"C:\arx\vm|a.json",
        "C:\\arx\\vm\t.json",
        "C:\\arx\\vm\n.json",
        "C:\\arx\\vm\r.json",
        "C:\\arx\\vm\u{1f}.json",
        "C:\\arx\\vm\u{7f}.json",
        over_max.as_str(),
    ] {
        assert!(
            !owner_vm_config_valid(invalid),
            "expected invalid path: {invalid:?}"
        );
    }
}

#[test]
fn linux_owner_uid_enforces_decimal_and_u32_range_boundaries() {
    for valid in ["1000", "1001", "65534", "4294967294"] {
        assert!(linux_owner_uid(valid), "expected valid Linux UID: {valid}");
    }

    for invalid in [
        "",
        "0",
        "1",
        "999",
        "4294967295",
        "4294967296",
        "01000",
        "+1000",
        "-1000",
        "1000 ",
        " 1000",
        "owner",
    ] {
        assert!(
            !linux_owner_uid(invalid),
            "expected invalid Linux UID: {invalid:?}"
        );
    }
}

#[test]
fn check_owner_enforces_platform_rights_cluster_and_vm_config_fences() {
    let win_sid = "S-1-5-21-100-200-300-1001";
    let win_owner = owner(win_sid, Some(r"D:\ArxcovoData\owner-vm.json"));
    let linux_owner = owner("1000", None);

    assert_eq!(
        check_owner(
            Platform::Windows,
            Rights::Standard,
            false,
            false,
            win_sid,
            &win_owner
        ),
        Ok(())
    );
    assert_eq!(
        check_owner(
            Platform::Linux,
            Rights::Standard,
            false,
            false,
            "1001",
            &linux_owner
        ),
        Ok(())
    );

    // Direct macOS calls return Config for Standard rights, and Rights takes precedence.
    for (rights, expected) in [
        (Rights::Standard, Error::Config),
        (Rights::Admin, Error::Rights),
    ] {
        assert_eq!(
            check_owner(Platform::Macos, rights, false, false, "1000", &linux_owner),
            Err(expected)
        );
    }

    // Cluster, batch right, and Linux vm_config are refused as Config errors.
    for (platform, batch, cluster, candidate) in [
        (Platform::Windows, false, true, &win_owner),
        (Platform::Windows, true, false, &win_owner),
        (
            Platform::Linux,
            false,
            false,
            &owner("1000", Some("/etc/vm.json")),
        ),
    ] {
        let client = if platform == Platform::Windows {
            win_sid
        } else {
            "1000"
        };
        assert_eq!(
            check_owner(
                platform,
                Rights::Standard,
                batch,
                cluster,
                client,
                candidate
            ),
            Err(Error::Config)
        );
    }
}

#[test]
fn check_owner_rejects_bad_vm_config_and_service_clients_across_platforms() {
    let win_sid = "S-1-5-21-100-200-300-1001";
    let win_owner = owner(win_sid, Some(r"D:\ArxcovoData\owner-vm.json"));
    let linux_owner = owner("1000", None);

    assert_eq!(
        check_owner(
            Platform::Windows,
            Rights::Standard,
            false,
            false,
            win_sid,
            &owner(win_sid, Some(r"C:\"))
        ),
        Err(Error::Identity)
    );
    for bad_win_client in ["S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-80-1", "1000"] {
        assert_eq!(
            check_owner(
                Platform::Windows,
                Rights::Standard,
                false,
                false,
                bad_win_client,
                &win_owner
            ),
            Err(Error::Identity),
            "{bad_win_client}"
        );
    }
    for bad_linux_client in ["0", "owner", "01000", ""] {
        assert_eq!(
            check_owner(
                Platform::Linux,
                Rights::Standard,
                false,
                false,
                bad_linux_client,
                &linux_owner
            ),
            Err(Error::Identity),
            "{bad_linux_client}"
        );
    }
}

#[test]
fn validate_linux_owner_enforces_kind_identity_match_and_primary_gid_bounds() {
    for (gid, administrative) in [(1, false), (1000, true), (u32::MAX - 1, false)] {
        let resolver = match (gid, administrative) {
            (1, false) => StaticResolver::new(|id| {
                Ok(Account {
                    identity: id.into(),
                    gid: Some(1),
                    kind: AccountKind::User,
                    administrative: false,
                })
            }),
            (1000, true) => StaticResolver::new(|id| {
                Ok(Account {
                    identity: id.into(),
                    gid: Some(1000),
                    kind: AccountKind::User,
                    administrative: true,
                })
            }),
            _ => StaticResolver::new(|id| {
                Ok(Account {
                    identity: id.into(),
                    gid: Some(u32::MAX - 1),
                    kind: AccountKind::User,
                    administrative: false,
                })
            }),
        };
        assert_eq!(
            validate_linux_owner(&resolver, &owner("1000", None)),
            Ok(())
        );
    }

    let mismatched = StaticResolver::new(|_| {
        Ok(Account {
            identity: "1001".into(),
            gid: Some(1000),
            kind: AccountKind::User,
            administrative: false,
        })
    });
    assert_eq!(
        validate_linux_owner(&mismatched, &owner("1000", None)),
        Err(Error::Identity)
    );

    for failing in [
        StaticResolver::new(|_| Err(Error::AccountMissing)),
        StaticResolver::new(|_| Err(Error::Permissions)),
        StaticResolver::new(|_| {
            Ok(Account {
                identity: "1000".into(),
                gid: Some(0),
                kind: AccountKind::User,
                administrative: false,
            })
        }),
        StaticResolver::new(|_| {
            Ok(Account {
                identity: "1000".into(),
                gid: Some(u32::MAX),
                kind: AccountKind::User,
                administrative: false,
            })
        }),
        StaticResolver::new(|_| {
            Ok(Account {
                identity: "1000".into(),
                gid: None,
                kind: AccountKind::User,
                administrative: false,
            })
        }),
        StaticResolver::new(|_| {
            Ok(Account {
                identity: "1000".into(),
                gid: Some(1000),
                kind: AccountKind::Group,
                administrative: false,
            })
        }),
    ] {
        assert_eq!(
            validate_linux_owner(&failing, &owner("1000", None)),
            Err(Error::Identity)
        );
    }
}

#[test]
fn from_linux_owner_request_enforces_platform_client_kind_and_field_preservation() {
    fn resolve(name: &str) -> Result<Account, Error> {
        let user = |identity: &str, gid: Option<u32>, kind: AccountKind| {
            Ok(Account {
                identity: identity.into(),
                gid,
                kind,
                administrative: false,
            })
        };
        match name {
            "owner" | "1000" => user("1000", Some(1000), AccountKind::User),
            "upper" | "4294967294" => user("4294967294", Some(u32::MAX - 1), AccountKind::User),
            "group_same_uid" => user("1000", Some(1000), AccountKind::Group),
            "missing" => Err(Error::AccountMissing),
            _ => Err(Error::Identity),
        }
    }

    let resolver = StaticResolver::new(resolve);
    let environment = [
        ("LANG".into(), "C.UTF-8".into()),
        ("PATH".into(), "/usr/bin".into()),
    ];
    let agents = [("agent-a".into(), "b".repeat(64))];
    let make_req = |owner_account, client_account| LinuxOwnerRequest {
        owner_account,
        client_account,
        workspace: "/var/lib/arxcovo-work",
        environment: &environment,
        agents: &agents,
    };

    // Off-Linux platforms are rejected before touching the resolver.
    for platform in [Platform::Windows, Platform::Macos] {
        let before = resolver.calls.get();
        assert_eq!(
            ServiceConfig::from_linux_owner_request(
                &make_req("owner", "owner"),
                &Layout::for_test(platform),
                &resolver,
            )
            .err(),
            Some(Error::Config),
            "{platform:?}"
        );
        assert_eq!(resolver.calls.get(), before);
    }

    let linux = Layout::for_test(Platform::Linux);
    // Distinct client resolving to a Group with the owner's UID must still be refused.
    assert_eq!(
        ServiceConfig::from_linux_owner_request(
            &make_req("owner", "group_same_uid"),
            &linux,
            &resolver,
        )
        .err(),
        Some(Error::Identity)
    );
    // Distinct missing client propagates Error::AccountMissing.
    assert_eq!(
        ServiceConfig::from_linux_owner_request(&make_req("owner", "missing"), &linux, &resolver)
            .err(),
        Some(Error::AccountMissing)
    );

    // Upper-boundary UID and primary GID preserve all request fields intact.
    let config =
        ServiceConfig::from_linux_owner_request(&make_req("upper", "upper"), &linux, &resolver)
            .unwrap();
    assert_eq!(config.profile(), Profile::OwnerSession);
    assert_eq!(config.owner_identity(), Some("4294967294"));
    assert_eq!(config.client_identity(), "4294967294");
    assert_eq!(config.workspace(), "/var/lib/arxcovo-work");
    assert_eq!(config.rights(), Rights::Standard);
    assert!(!config.granted_batch_right());
    assert_eq!(config.limits(), DEFAULT_LIMITS);
    assert!(config.owner_vm_config().is_none());
    assert!(config.dashboard_listen().is_none());
    assert_eq!(
        config.environment().get("LANG").map(String::as_str),
        Some("C.UTF-8")
    );
    assert_eq!(
        config.environment().get("PATH").map(String::as_str),
        Some("/usr/bin")
    );
    let configured_agents: Vec<_> = config.agents().collect();
    assert_eq!(
        configured_agents,
        vec![("agent-a", "b".repeat(64).as_str())]
    );
}
