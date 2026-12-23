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
fn launch(intent: &str) -> ClusterRequest<'_> {
    ClusterRequest {
        config: "/etc/arxcovo-cluster/cluster.json",
        intent,
    }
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
            &request(&agents, Platform::Linux, Some(launch(intent))),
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
            ServiceConfig::from_request(&request(&agents, platform, None), &layout, &r).unwrap();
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
                &request(&agents, platform, Some(launch("join"))),
                &layout,
                &r
            ),
            Err(Error::Config)
        ));
        assert!(r.calls.borrow().is_empty());
        // A stored cluster setting is refused by full and startup parsing.
        let linux = ServiceConfig::from_request(
            &request(&agents, Platform::Linux, Some(launch("join"))),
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
        assert!(ServiceConfig::parse(&serde_json::to_vec(&value).unwrap(), &layout, &r).is_ok());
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
            &request(&agents, Platform::Linux, Some(launch("join"))),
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
