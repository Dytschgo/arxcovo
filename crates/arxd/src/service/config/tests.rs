use super::*;
#[expect(
    clippy::struct_excessive_bools,
    reason = "Independent fixture inputs are set by sibling tests using struct literals"
)]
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
                match n {
                    "owner" => "1000",
                    "other-owner" => "1001",
                    _ => n,
                }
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
#[expect(
    clippy::needless_pass_by_value,
    reason = "The fixture API takes ownership of inputs assembled by sibling tests"
)]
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
        (
            "simple_vm_status",
            serde_json::json!(r"\\.\pipe\arxcovo-status"),
        ),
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
                let result =
                    ServiceConfig::parse(&serde_json::to_vec(&value).unwrap(), &layout, &resolver);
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
