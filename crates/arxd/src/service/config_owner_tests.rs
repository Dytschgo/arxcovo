//! ADR 0086 PR 2: the owner-session service config profile.
use super::tests::{FakeResolver, windows_fixture};
use super::*;
const ENTRA_OWNER: &str = "S-1-12-1-1234567890-2234567890-3234567890-4234567890";
const LOCAL_OWNER: &str = "S-1-5-21-100-200-300-1001";
/// A resolver whose SAM lookups always fail, as on an Entra-only PC. It
/// counts every lookup so tests can prove the owner never reaches SAM.
#[derive(Default)]
struct NoSam {
    lookups: std::cell::Cell<usize>,
}
impl Resolver for NoSam {
    fn account(&self, _: &str) -> Result<Account, Error> {
        self.lookups.set(self.lookups.get() + 1);
        Err(Error::Identity)
    }
    fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
        Ok(true)
    }
}
struct Caller(Result<&'static str, Error>, std::cell::Cell<usize>);
impl Caller {
    fn new(value: Result<&'static str, Error>) -> Self {
        Self(value, std::cell::Cell::new(0))
    }
}
impl OwnerTokens for Caller {
    fn caller(&self) -> Result<String, Error> {
        self.1.set(self.1.get() + 1);
        self.0.map(str::to_owned)
    }
}
/// An owner-profile config whose client is the owner.
pub fn owner_fixture(owner: &str) -> serde_json::Value {
    let mut v = windows_fixture();
    v.as_object_mut().unwrap().remove("build_account");
    v["owner"] = serde_json::json!({ "identity": owner });
    v["client"]["identity"] = owner.into();
    v
}
fn on(platform: Platform, v: &serde_json::Value, r: &impl Resolver) -> [Result<(), Error>; 2] {
    let bytes = serde_json::to_vec(v).unwrap();
    let layout = Layout::for_test(platform);
    [
        ServiceConfig::parse(&bytes, &layout, r).map(|_| ()),
        ServiceConfig::parse_inventory(&bytes, &layout, r).map(|_| ()),
    ]
}
#[test]
fn owner_profile_accepts_local_and_entra_owners_without_sam_and_round_trips() {
    for owner in [
        ENTRA_OWNER,
        LOCAL_OWNER,
        "S-1-12-1-0-0-0-0",
        "S-1-5-21-1-2-3-1000",
        "S-1-5-21-4294967295-1-1-4294967295",
    ] {
        for dashboard in [None, Some("127.0.0.1:47613")] {
            let mut v = owner_fixture(owner);
            if let Some(listen) = dashboard {
                v["dashboard"] = serde_json::json!({ "listen": listen });
            }
            let r = NoSam::default();
            let layout = Layout::for_test(Platform::Windows);
            let bytes = serde_json::to_vec(&v).unwrap();
            for config in [
                ServiceConfig::parse(&bytes, &layout, &r).unwrap(),
                ServiceConfig::parse_inventory(&bytes, &layout, &r).unwrap(),
            ] {
                assert_eq!(config.profile(), Profile::OwnerSession);
                assert_eq!(config.owner_identity(), Some(owner));
                assert_eq!(config.client_identity(), owner, "client may equal owner");
                assert!(config.build().is_none());
                assert_eq!(config.rights(), Rights::Standard);
                assert_eq!(
                    config.dashboard_listen(),
                    dashboard.map(|d| d.parse().unwrap())
                );
                // Serialization round-trips exactly and names no build account.
                let out = config.serialized(false).unwrap();
                let again: serde_json::Value = serde_json::from_slice(&out).unwrap();
                assert!(again.get("build_account").is_none());
                assert_eq!(again, v);
                let reparsed = ServiceConfig::parse(&out, &layout, &r).unwrap();
                assert_eq!(reparsed.serialized(false).unwrap(), out);
                assert!(config.revalidate(&layout, &r).is_ok());
            }
            assert_eq!(r.lookups.get(), 0, "the owner is never a SAM lookup");
        }
    }
    // The same SAM-less resolver refuses the dedicated profile: its SAM
    // check is unchanged and still required there.
    let r = NoSam::default();
    assert_eq!(
        on(Platform::Windows, &windows_fixture(), &r),
        [Err(Error::Identity), Err(Error::Identity)]
    );
    assert!(r.lookups.get() > 0);
    // A legacy dedicated config still serializes with no owner key.
    let dedicated = ServiceConfig::parse_inventory(
        &serde_json::to_vec(&windows_fixture()).unwrap(),
        &Layout::for_test(Platform::Windows),
        &FakeResolver::default(),
    )
    .unwrap();
    assert_eq!(dedicated.profile(), Profile::Dedicated);
    assert_eq!(dedicated.owner_identity(), None);
    let build = dedicated.build().unwrap();
    assert_eq!(
        (build.name, build.identity, build.gid),
        ("builder", "S-1-5-21-1-2-3-1002", None)
    );
    let bytes: serde_json::Value =
        serde_json::from_slice(&dedicated.serialized(false).unwrap()).unwrap();
    assert!(bytes.get("owner").is_none());
    assert_eq!(bytes, windows_fixture());
}
#[test]
fn owner_profile_refuses_build_accounts_bad_sids_and_bad_combinations() {
    let r = FakeResolver::default();
    let config = [Err(Error::Config), Err(Error::Config)];
    let identity = [Err(Error::Identity), Err(Error::Identity)];
    assert_owner_profile_shape_and_platform_refusals(&r, config);
    // The worker is non-elevated: standard rights and no batch right.
    let mut v = owner_fixture(ENTRA_OWNER);
    v["rights"] = "admin".into();
    assert_eq!(
        on(Platform::Windows, &v, &r),
        [Err(Error::Rights), Err(Error::Rights)]
    );
    let mut v = owner_fixture(ENTRA_OWNER);
    v["granted_batch_right"] = true.into();
    assert_eq!(on(Platform::Windows, &v, &r), config);
    // Only user SIDs in the local/domain or Entra ID form.
    for owner in [
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-20",
        "S-1-5-80-1-2-3-4-5",
        "S-1-5-82-1-2-3-4-5",
        "S-1-5-83-1-2-3-4-5",
        "S-1-5-90-0-1",
        "S-1-5-32-544",
        "S-1-5-32-545",
        "S-1-1-0",
        "S-1-5-11",
        "S-1-5-21-1-2-3-500",
        "S-1-5-21-1-2-3-501",
        "S-1-5-21-1-2-3-513",
        "S-1-5-21-1-2-3-999",
        "S-1-5-21-1-2-1001",
        "S-1-5-21-1-2-3-4-1001",
        "S-1-5-21-01-2-3-1001",
        "S-1-5-21-1-2-3-4294967296",
        "S-1-12-1-1-2-3",
        "S-1-12-1-1-2-3-4-5",
        "S-1-12-2-1-2-3-4",
        "S-1-12-1-1-2-3-x",
        "s-1-12-1-1-2-3-4",
        "1001",
        "",
    ] {
        assert!(!owner_sid_valid(owner), "{owner}");
        let v = owner_fixture(owner);
        assert_eq!(on(Platform::Windows, &v, &r), identity, "{owner}");
    }
    // A client other than the owner keeps the dedicated SAM rule.
    let mut v = owner_fixture(ENTRA_OWNER);
    v["client"]["identity"] = LOCAL_OWNER.into();
    assert_eq!(on(Platform::Windows, &v, &r), [Ok(()), Ok(())]);
    let none = NoSam::default();
    assert_eq!(on(Platform::Windows, &v, &none), identity);
    assert!(none.lookups.get() > 0);
    let group = FakeResolver {
        group: true,
        ..FakeResolver::default()
    };
    assert_eq!(on(Platform::Windows, &v, &group), identity);
    for client in ["S-1-5-18", "S-1-5-80-1-2-3-4-5", "1001"] {
        let mut v = owner_fixture(ENTRA_OWNER);
        v["client"]["identity"] = client.into();
        assert_eq!(on(Platform::Windows, &v, &r), identity, "{client}");
    }
}

fn assert_owner_profile_shape_and_platform_refusals(
    r: &FakeResolver,
    config: [Result<(), Error>; 2],
) {
    // No build account in this profile, and exactly one profile.
    let mut both = owner_fixture(ENTRA_OWNER);
    both["build_account"] = windows_fixture()["build_account"].clone();
    assert_eq!(on(Platform::Windows, &both, r), config);
    let mut neither = owner_fixture(ENTRA_OWNER);
    neither.as_object_mut().unwrap().remove("owner");
    assert_eq!(on(Platform::Windows, &neither, r), config);
    let mut null_owner = owner_fixture(ENTRA_OWNER);
    null_owner["owner"] = serde_json::Value::Null;
    assert_eq!(on(Platform::Windows, &null_owner, r), config);
    // A valid profile with an explicit null for the other key is refused by
    // both entry points; a null is never read as an absent key.
    let mut owner_null_build = owner_fixture(ENTRA_OWNER);
    owner_null_build["build_account"] = serde_json::Value::Null;
    assert_eq!(on(Platform::Windows, &owner_null_build, r), config);
    let mut dedicated_null_owner = windows_fixture();
    dedicated_null_owner["owner"] = serde_json::Value::Null;
    assert_eq!(on(Platform::Windows, &dedicated_null_owner, r), config);
    let mut null_both = owner_fixture(ENTRA_OWNER);
    null_both["owner"] = serde_json::Value::Null;
    null_both["build_account"] = serde_json::Value::Null;
    assert_eq!(on(Platform::Windows, &null_both, r), config);
    // Unix dedicated configs refuse an explicit null owner the same way.
    for platform in [Platform::Linux, Platform::Macos] {
        let mut v = super::tests::fixture();
        v["owner"] = serde_json::Value::Null;
        assert_eq!(on(platform, &v, r), config, "{platform:?}");
    }
    // Strict shape: unknown fields and wrong types are refused.
    for (key, value) in [
        ("name", serde_json::json!("owner")),
        ("gid", serde_json::json!(1)),
        ("session", serde_json::json!(1)),
    ] {
        let mut v = owner_fixture(ENTRA_OWNER);
        v["owner"][key] = value;
        assert_eq!(on(Platform::Windows, &v, r), config, "{key}");
    }
    for owner in [
        serde_json::json!(ENTRA_OWNER),
        serde_json::json!({ "identity": 5 }),
    ] {
        let mut v = owner_fixture(ENTRA_OWNER);
        v["owner"] = owner;
        assert_eq!(on(Platform::Windows, &v, r), config);
    }
    let mut v = owner_fixture(ENTRA_OWNER);
    v["worker"] = serde_json::json!({});
    assert_eq!(on(Platform::Windows, &v, r), config);
    // macOS still refuses the owner profile before any observation. A Windows
    // SID is not a Linux owner UID (ADR 0091): that is an identity error, and
    // admin rights are a rights error, both with no account lookup.
    let macos = NoSam::default();
    assert_eq!(
        on(Platform::Macos, &owner_fixture(ENTRA_OWNER), &macos),
        config
    );
    let mut admin = owner_fixture(ENTRA_OWNER);
    admin["rights"] = "admin".into();
    assert_eq!(on(Platform::Macos, &admin, &macos), config);
    assert_eq!(macos.lookups.get(), 0);
    let linux = NoSam::default();
    assert_eq!(
        on(Platform::Linux, &owner_fixture(ENTRA_OWNER), &linux),
        [Err(Error::Identity), Err(Error::Identity)]
    );
    let mut admin = owner_fixture(ENTRA_OWNER);
    admin["rights"] = "admin".into();
    assert_eq!(
        on(Platform::Linux, &admin, &linux),
        [Err(Error::Rights), Err(Error::Rights)]
    );
    assert_eq!(linux.lookups.get(), 0);
}
#[test]
fn owner_profile_execution_is_unavailable_and_never_reaches_a_build_pin() {
    struct Forbidden;
    impl Resolver for Forbidden {
        fn account(&self, _: &str) -> Result<Account, Error> {
            panic!("owner preflight must not observe accounts")
        }
        fn revision(&self, _: &str) -> Result<Option<String>, Error> {
            panic!("owner preflight must not observe revisions")
        }
        fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
            panic!("owner preflight must not open the workspace")
        }
    }
    let layout = Layout::for_test(Platform::Windows);
    for owner in [ENTRA_OWNER, LOCAL_OWNER] {
        let config = ServiceConfig::parse(
            &serde_json::to_vec(&owner_fixture(owner)).unwrap(),
            &layout,
            &NoSam::default(),
        )
        .unwrap();
        assert_eq!(
            config.execution_preflight(&layout, &Forbidden),
            Err(ExecutionUnavailable::OwnerSessionAbsent)
        );
        assert_eq!(
            ExecutionUnavailable::OwnerSessionAbsent.as_str(),
            "owner_session_absent"
        );
    }
}
#[test]
fn owner_request_is_verified_against_the_live_caller_token() {
    let windows = Layout::for_test(Platform::Windows);
    let agents = [("test".to_owned(), "a".repeat(64))];
    let environment = [("PATH".to_owned(), r"C:\Windows".to_owned())];
    let request = |owner, client| OwnerConfigureRequest {
        owner,
        client_account: client,
        workspace: r"D:\work",
        environment: &environment,
        agents: &agents,
        dashboard: Some("127.0.0.1:47613".parse().unwrap()),
        vm_config: None,
    };
    for owner in [ENTRA_OWNER, LOCAL_OWNER] {
        let r = NoSam::default();
        let tokens = Caller::new(Ok(owner));
        let config =
            ServiceConfig::from_owner_request(&request(owner, owner), &windows, &r, &tokens)
                .unwrap();
        assert_eq!(tokens.1.get(), 1);
        assert_eq!(r.lookups.get(), 0);
        assert_eq!(config.profile(), Profile::OwnerSession);
        assert_eq!(config.owner_identity(), Some(owner));
        assert_eq!(config.client_identity(), owner);
        assert_eq!(config.rights(), Rights::Standard);
        assert!(!config.granted_batch_right());
        assert_eq!(config.limits(), DEFAULT_LIMITS);
        assert_eq!(
            config.dashboard_listen(),
            Some("127.0.0.1:47613".parse().unwrap())
        );
        let bytes = config.serialized(false).unwrap();
        assert_eq!(
            ServiceConfig::parse(&bytes, &windows, &r)
                .unwrap()
                .serialized(false)
                .unwrap(),
            bytes
        );
        assert!(!String::from_utf8(bytes).unwrap().contains("build_account"));
    }
    // A different live caller, or no readable token, is refused.
    for caller in [Ok(LOCAL_OWNER), Ok("S-1-5-18"), Err(Error::Permissions)] {
        let tokens = Caller::new(caller);
        assert_eq!(
            ServiceConfig::from_owner_request(
                &request(ENTRA_OWNER, ENTRA_OWNER),
                &windows,
                &NoSam::default(),
                &tokens
            )
            .err(),
            Some(Error::Identity)
        );
        assert_eq!(tokens.1.get(), 1);
    }
    // Platform and SID shape are refused before the token is read.
    for (layout, owner, expected) in [
        (Platform::Linux, ENTRA_OWNER, Error::Config),
        (Platform::Macos, ENTRA_OWNER, Error::Config),
        (Platform::Windows, "S-1-5-18", Error::Identity),
        (Platform::Windows, "S-1-5-21-1-2-3-500", Error::Identity),
        (Platform::Windows, "S-1-5-32-544", Error::Identity),
    ] {
        let tokens = Caller::new(Ok(ENTRA_OWNER));
        assert_eq!(
            ServiceConfig::from_owner_request(
                &request(owner, owner),
                &Layout::for_test(layout),
                &NoSam::default(),
                &tokens
            )
            .err(),
            Some(expected)
        );
        assert_eq!(tokens.1.get(), 0);
    }
}
#[test]
fn owner_request_keeps_client_environment_and_listen_rules() {
    let windows = Layout::for_test(Platform::Windows);
    let agents = [("test".to_owned(), "a".repeat(64))];
    let environment = [("PATH".to_owned(), r"C:\Windows".to_owned())];
    let request = |owner, client| OwnerConfigureRequest {
        owner,
        client_account: client,
        workspace: r"D:\work",
        environment: &environment,
        agents: &agents,
        dashboard: None,
        vm_config: None,
    };
    // A distinct client is still a SAM user; duplicates are refused.
    let tokens = Caller::new(Ok(ENTRA_OWNER));
    let config = ServiceConfig::from_owner_request(
        &request(ENTRA_OWNER, "S-1-5-21-1-2-3-1002"),
        &windows,
        &FakeResolver::default(),
        &tokens,
    )
    .unwrap();
    assert_eq!(config.client_identity(), "S-1-5-21-1-2-3-1002");
    assert_eq!(
        ServiceConfig::from_owner_request(
            &request(ENTRA_OWNER, "S-1-5-21-1-2-3-1002"),
            &windows,
            &NoSam::default(),
            &tokens,
        )
        .err(),
        Some(Error::Identity)
    );
    let duplicate = [
        ("PATH".to_owned(), "a".to_owned()),
        ("PATH".to_owned(), "b".to_owned()),
    ];
    let mut dup = request(ENTRA_OWNER, ENTRA_OWNER);
    dup.environment = &duplicate;
    assert_eq!(
        ServiceConfig::from_owner_request(&dup, &windows, &NoSam::default(), &tokens).err(),
        Some(Error::Config)
    );
    let mut public = request(ENTRA_OWNER, ENTRA_OWNER);
    public.dashboard = Some("0.0.0.0:47613".parse().unwrap());
    assert_eq!(
        ServiceConfig::from_owner_request(&public, &windows, &NoSam::default(), &tokens).err(),
        Some(Error::Config)
    );
}
/// The real native caller check on this host: the current login's own
/// `TokenUser`, never SAM. An Entra or local user login is accepted; a
/// host account outside the owner shapes (for example a built-in RID
/// below 1000) is refused. The SID itself is never printed.
#[cfg(windows)]
#[test]
fn owner_request_uses_the_real_current_token_without_sam() {
    let me = crate::local::current_identity().unwrap();
    let agents = [("test".to_owned(), "a".repeat(64))];
    let request = OwnerConfigureRequest {
        owner: &me,
        client_account: &me,
        workspace: r"D:\work",
        environment: &[],
        agents: &agents,
        dashboard: None,
        vm_config: None,
    };
    let r = NoSam::default();
    let result = ServiceConfig::from_owner_request(
        &request,
        &Layout::for_test(Platform::Windows),
        &r,
        &super::super::native::NativeOwnerTokens,
    );
    assert_eq!(r.lookups.get(), 0);
    if owner_sid_valid(&me) {
        assert_eq!(result.unwrap().owner_identity(), Some(me.as_str()));
    } else {
        assert_eq!(result.err(), Some(Error::Identity));
    }
    // Someone else's SID never matches the live caller.
    let other = if me == ENTRA_OWNER {
        LOCAL_OWNER
    } else {
        ENTRA_OWNER
    };
    let request = OwnerConfigureRequest {
        owner: other,
        client_account: other,
        ..request
    };
    assert_eq!(
        ServiceConfig::from_owner_request(
            &request,
            &Layout::for_test(Platform::Windows),
            &r,
            &super::super::native::NativeOwnerTokens,
        )
        .err(),
        Some(Error::Identity)
    );
}
/// ADR 0086 PR 5: the owner may name a foreground VM config for the worker.
/// The service checks only its form, never opens it, and round-trips it.
#[test]
fn owner_vm_config_is_a_checked_form_only_path_for_the_worker() {
    let r = NoSam::default();
    let layout = Layout::for_test(Platform::Windows);
    for path in [
        r"D:\ArxcovoData\owner-vm.json",
        r"C:\Users\owner\arx\vm config.json",
    ] {
        let mut v = owner_fixture(ENTRA_OWNER);
        v["owner"]["vm_config"] = path.into();
        let bytes = serde_json::to_vec(&v).unwrap();
        for config in [
            ServiceConfig::parse(&bytes, &layout, &r).unwrap(),
            ServiceConfig::parse_inventory(&bytes, &layout, &r).unwrap(),
        ] {
            assert_eq!(config.owner_vm_config(), Some(path));
            let out: serde_json::Value =
                serde_json::from_slice(&config.serialized(false).unwrap()).unwrap();
            assert_eq!(out, v);
        }
    }
    // Absent: no key is written, and no VM config reaches the worker.
    let plain = ServiceConfig::parse(
        &serde_json::to_vec(&owner_fixture(ENTRA_OWNER)).unwrap(),
        &layout,
        &r,
    )
    .unwrap();
    assert_eq!(plain.owner_vm_config(), None);
    let out: serde_json::Value = serde_json::from_slice(&plain.serialized(false).unwrap()).unwrap();
    assert!(out["owner"].get("vm_config").is_none());
    let identity = [Err(Error::Identity), Err(Error::Identity)];
    for bad in [
        "",
        "owner-vm.json",
        r"C:owner-vm.json",
        r"\\server\share\vm.json",
        r"\\?\C:\vm.json",
        r"\\.\pipe\vm",
        r"C:\arx\..\vm.json",
        r"C:\arx\.\vm.json",
        r"C:\arx\\vm.json",
        r"C:\arx\vm.json\",
        "C:/arx/vm.json",
        r"C:\arx\vm.json:stream",
        "C:\\arx\\vm\u{0}.json",
        r"C:\arx\vm.json.",
    ] {
        let mut v = owner_fixture(ENTRA_OWNER);
        v["owner"]["vm_config"] = bad.into();
        assert_eq!(on(Platform::Windows, &v, &r), identity, "{bad:?}");
    }
    let mut long = owner_fixture(ENTRA_OWNER);
    long["owner"]["vm_config"] = format!(r"C:\{}", "a".repeat(1022)).into();
    assert_eq!(on(Platform::Windows, &long, &r), identity);
    let config = [Err(Error::Config), Err(Error::Config)];
    for bad in [serde_json::Value::Null, 7.into(), serde_json::json!([])] {
        let mut v = owner_fixture(ENTRA_OWNER);
        v["owner"]["vm_config"] = bad;
        assert_eq!(on(Platform::Windows, &v, &r), config);
    }
    // The dedicated profile has no owner object to carry one.
    let mut dedicated = windows_fixture();
    dedicated["vm_config"] = r"C:\arx\vm.json".into();
    assert_eq!(
        on(Platform::Windows, &dedicated, &FakeResolver::default()),
        config
    );
    assert_eq!(r.lookups.get(), 0);
}

#[path = "config_owner_profile_tests.rs"]
mod profile_tests;
