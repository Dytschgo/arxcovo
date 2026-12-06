use super::{
    super::{
        config::{
            Account, AccountKind,
            tests::{FakeResolver, fixture, windows_fixture},
        },
        layout::Error,
    },
    *,
};
use serde_json::{Value, json};

pub(crate) const UID: u32 = 1000;
pub(crate) const GID: u32 = 1002;
pub(crate) const PRINCIPAL: &str = "test";

struct TestOwner {
    uid: u32,
    gid: u32,
}

impl Resolver for TestOwner {
    fn account(&self, _: &str) -> Result<Account, Error> {
        Ok(Account {
            identity: self.uid.to_string(),
            gid: Some(self.gid),
            kind: AccountKind::User,
            administrative: false,
        })
    }

    fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
        Ok(true)
    }
}

pub(in crate::service) fn enabled() -> Value {
    json!({
        "enabled": true,
        "owner_uid": UID,
        "owner_primary_gid": GID,
        "client_uid": UID,
        "client_primary_gid": GID,
        "principal": PRINCIPAL,
        "test_root": "/srv/test",
        "golden_path": "/srv/golden/ubuntu.qcow2",
        "allow_publishing": false,
    })
}

pub(in crate::service) fn owner_config() -> Value {
    let mut wire = fixture();
    wire.as_object_mut().unwrap().remove("build_account");
    wire["client"]["identity"] = UID.to_string().into();
    wire["owner"] = json!({"identity": UID.to_string(), "linux_account": {
        "login": "owner",
        "primary_gid": GID,
    }});
    wire
}

fn enrollment(wire: &Value) -> LinuxTestVmEnrollment {
    LinuxTestVmEnrollment::parse(&serde_json::to_vec(wire).unwrap()).unwrap()
}

fn validate(
    wire: &Value,
    config: &Value,
    platform: Platform,
) -> Result<Option<ValidatedLinuxTestVmEnrollment>, EnrollmentError> {
    let resolver = FakeResolver::default();
    let layout = Layout::for_test(platform);
    let config =
        ServiceConfig::parse_inventory(&serde_json::to_vec(config).unwrap(), &layout, &resolver)
            .unwrap();
    enrollment(wire).validate(&layout, &config, &resolver)
}

pub(crate) fn selection(active: bool) -> Option<ValidatedLinuxTestVmEnrollment> {
    let wire = if active {
        enabled()
    } else {
        json!({"enabled": false})
    };
    validate(&wire, &owner_config(), Platform::Linux).unwrap()
}

pub(crate) fn active_for_peer(uid: u32, gid: u32) -> ValidatedLinuxTestVmEnrollment {
    let mut profile = owner_config();
    profile["client"]["identity"] = uid.to_string().into();
    profile["owner"]["identity"] = uid.to_string().into();
    profile["owner"]["linux_account"]["primary_gid"] = gid.into();
    let resolver = TestOwner { uid, gid };
    let layout = Layout::for_test(Platform::Linux);
    let config =
        ServiceConfig::parse_inventory(&serde_json::to_vec(&profile).unwrap(), &layout, &resolver)
            .unwrap();
    let mut wire = enabled();
    wire["owner_uid"] = uid.into();
    wire["client_uid"] = uid.into();
    wire["owner_primary_gid"] = gid.into();
    wire["client_primary_gid"] = gid.into();
    enrollment(&wire)
        .validate(&layout, &config, &resolver)
        .unwrap()
        .unwrap()
}

#[test]
fn enrollment_must_explicitly_enable_selection() {
    let mut omitted = enabled();
    omitted.as_object_mut().unwrap().remove("enabled");
    for wire in [json!({}), json!({"enabled": false}), omitted] {
        assert!(
            validate(&wire, &owner_config(), Platform::Linux)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        selection(true).unwrap().paths(),
        ("/srv/test", "/srv/golden/ubuntu.qcow2")
    );
}

#[test]
fn owner_and_client_must_bind_to_the_verified_non_root_account() {
    let config = owner_config();
    for (key, value) in [
        ("owner_uid", 0),
        ("client_uid", 0),
        ("owner_primary_gid", 0),
        ("client_primary_gid", 0),
        ("client_uid", UID + 1),
        ("client_primary_gid", GID + 1),
    ] {
        let mut wire = enabled();
        wire[key] = value.into();
        assert_eq!(
            validate(&wire, &config, Platform::Linux).err(),
            Some(EnrollmentError::Identity),
            "{key}={value}",
        );
    }

    let mut wrong_group = enabled();
    wrong_group["owner_primary_gid"] = (GID + 1).into();
    wrong_group["client_primary_gid"] = (GID + 1).into();
    let mut foreign_client = config.clone();
    foreign_client["client"]["identity"] = (UID + 1).to_string().into();
    let mut unbound_owner = config.clone();
    unbound_owner["owner"]
        .as_object_mut()
        .unwrap()
        .remove("linux_account");

    for (wire, config) in [
        (wrong_group, config),
        (enabled(), foreign_client),
        (enabled(), unbound_owner),
    ] {
        assert_eq!(
            validate(&wire, &config, Platform::Linux).err(),
            Some(EnrollmentError::Identity)
        );
    }
}

#[test]
fn enrollment_rechecks_the_primary_group_after_profile_load() {
    let layout = Layout::for_test(Platform::Linux);
    let config = ServiceConfig::parse_inventory(
        &serde_json::to_vec(&owner_config()).unwrap(),
        &layout,
        &FakeResolver::default(),
    )
    .unwrap();
    assert_eq!(
        enrollment(&enabled())
            .validate(
                &layout,
                &config,
                &TestOwner {
                    uid: UID,
                    gid: GID + 1
                }
            )
            .err(),
        Some(EnrollmentError::Identity)
    );
}

#[test]
fn enrollment_requires_standalone_and_forbids_publishing() {
    let mut cluster = fixture();
    cluster["cluster"] = json!({
        "config": "/etc/arxcovo-cluster/cluster.json",
        "intent": "join",
        "daemon_uid": 1100,
        "daemon_gid": 1100,
    });
    for (platform, config) in [
        (Platform::Linux, cluster),
        (Platform::Windows, windows_fixture()),
    ] {
        assert_eq!(
            validate(&enabled(), &config, platform).err(),
            Some(EnrollmentError::Profile)
        );
    }
    let mut publishing = enabled();
    publishing["allow_publishing"] = true.into();
    assert_eq!(
        validate(&publishing, &owner_config(), Platform::Linux).err(),
        Some(EnrollmentError::Publishing)
    );
    publishing["enabled"] = false.into();
    assert_eq!(
        validate(&publishing, &owner_config(), Platform::Linux).err(),
        Some(EnrollmentError::Publishing)
    );
}

#[test]
fn both_paths_are_canonical_posix_paths_with_redacted_errors() {
    for key in ["test_root", "golden_path"] {
        for path in [
            "",
            "/",
            "private-user/relative",
            r"C:\private-user\windows",
            "/private-user/../golden",
            "/private-user/./golden",
            "/private-user//golden",
            "/private-user/\u{85}golden",
            "/private-user/\0golden",
            "/private-user/golden/",
        ] {
            let mut wire = enabled();
            wire[key] = path.into();
            let error = validate(&wire, &owner_config(), Platform::Linux)
                .err()
                .unwrap();
            assert_eq!(error.to_string(), "linux-test-enrollment-path");
        }
    }
}

#[test]
fn enrollment_parse_and_principal_failures_are_bounded_and_redacted() {
    let mut wire = enabled();
    for principal in ["arxd", "foreign", "private-user token"] {
        wire["principal"] = principal.into();
        let error = validate(&wire, &owner_config(), Platform::Linux)
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "linux-test-enrollment-principal");
    }

    let oversized = vec![b' '; MAX_CONFIG_BYTES + 1];
    for bytes in [
        br#"{"private-user": "token"}"#.as_slice(),
        br#"{"enabled": true, "enabled": false}"#,
        br#"{"enabled": "token"}"#,
        b"[]",
        b"null",
        oversized.as_slice(),
    ] {
        let error = LinuxTestVmEnrollment::parse(bytes).err().unwrap();
        assert_eq!(error.to_string(), "linux-test-enrollment-config");
    }
}
