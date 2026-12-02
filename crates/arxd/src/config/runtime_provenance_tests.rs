use super::TestVms;
use serde_json::json;

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn compose_roots_require_windows_x64() {
    let endpoint = crate::local::Endpoint {
        address: "unused".into(),
        client_identity: "unused".into(),
    };
    let plain = json!({"enabled": false, "compose_secret_root": "D:/secrets"});
    let pin = json!({
        "volume_guid": r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\",
        "volume_serial": "0".repeat(16),
        "directory_file_id": "0".repeat(32),
    });
    let mut pinned = plain.clone();
    pinned["expected_store"] = pin.clone();
    pinned["expected_compose_secret_root"] = pin;
    for profile in [plain, pinned] {
        let profile: TestVms = serde_json::from_value(profile).unwrap();
        let error = profile
            .validate(std::path::Path::new("unused"), &endpoint)
            .err()
            .unwrap();
        assert!(error.is::<super::ComposeCustodyRefusal>());
    }
}

fn runtime() -> serde_json::Value {
    json!({
        "enabled": true, "owner_sid": "S-1-5-21-1-2-3-1001",
        "supervisor_sid": "S-1-5-21-1-2-3-1002", "bundle": "E:/pinned bundle",
        "volume": "D:/", "state": "D:/test_vms/state",
        "disk_ceiling_bytes": 10_737_418_240_u64, "manifest": "qemu-11.1.3-windows-x64",
        "public_egress": {
            "manifest": "qemu-11.1.3-arx-public-egress-windows-x64",
            "qemu": {"length": 30_000_000, "sha256": "a1".repeat(32)},
            "receipt": {"length": 4096, "sha256": "a2".repeat(32)},
            "policy": {"length": 512, "sha256": "a3".repeat(32)},
        },
    })
}

#[test]
fn foreground_runtime_section_is_parsed_and_validated() {
    let vms: TestVms =
        serde_json::from_value(json!({"enabled": true, "runtime": runtime()})).unwrap();
    let profile = vms.runtime.unwrap();
    assert!(profile.public_egress_binary().is_some());
    assert!(profile.public_egress_policy_pin().is_some());
    for (field, value) in [
        ("state", json!("test_vms/state")),
        ("bundle", json!("D:/")),
        ("owner_sid", json!("S-1-5-21-1-2-3-1002")),
    ] {
        let mut bad = runtime();
        bad[field] = value;
        let refused = serde_json::from_value::<TestVms>(json!({"enabled": true, "runtime": bad}));
        assert!(refused.is_err(), "{field}");
    }
    let mut bad = runtime();
    bad["public_egress"]["qemu"]["length"] = json!(0);
    assert!(serde_json::from_value::<TestVms>(json!({"enabled": true, "runtime": bad})).is_err());
    assert!(serde_json::from_value::<TestVms>(json!({"enabled": true, "runtime": null})).is_err());
}

fn parse(value: &serde_json::Value) -> anyhow::Result<super::VmRuntimeProfile> {
    super::VmRuntimeProfile::parse(&serde_json::to_vec(value).unwrap())
}

fn selection() -> serde_json::Value {
    json!({
        "enrollment": "D:/private/enrollment.json",
        "dossier": "D:/private/dossier",
        "sha256": "a1".repeat(32), "scope": "b2".repeat(32),
    })
}

fn current_user(mut profile: serde_json::Value) -> serde_json::Value {
    profile["execution_profile"] = json!("current_user");
    profile["owner_sid"] = json!("S-1-12-1-1-2-3-4");
    profile["supervisor_sid"] = profile["owner_sid"].clone();
    profile
}

/// I25: profiles written before the TEST opt-in keep the dedicated
/// account meaning, and `current_user` stays a separate explicit choice.
#[test]
fn old_dedicated_profiles_keep_their_meaning() {
    let old = parse(&runtime()).unwrap();
    assert!(old.test_qualification().is_none());
    let mut explicit = runtime();
    explicit["execution_profile"] = json!("dedicated_account");
    assert!(parse(&explicit).unwrap().test_qualification().is_none());
    // A dedicated account still needs two distinct local-account SIDs.
    for (owner, supervisor) in [
        ("S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001"),
        ("S-1-12-1-1-2-3-4", "S-1-5-21-1-2-3-1002"),
    ] {
        let mut bad = runtime();
        bad["owner_sid"] = json!(owner);
        bad["supervisor_sid"] = json!(supervisor);
        assert!(parse(&bad).is_err(), "{owner}");
    }
    // Current-user mode pins one canonical SID for both roles.
    let current = current_user(runtime());
    assert!(parse(&current).unwrap().test_qualification().is_none());
    for (field, value) in [
        ("supervisor_sid", json!("S-1-5-21-1-2-3-1002")),
        ("owner_sid", json!("S-1-12-01-1-2-3-4")),
        ("execution_profile", json!("CurrentUser")),
    ] {
        let mut bad = current.clone();
        bad[field] = value.clone();
        if field == "owner_sid" {
            bad["supervisor_sid"] = value;
        }
        assert!(parse(&bad).is_err(), "{field}");
    }
}

/// I01/T02: the TEST opt-in is explicit, needs an enabled current-user
/// profile, and pins the exact seal digest, scope and private paths.
#[test]
fn test_selection_is_opt_in_and_strictly_pinned() {
    use crate::vm::qualification_record::AggregateBackingCap;

    let mut profile = current_user(runtime());
    profile["test_qualification"] = selection();
    let checked = parse(&profile).unwrap().test_qualification().unwrap();
    assert_eq!(checked.selection().seal_sha256, [0xa1; 32]);
    assert_eq!(checked.selection().scope, [0xb2; 32]);
    assert_eq!(checked.owner_sid(), "S-1-12-1-1-2-3-4");
    assert_eq!(checked.aggregate_backing_cap_bytes, AggregateBackingCap::M4);
    let mut g3 = profile.clone();
    g3["test_qualification"]["aggregate_backing_cap_bytes"] = json!(289_910_292_480_u64);
    let selected = parse(&g3).unwrap().test_qualification().unwrap();
    assert_eq!(
        selected.aggregate_backing_cap_bytes,
        AggregateBackingCap::G3
    );
    assert_eq!(g3["disk_ceiling_bytes"], profile["disk_ceiling_bytes"]);
    let local = |path| crate::vm::paths::LocalPath::parse(path).unwrap();
    assert_eq!(checked.enrollment(), &local("D:/private/enrollment.json"));
    assert_eq!(checked.dossier(), &local("D:/private/dossier"));

    let mut dedicated = runtime();
    dedicated["test_qualification"] = selection();
    let mut disabled = profile.clone();
    disabled["enabled"] = json!(false);
    let mut null = profile.clone();
    null["test_qualification"] = json!(null);
    for refused in [dedicated, disabled, null] {
        assert!(parse(&refused).is_err());
    }
    for (field, bad) in [
        ("sha256", json!("00".repeat(32))),
        ("sha256", json!("A1".repeat(32))),
        ("sha256", json!("a1".repeat(31))),
        ("scope", json!("F0".repeat(32))),
        ("enrollment", json!("D:/private/dossier/enrollment.json")),
        ("dossier", json!("D:/private/../qualification")),
        ("dossier", json!("private/dossier")),
        ("unknown", json!(true)),
        ("aggregate_backing_cap_bytes", json!(null)),
        ("aggregate_backing_cap_bytes", json!(289_910_292_481_u64)),
    ] {
        let mut refused = profile.clone();
        refused["test_qualification"][field] = bad;
        assert!(parse(&refused).is_err(), "{field}");
    }
    let mut missing = profile.clone();
    missing["test_qualification"]
        .as_object_mut()
        .unwrap()
        .remove("scope");
    assert!(parse(&missing).is_err());
}
