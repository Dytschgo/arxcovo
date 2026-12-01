use super::super::static_compose::enrollment::Enrollment as DockerEnrollment;
use super::{CollectMode, GIB, NativeRefusal, RamPolicy, digest, read_enrollment};
use serde::Deserialize;
use serde_json::{Value, json};

const NOW: u64 = 1_796_169_600;

fn enrollment() -> Value {
    let file = [0_u8; 16];
    let volume = json!({"volume": 1, "file": file});
    json!({
        "owner_sid": "fixture",
        "stock_bundle": "fixture",
        "trial_root": "fixture",
        "trial_volume": volume,
        "trial_volume_guid": "fixture",
        "trial_identity": volume,
        "outer_root": "fixture",
        "backing_file": "fixture",
        "backing_identity": volume,
    })
}

fn consent() -> Value {
    json!({
        "valid_from": NOW - 86_400,
        "valid_until": NOW + 86_400,
        "reason": "owner-approved-16-gib-reserve",
        "free_ram_floor_bytes": 17_179_869_184_u64,
    })
}

pub(in crate::vm::windows::qualification) fn waived_policy(
    valid_from: u64,
    valid_until: u64,
) -> RamPolicy {
    let mut input = enrollment();
    let mut waiver = consent();
    waiver["valid_from"] = json!(valid_from);
    waiver["valid_until"] = json!(valid_until);
    input["owner_waiver"] = waiver;
    reviewed(&input, valid_from).unwrap()
}

fn docker_enrollment() -> Value {
    let file = json!({"path": r"D:\fixture\input.json", "size": 1, "sha256": "ab".repeat(32)});
    let docker_fingerprint = [0_u8; 20];
    json!({
        "class": "docker",
        "release": {"daemon": file, "qualifier": file},
        "runtime_profile": file,
        "policy": r"D:\fixture\policy.json",
        "stock_bundle": r"D:\fixture\stock",
        "patched_bundle": r"D:\fixture\patched",
        "fixture_image": file,
        "fixture_network_profile": file,
        "receiver_inventory": file,
        "probe_image": file,
        "topology": file,
        "origin_profile": file,
        "recipe": {
            "medium": file, "review": file, "docker_keyring": file, "ubuntu_keyring": file,
            "docker_metadata": file, "ubuntu_metadata": file, "web_metadata": file,
            "base_versions": file, "docker_fingerprint": docker_fingerprint,
            "web_packages": [], "compose_packages": [],
        },
    })
}

fn reviewed(enrollment: &Value, now: u64) -> Result<RamPolicy, NativeRefusal> {
    let bytes = serde_json::to_vec(enrollment).unwrap();
    read_enrollment(
        &bytes,
        true,
        CollectMode::Qualifier(Some(digest(&bytes))),
        now,
    )
    .map(|(_, policy)| policy)
}

fn reviewed_docker(enrollment: &Value, now: u64) -> Result<RamPolicy, NativeRefusal> {
    let bytes = serde_json::to_vec(enrollment).unwrap();
    DockerEnrollment::parse_for_collection(&bytes, Some(digest(&bytes)), now)
        .map(|(_, policy)| policy)
}

#[test]
fn open_minimal_enrollment_requires_mailbox_and_receiver_inventory() {
    let mut input = docker_enrollment();
    input["seal_profile"] = json!("open-minimal");
    assert!(matches!(
        reviewed_docker(&input, NOW),
        Err(NativeRefusal::NetworkFenceUnverified)
    ));
    input["receiver_mailbox"] = json!(r"D:\fixture\mailbox");
    assert!(reviewed_docker(&input, NOW).is_ok());
    input.as_object_mut().unwrap().remove("receiver_inventory");
    assert!(reviewed_docker(&input, NOW).is_err());
}

#[test]
fn both_qualifiers_select_the_reviewed_16_gib_floor_with_commit_still_required() {
    let refusal = Err(NativeRefusal::ReservesUnverified);
    for (mut input, collect) in [
        (enrollment(), reviewed as fn(&Value, u64) -> _),
        (docker_enrollment(), reviewed_docker),
    ] {
        let standard = collect(&input, NOW).unwrap();
        input["owner_waiver"] = consent();
        let waived = collect(&input, NOW).unwrap();
        assert_eq!(
            standard.check_preflight(4, 18 * GIB, 10 * GIB, NOW),
            refusal
        );
        assert_eq!(standard.check_preflight(4, 23 * GIB, 10 * GIB, NOW), Ok(()));
        assert_eq!(waived.check_preflight(4, 18 * GIB, 10 * GIB, NOW), Ok(()));
        assert_eq!(
            waived.check_preflight(4, 159 * GIB / 10, 10 * GIB, NOW),
            refusal
        );
        assert_eq!(waived.check_preflight(4, 16 * GIB, 10 * GIB, NOW), Ok(()));
        assert_eq!(
            waived.check_preflight(4, 18 * GIB, 10 * GIB - 1, NOW),
            refusal
        );
        assert_eq!(waived.check_preflight(1, 18 * GIB, 10 * GIB, NOW), refusal);
    }
}

#[test]
fn changed_or_unpinned_enrollment_cannot_authorize_a_waiver() {
    let mut input = enrollment();
    let old = serde_json::to_vec(&input).unwrap();
    input["owner_waiver"] = consent();
    let bytes = serde_json::to_vec(&input).unwrap();
    let pinned = CollectMode::Qualifier(Some(digest(&bytes)));
    for (full_test, mode) in [
        (true, CollectMode::Qualifier(Some(digest(&old)))),
        (true, CollectMode::Qualifier(None)),
        (false, pinned),
    ] {
        assert_eq!(
            read_enrollment(&bytes, full_test, mode, NOW).err(),
            Some(NativeRefusal::QualificationMissing)
        );
    }
    let (_, review_mode) =
        read_enrollment(&bytes, true, CollectMode::QualifierReview, u64::MAX).unwrap();
    assert_eq!(review_mode, RamPolicy::default());

    let mut docker = docker_enrollment();
    let standard = serde_json::to_vec(&docker).unwrap();
    assert!(DockerEnrollment::parse_for_collection(&standard, None, NOW).is_ok());
    docker["owner_waiver"] = consent();
    let mut bytes = serde_json::to_vec(&docker).unwrap();
    let stale = digest(&bytes);
    bytes.push(b' ');
    assert_eq!(
        DockerEnrollment::parse_for_collection(&bytes, None, NOW).err(),
        Some(NativeRefusal::QualificationMissing)
    );
    assert_eq!(
        DockerEnrollment::parse_for_collection(&bytes, Some(stale), NOW).err(),
        Some(NativeRefusal::QualificationMissing)
    );
    assert!(DockerEnrollment::parse_for_collection(&bytes, Some(digest(&bytes)), NOW).is_ok());
    assert!(DockerEnrollment::parse(&bytes).is_ok());
}

#[test]
fn invalid_waiver_is_refused_even_with_a_matching_pin() {
    let mut input = enrollment();
    let mut below = consent();
    below["free_ram_floor_bytes"] = json!(16 * GIB - 1);
    let mut above = consent();
    above["free_ram_floor_bytes"] = json!(16 * GIB + 1);
    let mut malformed = consent();
    malformed["valid_until"] = json!("1796256000");
    let mut wrong_reason = consent();
    wrong_reason["reason"] = json!("fixture");
    let mut non_string_reason = consent();
    non_string_reason["reason"] = json!({"owner-approved-16-gib-reserve": null});
    let mut extra = consent();
    extra["extra"] = json!(false);
    let list = json!(["owner-approved-16-gib-reserve", 16 * GIB, NOW - 1, NOW + 1]);
    let mut docker = docker_enrollment();
    for waiver in [
        below,
        above,
        malformed,
        wrong_reason,
        non_string_reason,
        extra,
        list,
        Value::Null,
    ] {
        input["owner_waiver"] = waiver.clone();
        docker["owner_waiver"] = waiver;
        assert_eq!(
            reviewed(&input, NOW),
            Err(NativeRefusal::QualificationMissing)
        );
        assert!(reviewed_docker(&docker, NOW).is_err());
    }
}

#[test]
fn claim_receipt_contains_only_the_selected_floor_and_fixed_decision() {
    for (mut input, collect) in [
        (enrollment(), reviewed as fn(&Value, u64) -> _),
        (docker_enrollment(), reviewed_docker),
    ] {
        let standard = collect(&input, NOW).unwrap();
        input["owner_waiver"] = consent();
        let waived = collect(&input, NOW).unwrap();
        for (policy, floor, waiver) in [
            (standard, 23 * GIB, Value::Null),
            (waived, 16 * GIB, consent()),
        ] {
            assert_eq!(
                serde_json::from_slice::<Value>(&policy.claim_json().unwrap()).unwrap(),
                json!({
                    "claim": "arx-vm-qualify",
                    "free_ram_floor_bytes": floor,
                    "owner_waiver": waiver,
                })
            );
        }
    }
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    valid_from: u64,
    valid_until: u64,
    now: u64,
    accept: bool,
}

#[test]
fn powershell_and_both_native_collectors_share_the_waiver_window_vectors() {
    #[derive(Deserialize)]
    struct Suite {
        cases: Vec<Vector>,
    }
    let vectors: Suite = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/g3-stage/waiver-vectors.json"
    )))
    .unwrap();
    let mut test = enrollment();
    let mut docker = docker_enrollment();
    for vector in vectors.cases {
        let mut waiver = consent();
        waiver["valid_from"] = json!(vector.valid_from);
        waiver["valid_until"] = json!(vector.valid_until);
        test["owner_waiver"] = waiver.clone();
        docker["owner_waiver"] = waiver;
        let test_policy = reviewed(&test, vector.now);
        let docker_policy = reviewed_docker(&docker, vector.now);
        assert_eq!(test_policy.is_ok(), vector.accept, "TEST {}", vector.name);
        assert_eq!(
            docker_policy.is_ok(),
            vector.accept,
            "Docker {}",
            vector.name
        );

        // A policy admitted at the start must still refuse after time moves past the window.
        for policy in [test_policy, docker_policy].into_iter().flatten() {
            assert_eq!(
                policy.check_preflight(4, 18 * GIB, 10 * GIB, vector.valid_until),
                Err(NativeRefusal::QualificationMissing)
            );
        }
    }
}
