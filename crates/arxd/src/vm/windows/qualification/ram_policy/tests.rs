use super::{CollectMode, GIB, NativeRefusal, TestRamPolicy, digest, read_enrollment};
use serde_json::{Value, json};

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
        "date": "2026-11-30",
        "reason": "owner-approved-16-gib-reserve",
        "free_ram_floor_bytes": 17_179_869_184_u64,
    })
}

fn reviewed(enrollment: &Value) -> Result<TestRamPolicy, NativeRefusal> {
    let bytes = serde_json::to_vec(enrollment).unwrap();
    read_enrollment(&bytes, true, CollectMode::Qualifier(Some(digest(&bytes))))
        .map(|(_, policy)| policy)
}

#[test]
fn reviewed_waiver_selects_the_16_gib_floor_with_commit_still_required() {
    let mut input = enrollment();
    let standard = reviewed(&input).unwrap();
    input["owner_waiver"] = consent();
    let waived = reviewed(&input).unwrap();
    let refusal = Err(NativeRefusal::ReservesUnverified);

    assert_eq!(standard.check_preflight(4, 18 * GIB, 10 * GIB), refusal);
    assert_eq!(standard.check_preflight(4, 23 * GIB, 10 * GIB), Ok(()));
    assert_eq!(waived.check_preflight(4, 18 * GIB, 10 * GIB), Ok(()));
    assert_eq!(waived.check_preflight(4, 159 * GIB / 10, 10 * GIB), refusal);
    assert_eq!(waived.check_preflight(4, 16 * GIB, 10 * GIB), Ok(()));
    assert_eq!(waived.check_preflight(4, 18 * GIB, 10 * GIB - 1), refusal);
    assert_eq!(waived.check_preflight(1, 18 * GIB, 10 * GIB), refusal);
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
            read_enrollment(&bytes, full_test, mode).err(),
            Some(NativeRefusal::QualificationMissing)
        );
    }
    let (_, review_mode) = read_enrollment(&bytes, true, CollectMode::QualifierReview).unwrap();
    assert_eq!(review_mode, TestRamPolicy::Standard);
}

#[test]
fn invalid_waiver_is_refused_even_with_a_matching_pin() {
    let mut input = enrollment();
    let mut below = consent();
    below["free_ram_floor_bytes"] = json!(16 * GIB - 1);
    let mut above = consent();
    above["free_ram_floor_bytes"] = json!(16 * GIB + 1);
    let mut malformed = consent();
    malformed["date"] = json!("2026-02-30");
    let mut wrong_reason = consent();
    wrong_reason["reason"] = json!("fixture");
    let mut extra = consent();
    extra["extra"] = json!(false);
    for waiver in [below, above, malformed, wrong_reason, extra, Value::Null] {
        input["owner_waiver"] = waiver;
        assert_eq!(reviewed(&input), Err(NativeRefusal::QualificationMissing));
    }
}

#[test]
fn claim_receipt_contains_only_the_selected_floor_and_fixed_decision() {
    let mut input = enrollment();
    let standard = reviewed(&input).unwrap();
    input["owner_waiver"] = consent();
    let waived = reviewed(&input).unwrap();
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
