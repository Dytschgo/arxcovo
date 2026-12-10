use super::{Action, Id, Refusal, ScriptOs, TestJob, Vault, VaultTester, Write, parse_id, read};
use crate::{service::application::tests::private_temp, vm::RequestId};
use arx_guest::ScriptOutcome;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

const NOW: i64 = 1_800_000_000_000;
const OWNER: &str = "cursor-owner-a";
const OTHER_OWNER: &str = "cursor-owner-b";

#[derive(Default)]
struct CaptureTester(Mutex<Option<TestJob>>);

impl VaultTester for CaptureTester {
    fn enqueue(&self, job: TestJob) {
        assert!(self.0.lock().unwrap().replace(job).is_none());
    }
}

impl CaptureTester {
    fn take(&self) -> TestJob {
        self.0.lock().unwrap().take().unwrap()
    }
}

fn open_vault(tester: Option<Arc<dyn VaultTester>>) -> (tempfile::TempDir, Arc<Vault>) {
    let dir = private_temp();
    let vault = Vault::open(dir.path(), tester, NOW).unwrap();
    (dir, vault)
}

fn key(nonce: u64) -> RequestId {
    RequestId::parse(&format!("{NOW:016x}{nonce:016x}")).unwrap()
}

fn add_version(
    vault: &Vault,
    owner: &str,
    nonce: u64,
    os: ScriptOs,
    name: &str,
    script: &str,
) -> (Id, Id) {
    let added = vault
        .mutate(
            owner,
            Action::Add,
            Ok(Write::Add {
                request_id: key(nonce),
                os,
                name: name.to_owned(),
                script: script.to_owned(),
            }),
            NOW,
            None,
        )
        .unwrap();
    let version_id = parse_id(added["version_id"].as_str().unwrap()).unwrap();
    let fetched = vault.get(owner, version_id, false).unwrap();
    let script_id = parse_id(fetched["script_id"].as_str().unwrap()).unwrap();
    (script_id, version_id)
}

fn run_test(vault: &Vault, owner: &str, nonce: u64, version_id: Id) {
    vault
        .mutate(
            owner,
            Action::Test,
            Ok(Write::Test {
                request_id: key(nonce),
                version_id,
            }),
            NOW,
            None,
        )
        .unwrap();
}

fn activate(vault: &Vault, owner: &str, nonce: u64, version_id: Id) {
    vault
        .mutate(
            owner,
            Action::Activate,
            Ok(Write::Activate {
                request_id: key(nonce),
                version_id,
            }),
            NOW,
            None,
        )
        .unwrap();
}

fn page_spec(value: Value) -> read::Page {
    serde_json::from_value(value).unwrap()
}

fn next_cursor(reply: &Value) -> String {
    reply["next_cursor"].as_str().unwrap().to_owned()
}

#[test]
fn page_rejects_out_of_range_limits_and_unknown_fields() {
    let (_dir, vault) = open_vault(None);
    for invalid_limit in [0u8, 21, 255] {
        assert_eq!(
            vault.page(
                OWNER,
                &read::List::Scripts,
                page_spec(json!({"limit": invalid_limit})),
            ),
            Err(Refusal::Invalid),
            "limit {invalid_limit} must be refused"
        );
    }
    assert!(serde_json::from_value::<read::Page>(json!({"limit": 1, "extra": true})).is_err());
}

#[test]
fn page_scripts_enforces_default_limit_exact_boundary_and_full_traversal() {
    let tester = Arc::new(CaptureTester::default());
    let (_dir, vault) = open_vault(Some(tester.clone()));

    let mut script_ids = Vec::new();
    let mut first_version = None;
    for index in 1..=20u64 {
        let name = format!("script-{index:02}");
        let (script_id, version_id) =
            add_version(&vault, OWNER, index, ScriptOs::Ubuntu, &name, "exit 0");
        if index == 1 {
            first_version = Some(version_id);
        }
        script_ids.push((script_id, name));
    }

    let first_version = first_version.unwrap();
    run_test(&vault, OWNER, 100, first_version);
    tester
        .take()
        .complete(ScriptOutcome::Exited { exit_code: 0 }, true)
        .unwrap();
    activate(&vault, OWNER, 101, first_version);

    // Exactly 20 scripts under default limit (20): returns 20 and omits next_cursor.
    let exact = vault
        .page(OWNER, &read::List::Scripts, page_spec(json!({})))
        .unwrap();
    assert_eq!(exact["entries"].as_array().unwrap().len(), 20);
    assert!(exact.get("next_cursor").is_none());
    assert_eq!(exact["entries"][0]["name"], "script-20");
    assert!(exact["entries"][0].get("active_version_id").is_none());
    assert_eq!(exact["entries"][19]["name"], "script-01");
    assert_eq!(
        exact["entries"][19]["active_version_id"],
        hex::encode(first_version)
    );

    // A 21st script triggers pagination under the default limit of 20.
    let (script_21, _) = add_version(&vault, OWNER, 21, ScriptOs::Windows, "script-21", "exit 0");
    script_ids.push((script_21, "script-21".to_owned()));

    let first_page = vault
        .page(OWNER, &read::List::Scripts, page_spec(json!({})))
        .unwrap();
    assert_eq!(first_page["entries"].as_array().unwrap().len(), 20);
    assert_eq!(first_page["entries"][0]["os"], "windows");
    let second_page = vault
        .page(
            OWNER,
            &read::List::Scripts,
            page_spec(json!({"cursor": next_cursor(&first_page)})),
        )
        .unwrap();
    assert_eq!(second_page["entries"].as_array().unwrap().len(), 1);
    assert_eq!(second_page["entries"][0]["name"], "script-01");
    assert!(second_page.get("next_cursor").is_none());

    // Exact-multiple traversal with limit = 3: 7 pages of 3, final page omits next_cursor.
    let mut seen = Vec::new();
    let mut cursor = None;
    let mut pages = 0;
    loop {
        let req = cursor.as_ref().map_or_else(
            || json!({"limit": 3}),
            |token| json!({"limit": 3, "cursor": token}),
        );
        let reply = vault
            .page(OWNER, &read::List::Scripts, page_spec(req))
            .unwrap();
        let entries = reply["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        for entry in entries {
            seen.push((
                parse_id(entry["script_id"].as_str().unwrap()).unwrap(),
                entry["name"].as_str().unwrap().to_owned(),
            ));
        }
        pages += 1;
        cursor = reply
            .get("next_cursor")
            .map(|value| value.as_str().unwrap().to_owned());
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(pages, 7);
    script_ids.reverse();
    assert_eq!(seen, script_ids);
}

#[test]
fn page_versions_enforces_owner_scope_exact_boundary_and_fields() {
    let tester = Arc::new(CaptureTester::default());
    let (_dir, vault) = open_vault(Some(tester.clone()));

    let (script_id, v1) = add_version(&vault, OWNER, 1, ScriptOs::Ubuntu, "deploy", "echo v1");
    run_test(&vault, OWNER, 2, v1);
    tester
        .take()
        .complete(ScriptOutcome::Exited { exit_code: 0 }, true)
        .unwrap();
    activate(&vault, OWNER, 3, v1);

    let (_, v2) = add_version(&vault, OWNER, 4, ScriptOs::Ubuntu, "deploy", "echo v2");
    run_test(&vault, OWNER, 5, v2);
    tester
        .take()
        .complete(ScriptOutcome::TimedOut, false)
        .unwrap();

    let (_, v3) = add_version(&vault, OWNER, 6, ScriptOs::Ubuntu, "deploy", "echo v3");
    let (other_script, _) = add_version(
        &vault,
        OTHER_OWNER,
        1,
        ScriptOs::Windows,
        "other-script",
        "exit 0",
    );

    // Exact boundary: 3 versions with limit = 3 omits next_cursor.
    let exact = vault
        .page(
            OWNER,
            &read::List::Versions(script_id),
            page_spec(json!({"limit": 3})),
        )
        .unwrap();
    assert!(exact.get("next_cursor").is_none());
    let entries = exact["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["version_id"], hex::encode(v3));
    assert_eq!(entries[0]["script_id"], hex::encode(script_id));
    assert_eq!(entries[0]["author"], OWNER);
    assert_eq!(entries[0]["os"], "ubuntu");
    assert_eq!(entries[0]["name"], "deploy");
    assert_eq!(
        entries[0]["sha256"],
        hex::encode(Sha256::digest(b"echo v3"))
    );
    assert_eq!(entries[0]["created_at_ms"], NOW);
    assert_eq!(entries[0]["state"], "draft");
    assert!(entries[0].get("test").is_none());

    assert_eq!(entries[1]["version_id"], hex::encode(v2));
    assert_eq!(entries[1]["state"], "rejected");
    assert_eq!(entries[1]["test"]["status"], "timed_out");
    assert_eq!(entries[1]["test"]["cleanup_confirmed"], false);
    assert!(entries[1]["test"].get("exit_code").is_none());

    assert_eq!(entries[2]["version_id"], hex::encode(v1));
    assert_eq!(entries[2]["state"], "active");
    assert_eq!(entries[2]["test"]["status"], "exited");
    assert_eq!(entries[2]["test"]["exit_code"], 0);
    assert_eq!(entries[2]["test"]["cleanup_confirmed"], true);

    for (owner, target) in [
        (OTHER_OWNER, script_id),
        (OWNER, other_script),
        (OWNER, [0xAB; 16]),
    ] {
        assert_eq!(
            vault.page(owner, &read::List::Versions(target), page_spec(json!({}))),
            Err(Refusal::NotFound)
        );
    }

    let page1 = vault
        .page(
            OWNER,
            &read::List::Versions(script_id),
            page_spec(json!({"limit": 2})),
        )
        .unwrap();
    assert_eq!(page1["entries"].as_array().unwrap().len(), 2);
    let page2 = vault
        .page(
            OWNER,
            &read::List::Versions(script_id),
            page_spec(json!({"limit": 2, "cursor": next_cursor(&page1)})),
        )
        .unwrap();
    assert_eq!(page2["entries"].as_array().unwrap().len(), 1);
    assert_eq!(page2["entries"][0]["version_id"], hex::encode(v1));
    assert!(page2.get("next_cursor").is_none());
}

#[test]
fn page_audit_enforces_owner_scope_exact_boundary_and_fields() {
    let tester = Arc::new(CaptureTester::default());
    let (_dir, vault) = open_vault(Some(tester.clone()));

    let (_, v1) = add_version(&vault, OWNER, 1, ScriptOs::Ubuntu, "deploy", "echo v1");
    run_test(&vault, OWNER, 2, v1);
    tester
        .take()
        .complete(ScriptOutcome::TimedOut, false)
        .unwrap();
    add_version(&vault, OTHER_OWNER, 1, ScriptOs::Ubuntu, "other", "exit 0");

    let all_audit = vault
        .page(OWNER, &read::List::Audit, page_spec(json!({})))
        .unwrap();
    assert!(all_audit.get("entries").is_none());
    let activities = all_audit["activities"].as_array().unwrap();
    let audit_count = u8::try_from(activities.len()).unwrap();
    assert_eq!(audit_count, 3);
    assert!(all_audit.get("next_cursor").is_none());
    assert!(activities.iter().any(|row| {
        row["tool"] == "vault_test_version"
            && row["outcome"] == "failed"
            && row["reason"] == "timed_out"
            && row["version_id"] == hex::encode(v1)
            && row.get("operation_id").is_some()
            && row["sha256"] == hex::encode(Sha256::digest(b"echo v1"))
    }));

    // Exact boundary on Audit: limit == total rows omits next_cursor.
    let exact = vault
        .page(
            OWNER,
            &read::List::Audit,
            page_spec(json!({"limit": audit_count})),
        )
        .unwrap();
    assert_eq!(
        exact["activities"].as_array().unwrap().len(),
        usize::from(audit_count)
    );
    assert!(exact.get("next_cursor").is_none());

    let other_audit = vault
        .page(
            OTHER_OWNER,
            &read::List::Audit,
            page_spec(json!({"limit": 1})),
        )
        .unwrap();
    assert_eq!(other_audit["activities"].as_array().unwrap().len(), 1);
    assert!(other_audit.get("next_cursor").is_none());
}

#[test]
fn cursors_reject_cross_list_and_cross_script_replay() {
    let (_dir, vault) = open_vault(None);
    let (alpha_script, _) = add_version(&vault, OWNER, 1, ScriptOs::Ubuntu, "alpha", "echo a1");
    add_version(&vault, OWNER, 2, ScriptOs::Ubuntu, "alpha", "echo a2");
    let (beta_script, _) = add_version(&vault, OWNER, 3, ScriptOs::Ubuntu, "beta", "echo b1");
    add_version(&vault, OWNER, 4, ScriptOs::Ubuntu, "beta", "echo b2");

    let scripts_cursor = next_cursor(
        &vault
            .page(OWNER, &read::List::Scripts, page_spec(json!({"limit": 1})))
            .unwrap(),
    );
    let alpha_cursor = next_cursor(
        &vault
            .page(
                OWNER,
                &read::List::Versions(alpha_script),
                page_spec(json!({"limit": 1})),
            )
            .unwrap(),
    );
    let beta_cursor = next_cursor(
        &vault
            .page(
                OWNER,
                &read::List::Versions(beta_script),
                page_spec(json!({"limit": 1})),
            )
            .unwrap(),
    );
    let audit_cursor = next_cursor(
        &vault
            .page(OWNER, &read::List::Audit, page_spec(json!({"limit": 1})))
            .unwrap(),
    );

    for (list, cursor) in [
        (read::List::Scripts, &scripts_cursor),
        (read::List::Versions(alpha_script), &alpha_cursor),
        (read::List::Versions(beta_script), &beta_cursor),
        (read::List::Audit, &audit_cursor),
    ] {
        assert!(
            vault
                .page(
                    OWNER,
                    &list,
                    page_spec(json!({"limit": 1, "cursor": cursor}))
                )
                .is_ok()
        );
    }

    for (label, list, cursor) in [
        (
            "scripts -> alpha versions",
            read::List::Versions(alpha_script),
            &scripts_cursor,
        ),
        ("scripts -> audit", read::List::Audit, &scripts_cursor),
        (
            "alpha versions -> scripts",
            read::List::Scripts,
            &alpha_cursor,
        ),
        ("alpha versions -> audit", read::List::Audit, &alpha_cursor),
        (
            "alpha versions -> beta versions",
            read::List::Versions(beta_script),
            &alpha_cursor,
        ),
        (
            "beta versions -> alpha versions",
            read::List::Versions(alpha_script),
            &beta_cursor,
        ),
        ("audit -> scripts", read::List::Scripts, &audit_cursor),
        (
            "audit -> alpha versions",
            read::List::Versions(alpha_script),
            &audit_cursor,
        ),
    ] {
        assert_eq!(
            vault.page(
                OWNER,
                &list,
                page_spec(json!({"limit": 1, "cursor": cursor}))
            ),
            Err(Refusal::InvalidCursor),
            "cross-domain replay {label} must be refused"
        );
    }
}

#[test]
fn cursors_reject_cross_owner_and_cross_vault_replay() {
    let (_dir, vault) = open_vault(None);
    let (_other_dir, other_vault) = open_vault(None);

    add_version(&vault, OWNER, 1, ScriptOs::Ubuntu, "alpha", "echo a1");
    add_version(&vault, OWNER, 2, ScriptOs::Ubuntu, "beta", "echo b1");
    add_version(
        &vault,
        OTHER_OWNER,
        1,
        ScriptOs::Ubuntu,
        "other-1",
        "echo 1",
    );
    add_version(
        &vault,
        OTHER_OWNER,
        2,
        ScriptOs::Ubuntu,
        "other-2",
        "echo 2",
    );
    add_version(&other_vault, OWNER, 1, ScriptOs::Ubuntu, "alpha", "echo a1");
    add_version(&other_vault, OWNER, 2, ScriptOs::Ubuntu, "beta", "echo b1");

    let scripts_cursor = next_cursor(
        &vault
            .page(OWNER, &read::List::Scripts, page_spec(json!({"limit": 1})))
            .unwrap(),
    );
    let audit_cursor = next_cursor(
        &vault
            .page(OWNER, &read::List::Audit, page_spec(json!({"limit": 1})))
            .unwrap(),
    );

    assert_eq!(
        vault.page(
            OTHER_OWNER,
            &read::List::Scripts,
            page_spec(json!({"limit": 1, "cursor": scripts_cursor})),
        ),
        Err(Refusal::InvalidCursor)
    );
    assert_eq!(
        vault.page(
            OTHER_OWNER,
            &read::List::Audit,
            page_spec(json!({"limit": 1, "cursor": audit_cursor})),
        ),
        Err(Refusal::InvalidCursor)
    );
    assert_eq!(
        other_vault.page(
            OWNER,
            &read::List::Scripts,
            page_spec(json!({"limit": 1, "cursor": scripts_cursor})),
        ),
        Err(Refusal::InvalidCursor)
    );
}

#[test]
fn cursors_reject_uppercase_hex_malformed_lengths_tampered_mac_and_bad_version() {
    let (_dir, vault) = open_vault(None);
    for index in 1..=3u64 {
        add_version(
            &vault,
            OWNER,
            index,
            ScriptOs::Ubuntu,
            &format!("item-{index}"),
            "exit 0",
        );
    }

    let valid = next_cursor(
        &vault
            .page(OWNER, &read::List::Scripts, page_spec(json!({"limit": 1})))
            .unwrap(),
    );
    assert_eq!(valid.len(), 82);
    assert!(valid.starts_with("01"));
    assert!(
        valid.bytes().any(|byte| matches!(byte, b'a'..=b'f')),
        "expected at least one lowercase hex letter in 32-byte HMAC tag"
    );

    let uppercase_all = valid.to_ascii_uppercase();
    assert_ne!(uppercase_all, valid);
    let mut one_upper = valid.clone().into_bytes();
    let first_letter = one_upper
        .iter()
        .position(|byte| matches!(byte, b'a'..=b'f'))
        .unwrap();
    one_upper[first_letter] = one_upper[first_letter].to_ascii_uppercase();
    let one_upper = String::from_utf8(one_upper).unwrap();

    let mut raw = [0u8; 41];
    hex::decode_to_slice(&valid, &mut raw).unwrap();
    assert_eq!(raw[0], 1);

    let mut tampered_tag_first = raw;
    tampered_tag_first[9] ^= 0x01;
    let mut tampered_tag_last = raw;
    tampered_tag_last[40] ^= 0x80;
    let mut tampered_before = raw;
    tampered_before[8] ^= 0x01;
    let mut version_zero = raw;
    version_zero[0] = 0;
    let mut version_two = raw;
    version_two[0] = 2;
    let mut zero_before = raw;
    zero_before[1..9].copy_from_slice(&0i64.to_be_bytes());
    let mut negative_before = raw;
    negative_before[1..9].copy_from_slice(&(-1i64).to_be_bytes());

    let mut non_hex_82 = valid.clone().into_bytes();
    non_hex_82[81] = b'g';
    let non_hex_82 = String::from_utf8(non_hex_82).unwrap();

    for (label, bad_cursor) in [
        ("all-uppercase valid cursor", uppercase_all),
        ("single-uppercase valid cursor", one_upper),
        ("empty cursor", String::new()),
        ("short 80-char hex", valid[..80].to_owned()),
        ("long 84-char hex", format!("{valid}00")),
        ("non-hex 82-char cursor", non_hex_82),
        ("tampered tag first byte", hex::encode(tampered_tag_first)),
        ("tampered tag last byte", hex::encode(tampered_tag_last)),
        ("tampered before payload", hex::encode(tampered_before)),
        ("version byte 0", hex::encode(version_zero)),
        ("version byte 2", hex::encode(version_two)),
        ("zero before payload", hex::encode(zero_before)),
        ("negative before payload", hex::encode(negative_before)),
    ] {
        assert_eq!(
            vault.page(
                OWNER,
                &read::List::Scripts,
                page_spec(json!({"limit": 1, "cursor": bad_cursor})),
            ),
            Err(Refusal::InvalidCursor),
            "tampered cursor ({label}) must be refused"
        );
    }
}
