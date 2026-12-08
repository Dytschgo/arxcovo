//! Compose request construction and field extraction: every variant decodes
//! from exactly its own fields, each required field is enforced by name, the
//! optional `private` flag defaults to false, and unknown tags are refused.
//! Pure decoding only; nothing here validates or performs I/O.

use serde::de::value::Error as ValueError;
use serde_json::{Value, json};

use super::{ComposeRequest, RequestFields, SecretText, take_field};
use crate::compose::routing::RouteTarget;

const CHALLENGE: &str = "0123456789abcdef0123456789abcdef";
const OPERATION: &str = "00112233445566778899aabbccddeeff";
const DIGEST: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const DATA: &str = "c2VjcmV0LXZhbHVl";
const UNKNOWN: &str = "unknown ComposeRequest type";

/// Every request slot except `type`, in declaration order.
const SLOTS: [&str; 25] = [
    "version",
    "challenge",
    "generation",
    "capabilities",
    "id",
    "digest",
    "total_bytes",
    "chunks",
    "index",
    "data",
    "operation_id",
    "project_id",
    "revision",
    "cursor",
    "limit",
    "slot",
    "readiness_host",
    "zone",
    "routes",
    "private",
    "epoch",
    "volume",
    "database",
    "max_bytes",
    "deadline_s",
];

const CORE_TAGS: [&str; 9] = [
    "ComposeInstallRoutes",
    "ComposeHello",
    "ComposeStageBegin",
    "ComposeStageChunk",
    "ComposeStageCommit",
    "ComposeDeploy",
    "ComposeStart",
    "ComposeStop",
    "ComposeDown",
];

fn capabilities() -> Vec<String> {
    [
        "backup",
        "lifecycle",
        "logs",
        "manifest",
        "secrets",
        "status",
    ]
    .map(String::from)
    .to_vec()
}

fn route() -> RouteTarget {
    RouteTarget {
        hostname: "app.example.test".into(),
        project_id: "demo".into(),
        service: "web".into(),
        project_slot: 2,
        service_index: 3,
        route_slot: 4,
    }
}

fn route_json() -> Value {
    json!({
        "hostname": "app.example.test",
        "project_id": "demo",
        "service": "web",
        "project_slot": 2,
        "service_index": 3,
        "route_slot": 4,
    })
}

/// Every slot filled with a value distinct from every other slot of the same
/// type, so a field read into or taken from the wrong slot is visible.
fn all_fields() -> RequestFields {
    RequestFields {
        tag: None,
        version: Some(3),
        challenge: Some(CHALLENGE.into()),
        generation: Some(41),
        capabilities: Some(capabilities()),
        id: Some(7),
        digest: Some(DIGEST.into()),
        total_bytes: Some(20_000),
        chunks: Some(2),
        index: Some(1),
        data: Some(SecretText::new(DATA.into())),
        operation_id: Some(OPERATION.into()),
        project_id: Some("demo".into()),
        revision: Some(5),
        cursor: Some(11),
        limit: Some(13),
        slot: Some("db_password".into()),
        readiness_host: Some("ready.example.test".into()),
        zone: Some("example.test".into()),
        routes: Some(vec![route()]),
        private: Some(true),
        epoch: Some(17),
        volume: Some("data".into()),
        database: Some("app.db".into()),
        max_bytes: Some(1_048_576),
        deadline_s: Some(60),
    }
}

/// Names of the slots that still hold a value.
fn present(fields: &RequestFields) -> Vec<&'static str> {
    [
        ("type", fields.tag.is_some()),
        ("version", fields.version.is_some()),
        ("challenge", fields.challenge.is_some()),
        ("generation", fields.generation.is_some()),
        ("capabilities", fields.capabilities.is_some()),
        ("id", fields.id.is_some()),
        ("digest", fields.digest.is_some()),
        ("total_bytes", fields.total_bytes.is_some()),
        ("chunks", fields.chunks.is_some()),
        ("index", fields.index.is_some()),
        ("data", fields.data.is_some()),
        ("operation_id", fields.operation_id.is_some()),
        ("project_id", fields.project_id.is_some()),
        ("revision", fields.revision.is_some()),
        ("cursor", fields.cursor.is_some()),
        ("limit", fields.limit.is_some()),
        ("slot", fields.slot.is_some()),
        ("readiness_host", fields.readiness_host.is_some()),
        ("zone", fields.zone.is_some()),
        ("routes", fields.routes.is_some()),
        ("private", fields.private.is_some()),
        ("epoch", fields.epoch.is_some()),
        ("volume", fields.volume.is_some()),
        ("database", fields.database.is_some()),
        ("max_bytes", fields.max_bytes.is_some()),
        ("deadline_s", fields.deadline_s.is_some()),
    ]
    .into_iter()
    .filter_map(|(name, set)| set.then_some(name))
    .collect()
}

fn clear(fields: &mut RequestFields, name: &str) {
    match name {
        "version" => fields.version = None,
        "challenge" => fields.challenge = None,
        "generation" => fields.generation = None,
        "capabilities" => fields.capabilities = None,
        "id" => fields.id = None,
        "digest" => fields.digest = None,
        "total_bytes" => fields.total_bytes = None,
        "chunks" => fields.chunks = None,
        "index" => fields.index = None,
        "data" => fields.data = None,
        "operation_id" => fields.operation_id = None,
        "project_id" => fields.project_id = None,
        "revision" => fields.revision = None,
        "cursor" => fields.cursor = None,
        "limit" => fields.limit = None,
        "slot" => fields.slot = None,
        "readiness_host" => fields.readiness_host = None,
        "zone" => fields.zone = None,
        "routes" => fields.routes = None,
        "private" => fields.private = None,
        "epoch" => fields.epoch = None,
        "volume" => fields.volume = None,
        "database" => fields.database = None,
        "max_bytes" => fields.max_bytes = None,
        "deadline_s" => fields.deadline_s = None,
        other => panic!("no request slot named {other}"),
    }
}

/// Builds the way the request visitor does: core tags first, then ops tags.
fn build(fields: &mut RequestFields, tag: &str) -> Result<ComposeRequest, ValueError> {
    match fields.build_core_request(tag)? {
        Some(request) => Ok(request),
        None => fields.build_ops_request(tag),
    }
}

fn decode(value: &Value) -> Result<ComposeRequest, serde_json::Error> {
    // `from_str` lends borrowed strings, which secret `data` requires.
    serde_json::from_str(&value.to_string())
}

struct Case {
    tag: &'static str,
    /// Exactly the variant's wire fields, valued like `all_fields`.
    wire: Value,
    expected: ComposeRequest,
    /// Required fields in the order the builder takes them.
    required: &'static [&'static str],
}

fn cases() -> Vec<Case> {
    let mut all = stage_cases();
    all.extend(lifecycle_cases());
    all.extend(query_and_secret_cases());
    all.extend(backup_cases());
    all
}

fn stage_cases() -> Vec<Case> {
    vec![
        Case {
            tag: "ComposeInstallRoutes",
            wire: json!({
                "type": "ComposeInstallRoutes", "id": 7, "generation": 41,
                "readiness_host": "ready.example.test", "zone": "example.test",
                "routes": [route_json()], "private": true,
            }),
            expected: ComposeRequest::ComposeInstallRoutes {
                id: 7,
                generation: 41,
                readiness_host: "ready.example.test".into(),
                zone: "example.test".into(),
                routes: vec![route()],
                private: true,
            },
            required: &["id", "generation", "readiness_host", "zone", "routes"],
        },
        Case {
            tag: "ComposeHello",
            wire: json!({
                "type": "ComposeHello", "version": 3, "challenge": CHALLENGE,
                "generation": 41, "capabilities": capabilities(),
            }),
            expected: ComposeRequest::ComposeHello {
                version: 3,
                challenge: CHALLENGE.into(),
                generation: 41,
                capabilities: capabilities(),
            },
            required: &["version", "challenge", "generation", "capabilities"],
        },
        Case {
            tag: "ComposeStageBegin",
            wire: json!({
                "type": "ComposeStageBegin", "id": 7, "digest": DIGEST,
                "total_bytes": 20_000, "chunks": 2,
            }),
            expected: ComposeRequest::ComposeStageBegin {
                id: 7,
                digest: DIGEST.into(),
                total_bytes: 20_000,
                chunks: 2,
            },
            required: &["id", "digest", "total_bytes", "chunks"],
        },
        Case {
            tag: "ComposeStageChunk",
            wire: json!({
                "type": "ComposeStageChunk", "id": 7, "digest": DIGEST, "index": 1, "data": DATA,
            }),
            expected: ComposeRequest::ComposeStageChunk {
                id: 7,
                digest: DIGEST.into(),
                index: 1,
                data: DATA.into(),
            },
            required: &["id", "digest", "index", "data"],
        },
        Case {
            tag: "ComposeStageCommit",
            wire: json!({"type": "ComposeStageCommit", "id": 7, "digest": DIGEST}),
            expected: ComposeRequest::ComposeStageCommit {
                id: 7,
                digest: DIGEST.into(),
            },
            required: &["id", "digest"],
        },
    ]
}

fn lifecycle_cases() -> Vec<Case> {
    vec![
        Case {
            tag: "ComposeDeploy",
            wire: json!({
                "type": "ComposeDeploy", "id": 7, "operation_id": OPERATION,
                "project_id": "demo", "revision": 5, "digest": DIGEST,
            }),
            expected: ComposeRequest::ComposeDeploy {
                id: 7,
                operation_id: OPERATION.into(),
                project_id: "demo".into(),
                revision: 5,
                digest: DIGEST.into(),
            },
            required: &["id", "operation_id", "project_id", "revision", "digest"],
        },
        Case {
            tag: "ComposeStart",
            wire: json!({
                "type": "ComposeStart", "id": 7, "operation_id": OPERATION, "project_id": "demo",
            }),
            expected: ComposeRequest::ComposeStart {
                id: 7,
                operation_id: OPERATION.into(),
                project_id: "demo".into(),
            },
            required: &["id", "operation_id", "project_id"],
        },
        Case {
            tag: "ComposeStop",
            wire: json!({
                "type": "ComposeStop", "id": 7, "operation_id": OPERATION, "project_id": "demo",
            }),
            expected: ComposeRequest::ComposeStop {
                id: 7,
                operation_id: OPERATION.into(),
                project_id: "demo".into(),
            },
            required: &["id", "operation_id", "project_id"],
        },
        Case {
            tag: "ComposeDown",
            wire: json!({
                "type": "ComposeDown", "id": 7, "operation_id": OPERATION, "project_id": "demo",
            }),
            expected: ComposeRequest::ComposeDown {
                id: 7,
                operation_id: OPERATION.into(),
                project_id: "demo".into(),
            },
            required: &["id", "operation_id", "project_id"],
        },
        Case {
            tag: "ComposeOperation",
            wire: json!({"type": "ComposeOperation", "id": 7, "operation_id": OPERATION}),
            expected: ComposeRequest::ComposeOperation {
                id: 7,
                operation_id: OPERATION.into(),
            },
            required: &["id", "operation_id"],
        },
        Case {
            tag: "ComposeReconcile",
            wire: json!({"type": "ComposeReconcile", "id": 7, "operation_id": OPERATION}),
            expected: ComposeRequest::ComposeReconcile {
                id: 7,
                operation_id: OPERATION.into(),
            },
            required: &["id", "operation_id"],
        },
    ]
}

fn query_and_secret_cases() -> Vec<Case> {
    vec![
        Case {
            tag: "ComposeStatus",
            wire: json!({"type": "ComposeStatus", "id": 7, "project_id": "demo"}),
            expected: ComposeRequest::ComposeStatus {
                id: 7,
                project_id: "demo".into(),
            },
            required: &["id", "project_id"],
        },
        Case {
            tag: "ComposeLogs",
            wire: json!({
                "type": "ComposeLogs", "id": 7, "project_id": "demo", "cursor": 11, "limit": 13,
            }),
            expected: ComposeRequest::ComposeLogs {
                id: 7,
                project_id: "demo".into(),
                cursor: 11,
                limit: 13,
            },
            required: &["id", "project_id", "cursor", "limit"],
        },
        Case {
            tag: "ComposeSecretPut",
            wire: json!({
                "type": "ComposeSecretPut", "id": 7, "operation_id": OPERATION,
                "generation": 41, "project_id": "demo", "digest": DIGEST,
                "slot": "db_password", "epoch": 17, "data": DATA,
            }),
            expected: ComposeRequest::ComposeSecretPut {
                id: 7,
                operation_id: OPERATION.into(),
                generation: 41,
                project_id: "demo".into(),
                digest: DIGEST.into(),
                slot: "db_password".into(),
                epoch: 17,
                data: SecretText::new(DATA.into()),
            },
            required: &[
                "id",
                "operation_id",
                "generation",
                "project_id",
                "digest",
                "slot",
                "epoch",
                "data",
            ],
        },
    ]
}

fn backup_cases() -> Vec<Case> {
    vec![
        Case {
            tag: "ComposeBackupBegin",
            wire: json!({
                "type": "ComposeBackupBegin", "id": 7, "operation_id": OPERATION,
                "generation": 41, "project_id": "demo", "volume": "data",
                "database": "app.db", "max_bytes": 1_048_576, "deadline_s": 60,
            }),
            expected: ComposeRequest::ComposeBackupBegin {
                id: 7,
                operation_id: OPERATION.into(),
                generation: 41,
                project_id: "demo".into(),
                volume: "data".into(),
                database: "app.db".into(),
                max_bytes: 1_048_576,
                deadline_s: 60,
            },
            required: &[
                "id",
                "operation_id",
                "generation",
                "project_id",
                "volume",
                "database",
                "max_bytes",
                "deadline_s",
            ],
        },
        Case {
            tag: "ComposeBackupMeta",
            wire: json!({"type": "ComposeBackupMeta", "id": 7, "operation_id": OPERATION}),
            expected: ComposeRequest::ComposeBackupMeta {
                id: 7,
                operation_id: OPERATION.into(),
            },
            required: &["id", "operation_id"],
        },
        Case {
            tag: "ComposeBackupChunk",
            wire: json!({
                "type": "ComposeBackupChunk", "id": 7, "operation_id": OPERATION, "index": 1,
            }),
            expected: ComposeRequest::ComposeBackupChunk {
                id: 7,
                operation_id: OPERATION.into(),
                index: 1,
            },
            required: &["id", "operation_id", "index"],
        },
        Case {
            tag: "ComposeBackupRelease",
            wire: json!({"type": "ComposeBackupRelease", "id": 7, "operation_id": OPERATION}),
            expected: ComposeRequest::ComposeBackupRelease {
                id: 7,
                operation_id: OPERATION.into(),
            },
            required: &["id", "operation_id"],
        },
    ]
}

#[test]
fn cases_cover_every_request_variant_once() {
    let tags: Vec<_> = cases().iter().map(|case| case.tag).collect();
    assert_eq!(tags.len(), 18);
    for (index, tag) in tags.iter().enumerate() {
        assert!(!tags[..index].contains(tag), "{tag} listed twice");
    }
    for case in cases() {
        let Value::Object(wire) = &case.wire else {
            panic!("{} wire is not an object", case.tag);
        };
        assert_eq!(wire["type"], case.tag);
        for name in case.required {
            assert!(wire.contains_key(*name), "{} wire lacks {name}", case.tag);
        }
    }
}

#[test]
fn take_field_moves_the_value_out_and_names_a_missing_field() {
    let mut slot = Some(String::from("demo"));
    assert_eq!(
        take_field::<_, ValueError>(&mut slot, "project_id").unwrap(),
        "demo"
    );
    assert_eq!(slot, None);
    assert_eq!(
        take_field::<String, ValueError>(&mut slot, "project_id")
            .unwrap_err()
            .to_string(),
        "missing field `project_id`"
    );
    let mut empty: Option<u32> = None;
    assert_eq!(
        take_field::<_, ValueError>(&mut empty, "limit")
            .unwrap_err()
            .to_string(),
        "missing field `limit`"
    );
}

#[test]
fn builds_every_variant_with_exact_values_and_takes_only_its_own_slots() {
    for case in cases() {
        let mut fields = all_fields();
        let request = build(&mut fields, case.tag).unwrap();
        assert!(
            request == case.expected,
            "{} built different values",
            case.tag
        );
        let consumed: Vec<_> = case
            .required
            .iter()
            .copied()
            .chain((case.tag == "ComposeInstallRoutes").then_some("private"))
            .collect();
        let left: Vec<_> = SLOTS
            .into_iter()
            .filter(|name| !consumed.contains(name))
            .collect();
        assert_eq!(present(&fields), left, "{}", case.tag);
    }
}

#[test]
fn core_and_ops_builders_each_accept_only_their_own_tags() {
    for case in cases() {
        let core = CORE_TAGS.contains(&case.tag);

        let mut fields = all_fields();
        let built = fields.build_core_request::<ValueError>(case.tag).unwrap();
        assert_eq!(built.is_some(), core, "{}", case.tag);
        if let Some(request) = built {
            assert!(request == case.expected, "{}", case.tag);
        } else {
            assert_eq!(present(&fields), SLOTS, "{} took a slot", case.tag);
        }

        let mut fields = all_fields();
        match fields.build_ops_request::<ValueError>(case.tag) {
            Ok(request) => {
                assert!(!core, "{} built as an ops request", case.tag);
                assert!(request == case.expected, "{}", case.tag);
            }
            Err(error) => {
                assert!(core, "{} refused as an ops request", case.tag);
                assert_eq!(error.to_string(), UNKNOWN);
            }
        }
    }
}

#[test]
fn each_missing_required_field_fails_with_its_exact_name() {
    for case in cases() {
        for name in case.required {
            let mut fields = all_fields();
            clear(&mut fields, name);
            let error = build(&mut fields, case.tag)
                .err()
                .as_ref()
                .map(ToString::to_string);
            assert_eq!(
                error,
                Some(format!("missing field `{name}`")),
                "{} without {name}",
                case.tag
            );
        }
    }
}

#[test]
fn install_routes_private_flag_is_optional_and_defaults_to_false() {
    for (private, expected) in [(None, false), (Some(false), false), (Some(true), true)] {
        let mut fields = all_fields();
        fields.private = private;
        let request = build(&mut fields, "ComposeInstallRoutes").unwrap();
        let ComposeRequest::ComposeInstallRoutes {
            private: decoded, ..
        } = request
        else {
            panic!("expected ComposeInstallRoutes");
        };
        assert_eq!(decoded, expected, "{private:?}");
        assert!(fields.private.is_none(), "{private:?} left private behind");
    }
    // Every other variant ignores `private` and leaves it for the unused-field check.
    for case in cases()
        .into_iter()
        .filter(|c| c.tag != "ComposeInstallRoutes")
    {
        let mut fields = all_fields();
        build(&mut fields, case.tag).unwrap();
        assert_eq!(fields.private, Some(true), "{}", case.tag);
    }
}

#[test]
fn unknown_and_miscased_tags_are_refused_without_taking_fields() {
    for tag in [
        "",
        "Compose",
        "ComposeBogus",
        "composeStatus",
        "COMPOSESTATUS",
        "ComposeStatus ",
        " ComposeStatus",
        "ComposeHelloAck",
        "ComposeRejected",
        "Hello",
        "Status",
    ] {
        let mut fields = all_fields();
        assert!(
            fields
                .build_core_request::<ValueError>(tag)
                .unwrap()
                .is_none(),
            "{tag:?}"
        );
        assert_eq!(present(&fields), SLOTS, "{tag:?} took a slot");
        let error = fields
            .build_ops_request::<ValueError>(tag)
            .err()
            .as_ref()
            .map(ToString::to_string);
        assert_eq!(error.as_deref(), Some(UNKNOWN), "{tag:?}");
        assert_eq!(present(&fields), SLOTS, "{tag:?} took a slot");
    }
}

#[test]
fn decodes_every_variant_from_its_exact_wire_fields() {
    for case in cases() {
        let request = decode(&case.wire).unwrap();
        assert!(
            request == case.expected,
            "{} decoded different values",
            case.tag
        );
    }
}

#[test]
fn wire_decoding_is_independent_of_field_order() {
    let tag_last = concat!(
        r#"{"limit":13,"cursor":11,"project_id":"demo","id":7,"#,
        r#""type":"ComposeLogs"}"#,
    );
    let request: ComposeRequest = serde_json::from_str(tag_last).unwrap();
    assert!(
        request
            == ComposeRequest::ComposeLogs {
                id: 7,
                project_id: "demo".into(),
                cursor: 11,
                limit: 13,
            }
    );
}

#[test]
fn each_missing_wire_field_fails_with_its_exact_name() {
    for case in cases() {
        for name in std::iter::once(&"type").chain(case.required) {
            let mut wire = case.wire.clone();
            wire.as_object_mut().unwrap().remove(*name);
            let error = decode(&wire).err().as_ref().map(ToString::to_string);
            let prefix = format!("missing field `{name}` at line 1 column ");
            assert!(
                error.as_deref().is_some_and(|e| e.starts_with(&prefix)),
                "{} without {name}: {error:?}",
                case.tag
            );
        }
    }
}

#[test]
fn wire_private_flag_is_optional_and_exact() {
    for (private, expected) in [(None, false), (Some(false), false), (Some(true), true)] {
        let mut wire = cases().remove(0).wire;
        let object = wire.as_object_mut().unwrap();
        object.remove("private");
        if let Some(flag) = private {
            object.insert("private".into(), Value::Bool(flag));
        }
        let Ok(ComposeRequest::ComposeInstallRoutes {
            id,
            generation,
            private: decoded,
            ..
        }) = decode(&wire)
        else {
            panic!("expected ComposeInstallRoutes for {private:?}");
        };
        assert_eq!((id, generation, decoded), (7, 41, expected), "{private:?}");
    }
}

#[test]
fn wire_refuses_unknown_and_miscased_tags() {
    for tag in [
        "ComposeBogus",
        "composeStatus",
        "ComposeHelloAck",
        "Status",
        "",
    ] {
        let wire = json!({"type": tag, "id": 7, "project_id": "demo"});
        let error = decode(&wire).err().as_ref().map(ToString::to_string);
        assert!(
            error.as_deref().is_some_and(|e| e.starts_with(UNKNOWN)),
            "{tag:?}: {error:?}"
        );
    }
}
