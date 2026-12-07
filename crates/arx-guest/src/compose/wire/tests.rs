use super::ComposeRequest;
use crate::protocol::{ProtocolError, read_frame, write_frame};

const STATUS: &str = r#"{"type":"ComposeStatus","id":7,"project_id":"demo"}"#;
const HELLO: &str = concat!(
    r#"{"type":"ComposeHello","version":3,"challenge":"0123456789abcdef0123456789abcdef","#,
    r#""generation":1,"capabilities":["backup","lifecycle","logs","manifest","secrets","status"]}"#,
);

fn frame(json: &str) -> Vec<u8> {
    let mut bytes = u32::try_from(json.len()).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(json.as_bytes());
    bytes
}

#[test]
fn writes_the_compose_status_frame_and_reads_it_back() {
    let request = ComposeRequest::ComposeStatus {
        id: 7,
        project_id: "demo".into(),
    };
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &request).unwrap();
    assert_eq!(bytes, frame(STATUS));

    let mut reader = bytes.as_slice();
    let decoded = read_frame::<ComposeRequest>(&mut reader).unwrap().unwrap();
    assert!(
        decoded == request,
        "decoded status differs from the request"
    );
    assert!(read_frame::<ComposeRequest>(&mut reader).unwrap().is_none());
}

#[test]
fn decodes_the_pinned_compose_hello_frame() {
    let Some(ComposeRequest::ComposeHello {
        version,
        challenge,
        generation,
        capabilities,
    }) = read_frame::<ComposeRequest>(&mut frame(HELLO).as_slice()).unwrap()
    else {
        panic!("expected a ComposeHello frame");
    };
    assert_eq!(version, 3);
    assert_eq!(challenge, "0123456789abcdef0123456789abcdef");
    assert_eq!(generation, 1);
    assert_eq!(
        capabilities,
        [
            "backup",
            "lifecycle",
            "logs",
            "manifest",
            "secrets",
            "status"
        ]
    );
}

#[test]
fn rejects_repeated_request_fields_even_when_the_values_agree() {
    for payload in [
        r#"{"type":"ComposeStatus","id":7,"id":7,"project_id":"demo"}"#,
        r#"{"type":"ComposeStatus","id":7,"project_id":"demo","project_id":"other"}"#,
    ] {
        assert_eq!(
            read_frame::<ComposeRequest>(&mut frame(payload).as_slice()).err(),
            Some(ProtocolError::InvalidJson),
            "{payload}"
        );
    }
}

#[test]
fn rejects_each_known_field_on_a_request_variant_that_does_not_use_it() {
    // Each value has the correct JSON type. Supply one extra field at a time
    // so rejection depends on that field, even for false and zero values.
    for (request, field, value) in [
        (STATUS, "version", "3"),
        (STATUS, "challenge", r#""0123456789abcdef0123456789abcdef""#),
        (STATUS, "generation", "1"),
        (STATUS, "capabilities", "[]"),
        (HELLO, "id", "7"),
        (
            STATUS,
            "digest",
            r#""bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb""#,
        ),
        (STATUS, "total_bytes", "1"),
        (STATUS, "chunks", "1"),
        (STATUS, "index", "0"),
        (STATUS, "data", r#""YQ==""#),
        (
            STATUS,
            "operation_id",
            r#""0123456789abcdef0123456789abcdef""#,
        ),
        (HELLO, "project_id", r#""demo""#),
        (STATUS, "revision", "1"),
        (STATUS, "cursor", "0"),
        (STATUS, "limit", "1"),
        (STATUS, "slot", r#""token""#),
        (STATUS, "readiness_host", r#""arx-boot.invalid""#),
        (STATUS, "zone", r#""example.invalid""#),
        (STATUS, "routes", "[]"),
        (STATUS, "private", "false"),
        (STATUS, "epoch", "1"),
        (STATUS, "volume", r#""data""#),
        (STATUS, "database", r#""app.sqlite""#),
        (STATUS, "max_bytes", "1"),
        (STATUS, "deadline_s", "1"),
    ] {
        let fields = request.strip_suffix('}').unwrap();
        let payload = format!(r#"{fields},"{field}":{value}}}"#);
        assert_eq!(
            read_frame::<ComposeRequest>(&mut frame(&payload).as_slice()).err(),
            Some(ProtocolError::InvalidJson),
            "unexpected {field} field"
        );
    }
}

mod validation {
    use super::super::super::codec::SecretText;
    use super::super::super::routing::RouteTarget;
    use super::super::{
        COMPOSE_CAPABILITIES, ComposeRequest, ComposeResponse, MAX_SECRET, field, is_compose_tag,
        validate_hello, validate_id,
    };
    use super::frame;
    use crate::compose_backup::{MAX_BACKUP_BYTES, MAX_BACKUP_CHUNKS, MAX_BACKUP_DEADLINE_S};
    use crate::protocol::{Message, ProtocolError, read_frame};

    const CHALLENGE: &str = "0123456789abcdef0123456789abcdef";
    const OPERATION: &str = "fedcba9876543210fedcba9876543210";
    const UPPER_OPERATION: &str = "FEDCBA9876543210FEDCBA9876543210";
    const DIGEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const READINESS: &str = "arx-boot.invalid";
    const ZONE: &str = "example.invalid";
    const FIELD: Result<(), ProtocolError> = Err(ProtocolError::InvalidComposeField);

    /// Changes one field of an otherwise valid request.
    type Mutation<T> = fn(&mut T);

    fn pinned_capabilities() -> Vec<String> {
        COMPOSE_CAPABILITIES.map(String::from).to_vec()
    }

    fn compose_hello(version: u32, challenge: &str, capabilities: Vec<String>) -> ComposeRequest {
        ComposeRequest::ComposeHello {
            version,
            challenge: challenge.into(),
            generation: 1,
            capabilities,
        }
    }

    /// One `web` route per project, so distinct project slots never share a port.
    fn route(hostname: &str, project_slot: u8, route_slot: u8) -> RouteTarget {
        RouteTarget {
            hostname: hostname.into(),
            project_id: format!("p{project_slot}"),
            service: "web".into(),
            project_slot,
            service_index: 0,
            route_slot,
        }
    }

    fn install_routes(id: u32, generation: u64, routes: Vec<RouteTarget>) -> ComposeRequest {
        ComposeRequest::ComposeInstallRoutes {
            id,
            generation,
            readiness_host: READINESS.into(),
            zone: ZONE.into(),
            routes,
            private: false,
        }
    }

    struct SecretPut {
        id: u32,
        operation_id: &'static str,
        generation: u64,
        project_id: &'static str,
        digest: &'static str,
        slot: &'static str,
        epoch: u64,
        data: String,
    }

    impl SecretPut {
        fn valid() -> Self {
            Self {
                id: 4,
                operation_id: OPERATION,
                generation: 1,
                project_id: "demo",
                digest: DIGEST,
                slot: "db_password",
                epoch: 1,
                data: "c2VjcmV0".into(),
            }
        }

        /// A valid request with one field changed by `mutate`.
        fn invalid(mutate: Mutation<Self>) -> ComposeRequest {
            let mut fields = Self::valid();
            mutate(&mut fields);
            fields.request()
        }

        fn request(self) -> ComposeRequest {
            ComposeRequest::ComposeSecretPut {
                id: self.id,
                operation_id: self.operation_id.into(),
                generation: self.generation,
                project_id: self.project_id.into(),
                digest: self.digest.into(),
                slot: self.slot.into(),
                epoch: self.epoch,
                data: SecretText::new(self.data),
            }
        }
    }

    struct BackupBegin {
        id: u32,
        operation_id: &'static str,
        generation: u64,
        project_id: &'static str,
        volume: &'static str,
        database: &'static str,
        max_bytes: u64,
        deadline_s: u32,
    }

    impl BackupBegin {
        fn valid() -> Self {
            Self {
                id: 5,
                operation_id: OPERATION,
                generation: 1,
                project_id: "demo",
                volume: "data",
                database: "app.sqlite",
                max_bytes: 1,
                deadline_s: 1,
            }
        }

        /// A valid request with one field changed by `mutate`.
        fn invalid(mutate: Mutation<Self>) -> ComposeRequest {
            let mut fields = Self::valid();
            mutate(&mut fields);
            fields.request()
        }

        fn request(self) -> ComposeRequest {
            ComposeRequest::ComposeBackupBegin {
                id: self.id,
                operation_id: self.operation_id.into(),
                generation: self.generation,
                project_id: self.project_id.into(),
                volume: self.volume.into(),
                database: self.database.into(),
                max_bytes: self.max_bytes,
                deadline_s: self.deadline_s,
            }
        }
    }

    fn backup_chunk(id: u32, operation_id: &str, index: u32) -> ComposeRequest {
        ComposeRequest::ComposeBackupChunk {
            id,
            operation_id: operation_id.into(),
            index,
        }
    }

    #[test]
    fn field_maps_validity_to_ok_or_the_compose_field_error() {
        assert_eq!(field(true), Ok(()));
        assert_eq!(field(false), FIELD);
    }

    #[test]
    fn request_ids_must_be_nonzero() {
        assert_eq!(validate_id(0), Err(ProtocolError::InvalidId));
        for id in [1, 2, u32::MAX] {
            assert_eq!(validate_id(id), Ok(()), "id {id}");
        }
    }

    #[test]
    fn compose_tags_are_exactly_those_starting_with_the_case_sensitive_prefix() {
        for tag in ["Compose", "ComposeHello", "ComposeSecretPut", "ComposeX"] {
            assert!(is_compose_tag(tag), "{tag}");
        }
        for tag in [
            "", "Hello", "Compos", "compose", "COMPOSE", "XCompose", " Compose",
        ] {
            assert!(!is_compose_tag(tag), "{tag}");
        }
    }

    #[test]
    fn hello_fields_accept_only_the_pinned_version_a_lower_hex_challenge_and_a_nonzero_generation()
    {
        assert_eq!(validate_hello(3, CHALLENGE, 1), Ok(()));
        assert_eq!(validate_hello(3, CHALLENGE, u64::MAX), Ok(()));
        for version in [0, 1, 2, 4, u32::MAX] {
            assert_eq!(
                validate_hello(version, CHALLENGE, 1),
                Err(ProtocolError::UnsupportedVersion),
                "version {version}"
            );
        }
        for challenge in [
            "",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdeg0123456789abcdef",
        ] {
            assert_eq!(
                validate_hello(3, challenge, 1),
                Err(ProtocolError::InvalidChallenge),
                "{challenge}"
            );
        }
        assert_eq!(validate_hello(3, CHALLENGE, 0), FIELD);
        // The version is checked first, then the challenge, then the generation.
        assert_eq!(
            validate_hello(2, "bad", 0),
            Err(ProtocolError::UnsupportedVersion)
        );
        assert_eq!(
            validate_hello(3, "bad", 0),
            Err(ProtocolError::InvalidChallenge)
        );
    }

    #[test]
    fn compose_hello_requires_exactly_the_pinned_sorted_capability_list() {
        assert_eq!(
            ComposeRequest::validate_hello(3, CHALLENGE, 1, &pinned_capabilities()),
            Ok(())
        );
        assert_eq!(
            compose_hello(3, CHALLENGE, pinned_capabilities()).validate(),
            Ok(())
        );

        let pinned = pinned_capabilities();
        let mut extra = pinned_capabilities();
        extra.push("status".into());
        let mut renamed = pinned_capabilities();
        renamed[0] = "backups".into();
        let mut swapped = pinned_capabilities();
        swapped.swap(0, 1);
        let mut repeated = pinned_capabilities();
        repeated[5] = "secrets".into();
        for capabilities in [
            Vec::new(),
            pinned[..5].to_vec(),
            pinned[1..].to_vec(),
            extra,
            renamed,
            swapped,
            repeated,
        ] {
            assert_eq!(
                ComposeRequest::validate_hello(3, CHALLENGE, 1, &capabilities),
                Err(ProtocolError::UnsupportedCapability),
                "{capabilities:?}"
            );
            assert_eq!(
                compose_hello(3, CHALLENGE, capabilities).validate(),
                Err(ProtocolError::UnsupportedCapability)
            );
        }

        // The version, challenge and generation are checked before the list.
        assert_eq!(
            ComposeRequest::validate_hello(2, CHALLENGE, 1, &[]),
            Err(ProtocolError::UnsupportedVersion)
        );
        assert_eq!(
            ComposeRequest::validate_hello(3, "bad", 1, &pinned_capabilities()),
            Err(ProtocolError::InvalidChallenge)
        );
        assert_eq!(ComposeRequest::validate_hello(3, CHALLENGE, 0, &[]), FIELD);
    }

    #[test]
    fn compose_hello_ack_shares_the_hello_field_rules_without_a_capability_check() {
        let ack = |version, challenge: &str, generation| ComposeResponse::ComposeHelloAck {
            version,
            challenge: challenge.into(),
            generation,
            capabilities: Vec::new(),
            cleared_staging: 0,
            ambiguous_operations: 0,
        };
        assert_eq!(ack(3, CHALLENGE, 1).validate(), Ok(()));
        assert_eq!(
            ack(2, CHALLENGE, 1).validate(),
            Err(ProtocolError::UnsupportedVersion)
        );
        assert_eq!(
            ack(3, "bad", 1).validate(),
            Err(ProtocolError::InvalidChallenge)
        );
        assert_eq!(ack(3, CHALLENGE, 0).validate(), FIELD);
    }

    #[test]
    fn route_install_requires_an_id_a_generation_and_a_valid_routing_table() {
        let site = || vec![route("site.example.invalid", 0, 0)];
        assert_eq!(
            ComposeRequest::validate_routes(10, 1, READINESS, ZONE, &site()),
            Ok(())
        );
        assert_eq!(install_routes(10, u64::MAX, site()).validate(), Ok(()));
        let eight: Vec<_> = (0..8u8)
            .map(|slot| route(&format!("s{slot}.example.invalid"), slot, slot))
            .collect();
        assert_eq!(install_routes(10, 1, eight.clone()).validate(), Ok(()));

        // The ID is checked before the generation and the table.
        assert_eq!(
            ComposeRequest::validate_routes(0, 0, "", ZONE, &[]),
            Err(ProtocolError::InvalidId)
        );
        assert_eq!(install_routes(10, 0, site()).validate(), FIELD);

        let mut nine = eight;
        nine.push(route("s8.example.invalid", 0, 7));
        for routes in [
            Vec::new(),
            nine,
            vec![route("site.other.invalid", 0, 0)],
            vec![
                route("b.example.invalid", 0, 0),
                route("a.example.invalid", 0, 1),
            ],
            vec![route("site.example.invalid", 8, 0)],
            vec![route(READINESS, 0, 0)],
        ] {
            assert_eq!(
                install_routes(10, 1, routes.clone()).validate(),
                FIELD,
                "{routes:?}"
            );
        }
        for (readiness_host, zone) in [
            ("", ZONE),
            ("arx-boot.example", ZONE),
            (READINESS, ""),
            (READINESS, "other.invalid"),
        ] {
            assert_eq!(
                ComposeRequest::validate_routes(10, 1, readiness_host, zone, &site()),
                FIELD,
                "{readiness_host} {zone}"
            );
        }
    }

    #[test]
    fn secret_put_accepts_a_fully_valid_request_up_to_the_secret_bound() {
        assert_eq!(SecretPut::valid().request().validate(), Ok(()));
        // Padded Base64 of MAX_SECRET bytes is the longest accepted text; one
        // more four-character quantum is refused.
        assert_eq!(
            SecretPut {
                id: u32::MAX,
                generation: u64::MAX,
                epoch: u64::MAX,
                data: "A".repeat(MAX_SECRET.div_ceil(3) * 4),
                ..SecretPut::valid()
            }
            .request()
            .validate(),
            Ok(())
        );
        assert_eq!(
            SecretPut {
                data: "A".repeat(MAX_SECRET.div_ceil(3) * 4 + 4),
                ..SecretPut::valid()
            }
            .request()
            .validate(),
            FIELD
        );
    }

    #[test]
    fn secret_put_rejects_each_invalid_field_on_its_own() {
        assert_eq!(
            SecretPut::invalid(|p| p.id = 0).validate(),
            Err(ProtocolError::InvalidId)
        );
        let cases: [(&str, Mutation<SecretPut>); 12] = [
            ("short operation", |p| p.operation_id = &OPERATION[1..]),
            ("upper operation", |p| p.operation_id = UPPER_OPERATION),
            ("zero generation", |p| p.generation = 0),
            ("project", |p| p.project_id = "Demo"),
            ("empty project", |p| p.project_id = ""),
            ("short digest", |p| p.digest = &DIGEST[1..]),
            ("slot", |p| p.slot = "1password"),
            ("empty slot", |p| p.slot = ""),
            ("zero epoch", |p| p.epoch = 0),
            ("empty data", |p| p.data = String::new()),
            ("unquantized data", |p| p.data = "c2VjcmV".into()),
            ("non-Base64 data", |p| p.data = "c2Vj*mV0".into()),
        ];
        for (name, mutate) in cases {
            assert_eq!(SecretPut::invalid(mutate).validate(), FIELD, "{name}");
        }
    }

    #[test]
    fn backup_begin_accepts_both_ends_of_the_size_and_deadline_bounds() {
        assert_eq!(BackupBegin::valid().request().validate(), Ok(()));
        assert_eq!(
            BackupBegin {
                id: u32::MAX,
                generation: u64::MAX,
                max_bytes: MAX_BACKUP_BYTES,
                deadline_s: MAX_BACKUP_DEADLINE_S,
                ..BackupBegin::valid()
            }
            .request()
            .validate(),
            Ok(())
        );
    }

    #[test]
    fn backup_begin_rejects_each_invalid_field_on_its_own() {
        assert_eq!(
            BackupBegin::invalid(|b| b.id = 0).validate(),
            Err(ProtocolError::InvalidId)
        );
        let cases: [(&str, Mutation<BackupBegin>); 10] = [
            ("short operation", |b| b.operation_id = &OPERATION[1..]),
            ("zero generation", |b| b.generation = 0),
            ("project", |b| b.project_id = "demo-"),
            ("volume", |b| b.volume = "Data"),
            ("database", |b| b.database = "app.txt"),
            ("traversing database", |b| b.database = "../app.db"),
            ("zero bytes", |b| b.max_bytes = 0),
            ("too many bytes", |b| b.max_bytes = MAX_BACKUP_BYTES + 1),
            ("zero deadline", |b| b.deadline_s = 0),
            ("deadline", |b| b.deadline_s = MAX_BACKUP_DEADLINE_S + 1),
        ];
        for (name, mutate) in cases {
            assert_eq!(BackupBegin::invalid(mutate).validate(), FIELD, "{name}");
        }
    }

    #[test]
    fn backup_chunk_requires_an_id_an_operation_and_an_index_below_the_chunk_limit() {
        for index in [0, 1, MAX_BACKUP_CHUNKS - 1] {
            assert_eq!(
                backup_chunk(6, OPERATION, index).validate(),
                Ok(()),
                "{index}"
            );
        }
        for index in [MAX_BACKUP_CHUNKS, MAX_BACKUP_CHUNKS + 1, u32::MAX] {
            assert_eq!(
                backup_chunk(6, OPERATION, index).validate(),
                FIELD,
                "{index}"
            );
        }
        assert_eq!(backup_chunk(6, &OPERATION[1..], 0).validate(), FIELD);
        assert_eq!(backup_chunk(6, "", MAX_BACKUP_CHUNKS).validate(), FIELD);
        assert_eq!(
            backup_chunk(0, OPERATION, 0).validate(),
            Err(ProtocolError::InvalidId)
        );
        assert_eq!(
            ComposeRequest::validate_secret_or_backup(&backup_chunk(6, OPERATION, 0)),
            Ok(())
        );
    }

    #[test]
    fn secret_or_backup_validation_refuses_any_other_variant() {
        let status = ComposeRequest::ComposeStatus {
            id: 7,
            project_id: "demo".into(),
        };
        let payload = std::panic::catch_unwind(|| status.validate_secret_or_backup())
            .expect_err("a status request must not validate as a secret or backup request");
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert!(
            message.contains("only secret and backup variants reach validate_secret_or_backup"),
            "{message}"
        );
    }

    #[test]
    fn decoded_frames_apply_the_same_validation() {
        for (payload, error) in [
            (
                r#"{"type":"ComposeStatus","id":0,"project_id":"demo"}"#,
                ProtocolError::InvalidId,
            ),
            (
                r#"{"type":"ComposeBackupChunk","id":6,"operation_id":"fedcba9876543210fedcba9876543210","index":32768}"#,
                ProtocolError::InvalidComposeField,
            ),
            (
                r#"{"type":"ComposeHello","version":3,"challenge":"0123456789abcdef0123456789abcdef","generation":1,"capabilities":["status"]}"#,
                ProtocolError::UnsupportedCapability,
            ),
        ] {
            assert_eq!(
                read_frame::<ComposeRequest>(&mut frame(payload).as_slice()).err(),
                Some(error),
                "{payload}"
            );
        }
    }
}
