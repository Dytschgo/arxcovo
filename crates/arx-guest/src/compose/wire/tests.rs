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
