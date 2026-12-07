use std::cell::RefCell;

use super::*;

const GENERATION: [u8; 16] = [
    0x00, 0x01, 0x0a, 0x0f, 0x10, 0x7f, 0x80, 0xab, 0xcd, 0xef, 0xf0, 0xfe, 0xff, 0x09, 0x90, 0x5c,
];
const NONCE: [u8; 16] = [
    0xff, 0x00, 0x0b, 0xa0, 0x01, 0x10, 0x7e, 0x81, 0xba, 0xdc, 0xfe, 0x0f, 0xe0, 0x99, 0x08, 0x3d,
];

fn request(generation: [u8; 16], nonce: [u8; 16]) -> Request {
    Request::StaticOrigin { generation, nonce }
}

fn response(request: Request, ca: Vec<u8>, leaf: Vec<u8>) -> Response {
    Response::StaticOriginReady { request, ca, leaf }
}

/// A one-hot array with `value` at `index`.
fn single(index: usize, value: u8) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[index] = value;
    bytes
}

/// Frame a request without validating it, so the receiver must enforce validation.
fn raw_frame(body: &[u8]) -> Vec<u8> {
    let mut frame = u32::try_from(body.len())
        .expect("fixture fits in the wire length")
        .to_be_bytes()
        .to_vec();
    frame.extend_from_slice(body);
    frame
}

fn unchecked_frame(request: &Request) -> Vec<u8> {
    raw_frame(&serde_json::to_vec(request).expect("request serializes"))
}

fn checked_frame(message: &impl Message) -> Vec<u8> {
    let mut frame = Vec::new();
    write_frame(&mut frame, message).expect("valid message frames");
    frame
}

/// Cert bytes that each serialize to one JSON digit, so a `MAX_CERT` reply fits one frame.
fn cert(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|index| (u8::try_from(index % 10).expect("digit fits") + seed) % 10)
        .collect()
}

/// Records every request passed to activation.
struct Activation {
    seen: RefCell<Vec<Request>>,
}

impl Activation {
    fn new() -> Self {
        Self {
            seen: RefCell::new(Vec::new()),
        }
    }

    fn call(&self, request: Request, reply: io::Result<[Vec<u8>; 2]>) -> io::Result<[Vec<u8>; 2]> {
        self.seen.borrow_mut().push(request);
        reply
    }

    fn seen(&self) -> Vec<Request> {
        self.seen.borrow().clone()
    }
}

/// A writer that records bytes and flushes, failing a chosen write or flush.
#[derive(Default)]
struct TrackingWriter {
    bytes: Vec<u8>,
    flushes: usize,
    fail_write: Option<io::ErrorKind>,
    /// Fail the flush with this one-based index.
    fail_flush: Option<(usize, io::ErrorKind)>,
}

impl Write for TrackingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(kind) = self.fail_write {
            return Err(io::Error::new(kind, "write refused"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        match self.fail_flush {
            Some((index, kind)) if index == self.flushes => {
                Err(io::Error::new(kind, "flush refused"))
            }
            _ => Ok(()),
        }
    }
}

fn refuse_activation(_: Request) -> io::Result<[Vec<u8>; 2]> {
    Err(io::Error::other("activation must not run"))
}

#[test]
fn request_refuses_an_all_zero_generation_or_nonce() {
    for (generation, nonce) in [
        ([0; 16], NONCE),
        (GENERATION, [0; 16]),
        ([0; 16], [0; 16]),
        ([0; 16], [0xff; 16]),
        ([0xff; 16], [0; 16]),
    ] {
        assert_eq!(
            request(generation, nonce).validate(),
            Err(ProtocolError::InvalidComposeField),
            "generation {generation:?} nonce {nonce:?}",
        );
    }
}

#[test]
fn request_accepts_any_nonzero_byte_in_either_field() {
    for index in [0, 1, 7, 8, 15] {
        for value in [0x01, 0x80, 0xff] {
            let one_hot = single(index, value);
            assert_eq!(
                request(one_hot, NONCE).validate(),
                Ok(()),
                "generation {one_hot:?}"
            );
            assert_eq!(
                request(GENERATION, one_hot).validate(),
                Ok(()),
                "nonce {one_hot:?}"
            );
            assert_eq!(
                request(one_hot, one_hot).validate(),
                Ok(()),
                "both {one_hot:?}"
            );
        }
    }
    assert_eq!(request(GENERATION, NONCE).validate(), Ok(()));
    assert_eq!(request([0xff; 16], [0xff; 16]).validate(), Ok(()));
}

#[test]
fn response_refuses_an_invalid_embedded_request() {
    for embedded in [
        request([0; 16], NONCE),
        request(GENERATION, [0; 16]),
        request([0; 16], [0; 16]),
    ] {
        assert_eq!(
            response(embedded, vec![1], vec![2]).validate(),
            Err(ProtocolError::InvalidComposeField),
        );
    }
}

#[test]
fn response_refuses_empty_or_oversized_certificates() {
    let valid = request(GENERATION, NONCE);
    for (ca, leaf) in [
        (0, 1),
        (1, 0),
        (0, 0),
        (0, MAX_CERT),
        (MAX_CERT, 0),
        (MAX_CERT + 1, 1),
        (1, MAX_CERT + 1),
        (MAX_CERT + 1, MAX_CERT),
        (MAX_CERT, MAX_CERT + 1),
        (MAX_CERT + 1, MAX_CERT + 1),
    ] {
        assert_eq!(
            response(valid, cert(ca, 1), cert(leaf, 2)).validate(),
            Err(ProtocolError::InvalidComposeField),
            "ca {ca} leaf {leaf}",
        );
    }
}

#[test]
fn response_accepts_certificates_from_one_byte_to_the_maximum() {
    assert_eq!(MAX_CERT, 4096);
    let valid = request(GENERATION, NONCE);
    for (ca, leaf) in [
        (1, 1),
        (1, MAX_CERT),
        (MAX_CERT, 1),
        (MAX_CERT, MAX_CERT),
        (2, MAX_CERT - 1),
        (MAX_CERT - 1, 2),
    ] {
        assert_eq!(
            response(valid, cert(ca, 1), cert(leaf, 2)).validate(),
            Ok(()),
            "ca {ca} leaf {leaf}",
        );
    }
}

#[test]
fn serve_refuses_eof_and_malformed_frames_before_activation() {
    let valid = request(GENERATION, NONCE);
    let unknown_field = serde_json::to_vec(&serde_json::json!({
        "type": "static_origin",
        "generation": GENERATION,
        "nonce": NONCE,
        "extra": 1,
    }))
    .expect("fixture serializes");
    let short_generation = serde_json::to_vec(&serde_json::json!({
        "type": "static_origin",
        "generation": ([1_u8; 15]),
        "nonce": NONCE,
    }))
    .expect("fixture serializes");
    let mut truncated = unchecked_frame(&valid);
    truncated.pop();
    for input in [
        Vec::new(),
        vec![0, 0],
        vec![0, 0, 0, 0],
        truncated,
        raw_frame(b"not json"),
        raw_frame(br#"{"type":"static_origin_ready"}"#),
        raw_frame(br#"{"type":"Hello","version":1,"challenge":"x"}"#),
        raw_frame(&unknown_field),
        raw_frame(&short_generation),
        checked_frame(&response(valid, vec![1], vec![2])),
    ] {
        let mut out = TrackingWriter::default();
        let error = serve(input.as_slice(), &mut out, GENERATION, refuse_activation)
            .expect_err("malformed input is refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "input {input:?}");
        assert!(out.bytes.is_empty());
        assert_eq!(out.flushes, 0);
    }
}

#[test]
fn serve_refuses_another_generation_before_activation() {
    let mut last_byte = GENERATION;
    last_byte[15] ^= 1;
    let mut first_byte = GENERATION;
    first_byte[0] ^= 0x80;
    for generation in [last_byte, first_byte, [0xff; 16], NONCE] {
        let input = checked_frame(&request(generation, NONCE));
        let mut out = TrackingWriter::default();
        let activation = Activation::new();
        let error = serve(input.as_slice(), &mut out, GENERATION, |request| {
            activation.call(request, Ok([vec![1], vec![2]]))
        })
        .expect_err("another generation is refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(activation.seen().is_empty());
        assert!(out.bytes.is_empty());
        assert_eq!(out.flushes, 0);
    }
}

#[test]
fn serve_refuses_an_invalid_request_even_for_the_expected_generation() {
    for (expected, invalid) in [
        (GENERATION, request(GENERATION, [0; 16])),
        ([0; 16], request([0; 16], NONCE)),
        ([0; 16], request([0; 16], [0; 16])),
    ] {
        let input = unchecked_frame(&invalid);
        let mut out = TrackingWriter::default();
        let activation = Activation::new();
        let error = serve(input.as_slice(), &mut out, expected, |request| {
            activation.call(request, Ok([vec![1], vec![2]]))
        })
        .expect_err("an invalid request is refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(activation.seen().is_empty());
        assert!(out.bytes.is_empty());
    }
}

#[test]
fn serve_propagates_an_activation_error_without_replying() {
    let valid = request(GENERATION, NONCE);
    let input = checked_frame(&valid);
    let mut out = TrackingWriter::default();
    let activation = Activation::new();
    let error = serve(input.as_slice(), &mut out, GENERATION, |request| {
        activation.call(
            request,
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "activation refused",
            )),
        )
    })
    .expect_err("activation failure propagates");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "activation refused");
    assert_eq!(activation.seen(), [valid]);
    assert!(out.bytes.is_empty());
    assert_eq!(out.flushes, 0);
}

#[test]
fn serve_refuses_activation_certificates_outside_the_bounds() {
    let valid = request(GENERATION, NONCE);
    let input = checked_frame(&valid);
    for (ca, leaf) in [(0, 1), (1, 0), (MAX_CERT + 1, 1), (1, MAX_CERT + 1)] {
        let mut out = TrackingWriter::default();
        let activation = Activation::new();
        let error = serve(input.as_slice(), &mut out, GENERATION, |request| {
            activation.call(request, Ok([cert(ca, 1), cert(leaf, 2)]))
        })
        .expect_err("an invalid reply is refused");
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidData,
            "ca {ca} leaf {leaf}"
        );
        assert_eq!(activation.seen(), [valid]);
        assert!(out.bytes.is_empty());
        assert_eq!(out.flushes, 0);
    }
}

#[test]
fn serve_replies_with_the_exact_ready_frame_and_flushes() {
    let valid = request(GENERATION, NONCE);
    let input = checked_frame(&valid);
    for (ca, leaf) in [(vec![1], vec![2]), (cert(MAX_CERT, 3), cert(MAX_CERT, 4))] {
        let mut out = TrackingWriter::default();
        let activation = Activation::new();
        let reply = [ca.clone(), leaf.clone()];
        serve(input.as_slice(), &mut out, GENERATION, |request| {
            activation.call(request, Ok(reply))
        })
        .expect("a valid request is provisioned");
        let expected = response(valid, ca, leaf);
        assert_eq!(activation.seen(), [valid]);
        assert_eq!(out.bytes, checked_frame(&expected));
        assert_eq!(read_frame(&mut out.bytes.as_slice()), Ok(Some(expected)));
        // write_frame flushes once and serve flushes again after the frame.
        assert_eq!(out.flushes, 2);
    }
}

#[test]
fn serve_reads_only_the_first_frame() {
    let valid = request(GENERATION, NONCE);
    let mut input = checked_frame(&valid);
    input.extend_from_slice(&checked_frame(&request([0xff; 16], NONCE)));
    let mut out = Vec::new();
    serve(input.as_slice(), &mut out, GENERATION, |request| {
        assert_eq!(request, valid);
        Ok([vec![5], vec![6]])
    })
    .expect("the first frame is provisioned");
    assert_eq!(out, checked_frame(&response(valid, vec![5], vec![6])));
}

#[test]
fn serve_propagates_its_final_flush_error() {
    let input = checked_frame(&request(GENERATION, NONCE));
    let mut out = TrackingWriter {
        fail_flush: Some((2, io::ErrorKind::BrokenPipe)),
        ..TrackingWriter::default()
    };
    let error = serve(input.as_slice(), &mut out, GENERATION, |_| {
        Ok([vec![1], vec![2]])
    })
    .expect_err("the final flush failure propagates");
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(error.to_string(), "flush refused");
    assert_eq!(out.flushes, 2);
    assert_eq!(
        out.bytes,
        checked_frame(&response(request(GENERATION, NONCE), vec![1], vec![2])),
    );
}

#[test]
fn serve_reports_reply_transport_failures_as_invalid_data() {
    let input = checked_frame(&request(GENERATION, NONCE));
    for (mut out, flushes) in [
        (
            TrackingWriter {
                fail_write: Some(io::ErrorKind::BrokenPipe),
                ..TrackingWriter::default()
            },
            0,
        ),
        (
            TrackingWriter {
                fail_flush: Some((1, io::ErrorKind::BrokenPipe)),
                ..TrackingWriter::default()
            },
            1,
        ),
    ] {
        let error = serve(input.as_slice(), &mut out, GENERATION, |_| {
            Ok([vec![1], vec![2]])
        })
        .expect_err("the reply failure is refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(out.flushes, flushes);
    }
}

#[test]
fn server_name_is_the_padded_lowercase_hex_generation() {
    assert_eq!(
        server_name(GENERATION),
        "arx-00010a0f107f80abcdeff0feff09905c.invalid",
    );
    assert_eq!(
        server_name([0; 16]),
        "arx-00000000000000000000000000000000.invalid",
    );
    assert_eq!(
        server_name([0xff; 16]),
        "arx-ffffffffffffffffffffffffffffffff.invalid",
    );
    assert_eq!(
        server_name(single(15, 0x0a)),
        "arx-0000000000000000000000000000000a.invalid",
    );
    for generation in [GENERATION, NONCE, [0; 16], [0xff; 16]] {
        assert_eq!(server_name(generation).len(), 4 + 32 + 8);
    }
}

#[test]
fn health_body_is_the_padded_lowercase_hex_nonce() {
    assert_eq!(health_body(NONCE), "ff000ba001107e81badcfe0fe099083d");
    assert_eq!(health_body([0; 16]), "00000000000000000000000000000000");
    assert_eq!(health_body([0xff; 16]), "ffffffffffffffffffffffffffffffff");
    assert_eq!(
        health_body(single(0, 0x0a)),
        "0a000000000000000000000000000000"
    );
    for nonce in [GENERATION, NONCE, [0; 16], [0xff; 16]] {
        assert_eq!(health_body(nonce).len(), 32);
    }
}

#[test]
fn wrong_generation_and_zero_nonce_refuse_before_provisioning() {
    let expected = [1; 16];
    for request in [
        Request::StaticOrigin {
            generation: [2; 16],
            nonce: [3; 16],
        },
        Request::StaticOrigin {
            generation: expected,
            nonce: [0; 16],
        },
    ] {
        let mut input = Vec::new();
        // Encode directly so the receiver must enforce the validation.
        let body = serde_json::to_vec(&request).unwrap();
        let body_len = u32::try_from(body.len()).unwrap();
        input.extend_from_slice(&body_len.to_be_bytes());
        input.extend_from_slice(&body);
        let mut out = Vec::new();
        assert!(
            serve(&*input, &mut out, expected, |_| panic!(
                "unexpected provision"
            ))
            .is_err()
        );
        assert!(out.is_empty());
    }
    let request = Request::StaticOrigin {
        generation: expected,
        nonce: [3; 16],
    };
    let mut input = Vec::new();
    write_frame(&mut input, &request).unwrap();
    let mut out = Vec::new();
    serve(&*input, &mut out, expected, |_| Ok([vec![1], vec![2]])).unwrap();
    assert_eq!(
        read_frame(&mut out.as_slice()).unwrap(),
        Some(Response::StaticOriginReady {
            request,
            ca: vec![1],
            leaf: vec![2]
        }),
    );
}
