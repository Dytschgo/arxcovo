//! Static VM origin and public HTTPS witness validation.

use super::*;

#[test]
fn external_witness_rejects_replay_bad_content_and_incomplete_cleanup() {
    let req = json!({"version":1,"phase":"first","challenge":"12".repeat(16),"reference":{"start":2,"end":3,"total":8,"full_sha256":"aa".repeat(32),"range_sha256":"ab".repeat(32)}});
    let res = json!({"version":1,"phase":"first","challenge":req["challenge"],"matching_markers":2,"marker_body_sha256":["cd".repeat(32),"ce".repeat(32)],"full_status":200,"full_sha256":req["reference"]["full_sha256"],"partial_status":206,"partial_sha256":req["reference"]["range_sha256"],"content_range":"bytes 2-3/8","content_length":2,"accept_ranges":"bytes","unsatisfiable_status":416,"unsatisfiable_range":"bytes */8"});
    assert_eq!(verify_public_witness(&req, &res), Ok(()));
    for field in [
        "phase",
        "challenge",
        "matching_markers",
        "partial_sha256",
        "content_range",
        "unsatisfiable_range",
    ] {
        let mut bad = res.clone();
        bad[field] = Value::Null;
        assert!(verify_public_witness(&req, &bad).is_err());
    }
    let mut req = req;
    req["phase"] = json!("cleanup");
    let mut off = json!({"version":1,"phase":"cleanup","challenge":req["challenge"],"connector_stopped":true,"owned_dns_absent":2,"names_no_longer_serve":2});
    assert_eq!(verify_public_witness(&req, &off), Ok(()));
    off["owned_dns_absent"] = json!(1);
    assert!(verify_public_witness(&req, &off).is_err());
}

#[test]
fn static_origin_witness_requires_bound_tls_port_ca_and_public_egress() {
    let vm = "11".repeat(16);
    let generation = "22".repeat(16);
    let start_op = "33".repeat(16);
    let witness_id = "44".repeat(16);
    let ca_sha = "55".repeat(32);
    let policy_sha = "88".repeat(32);

    let mut status = json!({"state":"running","ready":true,"web_health":"healthy"});
    assert_eq!(
        static_origin_witness(&status, &vm, &generation, &start_op, &policy_sha),
        Err(Failure::StaticOriginEvidenceUnavailable)
    );

    status["static_origin_witness"] = json!({
        "source": "static_origin_tls",
        "vm_id": vm,
        "generation": generation,
        "operation_id": start_op,
        "witness_id": witness_id,
        "origin_port": ORIGIN_PORT_FIRST,
        "origin_server_name": format!("arx-{generation}.invalid"),
        "origin_ca_sha256": ca_sha,
        "network_class": "public_egress",
        "policy_sha256": policy_sha,
    });
    let witness = static_origin_witness(&status, &vm, &generation, &start_op, &policy_sha).unwrap();
    assert_eq!(witness.origin_port, ORIGIN_PORT_FIRST);
    assert_eq!(witness.origin_ca_sha256, ca_sha);

    for (field, value) in [
        ("vm_id", json!(generation)),
        ("generation", json!(vm)),
        ("operation_id", json!(vm)),
        ("witness_id", json!(start_op)),
        ("origin_port", json!(ORIGIN_PORT_FIRST - 1)),
        ("origin_port", json!(ORIGIN_PORT_LAST + 1)),
        ("origin_server_name", json!("calm.example.invalid")),
        ("network_class", json!("restricted_origin")),
        ("policy_sha256", json!("99".repeat(32))),
    ] {
        let mut wrong = status.clone();
        wrong["static_origin_witness"][field] = value;
        assert_eq!(
            static_origin_witness(&wrong, &vm, &generation, &start_op, &policy_sha),
            Err(Failure::StaticOriginEvidenceMismatch),
            "{field}"
        );
    }
}

#[tokio::test]
async fn verified_tls_origin_checks_two_hosts_unknown_host_and_206_416_ranges() {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    const MEDIA: &[u8] = b"0123456789abcdef-CALM-LIFE-MP4-BYTES-fedcba9876543210";
    const ETAG: &str = "\"calm-life-v1\"";

    let generation = "ab".repeat(16);
    let origin_name = format!("arx-{generation}.invalid");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = CertificateParams::new(vec![origin_name.clone()])
        .unwrap()
        .signed_by(&leaf_key, &ca)
        .unwrap();

    let server_config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert.der().clone()],
                PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
            )
            .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let server = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(Ok(mut stream)) =
                    timeout(Duration::from_secs(2), acceptor.accept(socket)).await
                else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let Ok(Ok(n)) = timeout(Duration::from_secs(2), stream.read(&mut buf)).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let mut lines = raw.lines();
                let path = lines
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let mut host = "";
                let mut range: Option<&str> = None;
                let mut if_range: Option<&str> = None;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let v = v.trim();
                        if k.eq_ignore_ascii_case("host") {
                            host = v;
                        } else if k.eq_ignore_ascii_case("range") {
                            range = Some(v);
                        } else if k.eq_ignore_ascii_case("if-range") {
                            if_range = Some(v);
                        }
                    }
                }
                let resp = match (host, path) {
                    ("calm.example.invalid", "/health") => {
                        let body = "service=calm-life-ok";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    ("second.example.invalid", "/health") => {
                        let body = "service=synthetic-second-ok";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    ("calm.example.invalid", "/media/intro.mp4") => {
                        let allow_range = if_range.is_none_or(|ir| ir == ETAG);
                        if let Some(spec) = range.filter(|_| allow_range) {
                            let bytes_spec = spec.strip_prefix("bytes=").unwrap_or("");
                            let (s, e) = bytes_spec.split_once('-').unwrap_or(("999", "999"));
                            let start = s.parse::<usize>().unwrap_or(usize::MAX);
                            let end = e.parse::<usize>().unwrap_or(usize::MAX);
                            if start < MEDIA.len() && start <= end {
                                let end = end.min(MEDIA.len() - 1);
                                let slice = std::str::from_utf8(&MEDIA[start..=end]).unwrap();
                                format!(
                                    "HTTP/1.1 206 Partial Content\r\nETag: {ETAG}\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{slice}",
                                    MEDIA.len(),
                                    slice.len()
                                )
                            } else {
                                format!(
                                    "HTTP/1.1 416 Range Not Satisfiable\r\nAccept-Ranges: bytes\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    MEDIA.len()
                                )
                            }
                        } else {
                            let body = std::str::from_utf8(MEDIA).unwrap();
                            format!(
                                "HTTP/1.1 200 OK\r\nETag: {ETAG}\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                MEDIA.len()
                            )
                        }
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .into(),
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let ca_der = ca.der().as_ref();
    let primary = https_origin_request(
        port,
        &origin_name,
        ca_der,
        "GET",
        "/health",
        "calm.example.invalid",
        &[],
        None,
    )
    .await
    .unwrap();
    let secondary = https_origin_request(
        port,
        &origin_name,
        ca_der,
        "GET",
        "/health",
        "second.example.invalid",
        &[],
        None,
    )
    .await
    .unwrap();
    let unknown = https_origin_request(
        port,
        &origin_name,
        ca_der,
        "GET",
        "/health",
        "unknown.example.invalid",
        &[],
        None,
    )
    .await
    .unwrap();

    verify_two_host_responses(
        &primary,
        "calm-life-ok",
        &secondary,
        "synthetic-second-ok",
        &unknown,
    )
    .unwrap();
    assert_eq!(
        verify_two_host_responses(&primary, "calm-life-ok", &primary, "calm-life-ok", &unknown),
        Err(Failure::OriginResponseMismatch("hosts_not_distinct"))
    );
    assert_eq!(
        verify_two_host_responses(
            &primary,
            "calm-life-ok",
            &secondary,
            "synthetic-second-ok",
            &primary
        ),
        Err(Failure::OriginResponseMismatch("unknown_host_accepted"))
    );

    let full = https_origin_request(
        port,
        &origin_name,
        ca_der,
        "GET",
        "/media/intro.mp4",
        "calm.example.invalid",
        &[],
        None,
    )
    .await
    .unwrap();
    let partial = https_origin_request(
        port,
        &origin_name,
        ca_der,
        "GET",
        "/media/intro.mp4",
        "calm.example.invalid",
        &[("Range", "bytes=4-15")],
        None,
    )
    .await
    .unwrap();
    let unsatisfiable = https_origin_request(
        port,
        &origin_name,
        ca_der,
        "GET",
        "/media/intro.mp4",
        "calm.example.invalid",
        &[(
            "Range",
            &format!("bytes={}-{}", MEDIA.len(), MEDIA.len() + 10),
        )],
        None,
    )
    .await
    .unwrap();
    let if_range_hit = https_origin_request(
        port,
        &origin_name,
        ca_der,
        "GET",
        "/media/intro.mp4",
        "calm.example.invalid",
        &[("Range", "bytes=4-15"), ("If-Range", ETAG)],
        None,
    )
    .await
    .unwrap();
    let if_range_miss = https_origin_request(
        port,
        &origin_name,
        ca_der,
        "GET",
        "/media/intro.mp4",
        "calm.example.invalid",
        &[("Range", "bytes=4-15"), ("If-Range", "\"stale-etag\"")],
        None,
    )
    .await
    .unwrap();

    verify_byte_range_206(&partial, &full, 4, 15).unwrap();
    verify_byte_range_416(&unsatisfiable, full.body.len()).unwrap();
    verify_if_range(&if_range_hit, &if_range_miss, &full.body, 4, 15).unwrap();

    // Mutated partial body or missing Accept-Ranges fails closed.
    let mut bad_body = HttpResponse {
        status: partial.status,
        headers: partial.headers.clone(),
        body: partial.body.clone(),
    };
    bad_body.body[0] ^= 0xff;
    assert_eq!(
        verify_byte_range_206(&bad_body, &full, 4, 15),
        Err(Failure::ByteRangeMismatch("body_slice_206"))
    );
    assert_eq!(
        verify_byte_range_416(&full, full.body.len()),
        Err(Failure::ByteRangeMismatch("status_416"))
    );

    // Wrong SNI fails TLS handshake closed.
    assert_eq!(
        https_origin_request(
            port,
            "wrong-origin.invalid",
            ca_der,
            "GET",
            "/health",
            "calm.example.invalid",
            &[],
            None,
        )
        .await
        .unwrap_err(),
        Failure::OriginResponseMismatch("origin_tls_handshake")
    );

    server.abort();
}
