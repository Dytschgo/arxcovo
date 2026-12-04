use super::*;
use crate::cluster::pki::{
    ca::ClusterCa,
    node_uri,
    tls_tests::{NOW, connections, leaf, node, refusal, registry, verifier},
};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair, KeyUsagePurpose, PublicKeyData, SanType,
};
use std::time::Duration;

fn build_exact_size_leaf(
    issuer: &Issuer<'_, KeyPair>,
    leaf_key: &KeyPair,
    cluster: ClusterId,
    target_node: NodeId,
    target_len: usize,
) -> Vec<u8> {
    let make_cert = |pad_len: usize| {
        let mut params = CertificateParams::default();
        params.not_before = ::time::OffsetDateTime::from_unix_timestamp(940).unwrap();
        params.not_after = ::time::OffsetDateTime::from_unix_timestamp(940 + 30 * 86_400).unwrap();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.subject_alt_names = vec![SanType::URI(
            node_uri(cluster, target_node).try_into().unwrap(),
        )];
        // Non-critical private-arc extension whose length tunes the DER size deterministically.
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 55_555, 1],
                vec![0x41; pad_len],
            ));
        params.signed_by(leaf_key, issuer).unwrap().der().to_vec()
    };

    // Start with a 2-byte DER length (>= 256) so length encoding stays stable as we adjust.
    let probe_pad = 3_000;
    let probe_len = make_cert(probe_pad).len();
    assert!(
        probe_len <= target_len,
        "probe certificate ({probe_len}) exceeded target length ({target_len})"
    );
    let adjusted_pad = probe_pad + (target_len - probe_len);
    let der = make_cert(adjusted_pad);
    assert_eq!(der.len(), target_len);
    der
}

#[test]
fn verify_refusal_display_matches_debug_for_all_variants() {
    let cases = [
        (VerifyRefusal::Oversized, "Oversized"),
        (VerifyRefusal::Intermediates, "Intermediates"),
        (VerifyRefusal::Malformed, "Malformed"),
        (VerifyRefusal::WrongCluster, "WrongCluster"),
        (VerifyRefusal::NotMember, "NotMember"),
        (VerifyRefusal::KeyMismatch, "KeyMismatch"),
        (VerifyRefusal::TargetMismatch, "TargetMismatch"),
        (VerifyRefusal::Unavailable, "Unavailable"),
        (VerifyRefusal::Incomplete, "Incomplete"),
        (VerifyRefusal::Tls12, "Tls12"),
    ];
    for (variant, expected) in cases {
        assert_eq!(variant.to_string(), expected);
        assert_eq!(format!("{variant}"), format!("{variant:?}"));
    }
}

#[test]
fn check_sender_enforces_exact_node_id_match() {
    assert_eq!(check_sender(node(1), 1), Ok(()));
    assert_eq!(check_sender(node(4), 4), Ok(()));
    assert_eq!(check_sender(node(u64::MAX), u64::MAX), Ok(()));
    assert_eq!(check_sender(node(4), 5), Err(VerifyRefusal::TargetMismatch));
    assert_eq!(check_sender(node(4), 0), Err(VerifyRefusal::TargetMismatch));
    assert_eq!(
        check_sender(node(1), u64::MAX),
        Err(VerifyRefusal::TargetMismatch)
    );
}

#[test]
fn root_hint_subjects_exposes_trust_anchor_subject() {
    let ca = ClusterCa::ephemeral([1; 16], NOW);
    let key = KeyPair::generate().unwrap();
    let v = verifier(&ca, registry(&key)).server();
    let hints = ClientCertVerifier::root_hint_subjects(v.as_ref());
    assert_eq!(hints.len(), 1);
    assert!(!hints[0].as_ref().is_empty());
    let (_, parsed_ca) = X509Certificate::from_der(ca.cert_der()).unwrap();
    let raw_subject = parsed_ca.tbs_certificate.subject.as_raw();
    // rustls stores the inner RDN sequence body (without the outer SEQUENCE tag+length)
    // or full DER; confirm the hint bytes match the CA's parsed subject DER.
    assert!(
        raw_subject.ends_with(hints[0].as_ref()),
        "root hint subject did not match CA subject DER"
    );
}

#[test]
fn exact_max_csr_certificate_passes_bounds_and_peer_identity_while_oversized_fails() {
    let cluster = [7; 16];
    let target_node = node(4);
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.not_before = ::time::OffsetDateTime::from_unix_timestamp(880).unwrap();
    ca_params.not_after = ::time::OffsetDateTime::from_unix_timestamp(940 + 31 * 86_400).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let expected_key = KeyDigest::of_spki(&leaf_key.subject_public_key_info()).unwrap();
    let exact_der = build_exact_size_leaf(&issuer, &leaf_key, cluster, target_node, MAX_CSR);
    assert_eq!(exact_der.len(), MAX_CSR);

    // Exact MAX_CSR boundary succeeds in peer_identity, bounds, server verification, and client verification.
    let id = peer_identity(&exact_der).expect("exact MAX_CSR leaf must parse");
    assert_eq!(id.cluster, cluster);
    assert_eq!(id.node, target_node);
    assert_eq!(id.key, expected_key);

    let exact_cert = CertificateDer::from(exact_der.as_slice());
    PeerVerifier::bounds(&exact_cert, &[]).expect("exact MAX_CSR leaf must pass bounds");

    let reg: Registry = Arc::new(move |c, n, k| {
        if c != cluster {
            Err(VerifyRefusal::WrongCluster)
        } else if n != target_node {
            Err(VerifyRefusal::NotMember)
        } else if k != expected_key {
            Err(VerifyRefusal::KeyMismatch)
        } else {
            Ok(())
        }
    });
    let v = PeerVerifier::new(ca_cert.der().clone(), cluster, reg)
        .unwrap()
        .client(target_node);
    let now = UnixTime::since_unix_epoch(Duration::from_secs(1_001));
    v.verify_server_cert(
        &exact_cert,
        &[],
        &ServerName::try_from(SERVER_NAME).unwrap(),
        &[],
        now,
    )
    .expect("exact MAX_CSR leaf must pass server cert verification");
    v.verify_client_cert(&exact_cert, &[], now)
        .expect("exact MAX_CSR leaf must pass client cert verification");

    // Exact MAX_CSR garbage passes the size guard and fails DER parsing as Malformed (not Oversized).
    assert!(matches!(
        peer_identity(&[0u8; MAX_CSR]),
        Err(VerifyRefusal::Malformed)
    ));

    // Strictly above MAX_CSR fails with Oversized (at MAX_CSR + 1 and MAX_CSR + 2).
    for extra in [1, 2] {
        let oversized = vec![0u8; MAX_CSR + extra];
        assert!(matches!(
            peer_identity(&oversized),
            Err(VerifyRefusal::Oversized)
        ));
        let oversized_cert = CertificateDer::from(oversized);
        assert_eq!(
            refusal(PeerVerifier::bounds(&oversized_cert, &[]).unwrap_err()),
            VerifyRefusal::Oversized
        );
        assert_eq!(
            refusal(
                v.verify_server_cert(
                    &oversized_cert,
                    &[],
                    &ServerName::try_from(SERVER_NAME).unwrap(),
                    &[],
                    now,
                )
                .unwrap_err()
            ),
            VerifyRefusal::Oversized
        );
    }

    // Intermediates are refused on server cert verification too.
    assert_eq!(
        refusal(
            v.verify_server_cert(
                &exact_cert,
                std::slice::from_ref(&exact_cert),
                &ServerName::try_from(SERVER_NAME).unwrap(),
                &[],
                now,
            )
            .unwrap_err()
        ),
        VerifyRefusal::Intermediates
    );
}

#[test]
fn server_mode_verifier_refuses_server_cert_verification_without_expected_node() {
    let ca = ClusterCa::ephemeral([1; 16], NOW);
    let key = KeyPair::generate().unwrap();
    let der = CertificateDer::from(leaf(&ca, &key));
    let server_only = verifier(&ca, registry(&key)).server();
    let now = UnixTime::since_unix_epoch(Duration::from_secs(1_001));
    assert_eq!(
        refusal(
            server_only
                .verify_server_cert(
                    &der,
                    &[],
                    &ServerName::try_from(SERVER_NAME).unwrap(),
                    &[],
                    now,
                )
                .unwrap_err()
        ),
        VerifyRefusal::TargetMismatch
    );
}

#[test]
fn authenticated_peer_refuses_mid_handshake_tls13_connections() {
    let ca = ClusterCa::ephemeral([1; 16], NOW);
    let key = KeyPair::generate().unwrap();
    let der = leaf(&ca, &key);
    let (mut client, mut server) = connections(&ca, &der, &key, registry(&key), node(4), 1_001);

    // Client sends ClientHello; server processes it and selects TLS 1.3 while still handshaking.
    let mut client_hello = Vec::new();
    client.write_tls(&mut client_hello).unwrap();
    server.read_tls(&mut client_hello.as_slice()).unwrap();
    server.process_new_packets().unwrap();
    assert!(server.is_handshaking());
    assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert!(matches!(
        AuthenticatedPeer::from_server(&server),
        Err(VerifyRefusal::Incomplete)
    ));

    // Server emits ServerHello + encrypted handshake flight. Feed only the first TLS record
    // (ServerHello) to the client so it negotiates TLS 1.3 while still handshaking.
    let mut server_flight = Vec::new();
    server.write_tls(&mut server_flight).unwrap();
    assert!(server_flight.len() >= 5);
    let first_record_len =
        5 + usize::from(u16::from_be_bytes([server_flight[3], server_flight[4]]));
    assert!(first_record_len < server_flight.len());
    client
        .read_tls(&mut &server_flight[..first_record_len])
        .unwrap();
    client.process_new_packets().unwrap();
    assert!(client.is_handshaking());
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert!(matches!(
        AuthenticatedPeer::from_client(&client),
        Err(VerifyRefusal::Incomplete)
    ));

    // Feed the remaining server flight and finish the handshake to confirm normal completion.
    let mut rest = &server_flight[first_record_len..];
    while !rest.is_empty() {
        let read = client.read_tls(&mut rest).unwrap();
        assert!(read > 0);
        client.process_new_packets().unwrap();
    }
    let mut client_finish = Vec::new();
    client.write_tls(&mut client_finish).unwrap();
    let mut finish_slice = client_finish.as_slice();
    while !finish_slice.is_empty() {
        let read = server.read_tls(&mut finish_slice).unwrap();
        assert!(read > 0);
        server.process_new_packets().unwrap();
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(
        AuthenticatedPeer::from_client(&client).unwrap().node(),
        node(4)
    );
    assert_eq!(
        AuthenticatedPeer::from_server(&server).unwrap().node(),
        node(4)
    );
}

#[test]
fn from_verified_certificates_requires_exactly_one_valid_certificate() {
    let ca = ClusterCa::ephemeral([1; 16], NOW);
    let key = KeyPair::generate().unwrap();
    let cert = CertificateDer::from(leaf(&ca, &key));
    assert!(matches!(
        AuthenticatedPeer::from_verified_certificates(None),
        Err(VerifyRefusal::Malformed)
    ));
    assert!(matches!(
        AuthenticatedPeer::from_verified_certificates(Some(&[])),
        Err(VerifyRefusal::Malformed)
    ));
    assert!(matches!(
        AuthenticatedPeer::from_verified_certificates(Some(&[cert.clone(), cert])),
        Err(VerifyRefusal::Malformed)
    ));
}
