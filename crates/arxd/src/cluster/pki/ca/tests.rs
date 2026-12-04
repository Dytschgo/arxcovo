use super::super::custody::Error as CustodyError;
use super::*;
use crate::cluster::consensus::issue::test_ticket;
use crate::cluster::enrollment::MAX_TIME_MS;
use rcgen::{BasicConstraints, CustomExtension, DnType, SigningKey};
use std::sync::atomic::Ordering;
use x509_parser::{parse_x509_certificate, prelude::*};

const NOW: u64 = 1_000_000;

const ECDSA_P256_SHA256_WITH_NULL: &[u8] = &[
    0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x05, 0x00,
];

const EC_PUBKEY_P384_ALG_ID: &[u8] = &[
    0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
    0x00, 0x22,
];

fn valid_ca_params(cn: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.not_before = OffsetDateTime::from_unix_timestamp(880).unwrap();
    params.not_after = OffsetDateTime::from_unix_timestamp(31_537_000).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, cn);
    params
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else if len < 0x100 {
        out.extend([0x81, u8::try_from(len).unwrap()]);
    } else {
        let [hi, lo] = u16::try_from(len).unwrap().to_be_bytes();
        out.extend([0x82, hi, lo]);
    }
    out.extend_from_slice(body);
    out
}

fn split_tlv(input: &[u8]) -> (&[u8], &[u8], &[u8]) {
    assert!(input.len() >= 2, "truncated DER TLV");
    let (hdr_len, content_len) = match input[1] {
        n if n < 0x80 => (2, usize::from(n)),
        0x81 => (3, usize::from(input[2])),
        0x82 => (4, (usize::from(input[2]) << 8) | usize::from(input[3])),
        other => panic!("unsupported DER length byte {other:#x}"),
    };
    let end = hdr_len + content_len;
    assert!(end <= input.len(), "DER TLV exceeds buffer");
    (&input[..end], &input[hdr_len..end], &input[end..])
}

fn split_sequence_items(seq_der: &[u8]) -> Vec<&[u8]> {
    assert_eq!(seq_der[0], 0x30, "expected DER SEQUENCE");
    let (_, mut body, rest) = split_tlv(seq_der);
    assert!(rest.is_empty(), "trailing bytes after SEQUENCE");
    let mut items = Vec::new();
    while !body.is_empty() {
        let (raw, _, next) = split_tlv(body);
        items.push(raw);
        body = next;
    }
    items
}

fn resign_der_cert(tbs_der: &[u8], outer_sig_alg_der: &[u8], key: &KeyPair) -> Vec<u8> {
    let sig = key.sign(tbs_der).unwrap();
    let mut bit_string = Vec::with_capacity(1 + sig.len());
    bit_string.push(0);
    bit_string.extend_from_slice(&sig);
    let mut body = Vec::new();
    body.extend_from_slice(tbs_der);
    body.extend_from_slice(outer_sig_alg_der);
    body.extend_from_slice(&der_tlv(0x03, &bit_string));
    der_tlv(0x30, &body)
}

fn build_exact_size_p256_ca(key: &KeyPair, target_len: usize) -> Vec<u8> {
    let make_cert = |pad_len: usize| {
        let mut params = valid_ca_params("Arxcovo cluster CA");
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 55_555, 2],
                vec![0x42; pad_len],
            ));
        params.self_signed(key).unwrap().der().to_vec()
    };

    // Start well above 256 bytes so all DER length encodings stay 2-byte (`0x82`)
    // when tuning padding. P-256 DER signatures are 70, 71, or 72 bytes, so
    // adjusting from a probe hits `target_len` within a few iterations.
    let mut pad_len = 3_000usize;
    for _ in 0..128 {
        let der = make_cert(pad_len);
        if der.len() == target_len {
            return der;
        }
        pad_len = if der.len() < target_len {
            pad_len + (target_len - der.len())
        } else {
            pad_len - (der.len() - target_len)
        };
    }
    panic!("failed to construct exact {target_len}-byte P-256 CA certificate");
}

fn build_leaf_size_fixture(target_leaf_len: usize, csr: &ProvenCsr) -> ClusterCa {
    let ticket = test_ticket(csr.digest());
    let make_ca = |pad_len: usize| {
        // Ed25519 produces constant-length 64-byte signatures, making leaf DER
        // size completely deterministic for testing the MAX_CSR output fence.
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = valid_ca_params("size-fixture-ca");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "A".repeat(pad_len));
        let cert_der = params.self_signed(&key).unwrap().der().to_vec();
        ClusterCa {
            issuer: Issuer::new(params, key),
            cert_der,
            not_before_s: i64::MIN,
            not_after_s: i64::MAX,
            signs: std::sync::atomic::AtomicUsize::new(0),
            conversion_attempts: std::sync::atomic::AtomicUsize::new(0),
        }
    };

    // Probe at a safe size under MAX_CSR where issuer DN already uses a 2-byte DER length.
    let probe_pad = 3_000usize;
    let probe_len = make_ca(probe_pad)
        .sign_leaf(&ticket, csr, NOW)
        .unwrap()
        .len();
    assert!(
        probe_len <= target_leaf_len,
        "probe leaf ({probe_len}) exceeded target ({target_leaf_len})"
    );
    make_ca(probe_pad + (target_leaf_len - probe_len))
}

#[test]
fn sentinel_finite_ca_refuses_before_signing() {
    let key = KeyPair::generate().unwrap();
    let request = CertificateParams::default()
        .serialize_request(&key)
        .unwrap();
    let csr = ProvenCsr::parse(request.der()).unwrap();
    let ticket = test_ticket(csr.digest());
    let ca = ClusterCa::ephemeral([1; 16], NOW);
    assert_eq!(ca.signs.load(Ordering::SeqCst), 0);
    assert_eq!(ca.conversion_attempts.load(Ordering::SeqCst), 0);
    assert!(!ca.leaf_fits(u64::MAX));
    assert_eq!(
        ca.sign_leaf(&ticket, &csr, u64::MAX),
        Err(IssueError::CaExpiring)
    );
    assert_eq!(ca.signs.load(Ordering::SeqCst), 0);
    assert_eq!(ca.conversion_attempts.load(Ordering::SeqCst), 0);

    let der = ca.sign_leaf(&ticket, &csr, NOW).unwrap();
    assert!(!der.is_empty());
    let (remaining, _) = parse_x509_certificate(&der).unwrap();
    assert!(remaining.is_empty());
    assert_eq!(ca.signs.load(Ordering::SeqCst), 1);
    assert_eq!(ca.conversion_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(
        ca.sign_leaf(&ticket, &csr, u64::MAX),
        Err(IssueError::CaExpiring)
    );
    assert_eq!(ca.signs.load(Ordering::SeqCst), 1);
    assert_eq!(ca.conversion_attempts.load(Ordering::SeqCst), 1);
}

#[test]
fn sentinel_conversion_refuses_before_signing() {
    let key = KeyPair::generate().unwrap();
    let request = CertificateParams::default()
        .serialize_request(&key)
        .unwrap();
    let csr = ProvenCsr::parse(request.der()).unwrap();
    let ticket = test_ticket(csr.digest());
    let mut ca = ClusterCa::ephemeral([1; 16], NOW);
    // Private, deliberately inconsistent branch fixture: its real issuer
    // and certificate remain finite. This is never a production CA policy.
    ca.not_after_s = i64::MAX;
    assert!(ca.leaf_fits(u64::MAX));
    let seconds = i64::try_from(u64::MAX / 1000).unwrap();
    assert_eq!(seconds, 18_446_744_073_709_551);
    let not_before = seconds.checked_sub(60).unwrap();
    let not_after = not_before.checked_add(2_592_000).unwrap();
    assert_eq!(not_before, 18_446_744_073_709_491);
    assert_eq!(not_after, 18_446_744_076_301_491);
    assert!(OffsetDateTime::from_unix_timestamp(not_before).is_err());
    assert!(OffsetDateTime::from_unix_timestamp(not_after).is_err());
    assert_eq!(ca.signs.load(Ordering::SeqCst), 0);
    assert_eq!(ca.conversion_attempts.load(Ordering::SeqCst), 0);
    assert_eq!(ca.sign_leaf(&ticket, &csr, u64::MAX), Err(IssueError::Sign));
    assert_eq!(ca.conversion_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(ca.signs.load(Ordering::SeqCst), 0);

    let der = ca.sign_leaf(&ticket, &csr, NOW).unwrap();
    assert!(!der.is_empty());
    let (remaining, _) = parse_x509_certificate(&der).unwrap();
    assert!(remaining.is_empty());
    assert_eq!(ca.conversion_attempts.load(Ordering::SeqCst), 2);
    assert_eq!(ca.signs.load(Ordering::SeqCst), 1);
    assert_eq!(ca.sign_leaf(&ticket, &csr, u64::MAX), Err(IssueError::Sign));
    assert_eq!(ca.conversion_attempts.load(Ordering::SeqCst), 3);
    assert_eq!(ca.signs.load(Ordering::SeqCst), 1);
}

#[test]
fn load_enforces_exact_max_time_ms_clock_and_der_size_and_root_bounds() {
    // Exact MAX_TIME_MS is allowed past the clock gate (fails next gate: Context);
    // MAX_TIME_MS + 1 is refused at the clock gate (Clock).
    assert_eq!(
        ClusterCa::load(&[], &[], [0; 32], [0; 32], MAX_TIME_MS).err(),
        Some(CustodyError::Context)
    );
    assert_eq!(
        ClusterCa::load(&[], &[], [0; 32], [0; 32], MAX_TIME_MS + 1).err(),
        Some(CustodyError::Clock)
    );

    // Empty DER with matching root fingerprint must still fail with Context (not Corrupt).
    assert_eq!(
        ClusterCa::load(&[], &[], fingerprint_of(&[]), [0; 32], NOW).err(),
        Some(CustodyError::Context)
    );

    // Invalid DER of exact 4096 bytes passes the size fence and fails DER parse (Corrupt);
    // 4097 bytes fails the size fence immediately (Context).
    let raw_4096 = vec![0u8; 4096];
    assert_eq!(
        ClusterCa::load(&[], &raw_4096, fingerprint_of(&raw_4096), [0; 32], NOW).err(),
        Some(CustodyError::Corrupt)
    );
    let raw_4097 = vec![0u8; 4097];
    assert_eq!(
        ClusterCa::load(&[], &raw_4097, fingerprint_of(&raw_4097), [0; 32], NOW).err(),
        Some(CustodyError::Context)
    );

    // Valid P-256 CA of exact 4096 bytes loads; mismatched root fails with Context;
    // valid P-256 CA of exact 4097 bytes fails with Context.
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let key_der = key.serialize_der();
    let spki = fingerprint_of(&key.subject_public_key_info());

    let ca_4096 = build_exact_size_p256_ca(&key, 4096);
    assert_eq!(ca_4096.len(), 4096);
    let root_4096 = fingerprint_of(&ca_4096);
    let loaded = ClusterCa::load(&key_der, &ca_4096, root_4096, spki, NOW).unwrap();
    assert_eq!(loaded.cert_der().len(), 4096);

    let mut wrong_root = root_4096;
    wrong_root[0] ^= 1;
    assert_eq!(
        ClusterCa::load(&key_der, &ca_4096, wrong_root, spki, NOW).err(),
        Some(CustodyError::Context)
    );

    let ca_4097 = build_exact_size_p256_ca(&key, 4097);
    assert_eq!(ca_4097.len(), 4097);
    assert_eq!(
        ClusterCa::load(&key_der, &ca_4097, fingerprint_of(&ca_4097), spki, NOW).err(),
        Some(CustodyError::Context)
    );
}

#[test]
fn load_rejects_non_self_issued_ca_signed_by_own_key() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let key_der = key.serialize_der();
    let issuer_key = KeyPair::from_pkcs8_der_and_sign_algo(
        &key_der.clone().into(),
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
    .unwrap();
    let issuer = Issuer::new(valid_ca_params("Issuer CA"), issuer_key);
    let cert_der = valid_ca_params("Subject CA")
        .signed_by(&key, &issuer)
        .unwrap()
        .der()
        .to_vec();

    let (_, parsed) = X509Certificate::from_der(&cert_der).unwrap();
    assert_ne!(parsed.subject(), parsed.issuer());
    assert!(parsed.basic_constraints().unwrap().unwrap().value.ca);

    let root = fingerprint_of(&cert_der);
    let spki = fingerprint_of(&key.subject_public_key_info());
    assert_eq!(
        ClusterCa::load(&key_der, &cert_der, root, spki, NOW).err(),
        Some(CustodyError::Corrupt)
    );
    assert_eq!(
        ClusterCa::load(&key_der, &cert_der, root, [0; 32], NOW).err(),
        Some(CustodyError::Corrupt)
    );
}

#[test]
fn load_rejects_signature_algorithm_parameters_and_tbs_mismatch() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let key_der = key.serialize_der();
    let spki = fingerprint_of(&key.subject_public_key_info());
    let base_der = valid_ca_params("Arxcovo cluster CA")
        .self_signed(&key)
        .unwrap()
        .der()
        .to_vec();

    let outer = split_sequence_items(&base_der);
    assert_eq!(outer.len(), 3);
    let mut tbs_items = split_sequence_items(outer[0]);
    assert!(tbs_items.len() >= 7);
    // TBSCertificate item 2 is `signature AlgorithmIdentifier`.
    tbs_items[2] = ECDSA_P256_SHA256_WITH_NULL;
    let patched_tbs = der_tlv(0x30, &tbs_items.concat());

    // Case A: both TBS signature and outer signatureAlgorithm carry NULL params
    // (tbs.signature == signature_algorithm, but parameters.is_some()).
    let both_null = resign_der_cert(&patched_tbs, ECDSA_P256_SHA256_WITH_NULL, &key);
    let (rest, parsed_a) = X509Certificate::from_der(&both_null).unwrap();
    assert!(rest.is_empty());
    assert!(parsed_a.signature_algorithm.parameters.is_some());
    assert_eq!(
        parsed_a.tbs_certificate.signature,
        parsed_a.signature_algorithm
    );
    let root_a = fingerprint_of(&both_null);
    assert_eq!(
        ClusterCa::load(&key_der, &both_null, root_a, spki, NOW).err(),
        Some(CustodyError::Corrupt)
    );
    assert_eq!(
        ClusterCa::load(&key_der, &both_null, root_a, [0; 32], NOW).err(),
        Some(CustodyError::Corrupt)
    );

    // Case B: outer signatureAlgorithm has no params, while TBS signature carries
    // NULL params (parameters.is_none(), but tbs.signature != signature_algorithm).
    let tbs_mismatch = resign_der_cert(&patched_tbs, outer[1], &key);
    let (rest, parsed_b) = X509Certificate::from_der(&tbs_mismatch).unwrap();
    assert!(rest.is_empty());
    assert!(parsed_b.signature_algorithm.parameters.is_none());
    assert_ne!(
        parsed_b.tbs_certificate.signature,
        parsed_b.signature_algorithm
    );
    let root_b = fingerprint_of(&tbs_mismatch);
    assert_eq!(
        ClusterCa::load(&key_der, &tbs_mismatch, root_b, spki, NOW).err(),
        Some(CustodyError::Corrupt)
    );
    assert_eq!(
        ClusterCa::load(&key_der, &tbs_mismatch, root_b, [0; 32], NOW).err(),
        Some(CustodyError::Corrupt)
    );
}

#[test]
fn load_rejects_non_p256_spki_curve_before_key_mismatch() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let key_der = key.serialize_der();
    let base_der = valid_ca_params("Arxcovo cluster CA")
        .self_signed(&key)
        .unwrap()
        .der()
        .to_vec();

    let outer = split_sequence_items(&base_der);
    let mut tbs_items = split_sequence_items(outer[0]);
    // TBSCertificate item 6 is `subjectPublicKeyInfo`.
    let spki_items = split_sequence_items(tbs_items[6]);
    assert_eq!(spki_items.len(), 2);
    // Keep the exact P-256 public key BIT STRING so raw ring signature verification
    // would succeed if the curve-OID check were bypassed, while replacing the curve
    // parameter OID with secp384r1 (`1.3.132.0.34`).
    let patched_spki = der_tlv(0x30, &[EC_PUBKEY_P384_ALG_ID, spki_items[1]].concat());
    tbs_items[6] = &patched_spki;
    let patched_tbs = der_tlv(0x30, &tbs_items.concat());
    let cert_der = resign_der_cert(&patched_tbs, outer[1], &key);

    let (rest, parsed) = X509Certificate::from_der(&cert_der).unwrap();
    assert!(rest.is_empty());
    assert_eq!(
        parsed.public_key().algorithm.algorithm.to_id_string(),
        "1.2.840.10045.2.1"
    );
    assert_eq!(
        parsed
            .public_key()
            .algorithm
            .parameters
            .as_ref()
            .unwrap()
            .as_oid()
            .unwrap()
            .to_id_string(),
        "1.3.132.0.34"
    );
    assert_eq!(
        ClusterCa::load(
            &key_der,
            &cert_der,
            fingerprint_of(&cert_der),
            fingerprint_of(parsed.public_key().raw),
            NOW,
        )
        .err(),
        Some(CustodyError::Corrupt)
    );
}

#[test]
fn load_rejects_ca_with_subject_alternative_name() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let key_der = key.serialize_der();
    let spki = fingerprint_of(&key.subject_public_key_info());
    let mut params = valid_ca_params("Arxcovo cluster CA");
    params.subject_alt_names = vec![SanType::DnsName("ca.invalid".try_into().unwrap())];
    let cert_der = params.self_signed(&key).unwrap().der().to_vec();

    let (_, parsed) = X509Certificate::from_der(&cert_der).unwrap();
    assert!(parsed.subject_alternative_name().unwrap().is_some());

    let root = fingerprint_of(&cert_der);
    assert_eq!(
        ClusterCa::load(&key_der, &cert_der, root, spki, NOW).err(),
        Some(CustodyError::Corrupt)
    );
    assert_eq!(
        ClusterCa::load(&key_der, &cert_der, root, [0; 32], NOW).err(),
        Some(CustodyError::Corrupt)
    );
}

#[test]
fn sign_leaf_serial_top_bits_are_always_01_across_repeated_signs() {
    let key = KeyPair::generate().unwrap();
    let request = CertificateParams::default()
        .serialize_request(&key)
        .unwrap();
    let csr = ProvenCsr::parse(request.der()).unwrap();
    let ticket = test_ticket(csr.digest());
    let ca = ClusterCa::ephemeral([1; 16], NOW);

    for _ in 0..64 {
        let der = ca.sign_leaf(&ticket, &csr, NOW).unwrap();
        let (rest, leaf) = X509Certificate::from_der(&der).unwrap();
        assert!(rest.is_empty());
        assert_eq!(leaf.raw_serial().len(), 16);
        assert_eq!(leaf.raw_serial()[0] & 0xc0, 0x40);
    }
}

#[test]
fn sign_leaf_enforces_exact_max_csr_output_size_boundary() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let request = CertificateParams::default()
        .serialize_request(&key)
        .unwrap();
    let csr = ProvenCsr::parse(request.der()).unwrap();
    let ticket = test_ticket(csr.digest());

    let ca_exact = build_leaf_size_fixture(super::super::MAX_CSR, &csr);
    let leaf_exact = ca_exact.sign_leaf(&ticket, &csr, NOW).unwrap();
    assert_eq!(leaf_exact.len(), super::super::MAX_CSR);

    let ca_over = build_leaf_size_fixture(super::super::MAX_CSR + 1, &csr);
    assert_eq!(ca_over.sign_leaf(&ticket, &csr, NOW), Err(IssueError::Sign));
}
