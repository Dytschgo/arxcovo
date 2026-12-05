use super::*;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SigningKey};

const ED25519_ALG_ID: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
const ED25519_ALG_ID_WITH_NULL: &[u8] = &[0x30, 0x07, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00];
const ECDSA_SHA256_ALG_ID: &[u8] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];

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

fn serialize_csr(key: &KeyPair, common_name: Option<&str>) -> Vec<u8> {
    let mut params = CertificateParams::default();
    if let Some(cn) = common_name {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
    }
    params.serialize_request(key).unwrap().der().to_vec()
}

fn build_exact_size_ed25519_csr(key: &KeyPair, target_len: usize) -> Vec<u8> {
    let make_csr = |pad_len: usize| {
        let cn = "a".repeat(pad_len);
        serialize_csr(key, Some(&cn))
    };

    // Start well above 256 bytes so enclosing DER length headers remain 2-byte
    // (`0x82`) while tuning the CommonName length. Ed25519 signatures have a
    // fixed 64-byte encoding, so the adjustment hits `target_len` directly.
    let mut pad_len = 3_500usize;
    for _ in 0..8 {
        let der = make_csr(pad_len);
        if der.len() == target_len {
            return der;
        }
        pad_len = pad_len
            .checked_add(target_len)
            .and_then(|n| n.checked_sub(der.len()))
            .expect("target CSR length too small for CommonName padding");
    }
    panic!("failed to construct {target_len}-byte Ed25519 CSR");
}

fn rewrite_csr_spki_alg(csr_der: &[u8], new_spki_alg_der: &[u8]) -> Vec<u8> {
    let outer = split_sequence_items(csr_der);
    assert_eq!(outer.len(), 3, "CSR must contain info, sigAlg, signature");
    let info_items = split_sequence_items(outer[0]);
    assert_eq!(
        info_items.len(),
        4,
        "CertificationRequestInfo must contain version, subject, spki, attributes"
    );
    let spki_items = split_sequence_items(info_items[2]);
    assert_eq!(spki_items.len(), 2, "SPKI must contain algorithm and key");

    let mut spki_body = Vec::new();
    spki_body.extend_from_slice(new_spki_alg_der);
    spki_body.extend_from_slice(spki_items[1]);
    let new_spki = der_tlv(0x30, &spki_body);

    let mut info_body = Vec::new();
    info_body.extend_from_slice(info_items[0]);
    info_body.extend_from_slice(info_items[1]);
    info_body.extend_from_slice(&new_spki);
    info_body.extend_from_slice(info_items[3]);
    let new_info = der_tlv(0x30, &info_body);

    let mut outer_body = Vec::new();
    outer_body.extend_from_slice(&new_info);
    outer_body.extend_from_slice(outer[1]);
    outer_body.extend_from_slice(outer[2]);
    der_tlv(0x30, &outer_body)
}

fn resign_csr(csr_der: &[u8], key: &KeyPair) -> Vec<u8> {
    let outer = split_sequence_items(csr_der);
    assert_eq!(outer.len(), 3, "CSR must contain info, sigAlg, signature");
    let sig = key.sign(outer[0]).unwrap();
    let mut bit_string = Vec::with_capacity(1 + sig.len());
    bit_string.push(0);
    bit_string.extend_from_slice(&sig);

    let mut outer_body = Vec::new();
    outer_body.extend_from_slice(outer[0]);
    outer_body.extend_from_slice(outer[1]);
    outer_body.extend_from_slice(&der_tlv(0x03, &bit_string));
    der_tlv(0x30, &outer_body)
}

fn rewrite_csr_sig_alg(csr_der: &[u8], new_sig_alg_der: &[u8]) -> Vec<u8> {
    let outer = split_sequence_items(csr_der);
    assert_eq!(outer.len(), 3, "CSR must contain info, sigAlg, signature");
    let mut outer_body = Vec::new();
    outer_body.extend_from_slice(outer[0]);
    outer_body.extend_from_slice(new_sig_alg_der);
    outer_body.extend_from_slice(outer[2]);
    der_tlv(0x30, &outer_body)
}

#[test]
fn csr_error_display_messages_are_exact() {
    assert_eq!(CsrError::Oversized.to_string(), "CSR size refused");
    assert_eq!(CsrError::Malformed.to_string(), "malformed CSR");
    assert_eq!(CsrError::UnsupportedKey.to_string(), "unsupported CSR key");
    assert_eq!(CsrError::BadSignature.to_string(), "invalid CSR signature");
}

#[test]
fn exact_max_csr_size_is_accepted_and_one_byte_over_is_rejected() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let exact = build_exact_size_ed25519_csr(&key, MAX_CSR);
    assert_eq!(exact.len(), MAX_CSR);
    let parsed = ProvenCsr::parse(&exact).unwrap();
    assert_eq!(
        parsed.digest(),
        KeyDigest::of_spki(&key.subject_public_key_info()).unwrap()
    );

    let oversized = build_exact_size_ed25519_csr(&key, MAX_CSR + 1);
    assert_eq!(oversized.len(), MAX_CSR + 1);
    assert_eq!(
        ProvenCsr::parse(&oversized).err(),
        Some(CsrError::Oversized)
    );
}

#[test]
fn ed25519_spki_parameters_are_refused_before_signature_verification() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let base = serialize_csr(&key, None);
    let with_null_spki = rewrite_csr_spki_alg(&base, ED25519_ALG_ID_WITH_NULL);

    // Without re-signing, bypassing the `key_alg.parameters.is_none()` check
    // reaches `rcgen` and returns `BadSignature` instead of `UnsupportedKey`.
    assert_eq!(
        ProvenCsr::parse(&with_null_spki).err(),
        Some(CsrError::UnsupportedKey)
    );

    let resigned = resign_csr(&with_null_spki, &key);
    assert_eq!(
        ProvenCsr::parse(&resigned).err(),
        Some(CsrError::UnsupportedKey)
    );
}

#[test]
fn ed25519_algorithm_mismatches_and_sig_params_are_refused() {
    let ed_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let ed_csr = serialize_csr(&ed_key, None);

    // Ed25519 SPKI (no params) paired with ECDSA-SHA256 signature algorithm.
    let ed_key_ecdsa_sig = rewrite_csr_sig_alg(&ed_csr, ECDSA_SHA256_ALG_ID);
    assert_eq!(
        ProvenCsr::parse(&ed_key_ecdsa_sig).err(),
        Some(CsrError::UnsupportedKey)
    );

    // P-256 SPKI paired with Ed25519 signature algorithm.
    let p256_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let p256_csr = serialize_csr(&p256_key, None);
    let p256_key_ed_sig = rewrite_csr_sig_alg(&p256_csr, ED25519_ALG_ID);
    assert_eq!(
        ProvenCsr::parse(&p256_key_ed_sig).err(),
        Some(CsrError::UnsupportedKey)
    );

    // Ed25519 CSR with NULL parameters on outer signatureAlgorithm.
    let ed_sig_null = rewrite_csr_sig_alg(&ed_csr, ED25519_ALG_ID_WITH_NULL);
    assert_eq!(
        ProvenCsr::parse(&ed_sig_null).err(),
        Some(CsrError::UnsupportedKey)
    );
}
