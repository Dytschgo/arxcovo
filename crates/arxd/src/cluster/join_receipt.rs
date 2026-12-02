//! Public consistency only. The caller supplies trusted history separately;
//! certificate validation neither authenticates that history nor unseals a key.
#![allow(dead_code)]
use super::{
    enrollment::{ClusterId, KeyDigest, NodeId},
    pki::verify::{PeerVerifier, VerifyRefusal},
    state_store::LogPos,
};
use rustls::{
    pki_types::{CertificateDer, UnixTime},
    server::danger::ClientCertVerifier,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "role", deny_unknown_fields)]
pub(super) enum Origin {
    #[serde(rename = "founder")]
    Found { term: u64, leader: u64, index: u64 },
    #[serde(rename = "joiner")]
    Redeem {
        term: u64,
        leader: u64,
        index: u64,
        anchors: Vec<(u64, [u8; 32])>,
    },
}
impl Origin {
    pub(super) fn position(&self) -> LogPos {
        let (term, leader, index) = match self {
            Self::Found {
                term,
                leader,
                index,
            }
            | Self::Redeem {
                term,
                leader,
                index,
                ..
            } => (*term, *leader, *index),
        };
        LogPos {
            term,
            leader,
            index,
        }
    }
    pub(super) fn founder(&self) -> bool {
        matches!(self, Self::Found { .. })
    }
    fn valid(&self, node: u64) -> bool {
        if self.position().index > i64::MAX as u64 {
            return false;
        }
        match self {
            Self::Found { .. } => node == 1,
            Self::Redeem { anchors, .. } => {
                node >= 2
                    && (1..=16).contains(&anchors.len())
                    && anchors.iter().all(|(n, _)| *n != 0 && *n != node)
                    && anchors.windows(2).all(|w| w[0].0 < w[1].0)
            }
        }
    }
}
/// Constructed by the trusted caller, never by decoding an identity record.
pub(super) struct ExpectedIdentity {
    pub cluster: ClusterId,
    pub node: NodeId,
    pub key: KeyDigest,
    pub ca: [u8; 32],
    pub origin: Origin,
}
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PublicIdentity {
    version: u8,
    cluster: ClusterId,
    node: u64,
    key: [u8; 32],
    ca: [u8; 32],
    origin: Origin,
    leaf: Vec<u8>,
    artifact: String,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) struct InvalidIdentity;
pub(super) fn basename(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !matches!(
            s.to_ascii_uppercase().as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
}
impl PublicIdentity {
    /// Public consistency assembly only; confers no issuance or restart authority.
    pub(super) fn assemble(
        expected: &ExpectedIdentity,
        leaf: &[u8],
    ) -> Result<Vec<u8>, InvalidIdentity> {
        let record = Self {
            version: 1,
            cluster: expected.cluster,
            node: expected.node.get(),
            key: *expected.key.as_bytes(),
            ca: expected.ca,
            origin: expected.origin.clone(),
            leaf: leaf.to_vec(),
            artifact: "member-key".into(),
        };
        let bytes = serde_json::to_vec(&record).map_err(|_| InvalidIdentity)?;
        Self::decode(&bytes)?;
        Ok(bytes)
    }
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, InvalidIdentity> {
        if bytes.len() > 8192 {
            return Err(InvalidIdentity);
        }
        let record: Self = serde_json::from_slice(bytes).map_err(|_| InvalidIdentity)?;
        if record.version != 1
            || !record.origin.valid(record.node)
            || !basename(&record.artifact)
            || record.leaf.is_empty()
            || record.leaf.len() > 4096
        {
            return Err(InvalidIdentity);
        }
        Ok(record)
    }
    pub(super) fn leaf(&self) -> &[u8] {
        &self.leaf
    }
    pub(super) fn artifact(&self) -> &str {
        &self.artifact
    }
    pub(super) fn verify(
        &self,
        expected: &ExpectedIdentity,
        root: &[u8],
        now: UnixTime,
    ) -> Result<(), InvalidIdentity> {
        if root.is_empty()
            || root.len() > 4096
            || self.cluster != expected.cluster
            || self.node != expected.node.get()
            || self.key != *expected.key.as_bytes()
            || self.ca != expected.ca
            || self.origin != expected.origin
            || !expected.origin.valid(expected.node.get())
            || Sha256::digest(root).as_slice() != expected.ca
        {
            return Err(InvalidIdentity);
        }
        let cluster = expected.cluster;
        let node = expected.node;
        let key = expected.key;
        let verifier = PeerVerifier::new(
            CertificateDer::from(root.to_vec()),
            cluster,
            Arc::new(move |c, n, k| {
                if (c, n, k) == (cluster, node, key) {
                    Ok(())
                } else {
                    Err(VerifyRefusal::KeyMismatch)
                }
            }),
        )
        .map_err(|_| InvalidIdentity)?
        .server();
        verifier
            .verify_client_cert(&CertificateDer::from(self.leaf.as_slice()), &[], now)
            .map_err(|_| InvalidIdentity)?;
        Ok(())
    }
}

#[cfg(test)]
pub(in crate::cluster) mod tests {
    use super::*;
    use rcgen::{
        CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
    };
    #[test]
    fn non_authorizing_assembly_preserves_v1_and_bounds() {
        let (bytes, _, expected) = fixture(
            1,
            Origin::Found {
                term: 1,
                leader: 1,
                index: 2,
            },
        );
        let mut record = PublicIdentity::decode(&bytes).unwrap();
        assert_eq!(record.artifact(), "sealed-key");
        record.artifact = "member-key".into();
        let encoded = PublicIdentity::assemble(&expected, record.leaf()).unwrap();
        assert_eq!(PublicIdentity::decode(&encoded).unwrap(), record);
        assert!(PublicIdentity::assemble(&expected, &[]).is_err());
        assert!(PublicIdentity::assemble(&expected, &[255; 4096]).is_err());
        assert!(PublicIdentity::assemble(&expected, &[1; 4097]).is_err());
    }
    pub(in crate::cluster) fn fixture(
        node: u64,
        origin: Origin,
    ) -> (Vec<u8>, Vec<u8>, ExpectedIdentity) {
        fixture_with_ca(node, origin, |params| {
            (params, KeyPair::generate().unwrap())
        })
    }

    fn fixture_with_ca(
        node: u64,
        origin: Origin,
        configure_ca: impl FnOnce(CertificateParams) -> (CertificateParams, KeyPair),
    ) -> (Vec<u8>, Vec<u8>, ExpectedIdentity) {
        use rcgen::PublicKeyData;

        let now = time::OffsetDateTime::now_utc();
        let mut p = CertificateParams::default();
        p.not_before = now - time::Duration::days(1);
        p.not_after = now + time::Duration::days(2);
        p.is_ca = IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let (p, ca_key) = configure_ca(p);
        let ca = p.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(p, ca_key);
        let key = KeyPair::generate().unwrap();
        let digest = KeyDigest::of_spki(&key.subject_public_key_info()).unwrap();
        let n = NodeId::new(node).unwrap();
        let mut p = CertificateParams::default();
        p.not_before = now - time::Duration::days(1);
        p.not_after = now + time::Duration::days(1);
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        p.subject_alt_names = vec![SanType::URI(
            crate::cluster::pki::node_uri([1; 16], n)
                .try_into()
                .unwrap(),
        )];
        let leaf = p.signed_by(&key, &issuer).unwrap();
        let root = ca.der().to_vec();
        let fingerprint = Sha256::digest(&root).into();
        let record = PublicIdentity {
            version: 1,
            cluster: [1; 16],
            node,
            key: *digest.as_bytes(),
            ca: fingerprint,
            origin: origin.clone(),
            leaf: leaf.der().to_vec(),
            artifact: "sealed-key".into(),
        };
        (
            serde_json::to_vec(&record).unwrap(),
            root,
            ExpectedIdentity {
                cluster: [1; 16],
                node: n,
                key: digest,
                ca: fingerprint,
                origin,
            },
        )
    }
    fn now() -> UnixTime {
        UnixTime::now()
    }
    #[test]
    fn literal_v1_public_role_codec_fixtures() {
        // Handwritten wire fixtures, independent of fixture() and Serialize.
        // The leaf is deliberately opaque here: certificate verification has
        // separate real-certificate coverage and is not claimed by this test.
        const FOUNDER: &[u8] = br#"{"version":1,"cluster":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],"node":1,"key":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"ca":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],"origin":{"role":"founder","term":7,"leader":1,"index":11},"leaf":[48,0],"artifact":"sealed-key"}"#;
        const JOINER: &[u8] = br#"{"version":1,"cluster":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],"node":2,"key":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"ca":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],"origin":{"role":"joiner","term":7,"leader":1,"index":13,"anchors":[[1,[9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9]]]},"leaf":[48,0],"artifact":"sealed-key"}"#;
        for (bytes, node, origin) in [
            (
                FOUNDER,
                1,
                Origin::Found {
                    term: 7,
                    leader: 1,
                    index: 11,
                },
            ),
            (
                JOINER,
                2,
                Origin::Redeem {
                    term: 7,
                    leader: 1,
                    index: 13,
                    anchors: vec![(1, [9; 32])],
                },
            ),
        ] {
            let expected = PublicIdentity {
                version: 1,
                cluster: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
                node,
                key: [0; 32],
                ca: [3; 32],
                origin,
                leaf: vec![48, 0],
                artifact: "sealed-key".into(),
            };
            let decoded = PublicIdentity::decode(bytes).unwrap();
            assert_eq!(decoded, expected);
            assert_eq!(decoded.origin.founder(), node == 1);
            assert_eq!(serde_json::to_vec(&expected).unwrap(), bytes);
        }
    }
    pub(in crate::cluster) fn different_key(key: KeyDigest) -> KeyDigest {
        [b"wrong-key", b"other-key"]
            .into_iter()
            .map(|bytes| KeyDigest::of_spki(bytes).unwrap())
            .find(|other| *other != key)
            .unwrap()
    }

    #[test]
    fn public_roles_crypto_and_trusted_history() {
        for (n, origin) in [
            (
                1,
                Origin::Found {
                    term: 1,
                    leader: 1,
                    index: 1,
                },
            ),
            (
                2,
                Origin::Redeem {
                    term: 1,
                    leader: 1,
                    index: 3,
                    anchors: vec![(1, [9; 32])],
                },
            ),
        ] {
            let (bytes, root, mut expected) = fixture(n, origin);
            let record = PublicIdentity::decode(&bytes).unwrap();
            record.verify(&expected, &root, now()).unwrap();
            expected.cluster = [2; 16];
            assert!(record.verify(&expected, &root, now()).is_err());
            expected.cluster = [1; 16];
            let key = expected.key;
            expected.key = different_key(key);
            assert!(record.verify(&expected, &root, now()).is_err());
            expected.key = key;
            expected.ca[0] ^= 1;
            assert!(record.verify(&expected, &root, now()).is_err());
            expected.ca = record.ca;
            if n == 2 {
                let old = expected.origin.clone();
                expected.origin = Origin::Redeem {
                    term: 1,
                    leader: 1,
                    index: 3,
                    anchors: vec![(1, [8; 32])],
                };
                assert!(record.verify(&expected, &root, now()).is_err());
                expected.origin = old;
                // Shape and trusted tuple agree; the actual sole SAN is still N2.
                let mut wrong_san = PublicIdentity::decode(&bytes).unwrap();
                wrong_san.node = 3;
                expected.node = NodeId::new(3).unwrap();
                assert!(wrong_san.verify(&expected, &root, now()).is_err());
                expected.node = NodeId::new(2).unwrap();
            }
            let mut bad = PublicIdentity::decode(&bytes).unwrap();
            bad.leaf[30] ^= 1;
            assert!(bad.verify(&expected, &root, now()).is_err());
            expected.origin = if n == 1 {
                Origin::Redeem {
                    term: 1,
                    leader: 1,
                    index: 1,
                    anchors: vec![(2, [8; 32])],
                }
            } else {
                Origin::Redeem {
                    term: 1,
                    leader: 1,
                    index: 4,
                    anchors: vec![(1, [9; 32])],
                }
            };
            assert!(record.verify(&expected, &root, now()).is_err());
        }
    }
    #[test]
    fn closed_codec_and_basename_refusals() {
        let (bytes, _, _) = fixture(
            2,
            Origin::Redeem {
                term: 1,
                leader: 1,
                index: 3,
                anchors: vec![(1, [9; 32])],
            },
        );
        for mutation in ["version", "artifact", "node", "origin", "unknown"] {
            let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            match mutation {
                "version" => v[mutation] = 2.into(),
                "artifact" => v[mutation] = "../key".into(),
                "node" => v[mutation] = 1.into(),
                "origin" => v["origin"]["anchors"] = serde_json::json!([[2, vec![0; 32]]]),
                _ => v[mutation] = true.into(),
            }
            assert!(
                PublicIdentity::decode(&serde_json::to_vec(&v).unwrap()).is_err(),
                "{mutation}"
            );
        }
        let mut trailing = bytes.clone();
        trailing.extend(b"x");
        assert!(PublicIdentity::decode(&trailing).is_err());
        assert!(PublicIdentity::decode(&vec![b' '; 8193]).is_err());
        for s in ["", ".", "..", "x:y", "x/y", "x\\y", "CON", "LPT9"] {
            assert!(!basename(s));
        }
        assert!(basename("sealed-key_01"));
    }

    #[test]
    fn decode_requires_a_signed_log_index_and_canonical_joiner_anchors() {
        let (bytes, _, _) = fixture(
            18,
            Origin::Redeem {
                term: 7,
                leader: 1,
                index: 13,
                anchors: vec![(1, [9; 32])],
            },
        );
        let mut record = PublicIdentity::decode(&bytes).unwrap();
        let decode =
            |record: &PublicIdentity| PublicIdentity::decode(&serde_json::to_vec(record).unwrap());

        for (index, valid) in [(i64::MAX as u64, true), (i64::MAX as u64 + 1, false)] {
            record.origin = Origin::Redeem {
                term: 7,
                leader: 1,
                index,
                anchors: vec![(1, [9; 32])],
            };
            assert_eq!(decode(&record).is_ok(), valid, "log index {index}");
        }

        let sixteen = (1..=16).map(|node| (node, [9; 32])).collect::<Vec<_>>();
        let seventeen = (1..=17).map(|node| (node, [9; 32])).collect::<Vec<_>>();
        for (anchors, valid, case) in [
            (sixteen, true, "maximum"),
            (seventeen, false, "over maximum"),
            (vec![], false, "missing"),
            (vec![(0, [9; 32])], false, "zero node"),
            (vec![(18, [9; 32])], false, "own node"),
            (vec![(1, [9; 32]), (1, [8; 32])], false, "repeated node"),
            (vec![(2, [9; 32]), (1, [8; 32])], false, "descending nodes"),
            (vec![(1, [9; 32]), (2, [8; 32])], true, "ascending nodes"),
        ] {
            record.origin = Origin::Redeem {
                term: 7,
                leader: 1,
                index: 13,
                anchors,
            };
            assert_eq!(decode(&record).is_ok(), valid, "{case} anchors");
        }
    }

    #[test]
    fn decode_caps_the_record_even_with_valid_trailing_whitespace() {
        let (mut bytes, _, _) = fixture(
            1,
            Origin::Found {
                term: 7,
                leader: 1,
                index: 11,
            },
        );
        let record = PublicIdentity::decode(&bytes).unwrap();
        bytes.resize(8192, b' ');
        assert_eq!(PublicIdentity::decode(&bytes).unwrap(), record);
        bytes.push(b' ');
        assert!(serde_json::from_slice::<PublicIdentity>(&bytes).is_ok());
        assert_eq!(PublicIdentity::decode(&bytes), Err(InvalidIdentity));
    }

    #[test]
    fn verify_binds_each_declared_identity_field_and_the_root_fingerprint() {
        let (bytes, root, mut expected) = fixture(
            2,
            Origin::Redeem {
                term: 7,
                leader: 1,
                index: 13,
                anchors: vec![(1, [9; 32])],
            },
        );
        let now = now();
        let record = PublicIdentity::decode(&bytes).unwrap();
        assert_eq!(record.verify(&expected, &root, now), Ok(()));

        // Keep the certificate and trusted tuple valid so their checks
        // cannot mask a mismatch in the persisted receipt.
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let mut other_ca = expected.ca;
        other_ca[0] ^= 1;
        for (field, alternate) in [
            ("cluster", serde_json::to_value([2_u8; 16]).unwrap()),
            ("node", serde_json::json!(3)),
            (
                "key",
                serde_json::json!(different_key(expected.key).as_bytes()),
            ),
            ("ca", serde_json::json!(other_ca)),
        ] {
            let mut altered = value.clone();
            altered[field] = alternate;
            let record = PublicIdentity::decode(&serde_json::to_vec(&altered).unwrap()).unwrap();
            assert_eq!(
                record.verify(&expected, &root, now),
                Err(InvalidIdentity),
                "{field}"
            );
        }

        // The trusted tuple and persisted receipt now agree about the hash.
        // The original, otherwise valid CA still has to match that hash.
        let mut record = record;
        record.ca = other_ca;
        expected.ca = other_ca;
        assert_eq!(record.verify(&expected, &root, now), Err(InvalidIdentity));
    }

    #[test]
    fn verify_caps_a_valid_ca_certificate_at_4096_bytes() {
        fn padding_extension(padding: u16) -> rcgen::CustomExtension {
            // DER OCTET STRING with a two-byte length.
            let [high, low] = padding.to_be_bytes();
            let mut content = vec![0x04, 0x82, high, low];
            content.resize(4 + usize::from(padding), 0);
            rcgen::CustomExtension::from_oid_content(&[1, 2, 3, 4], content)
        }

        let now = now();
        for (size, result) in [(4096, Ok(())), (4097, Err(InvalidIdentity))] {
            let (bytes, root, expected) = fixture_with_ca(
                1,
                Origin::Found {
                    term: 7,
                    leader: 1,
                    index: 11,
                },
                |mut params| {
                    // Ed25519 keeps the signature length fixed when padding changes.
                    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
                    let trial_padding = 3500;
                    params
                        .custom_extensions
                        .push(padding_extension(trial_padding));
                    let trial_size = params.self_signed(&key).unwrap().der().len();
                    let final_padding = size + usize::from(trial_padding) - trial_size;
                    *params.custom_extensions.last_mut().unwrap() =
                        padding_extension(u16::try_from(final_padding).unwrap());
                    (params, key)
                },
            );
            assert_eq!(root.len(), size);
            let record = PublicIdentity::decode(&bytes).unwrap();

            // Both roots can validate the leaf. The receipt size bound is
            // the only reason the larger, correctly pinned root is refused.
            PeerVerifier::new(
                CertificateDer::from(root.clone()),
                expected.cluster,
                Arc::new(|_, _, _| Ok(())),
            )
            .unwrap()
            .server()
            .verify_client_cert(&CertificateDer::from(record.leaf()), &[], now)
            .unwrap();

            assert_eq!(
                record.verify(&expected, &root, now),
                result,
                "root size {size}"
            );
        }
    }
}
