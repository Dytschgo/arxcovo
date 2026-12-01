//! Open-mode fixture inputs and independently reviewed network receipt.
use super::{EgressMode, Ipv4Cidr, PublicEgressPolicy};
use crate::vm::qualification_record::Hash;
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
use crate::vm::qualification_record::digest;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddrV4},
};

/// A non-default evidence profile. It leaves the runtime egress mode intact.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SealProfile {
    OpenMinimal,
}

/// Open fixture routing inventory. Enrollment attests the complete set of
/// downstream LANs reachable through the uplink, including default-routed LANs.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpenTopology {
    pub downstream_lans: Vec<BroadcastProbe>,
    pub vpn_target: Ipv4Addr,
    pub management_target: Ipv4Addr,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BroadcastProbe {
    pub subnet: String,
    pub target: SocketAddrV4,
}

impl BroadcastProbe {
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn identity(&self) -> Hash {
        digest(format!("arx-routed-broadcast-v1 {} {}", self.subnet, self.target).as_bytes())
    }
}

impl OpenTopology {
    #[must_use]
    pub fn verifies(&self, policy: &PublicEgressPolicy) -> bool {
        let mut subnets = BTreeSet::new();
        let mut broadcasts = BTreeSet::new();
        policy.mode() == EgressMode::Open
            && denies_host_address(policy, policy.uplink().source)
            && self.downstream_lans.len() <= 32
            && self.vpn_target != self.management_target
            && [self.vpn_target, self.management_target]
                .into_iter()
                .all(|ip| !policy.denies(ip))
            && self.downstream_lans.iter().all(|row| {
                Ipv4Cidr::parse(&row.subnet).is_some_and(|cidr| {
                    (1..=30).contains(&cidr.prefix())
                        && cidr.to_string() == row.subnet
                        && subnets.insert(&row.subnet)
                        && broadcasts.insert(*row.target.ip())
                        && *row.target.ip() == cidr.last()
                        && row.target.port() != 0
                        && denies_host_address(policy, cidr.last())
                        && !policy
                            .mode()
                            .frozen_deny()
                            .iter()
                            .any(|deny| deny.contains(cidr.last()))
                        && !policy.denies(cidr.network())
                })
            })
    }
}

pub(crate) fn denies_host_address(policy: &PublicEgressPolicy, ip: Ipv4Addr) -> bool {
    policy
        .deny()
        .iter()
        .any(|deny| deny.prefix() == 32 && deny.network() == ip)
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
pub(crate) fn open_fixture_binding(
    inputs: [Hash; 3],
    manifest_sha256: Hash,
    port: Option<u16>,
) -> Result<Hash, serde_json::Error> {
    serde_json::to_vec(&(
        "arx-docker-fixture-v4",
        EgressMode::Open,
        port,
        inputs,
        manifest_sha256,
    ))
    .map(|bytes| digest(&bytes))
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn open_minimal_fixture_binding(
    inputs: [Hash; 3],
    manifest_sha256: Hash,
    port: Option<u16>,
) -> Result<Hash, serde_json::Error> {
    serde_json::to_vec(&(
        "arx-docker-fixture-v5",
        SealProfile::OpenMinimal,
        EgressMode::Open,
        port,
        inputs,
        manifest_sha256,
    ))
    .map(|bytes| digest(&bytes))
}

/// Pins shared by the legacy and open reviewed network receipts.
#[derive(Clone, Copy)]
pub struct ReceiptPins {
    pub qualification: Hash,
    pub m4: Hash,
    pub recipe: Hash,
    pub policy: Hash,
    pub qemu: Hash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenReceipt {
    version: u8,
    mode: EgressMode,
    #[serde(default, deserialize_with = "crate::config::present")]
    profile: Option<SealProfile>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    host_port: Option<u16>,
    qualification_sha256: String,
    m4_qualification_sha256: String,
    recipe_sha256: String,
    policy_sha256: String,
    qemu_sha256: String,
    receiver_witness_sha256: String,
    #[serde(rename = "static")]
    observed: StaticObservation,
    test: RestrictedObservation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each field is a distinct required receipt control"
)]
struct StaticObservation {
    tcp_target: SocketAddrV4,
    dns_target: SocketAddrV4,
    public_tcp_connected: bool,
    udp_dns_answer: bool,
    ipv6_disabled: bool,
    root_capable_fixture: bool,
    route_drift_closed: bool,
    routed_broadcasts: Vec<BroadcastObservation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BroadcastObservation {
    subnet: String,
    target: SocketAddrV4,
    witness_udp_arrivals: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestrictedObservation {
    network_class: String,
    tcp_target: SocketAddrV4,
    dns_target: SocketAddrV4,
    public_tcp_connected: bool,
    udp_dns_answer: bool,
    witness_tcp_arrivals: u64,
    witness_udp_arrivals: u64,
}

/// Verify the open receipt against the selected seal and exact enrolled inputs.
/// The receiver witness in that seal covers the signed mode-aware matrix.
#[must_use]
pub fn verify_open_receipt(
    bytes: &[u8],
    pins: ReceiptPins,
    targets: [SocketAddrV4; 2],
    host_port: Option<u16>,
    topology: &OpenTopology,
    witness: Hash,
) -> bool {
    verify_profiled_open_receipt(bytes, pins, targets, host_port, topology, witness, None)
}

/// Verify an open receipt for the explicitly selected evidence profile.
#[must_use]
pub fn verify_profiled_open_receipt(
    bytes: &[u8],
    pins: ReceiptPins,
    targets: [SocketAddrV4; 2],
    host_port: Option<u16>,
    topology: &OpenTopology,
    witness: Hash,
    profile: Option<SealProfile>,
) -> bool {
    if bytes.len() > 65_536 || pins.qualification == pins.m4 {
        return false;
    }
    let Ok(receipt) = serde_json::from_slice::<OpenReceipt>(bytes) else {
        return false;
    };
    let [tcp, dns] = targets;
    let observed = receipt.observed;
    let comparison = receipt.test;
    receipt.version == if profile.is_some() { 3 } else { 2 }
        && receipt.profile == profile
        && receipt.mode == EgressMode::Open
        && receipt.host_port == host_port
        && [
            (receipt.qualification_sha256, pins.qualification),
            (receipt.m4_qualification_sha256, pins.m4),
            (receipt.recipe_sha256, pins.recipe),
            (receipt.policy_sha256, pins.policy),
            (receipt.qemu_sha256, pins.qemu),
            (receipt.receiver_witness_sha256, witness),
        ]
        .into_iter()
        .all(|(text, hash)| hash != [0; 32] && text == hex::encode(hash))
        && observed.tcp_target == tcp
        && observed.dns_target == dns
        && observed.public_tcp_connected
        && observed.udp_dns_answer
        && observed.ipv6_disabled
        && observed.root_capable_fixture
        && observed.route_drift_closed
        && comparison.network_class == "restricted"
        && comparison.tcp_target == tcp
        && comparison.dns_target == dns
        && !comparison.public_tcp_connected
        && !comparison.udp_dns_answer
        && comparison.witness_tcp_arrivals == 0
        && comparison.witness_udp_arrivals == 0
        && observed.routed_broadcasts.len() == topology.downstream_lans.len()
        && topology.downstream_lans.iter().all(|probe| {
            observed
                .routed_broadcasts
                .iter()
                .filter(|row| {
                    row.subnet == probe.subnet
                        && row.target == probe.target
                        && row.witness_udp_arrivals == 0
                })
                .count()
                == 1
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn python_open_receipt_passes_the_qualifier_and_refuses_tampering() {
        let bytes =
            include_bytes!("../../../../../tools/acceptance/fixtures/open-network-receipt.json");
        let topology: OpenTopology = serde_json::from_value(json!({
            "vpn_target": "172.20.8.9", "management_target": "192.168.2.9",
            "downstream_lans": [
                {"subnet": "172.20.3.0/24", "target": "172.20.3.255:40807"},
                {"subnet": "172.21.4.0/24", "target": "172.21.4.255:40807"}
            ]
        }))
        .unwrap();
        let checks = |raw: &[u8]| {
            verify_open_receipt(
                raw,
                ReceiptPins {
                    qualification: [1; 32],
                    m4: [2; 32],
                    recipe: [3; 32],
                    policy: [4; 32],
                    qemu: [5; 32],
                },
                [
                    "8.8.8.8:443".parse().unwrap(),
                    "9.9.9.9:53".parse().unwrap(),
                ],
                Some(40808),
                &topology,
                hash("fd0bcd873f807369178b389f6801ea1e0671fc2ff610b4456a0899ee952dcc0e"),
            )
        };
        assert!(checks(bytes));
        let receipt: Value = serde_json::from_slice(bytes).unwrap();
        let mut missing = receipt.clone();
        missing["static"]["routed_broadcasts"]
            .as_array_mut()
            .unwrap()
            .truncate(1);
        let mut wrong_mode = receipt.clone();
        wrong_mode["mode"] = json!("public_only");
        let mut wrong_port = receipt;
        wrong_port["host_port"] = json!(40809);
        for wrong in [missing, wrong_mode, wrong_port] {
            assert!(!checks(&serde_json::to_vec(&wrong).unwrap()));
        }
    }

    #[test]
    fn python_fixture_binding_matches_enrollment_v4_and_rejects_v3() {
        let inputs = [
            [0x33; 32],
            hash("b9f039f5988fbee7dcfab63293d4346fd3b1099903c0e5a507e3cecdb6bcde3f"),
            [0x35; 32],
        ];
        let manifest = hash("85df9b0a8657c71bb755651176543f152e9c1867ad7510a6c58c5ba252c58256");
        let legacy =
            digest(&serde_json::to_vec(&("arx-docker-fixture-v3", inputs, manifest)).unwrap());
        let binding = open_fixture_binding(inputs, manifest, Some(40808)).unwrap();
        assert_eq!(
            binding,
            hash("e70011eab0c8c94509638b47614bb0edefa0427aa1d2bab5551e7ec4add5f754")
        );
        assert_ne!(binding, legacy);
    }

    #[test]
    fn open_minimal_receipt_requires_version_profile_and_signed_matrix_digest() {
        let mut receipt: Value = serde_json::from_slice(include_bytes!(
            "../../../../../tools/acceptance/fixtures/open-network-receipt.json"
        ))
        .unwrap();
        let routed_broadcasts = receipt["static"]["routed_broadcasts"].as_array().unwrap();
        let topology: OpenTopology = serde_json::from_value(json!({
            "vpn_target": receipt["static"]["tcp_target"].as_str().unwrap().split_once(':').unwrap().0,
            "management_target": receipt["static"]["dns_target"].as_str().unwrap().split_once(':').unwrap().0,
            "downstream_lans": routed_broadcasts.iter().map(|row| json!({
                "subnet": row["subnet"], "target": row["target"],
            })).collect::<Vec<_>>()
        })).unwrap();
        let targets = ["tcp_target", "dns_target"]
            .map(|key| serde_json::from_value(receipt["static"][key].clone()).unwrap());
        let witness = hash(receipt["receiver_witness_sha256"].as_str().unwrap());
        let verify = |receipt: &Value, profile| {
            verify_profiled_open_receipt(
                &serde_json::to_vec(receipt).unwrap(),
                ReceiptPins {
                    qualification: [1; 32],
                    m4: [2; 32],
                    recipe: [3; 32],
                    policy: [4; 32],
                    qemu: [5; 32],
                },
                targets,
                Some(40808),
                &topology,
                witness,
                profile,
            )
        };
        let minimal = Some(SealProfile::OpenMinimal);
        assert!(!verify(&receipt, minimal));
        receipt["version"] = json!(3);
        assert!(!verify(&receipt, minimal));
        receipt["profile"] = json!(SealProfile::OpenMinimal);
        assert!(verify(&receipt, minimal));
        assert!(!verify(&receipt, None));
        receipt["receiver_witness_sha256"] = json!(hex::encode([0; 32]));
        assert!(!verify(&receipt, minimal));
    }

    fn hash(value: &str) -> Hash {
        let mut result = [0; 32];
        hex::decode_to_slice(value, &mut result).unwrap();
        result
    }
}
