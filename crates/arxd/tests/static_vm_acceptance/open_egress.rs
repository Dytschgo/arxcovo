#[cfg(test)]
use super::{EGRESS_MANIFEST, sample_plan_json, static_qualification_digest};
use super::{
    EgressMode, Failure, Ipv4Addr, PublicEgressPolicy, PublicEgressSpec, Result, SYNTHETIC_SUBNET,
    StaticPlan, check, is_public_ipv4, opaque_nonzero_hex, parse_ipv4_endpoint,
};
use arxd::vm::public_egress::qualification::{
    OpenTopology, ReceiptPins, SealProfile, verify_profiled_open_receipt,
};
use serde::Deserialize;
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OpenEgressSpec {
    pub(super) receiver_witness_sha256: String,
    #[serde(default, deserialize_with = "optional_profile")]
    pub(super) seal_profile: Option<SealProfile>,
    topology: OpenTopology,
}

fn optional_profile<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> std::result::Result<Option<SealProfile>, D::Error> {
    SealProfile::deserialize(value).map(Some)
}

impl PublicEgressSpec {
    pub(super) fn validate_denial_plan(&self) -> Result<()> {
        if let Some(open) = &self.open {
            return check(
                self.denied_targets.is_empty()
                    && opaque_nonzero_hex(&open.receiver_witness_sha256, 64),
                "open_network_plan",
            );
        }
        check(
            (4..=32).contains(&self.denied_targets.len()),
            "denied_targets_bound",
        )?;
        let mut saw_gateway = false;
        let mut saw_dns_alias = false;
        let mut saw_link_local = false;
        let mut saw_cgnat = false;
        let mut private_lan = false;
        let mut public_denied = std::collections::BTreeSet::new();
        for raw in &self.denied_targets {
            let endpoint =
                parse_ipv4_endpoint(raw).ok_or(Failure::Check("denied_target_format"))?;
            let ip = *endpoint.ip();
            private_lan |= ip.is_private() && !SYNTHETIC_SUBNET.contains(ip);
            if is_public_ipv4(ip) {
                public_denied.insert(ip);
            }
            if ip == Ipv4Addr::new(10, 0, 2, 2) {
                saw_gateway = true;
            }
            if ip == Ipv4Addr::new(10, 0, 2, 3) {
                saw_dns_alias = true;
            }
            if ip.octets()[0] == 169 && ip.octets()[1] == 254 {
                saw_link_local = true;
            }
            if ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1]) {
                saw_cgnat = true;
            }
        }
        check(
            saw_gateway
                && saw_dns_alias
                && saw_link_local
                && saw_cgnat
                && private_lan
                && public_denied.len() >= 2,
            "denied_targets_coverage",
        )?;

        Ok(())
    }
}

impl OpenEgressSpec {
    fn verify_receipt(&self, plan: &StaticPlan, bytes: &[u8]) -> Result<()> {
        let spec = &plan.public_egress;
        let hash = |raw| {
            let mut bytes = [0; 32];
            hex::decode_to_slice(raw, &mut bytes)
                .map_err(|_| Failure::Check("open_network_pin"))?;
            Ok(bytes)
        };
        let targets = [&spec.public_tcp_target, &spec.public_dns_target]
            .map(|raw| parse_ipv4_endpoint(raw).ok_or(Failure::Check("open_network_target")));
        let [tcp, dns] = targets;
        check(
            verify_profiled_open_receipt(
                bytes,
                ReceiptPins {
                    qualification: hash(&plan.qualification_sha256)?,
                    m4: hash(&plan.m4_qualification_sha256)?,
                    recipe: hash(&plan.static_vm.recipe_sha256)?,
                    policy: hash(&spec.policy_sha256)?,
                    qemu: hash(&spec.qemu_sha256)?,
                },
                [tcp?, dns?],
                None,
                &self.topology,
                hash(&self.receiver_witness_sha256)?,
                self.seal_profile,
            ),
            "open_network_receipt",
        )
    }
}

pub(super) fn verify_egress_policy_covers_plan(
    policy_bytes: &[u8],
    spec: &PublicEgressSpec,
) -> Result<PublicEgressPolicy> {
    let actual_sha = hex::encode(Sha256::digest(policy_bytes));
    if actual_sha != spec.policy_sha256 {
        return Err(Failure::EgressFenceMismatch("policy_sha256"));
    }
    let policy = PublicEgressPolicy::parse(policy_bytes)
        .map_err(|_| Failure::EgressFenceMismatch("policy_parse"))?;
    match &spec.open {
        Some(open)
            if policy.mode() != EgressMode::Open
                || policy.host_port().is_some()
                || !open.topology.verifies(&policy) =>
        {
            return Err(Failure::EgressFenceMismatch("open_policy"));
        }
        None if policy.mode() != EgressMode::PublicOnly || policy.host_port().is_some() => {
            return Err(Failure::EgressFenceMismatch("public_only_policy"));
        }
        _ => {}
    }
    for raw in &spec.denied_targets {
        let addr =
            parse_ipv4_endpoint(raw).ok_or(Failure::EgressFenceMismatch("denied_target_parse"))?;
        if !policy.denies(*addr.ip()) {
            return Err(Failure::EgressFenceMismatch("denied_target_uncovered"));
        }
    }
    let uplink = policy.uplink();
    for ip in [uplink.source, uplink.gateway] {
        if spec.open.is_none()
            && !spec
                .denied_targets
                .iter()
                .any(|raw| parse_ipv4_endpoint(raw).is_some_and(|ep| *ep.ip() == ip))
        {
            return Err(Failure::EgressFenceMismatch("uplink_witness_missing"));
        }
    }
    for raw in [&spec.public_tcp_target, &spec.public_dns_target] {
        let addr =
            parse_ipv4_endpoint(raw).ok_or(Failure::EgressFenceMismatch("public_target_parse"))?;
        if policy.denies(*addr.ip()) {
            return Err(Failure::EgressFenceMismatch("public_target_denied"));
        }
    }
    Ok(policy)
}

/// The owner pins the separately reviewed Design §2 receipt. A request sent by a UDP socket
/// alone is not a delivery witness. The qualification records replies and destination captures.
pub(super) fn verify_network_receipt(plan: &StaticPlan, bytes: &[u8]) -> Result<()> {
    check(
        bytes.len() <= 65_536 && hex::encode(Sha256::digest(bytes)) == plan.network_receipt_sha256,
        "network_receipt_pin",
    )?;
    if let Some(open) = &plan.public_egress.open {
        return open.verify_receipt(plan, bytes);
    }
    let r: Value =
        serde_json::from_slice(bytes).map_err(|_| Failure::Check("network_receipt_format"))?;
    let spec = &plan.public_egress;
    check(
        r["version"] == 1
            && r["qualification_sha256"] == plan.qualification_sha256
            && r["m4_qualification_sha256"] == plan.m4_qualification_sha256
            && r["recipe_sha256"] == plan.static_vm.recipe_sha256
            && r["policy_sha256"] == spec.policy_sha256
            && r["qemu_sha256"] == spec.qemu_sha256,
        "network_receipt_binding",
    )?;
    check(
        r["static"]["tcp_target"] == spec.public_tcp_target
            && r["static"]["dns_target"] == spec.public_dns_target
            && r["static"]["public_tcp_connected"] == true
            && r["static"]["udp_dns_answer"] == true
            && r["static"]["ipv6_disabled"] == true
            && r["static"]["root_capable_fixture"] == true
            && r["static"]["route_drift_closed"] == true,
        "static_network_controls",
    )?;
    let rows = r["static"]["denied"]
        .as_array()
        .ok_or(Failure::Check("network_denials"))?;
    check(
        rows.len() == spec.denied_targets.len()
            && spec.denied_targets.iter().all(|target| {
                rows.iter()
                    .filter(|row| {
                        row["target"] == *target
                            && row["tcp_connected"] == false
                            && row["udp_replied"] == false
                            && row["witness_tcp_arrivals"] == 0
                            && row["witness_udp_arrivals"] == 0
                    })
                    .count()
                    == 1
            }),
        "network_denials",
    )?;
    check(
        r["test"]["network_class"] == "restricted"
            && r["test"]["tcp_target"] == spec.public_tcp_target
            && r["test"]["dns_target"] == spec.public_dns_target
            && r["test"]["public_tcp_connected"] == false
            && r["test"]["udp_dns_answer"] == false
            && r["test"]["witness_tcp_arrivals"] == 0
            && r["test"]["witness_udp_arrivals"] == 0,
        "test_network_isolation",
    )
}

#[test]
fn driver_binds_open_receipt_to_catalog_policy_and_broadcast_controls() {
    let mut raw = sample_plan_json();
    let policy_body = "version=2\nmode=open\ninterface_index=7\ninterface_luid=8\nsource=10.8.0.4\ngateway=10.8.0.1\ndeny=10.8.0.4/32\ndeny=172.20.3.255/32\n";
    let policy = |body: &str| format!("{body}fingerprint={}\n", hex::encode(Sha256::digest(body)));
    let policy_bytes = policy(policy_body);
    let policy_sha256 = hex::encode(Sha256::digest(&policy_bytes));
    raw["public_egress"]["policy_sha256"] = json!(policy_sha256);
    raw["public_egress"]["denied_targets"] = json!([]);
    raw["public_egress"]["open"] = json!({
        "receiver_witness_sha256":"92".repeat(32),
        "topology":{"vpn_target":"172.20.8.9","management_target":"192.168.2.9",
                    "downstream_lans":[{"subnet":"172.20.3.0/24","target":"172.20.3.255:40807"}]}
    });
    let mut plan = StaticPlan::parse_bytes(&serde_json::to_vec(&raw).unwrap()).unwrap();
    verify_egress_policy_covers_plan(policy_bytes.as_bytes(), &plan.public_egress).unwrap();
    let spec = &plan.public_egress;
    let receipt = json!({
        "version":2,"mode":"open","host_port":null,
        "qualification_sha256":plan.qualification_sha256,
        "m4_qualification_sha256":plan.m4_qualification_sha256,
        "recipe_sha256":plan.static_vm.recipe_sha256,
        "policy_sha256":policy_sha256,"qemu_sha256":spec.qemu_sha256,
        "receiver_witness_sha256":"92".repeat(32),
        "static":{"tcp_target":spec.public_tcp_target,"dns_target":spec.public_dns_target,
                  "public_tcp_connected":true,"udp_dns_answer":true,"root_capable_fixture":true,
                  "ipv6_disabled":true,"route_drift_closed":true,
                  "routed_broadcasts":[{"subnet":"172.20.3.0/24","target":"172.20.3.255:40807","witness_udp_arrivals":0}]},
        "test":{"network_class":"restricted","tcp_target":spec.public_tcp_target,"dns_target":spec.public_dns_target,
                "public_tcp_connected":false,"udp_dns_answer":false,"witness_tcp_arrivals":0,"witness_udp_arrivals":0}
    });
    let mut verify = |receipt: &Value| {
        let bytes = serde_json::to_vec(receipt).unwrap();
        plan.network_receipt_sha256 = hex::encode(Sha256::digest(&bytes));
        verify_network_receipt(&plan, &bytes)
    };
    assert_eq!(verify(&receipt), Ok(()));
    for (path, value) in [
        ("/version", json!(1)),
        ("/mode", json!("public_only")),
        ("/host_port", json!(40808)),
        ("/receiver_witness_sha256", json!("93".repeat(32))),
        ("/static/routed_broadcasts", json!([])),
        (
            "/static/routed_broadcasts/0/target",
            json!("172.20.3.254:40807"),
        ),
        ("/static/routed_broadcasts/0/witness_udp_arrivals", json!(1)),
        ("/test/witness_udp_arrivals", json!(1)),
    ] {
        let mut wrong = receipt.clone();
        *wrong.pointer_mut(path).unwrap() = value;
        assert!(verify(&wrong).is_err(), "{path}");
    }
    let mut catalog = json!({"capability":{
        "selected_test_qualification":{"sha256":plan.m4_qualification_sha256},
        "selected_static_qualification":{
            "sha256":"95".repeat(32),
            "compose_recipe":{"recipe_id":plan.static_vm.recipe_id,"recipe_sha256":plan.static_vm.recipe_sha256},
            "egress_modes":{
                "public_only":{"sha256":"95".repeat(32)},
                "open":{"sha256":plan.qualification_sha256,"public_egress":{
                    "manifest":EGRESS_MANIFEST,"mode":"open","production_eligible":true,
                    "qemu_sha256":plan.public_egress.qemu_sha256,"receipt_sha256":plan.public_egress.receipt_sha256,
                    "policy_sha256":policy_sha256,"network_qualified":true,"receiver_witness_sha256":"92".repeat(32)
                }}
            }
        }
    }});
    assert_eq!(
        static_qualification_digest(&catalog, &plan),
        Ok(plan.qualification_sha256.as_str())
    );
    let mut minimal_plan = raw;
    minimal_plan["public_egress"]["open"]["seal_profile"] = json!("open-minimal");
    let minimal_plan =
        StaticPlan::parse_bytes(&serde_json::to_vec(&minimal_plan).unwrap()).unwrap();
    assert!(static_qualification_digest(&catalog, &minimal_plan).is_err());
    catalog["capability"]["selected_static_qualification"]["egress_modes"]["open"]["public_egress"]
        ["seal_profile"] = json!("open-minimal");
    assert!(static_qualification_digest(&catalog, &plan).is_err());
    assert_eq!(
        static_qualification_digest(&catalog, &minimal_plan),
        Ok(plan.qualification_sha256.as_str())
    );
    catalog["capability"]["selected_static_qualification"]["egress_modes"]["open"] = Value::Null;
    assert!(static_qualification_digest(&catalog, &plan).is_err());

    let port_policy = policy(&policy_body.replace("deny=10.", "host_port=40808\ndeny=10."));
    plan.public_egress.policy_sha256 = hex::encode(Sha256::digest(&port_policy));
    assert!(verify_egress_policy_covers_plan(port_policy.as_bytes(), &plan.public_egress).is_err());
}
