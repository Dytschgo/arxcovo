//! Static VM plan validation and admission evidence.

use std::fmt::Write;

use super::*;

#[test]
fn reviewed_receipt_requires_each_transport_and_test_isolation() {
    let mut plan = StaticPlan::parse_bytes(sample_plan_json().to_string().as_bytes()).unwrap();
    let e = &plan.public_egress;
    let denied:Vec<_>=e.denied_targets.iter().map(|t|json!({"target":t,"tcp_connected":false,"udp_replied":false,"witness_tcp_arrivals":0,"witness_udp_arrivals":0})).collect();
    let r = json!({"version":1,"qualification_sha256":plan.qualification_sha256,"m4_qualification_sha256":plan.m4_qualification_sha256,"recipe_sha256":plan.static_vm.recipe_sha256,"policy_sha256":e.policy_sha256,"qemu_sha256":e.qemu_sha256,"static":{"tcp_target":e.public_tcp_target,"dns_target":e.public_dns_target,"public_tcp_connected":true,"udp_dns_answer":true,"ipv6_disabled":true,"root_capable_fixture":true,"route_drift_closed":true,"denied":denied},"test":{"network_class":"restricted","tcp_target":e.public_tcp_target,"dns_target":e.public_dns_target,"public_tcp_connected":false,"udp_dns_answer":false,"witness_tcp_arrivals":0,"witness_udp_arrivals":0}});
    let mut verify = |value: &Value| {
        let bytes = serde_json::to_vec(value).unwrap();
        plan.network_receipt_sha256 = hex::encode(Sha256::digest(&bytes));
        verify_network_receipt(&plan, &bytes)
    };
    assert_eq!(verify(&r), Ok(()));
    for path in [
        "/static/denied/0/tcp_connected",
        "/static/denied/1/udp_replied",
        "/test/udp_dns_answer",
        "/static/denied/0/witness_udp_arrivals",
        "/qemu_sha256",
    ] {
        let mut bad = r.clone();
        *bad.pointer_mut(path).unwrap() = json!(true);
        assert!(verify(&bad).is_err(), "{path}");
    }
}

#[test]
fn plan_parsing_validates_bounds_pins_egress_and_compose_targets() {
    let base = sample_plan_json();
    let parsed = StaticPlan::parse_bytes(base.to_string().as_bytes()).unwrap();
    assert_eq!(parsed.static_vm.name, "calm-life-static");
    assert_eq!(parsed.public_egress.manifest, EGRESS_MANIFEST);

    // Unknown field is rejected.
    let mut unknown = base.clone();
    unknown["unexpected"] = json!(true);
    assert_eq!(
        StaticPlan::parse_bytes(unknown.to_string().as_bytes())
            .err()
            .unwrap(),
        Failure::Check("plan_format")
    );

    for field in [
        "daemon",
        "daemon_config",
        "client_config",
        "evidence_dir",
        "backup_root",
        "restore_dir",
        "origin_ca_path",
    ] {
        let mut wrong = base.clone();
        wrong[field] = json!("C:/private/input");
        assert_eq!(
            StaticPlan::parse_bytes(wrong.to_string().as_bytes()).err(),
            Some(Failure::Check("d_drive_path"))
        );
    }

    // Missing or malformed qualification digest is rejected.
    let mut missing_qual = base.clone();
    missing_qual
        .as_object_mut()
        .unwrap()
        .remove("qualification_sha256");
    assert!(StaticPlan::parse_bytes(missing_qual.to_string().as_bytes()).is_err());

    let mut bad_qual = base.clone();
    bad_qual["qualification_sha256"] = json!("not-hex");
    assert_eq!(
        StaticPlan::parse_bytes(bad_qual.to_string().as_bytes())
            .err()
            .unwrap(),
        Failure::Check("qualification_sha256")
    );

    // Invalid static VM name or Windows TEST recipe ID is rejected.
    let mut bad_name = base.clone();
    bad_name["static_vm"]["name"] = json!("-bad.name");
    assert_eq!(
        StaticPlan::parse_bytes(bad_name.to_string().as_bytes())
            .err()
            .unwrap(),
        Failure::Check("static_vm_name")
    );

    let mut windows_recipe = base.clone();
    windows_recipe["static_vm"]["recipe_id"] = json!(WINDOWS_TEST_RECIPE_ID);
    assert_eq!(
        StaticPlan::parse_bytes(windows_recipe.to_string().as_bytes())
            .err()
            .unwrap(),
        Failure::Check("compose_recipe_id")
    );

    // Stock QEMU 11.1.3 executable or receipt pin is refused.
    assert_public_egress_and_compose_plan_refusals(&base);
}

fn assert_public_egress_and_compose_plan_refusals(base: &serde_json::Value) {
    let mut stock_qemu = base.clone();
    stock_qemu["public_egress"]["qemu_sha256"] = json!(hex::encode(STOCK_QEMU_1113.sha256));
    assert_eq!(
        StaticPlan::parse_bytes(stock_qemu.to_string().as_bytes())
            .err()
            .unwrap(),
        Failure::Check("public_egress_qemu_sha256")
    );

    let mut stock_receipt = base.clone();
    stock_receipt["public_egress"]["receipt_sha256"] =
        json!(hex::encode(STOCK_RECEIPT_1113_SHA256));
    assert_eq!(
        StaticPlan::parse_bytes(stock_receipt.to_string().as_bytes())
            .err()
            .unwrap(),
        Failure::Check("public_egress_receipt_sha256")
    );

    // Private/slirp public witness target is rejected.
    let mut private_public = base.clone();
    private_public["public_egress"]["public_tcp_target"] = json!("10.0.2.2:443");
    assert_eq!(
        StaticPlan::parse_bytes(private_public.to_string().as_bytes())
            .err()
            .unwrap(),
        Failure::Check("public_tcp_target")
    );

    // Missing slirp DNS alias or CGNAT in denied_targets is rejected.
    let mut missing_alias = base.clone();
    missing_alias["public_egress"]["denied_targets"] = json!([
        "10.0.2.2:443",
        "169.254.169.254:80",
        "100.64.0.1:443",
        "192.168.1.1:443"
    ]);
    assert_eq!(
        StaticPlan::parse_bytes(missing_alias.to_string().as_bytes())
            .err()
            .unwrap(),
        Failure::Check("denied_targets_coverage")
    );

    // Same hostname or cross-zone hostnames or identical markers are rejected.
    let mut same_host = base.clone();
    same_host["compose"]["secondary"]["hostname"] = json!("calm.example.invalid");
    assert_eq!(
        StaticPlan::parse_bytes(same_host.to_string().as_bytes())
            .err()
            .unwrap(),
        Failure::Check("compose_hostnames")
    );

    let mut cross_zone = base.clone();
    cross_zone["compose"]["secondary"]["hostname"] = json!("second.other.invalid");
    assert_eq!(
        StaticPlan::parse_bytes(cross_zone.to_string().as_bytes())
            .err()
            .unwrap(),
        Failure::Check("compose_hostnames")
    );

    let mut same_marker = base.clone();
    same_marker["compose"]["secondary"]["expected_marker"] = json!("calm-life-ok");
    assert_eq!(
        StaticPlan::parse_bytes(same_marker.to_string().as_bytes())
            .err()
            .unwrap(),
        Failure::Check("compose_distinct_markers")
    );

    // Inverted byte range and mutating SQLite query are rejected.
    let mut bad_range = base.clone();
    bad_range["compose"]["primary"]["range_start"] = json!(20);
    bad_range["compose"]["primary"]["range_end"] = json!(10);
    assert_eq!(
        StaticPlan::parse_bytes(bad_range.to_string().as_bytes())
            .err()
            .unwrap(),
        Failure::Check("compose_byte_range")
    );

    for bad_query in [
        "DELETE FROM events",
        "SELECT payload FROM events; DROP TABLE events",
        "PRAGMA integrity_check",
    ] {
        let mut mutated = base.clone();
        mutated["compose"]["primary"]["sqlite_table_query"] = json!(bad_query);
        assert_eq!(
            StaticPlan::parse_bytes(mutated.to_string().as_bytes())
                .err()
                .unwrap(),
            Failure::Check("compose_sqlite_query")
        );
    }
}

#[test]
fn qualification_receipt_requires_daemon_attestation_and_non_stock_egress() {
    let plan = StaticPlan::parse_bytes(sample_plan_json().to_string().as_bytes()).unwrap();
    let mut catalog = json!({"capability":{"available":true}});
    assert_eq!(
        static_qualification_digest(&catalog, &plan),
        Err(Failure::DaemonQualificationEvidenceUnavailable)
    );

    catalog["capability"]["selected_test_qualification"] = json!({"sha256":"35".repeat(32)});
    assert_eq!(
        static_qualification_digest(&catalog, &plan),
        Err(Failure::DaemonQualificationEvidenceMismatch)
    );
    catalog["capability"]["selected_test_qualification"]["sha256"] =
        json!(plan.m4_qualification_sha256);
    catalog["capability"]["selected_static_qualification"] = json!({
        "sha256": plan.qualification_sha256,
        "compose_recipe": {
            "recipe_id": plan.static_vm.recipe_id,
            "recipe_sha256": plan.static_vm.recipe_sha256
        },
        "public_egress": {
            "manifest": EGRESS_MANIFEST,
            "qemu_sha256": plan.public_egress.qemu_sha256,
            "receipt_sha256": plan.public_egress.receipt_sha256,
            "policy_sha256": plan.public_egress.policy_sha256,
            "network_qualified": true
        }
    });
    assert_eq!(
        static_qualification_digest(&catalog, &plan),
        Ok(plan.qualification_sha256.as_str())
    );

    for (label, mutate) in [
        (
            "wrong_digest",
            Box::new(|c: &mut Value| {
                c["capability"]["selected_static_qualification"]["sha256"] = json!("ff".repeat(32));
            }) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "wrong_recipe",
            Box::new(|c: &mut Value| {
                c["capability"]["selected_static_qualification"]["compose_recipe"]["recipe_sha256"] =
                    json!("ee".repeat(32));
            }),
        ),
        (
            "stock_qemu",
            Box::new(|c: &mut Value| {
                c["capability"]["selected_static_qualification"]["public_egress"]["qemu_sha256"] =
                    json!(hex::encode(STOCK_QEMU_1113.sha256));
            }),
        ),
        (
            "network_unqualified",
            Box::new(|c: &mut Value| {
                c["capability"]["selected_static_qualification"]["public_egress"]["network_qualified"] =
                    json!(false);
            }),
        ),
        (
            "wrong_manifest",
            Box::new(|c: &mut Value| {
                c["capability"]["selected_static_qualification"]["public_egress"]["manifest"] =
                    json!("qemu-11.1.3-windows-x64");
            }),
        ),
    ] {
        let mut wrong = catalog.clone();
        mutate(&mut wrong);
        assert_eq!(
            static_qualification_digest(&wrong, &plan),
            Err(Failure::DaemonQualificationEvidenceMismatch),
            "{label}"
        );
    }
}

#[test]
fn public_egress_policy_check_enforces_slirp_private_and_enrolled_lan_denies() {
    let seal = |denies: &[&str]| -> Vec<u8> {
        let mut head = String::from(
            "version=1\ninterface_index=7\ninterface_luid=1689399632855040\nsource=192.168.1.50\ngateway=192.168.1.1\n",
        );
        for d in denies {
            let _ = writeln!(head, "deny={d}");
        }
        let fp = hex::encode(Sha256::digest(head.as_bytes()));
        let _ = writeln!(head, "fingerprint={fp}");
        head.into_bytes()
    };

    let mut plan = StaticPlan::parse_bytes(sample_plan_json().to_string().as_bytes()).unwrap();
    // Policy includes the enrolled public-numbered LAN / hairpin target (203.0.114.10/32).
    let good_policy = seal(&["192.168.1.0/24", "203.0.114.0/24"]);
    plan.public_egress.policy_sha256 = hex::encode(Sha256::digest(&good_policy));
    verify_egress_policy_covers_plan(&good_policy, &plan.public_egress).unwrap();

    let mut missing_host = plan.public_egress.clone();
    missing_host
        .denied_targets
        .retain(|target| target != "192.168.1.50:443");
    assert_eq!(
        verify_egress_policy_covers_plan(&good_policy, &missing_host),
        Err(Failure::EgressFenceMismatch("uplink_witness_missing"))
    );

    // Missing the enrolled public-numbered LAN prefix fails closed.
    let missing_lan = seal(&["192.168.1.0/24"]);
    let mut bad_plan = plan.public_egress.clone();
    bad_plan.policy_sha256 = hex::encode(Sha256::digest(&missing_lan));
    assert_eq!(
        verify_egress_policy_covers_plan(&missing_lan, &bad_plan),
        Err(Failure::EgressFenceMismatch("denied_target_uncovered"))
    );

    // Policy digest mismatch fails closed.
    assert_eq!(
        verify_egress_policy_covers_plan(&missing_lan, &plan.public_egress),
        Err(Failure::EgressFenceMismatch("policy_sha256"))
    );

    // Public witness target accidentally placed in deny= fails closed.
    let denies_public = seal(&["192.168.1.0/24", "203.0.114.0/24", "1.1.1.1/32"]);
    let mut denied_pub_plan = plan.public_egress.clone();
    denied_pub_plan.policy_sha256 = hex::encode(Sha256::digest(&denies_public));
    assert_eq!(
        verify_egress_policy_covers_plan(&denies_public, &denied_pub_plan),
        Err(Failure::EgressFenceMismatch("public_target_denied"))
    );
}
