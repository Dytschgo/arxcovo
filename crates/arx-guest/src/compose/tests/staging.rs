use super::super::codec::decode_base64;
use super::*;

#[test]
fn render_is_canonical_hardened_and_disables_restart() {
    let raw = bytes(&manifest());
    let digest = sha256_hex(&raw);
    let instance = secret_instance(SLOT, &digest, 1, GENERATION);
    let mut instances = BTreeMap::new();
    instances.insert(SLOT.to_owned(), instance.clone());
    let project = Project::parse(&raw).unwrap();
    let yaml = render(&project, 1, 0, &instances);
    assert_eq!(yaml, golden_yaml_for(&instance));
    assert_eq!(
        render(&project, 1, 0, &instances),
        yaml,
        "render is deterministic"
    );
    // Another slot moves only the loopback port.
    assert!(render(&project, 1, 3, &instances).contains("\"127.0.0.1:20012:8080/tcp\""));
    for forbidden in [
        "$",
        "build",
        "privileged: true",
        "host",
        "driver_opts",
        "external: false",
    ] {
        assert!(
            !yaml.contains(forbidden),
            "rendered YAML contains {forbidden}"
        );
    }
}

type ManifestEdit = fn(&mut Value);

fn forbidden_manifest_cases() -> Vec<(&'static str, ManifestEdit, ManifestRule)> {
    vec![
        (
            "include",
            |m| m["include"] = json!(["other.yaml"]),
            ManifestRule::Malformed,
        ),
        (
            "top networks",
            |m| m["networks"] = json!({"lan": {"external": true}}),
            ManifestRule::Malformed,
        ),
        (
            "build",
            |m| m["services"][0]["build"] = json!("."),
            ManifestRule::Malformed,
        ),
        (
            "extends",
            |m| m["services"][0]["extends"] = json!({"service": "base"}),
            ManifestRule::Malformed,
        ),
        (
            "privileged",
            |m| m["services"][0]["privileged"] = json!(true),
            ManifestRule::Malformed,
        ),
        (
            "cap_add",
            |m| m["services"][0]["cap_add"] = json!(["NET_ADMIN"]),
            ManifestRule::Malformed,
        ),
        (
            "devices",
            |m| m["services"][0]["devices"] = json!(["/dev/kvm"]),
            ManifestRule::Malformed,
        ),
        (
            "network_mode",
            |m| m["services"][0]["network_mode"] = json!("host"),
            ManifestRule::Malformed,
        ),
        (
            "pid",
            |m| m["services"][0]["pid"] = json!("host"),
            ManifestRule::Malformed,
        ),
        (
            "ipc",
            |m| m["services"][0]["ipc"] = json!("host"),
            ManifestRule::Malformed,
        ),
        (
            "ports",
            |m| m["services"][0]["ports"] = json!(["0.0.0.0:80:8080"]),
            ManifestRule::Malformed,
        ),
        (
            "service networks",
            |m| m["services"][0]["networks"] = json!(["lan"]),
            ManifestRule::Malformed,
        ),
        (
            "driver_opts",
            |m| m["volumes"][0]["driver_opts"] = json!({"type": "nfs"}),
            ManifestRule::Malformed,
        ),
        (
            "external volume",
            |m| m["volumes"][0]["external"] = json!(true),
            ManifestRule::Malformed,
        ),
        (
            "bind mount",
            |m| m["services"][0]["mounts"][0]["type"] = json!("bind"),
            ManifestRule::Malformed,
        ),
        (
            "host source",
            |m| m["services"][0]["mounts"][0]["source"] = json!("/etc"),
            ManifestRule::Malformed,
        ),
        (
            "missing key",
            |m| {
                m["services"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("read_only_rootfs");
            },
            ManifestRule::Malformed,
        ),
    ]
}

fn forbidden_manifest_rule_cases() -> Vec<(&'static str, ManifestEdit, ManifestRule)> {
    vec![
        (
            "caller volume",
            |m| m["services"][0]["mounts"][0]["volume"] = json!("arx-v_other_data"),
            ManifestRule::Mount,
        ),
        (
            "reserved target",
            |m| m["services"][0]["mounts"][0]["target"] = json!("/proc/self"),
            ManifestRule::Mount,
        ),
        (
            "relative target",
            |m| m["services"][0]["mounts"][0]["target"] = json!("../etc"),
            ManifestRule::Mount,
        ),
        (
            "interpolation",
            |m| m["services"][0]["environment"][0]["value"] = json!("${HOME}"),
            ManifestRule::Interpolation,
        ),
        (
            "image interpolation",
            |m| m["services"][0]["image"] = json!("${IMAGE}"),
            ManifestRule::Interpolation,
        ),
        (
            "tagged image",
            |m| m["services"][0]["image"] = json!("registry.example.test/calm/web:latest"),
            ManifestRule::Image,
        ),
        (
            "short digest",
            |m| m["services"][0]["image"] = json!("calm/web@sha256:abc"),
            ManifestRule::Image,
        ),
        (
            "platform",
            |m| m["services"][0]["platform"] = json!("linux/arm64"),
            ManifestRule::Platform,
        ),
        (
            "root uid",
            |m| m["services"][0]["uid"] = json!(0),
            ManifestRule::Identity,
        ),
        (
            "root gid",
            |m| m["services"][0]["gid"] = json!(0),
            ManifestRule::Identity,
        ),
        (
            "zero port",
            |m| m["services"][0]["http_port"] = json!(0),
            ManifestRule::Port,
        ),
        (
            "port without health",
            |m| m["services"][0]["health_path"] = Value::Null,
            ManifestRule::HealthPath,
        ),
        ("schema", |m| m["schema"] = json!(2), ManifestRule::Schema),
        (
            "env name",
            |m| m["services"][0]["environment"][0]["name"] = json!("port"),
            ManifestRule::Environment,
        ),
        (
            "undeclared slot",
            |m| m["services"][0]["secrets"] = json!(["other"]),
            ManifestRule::Secret,
        ),
        (
            "limits",
            |m| m["services"][0]["limits"]["cpu_millis"] = json!(0),
            ManifestRule::Limits,
        ),
        (
            "project id",
            |m| m["project_id"] = json!("Calm_Life"),
            ManifestRule::ProjectId,
        ),
    ]
}

#[test]
fn manifest_rejects_every_forbidden_input() {
    assert!(Project::parse(&bytes(&manifest())).is_ok());
    let mut cases = forbidden_manifest_cases();
    cases.extend(forbidden_manifest_rule_cases());
    cases.extend([
        (
            "services",
            (|m: &mut Value| {
                let service = m["services"][0].clone();
                m["services"] = json!(
                    (1..=5)
                        .map(|n| {
                            let mut copy = service.clone();
                            copy["name"] = json!(format!("s{n}"));
                            copy
                        })
                        .collect::<Vec<_>>()
                );
            }) as ManifestEdit,
            ManifestRule::ServiceCount,
        ),
        (
            "volumes",
            (|m: &mut Value| {
                m["volumes"] = json!(
                    (1..=9)
                        .map(|n| json!({"name": format!("v{n}"), "uid": 1000, "gid": 1000}))
                        .collect::<Vec<_>>()
                );
            }) as ManifestEdit,
            ManifestRule::VolumeCount,
        ),
    ]);
    for (name, edit, rule) in cases {
        let mut value = manifest();
        edit(&mut value);
        assert_eq!(Project::parse(&bytes(&value)), Err(rule), "{name}");
    }
    for text in [
        &b"services: {web: {image: x}}"[..],
        b"[]",
        b"",
        b"{\"schema\": 1}",
    ] {
        assert_eq!(Project::parse(text), Err(ManifestRule::Malformed));
    }
}

fn assert_staging_commit_and_hostile_manifest(h: &Harness, manifest_bytes: &[u8], digest: &str) {
    let total = manifest_bytes.len();
    let chunk = |index: usize| {
        let end = ((index + 1) * STAGE_CHUNK).min(manifest_bytes.len());
        encode_base64(&manifest_bytes[index * STAGE_CHUNK..end])
    };
    let begin = |digest: &str, total: usize, chunks: u32| {
        h.svc.handle(ComposeRequest::ComposeStageBegin {
            id: 1,
            digest: digest.to_owned(),
            total_bytes: u32::try_from(total).expect("total fits in u32"),
            chunks,
        })
    };
    let send = |digest: &str, index: u32, data: String| {
        h.svc.handle(ComposeRequest::ComposeStageChunk {
            id: 2,
            digest: digest.to_owned(),
            index,
            data,
        })
    };
    let commit = |digest: &str| {
        h.svc.handle(ComposeRequest::ComposeStageCommit {
            id: 3,
            digest: digest.to_owned(),
        })
    };

    assert!(rejected(&begin(digest, total, 3)).is_none());
    for index in 0..3 {
        let progress = send(digest, index, chunk(index as usize));
        let ComposeResponse::ComposeStageProgress {
            received_bytes,
            next_index,
            ..
        } = progress
        else {
            panic!("{progress:?}");
        };
        assert_eq!(next_index, index + 1);
        assert_eq!(
            received_bytes as usize,
            ((index as usize + 1) * STAGE_CHUNK).min(total)
        );
    }
    assert_eq!(
        commit(digest),
        ComposeResponse::ComposeReleaseStaged {
            id: 3,
            digest: digest.to_owned(),
            project_id: PROJECT.to_owned(),
        }
    );
    assert!(matches!(
        begin(digest, total, 3),
        ComposeResponse::ComposeStageProgress { next_index: 3, .. }
    ));

    let mut hostile = manifest();
    hostile["services"][0]["privileged"] = json!(true);
    let hostile = bytes(&hostile);
    let hostile_digest = sha256_hex(&hostile);
    assert!(rejected(&begin(&hostile_digest, hostile.len(), 1)).is_none());
    assert!(rejected(&send(&hostile_digest, 0, encode_base64(&hostile))).is_none());
    assert_eq!(
        commit(&hostile_digest),
        ComposeResponse::ComposeRejected {
            id: 3,
            code: RejectCode::ManifestRejected,
            rule: Some(ManifestRule::Malformed),
        }
    );
}

#[test]
fn staging_enforces_order_size_digest_and_session_reset() {
    let h = Harness::new();
    h.hello();
    let mut manifest_bytes = bytes(&manifest());
    manifest_bytes.resize(2 * STAGE_CHUNK + 1000, b' ');
    let digest = sha256_hex(&manifest_bytes);
    let chunk = |index: usize| {
        let end = ((index + 1) * STAGE_CHUNK).min(manifest_bytes.len());
        encode_base64(&manifest_bytes[index * STAGE_CHUNK..end])
    };
    let begin = |digest: &str, total: usize, chunks: u32| {
        h.svc.handle(ComposeRequest::ComposeStageBegin {
            id: 1,
            digest: digest.to_owned(),
            total_bytes: u32::try_from(total).expect("total fits in u32"),
            chunks,
        })
    };
    let send = |digest: &str, index: u32, data: String| {
        h.svc.handle(ComposeRequest::ComposeStageChunk {
            id: 2,
            digest: digest.to_owned(),
            index,
            data,
        })
    };
    let commit = |digest: &str| {
        h.svc.handle(ComposeRequest::ComposeStageCommit {
            id: 3,
            digest: digest.to_owned(),
        })
    };
    let total = manifest_bytes.len();

    assert_eq!(rejected(&begin(&digest, 0, 0)), Some(RejectCode::StageSize));
    assert_eq!(
        rejected(&begin(&digest, STAGE_TOTAL + 1, 9)),
        Some(RejectCode::StageSize)
    );
    assert_eq!(
        rejected(&begin(&digest, total, 2)),
        Some(RejectCode::StageSize)
    );

    assert!(rejected(&begin(&digest, total, 3)).is_none());
    assert_eq!(
        rejected(&send(&digest, 1, chunk(1))),
        Some(RejectCode::StageOrder)
    );
    assert_eq!(
        rejected(&send(&digest, 0, chunk(0))),
        Some(RejectCode::NoStaging)
    );

    assert!(rejected(&begin(&digest, total, 3)).is_none());
    assert_eq!(
        rejected(&send(&digest, 0, encode_base64(&manifest_bytes[..100]))),
        Some(RejectCode::StageSize)
    );

    assert!(rejected(&begin(&digest, total, 3)).is_none());
    assert!(rejected(&send(&digest, 0, chunk(0))).is_none());
    assert_eq!(
        rejected(&commit(&digest)),
        Some(RejectCode::StageIncomplete)
    );
    assert!(rejected(&send(&digest, 1, chunk(1))).is_none());

    assert!(matches!(
        h.hello(),
        ComposeResponse::ComposeHelloAck {
            cleared_staging: 1,
            ..
        }
    ));
    assert_eq!(
        rejected(&send(&digest, 2, chunk(2))),
        Some(RejectCode::NoStaging)
    );

    let wrong = sha256_hex(b"something else");
    assert!(rejected(&begin(&wrong, total, 3)).is_none());
    for index in 0..3 {
        assert!(rejected(&send(&wrong, index, chunk(index as usize))).is_none());
    }
    assert_eq!(rejected(&commit(&wrong)), Some(RejectCode::StageDigest));

    assert_staging_commit_and_hostile_manifest(&h, &manifest_bytes, &digest);
}

#[test]
fn base64_is_strict_and_canonical() {
    for len in [1, 2, 3, 4, 5, 16, 255, STAGE_CHUNK] {
        let data: Vec<u8> = (0..len)
            .map(|n| u8::try_from(n * 37 % 251).expect("byte fits"))
            .collect();
        let text = encode_base64(&data);
        assert_eq!(text.len(), base64_len(len));
        assert_eq!(decode_base64(&text, STAGE_CHUNK), Some(data));
    }
    assert_eq!(decode_base64("QQ==", 4), Some(b"A".to_vec()));
    for bad in [
        "", "QQ=", "QR==", "Q===", "====", "QQ==QQ==", "QQ\n=", "Q Q=", "QUJD-A==",
    ] {
        assert_eq!(decode_base64(bad, 16), None, "{bad:?}");
    }
    assert_eq!(
        decode_base64(&encode_base64(&[0; 5]), 4),
        None,
        "over the bound"
    );
}

#[test]
fn cached_staging_enforces_exact_byte_count() {
    let h = Harness::new();
    h.hello();
    let input = bytes(&manifest());
    let digest = h.stage(&input);
    for wrong in [
        u32::try_from(input.len()).expect("length fits in u32") + 1,
        u32::try_from(input.len()).expect("length fits in u32") - 1,
    ] {
        let reply = h.svc.handle(ComposeRequest::ComposeStageBegin {
            id: 8,
            digest: digest.clone(),
            total_bytes: wrong,
            chunks: 1,
        });
        assert_eq!(rejected(&reply), Some(RejectCode::StageSize));
    }
    let exact = h.svc.handle(ComposeRequest::ComposeStageBegin {
        id: 8,
        digest,
        total_bytes: u32::try_from(input.len()).expect("length fits in u32"),
        chunks: 1,
    });
    assert!(matches!(
        exact,
        ComposeResponse::ComposeStageProgress {
            received_bytes,
            next_index: 1,
            ..
        } if received_bytes == u32::try_from(input.len()).expect("length fits in u32")
    ));
}
