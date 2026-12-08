use super::*;

const CHALLENGE: Challenge = Challenge {
    generation: 4,
    nonce: [42; 16],
};
const HEALTH: TrialRequest = TrialRequest::DockerTrialHealth {
    challenge: CHALLENGE,
};
const PROVISION: TrialRequest = TrialRequest::DockerTrialProvision {
    challenge: CHALLENGE,
};

const CERTIFICATE: &[u8] = b"fixture certificate";

struct Guest {
    healthy: bool,
    provisions: u8,
}

impl Bootstrap for Guest {
    fn health(&mut self) -> Option<[u8; 32]> {
        self.healthy.then_some([11; 32])
    }

    fn provision(&mut self, challenge: Challenge) -> Option<Vec<u8>> {
        assert_eq!(challenge, CHALLENGE);
        self.provisions += 1;
        Some(CERTIFICATE.into())
    }
}

#[test]
fn private_bootstrap_completes_only_the_fixed_exchange() {
    let mut request = Vec::new();
    write_frame(&mut request, &HEALTH).unwrap();
    write_frame(&mut request, &PROVISION).unwrap();
    write_frame(&mut request, &compose_hello(CHALLENGE)).unwrap();
    let mut guest = Guest {
        healthy: true,
        provisions: 0,
    };
    let mut reply = Vec::new();
    serve(
        BootMode::Detached,
        request.as_slice(),
        &mut reply,
        &mut guest,
    )
    .unwrap();
    assert_eq!(guest.provisions, 0);
    let mut reply = reply.as_slice();
    assert_eq!(
        read_frame(&mut reply).unwrap(),
        Some(TrialResponse::DockerTrialHealthy {
            challenge: CHALLENGE,
            packages: [11; 32],
        })
    );
    assert!(reply.is_empty());

    let mut reply = Vec::new();
    serve(
        BootMode::Endpoint,
        request.as_slice(),
        &mut reply,
        &mut guest,
    )
    .unwrap();
    assert_eq!(guest.provisions, 1);
    let mut reply = reply.as_slice();
    assert!(matches!(
        read_frame::<TrialResponse>(&mut reply).unwrap(),
        Some(TrialResponse::DockerTrialHealthy { .. })
    ));
    assert_eq!(
        read_frame(&mut reply).unwrap(),
        Some(TrialResponse::DockerTrialProvisioned {
            challenge: CHALLENGE,
            certificate_der: CERTIFICATE.into(),
        })
    );
    let ack = read_frame(&mut reply).unwrap().unwrap();
    assert!(matches_compose_ack(CHALLENGE, &ack));
    assert!(!matches_compose_ack(
        Challenge {
            generation: 9,
            ..CHALLENGE
        },
        &ack
    ));
    assert!(reply.is_empty());
    let ComposeResponse::ComposeHelloAck {
        version,
        challenge,
        generation,
        mut capabilities,
        ..
    } = ack
    else {
        unreachable!();
    };
    capabilities.reverse();
    let reordered = ComposeResponse::ComposeHelloAck {
        version,
        challenge,
        generation,
        capabilities,
        cleared_staging: 0,
        ambiguous_operations: 0,
    };
    assert!(!matches_compose_ack(CHALLENGE, &reordered));
}

#[test]
fn trial_origin_reply_carries_a_single_bounded_public_certificate() {
    for certificate_der in [Vec::new(), vec![0; MAX_ORIGIN_CERT + 1]] {
        let response = TrialResponse::DockerTrialProvisioned {
            challenge: CHALLENGE,
            certificate_der,
        };
        assert!(write_frame(&mut Vec::new(), &response).is_err());
    }
}

#[test]
fn endpoint_trial_refuses_additional_requests_after_compose_hello() {
    let mut input = Vec::new();
    write_frame(&mut input, &HEALTH).unwrap();
    write_frame(&mut input, &PROVISION).unwrap();
    write_frame(&mut input, &compose_hello(CHALLENGE)).unwrap();
    write_frame(&mut input, &PROVISION).unwrap();
    let mut guest = Guest {
        healthy: true,
        provisions: 0,
    };
    assert!(matches!(
        serve(BootMode::Endpoint, input.as_slice(), Vec::new(), &mut guest),
        Err(ProtocolError::UnexpectedRequest)
    ));
    assert_eq!(guest.provisions, 1);
}

#[test]
fn bootstrap_refuses_scripts_mismatched_provision_and_unhealthy_guest() {
    let script = crate::Request::RunScript {
        id: 1,
        timeout_s: 1,
        script: "true".into(),
    };
    let wrong = TrialRequest::DockerTrialProvision {
        challenge: Challenge {
            nonce: [99; 16],
            ..CHALLENGE
        },
    };
    for (healthy, first, second) in [
        (false, HEALTH, None),
        (true, PROVISION, None),
        (true, HEALTH, Some(wrong)),
    ] {
        let mut input = Vec::new();
        write_frame(&mut input, &first).unwrap();
        if let Some(second) = second {
            write_frame(&mut input, &second).unwrap();
        }
        let mut guest = Guest {
            healthy,
            provisions: 0,
        };
        assert!(serve(BootMode::Endpoint, input.as_slice(), Vec::new(), &mut guest).is_err());
        assert_eq!(guest.provisions, 0);
    }
    let mut input = Vec::new();
    write_frame(&mut input, &script).unwrap();
    let mut guest = Guest {
        healthy: true,
        provisions: 0,
    };
    assert!(serve(BootMode::Endpoint, input.as_slice(), Vec::new(), &mut guest).is_err());
    assert_eq!(guest.provisions, 0);
}

#[test]
fn detached_health_refuses_a_non_tmpfs_mount() {
    let mut health = Health {
        recipe_layout: true,
        media_and_residue_absent: true,
        units_masked: true,
        units_inactive: true,
        swap_disabled: true,
        secret_tmpfs: true,
    };
    let parent_mount = "24 11 0:1 / /run rw,nosuid,nodev,noexec - tmpfs tmpfs rw";
    let exact_mount =
        "36 24 0:2 / /run/arx-compose/secrets rw,nosuid,nodev,noexec - tmpfs tmpfs rw";
    assert!(secret_mount_matches(&format!(
        "{parent_mount}\n{exact_mount}"
    )));
    assert!(health.ready());
    health.secret_tmpfs = secret_mount_matches(parent_mount);
    assert!(!health.ready());
}

const VERSIONS: [&str; 4] = [
    "1.7.27-1",
    "5:28.3.3-1~debian.12~bookworm",
    "5:28.3.3-1~debian.12~bookworm",
    "2.39.1-1~debian.12~bookworm",
];
const CAPABILITIES: [&str; 6] = [
    "backup",
    "lifecycle",
    "logs",
    "manifest",
    "secrets",
    "status",
];
const MIXED_NONCE: [u8; 16] = [
    0x00, 0x0a, 0xff, 0x10, 0x01, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
];
const MIXED_HEX: &str = "000aff1001abcdef123456789abcdef0";
const CHALLENGE_HEX: &str = "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a";
const PARENT_MOUNT: &str = "24 11 0:1 / /run rw,nosuid,nodev,noexec - tmpfs tmpfs rw";
const SECRET_MOUNT: &str =
    "36 24 0:2 / /run/arx-compose/secrets rw,nosuid,nodev,noexec - tmpfs tmpfs rw";
const ROOT_MOUNT: &str = "22 1 8:1 / / rw,relatime - ext4 /dev/vda1 rw";

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        std::fmt::Write::write_fmt(&mut out, format_args!("{byte:02x}")).unwrap();
    }
    out
}

fn raw_frame(json: &str) -> Vec<u8> {
    let mut bytes = u32::try_from(json.len()).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(json.as_bytes());
    bytes
}

fn encode<M: Message>(input: &mut Vec<u8>, message: &M) {
    write_frame(input, message).unwrap();
}

fn hello(version: u32, challenge: &str, generation: u64, capabilities: &[&str]) -> ComposeRequest {
    ComposeRequest::ComposeHello {
        version,
        challenge: challenge.into(),
        generation,
        capabilities: capabilities.iter().map(|name| (*name).to_owned()).collect(),
    }
}

fn ack(
    version: u32,
    challenge: &str,
    generation: u64,
    capabilities: &[&str],
    cleared_staging: u32,
    ambiguous_operations: u32,
) -> ComposeResponse {
    ComposeResponse::ComposeHelloAck {
        version,
        challenge: challenge.into(),
        generation,
        capabilities: capabilities.iter().map(|name| (*name).to_owned()).collect(),
        cleared_staging,
        ambiguous_operations,
    }
}

fn expected_ack() -> ComposeResponse {
    ack(3, CHALLENGE_HEX, 4, &CAPABILITIES, 0, 0)
}

#[test]
fn package_digest_matches_an_independently_computed_reference() {
    assert_eq!(
        PACKAGES,
        [
            "containerd.io",
            "docker-ce",
            "docker-ce-cli",
            "docker-compose-plugin"
        ]
    );
    // Reference values computed outside Rust with Python's hashlib over the
    // documented framing: domain, then each `name NUL version NUL` in order.
    assert_eq!(
        hex(&package_digest(VERSIONS)),
        "643a8f58c1caf19718c3d75f4ade744d07f1b7600c710f7318c8b98468a54a92"
    );
    assert_eq!(
        hex(&package_digest([""; 4])),
        "87f68ba8b2e41c6519a08d0d3b8722eb50798cc64b231acd43a90e77fce16f93"
    );
    let mut framed = b"arx-compose-packages-v1\0".to_vec();
    for (name, version) in [
        "containerd.io",
        "docker-ce",
        "docker-ce-cli",
        "docker-compose-plugin",
    ]
    .into_iter()
    .zip(VERSIONS)
    {
        framed.extend_from_slice(name.as_bytes());
        framed.push(0);
        framed.extend_from_slice(version.as_bytes());
        framed.push(0);
    }
    let rebuilt: [u8; 32] = Sha256::digest(&framed).into();
    assert_eq!(package_digest(VERSIONS), rebuilt);
    assert_eq!(package_digest(VERSIONS), package_digest(VERSIONS));
}

#[test]
fn package_digest_binds_every_version_slot_the_order_and_the_delimiters() {
    let reference = package_digest(VERSIONS);
    for slot in 0..VERSIONS.len() {
        let mut changed = VERSIONS;
        changed[slot] = "0.0.0-1";
        assert_ne!(package_digest(changed), reference, "slot {slot}");
        let mut extended = VERSIONS.map(str::to_owned);
        extended[slot].push('1');
        let extended = [
            extended[0].as_str(),
            extended[1].as_str(),
            extended[2].as_str(),
            extended[3].as_str(),
        ];
        assert_ne!(package_digest(extended), reference, "slot {slot}");
    }
    let mut swapped = VERSIONS;
    swapped.swap(0, 3);
    assert_ne!(package_digest(swapped), reference);
    // A byte moved across a NUL delimiter changes the digest.
    assert_ne!(
        package_digest(["ab", "", "c", "d"]),
        package_digest(["a", "b", "c", "d"])
    );
    assert_ne!(
        package_digest(["a", "b", "c", "d"]),
        package_digest(["a", "bc", "", "d"])
    );
}

#[test]
fn boot_modes_name_their_fixed_fw_cfg_values() {
    assert_eq!(BootMode::Detached.value(), "detached-v1");
    assert_eq!(BootMode::Endpoint.value(), "endpoint-v2");
    assert_eq!(DETACHED, "detached-v1");
    assert_eq!(ENDPOINT, "endpoint-v2");
}

#[test]
fn challenge_requires_a_nonzero_generation_and_a_nonzero_nonce() {
    let mut first = [0; 16];
    first[0] = 1;
    let mut last = [0; 16];
    last[15] = 0x80;
    for (generation, nonce, valid) in [
        (0, [0; 16], false),
        (0, [42; 16], false),
        (0, first, false),
        (4, [0; 16], false),
        (u64::MAX, [0; 16], false),
        (1, first, true),
        (1, last, true),
        (4, [42; 16], true),
        (u64::MAX, [0xff; 16], true),
    ] {
        let challenge = Challenge { generation, nonce };
        let expected = if valid {
            Ok(())
        } else {
            Err(ProtocolError::InvalidChallenge)
        };
        assert_eq!(challenge.validate(), expected, "{generation} {nonce:?}");
        assert_eq!(
            TrialRequest::DockerTrialHealth { challenge }.validate(),
            expected
        );
        assert_eq!(
            TrialRequest::DockerTrialProvision { challenge }.validate(),
            expected
        );
    }
}

#[test]
fn challenge_names_use_fixed_width_lowercase_hex() {
    let challenge = Challenge {
        generation: 7,
        nonce: MIXED_NONCE,
    };
    assert_eq!(challenge.compose_nonce(), MIXED_HEX);
    assert_eq!(
        challenge.origin_name(),
        "arx-000aff1001abcdef123456789abcdef0.invalid"
    );
    assert_eq!(
        challenge.origin_health(),
        "7-000aff1001abcdef123456789abcdef0\n"
    );

    let edge = Challenge {
        generation: u64::MAX,
        nonce: [0; 16],
    };
    assert_eq!(edge.compose_nonce(), "0".repeat(32));
    assert_eq!(
        edge.origin_name(),
        format!("arx-{}.invalid", "0".repeat(32))
    );
    assert_eq!(
        edge.origin_health(),
        format!("18446744073709551615-{}\n", "0".repeat(32))
    );
    assert_eq!(CHALLENGE.compose_nonce(), CHALLENGE_HEX);
    assert_eq!(
        Challenge {
            generation: 1,
            nonce: [0xff; 16],
        }
        .origin_health(),
        "1-ffffffffffffffffffffffffffffffff\n"
    );
}

#[test]
fn healthy_reply_requires_a_nonzero_package_digest_and_a_valid_challenge() {
    let invalid = Challenge {
        generation: 0,
        ..CHALLENGE
    };
    let mut low = [0; 32];
    low[31] = 1;
    for (challenge, packages, expected) in [
        (CHALLENGE, [11; 32], Ok(())),
        (CHALLENGE, low, Ok(())),
        (CHALLENGE, [0; 32], Err(ProtocolError::InvalidComposeField)),
        (invalid, [11; 32], Err(ProtocolError::InvalidChallenge)),
        (invalid, [0; 32], Err(ProtocolError::InvalidComposeField)),
    ] {
        let response = TrialResponse::DockerTrialHealthy {
            challenge,
            packages,
        };
        assert_eq!(response.validate(), expected, "{packages:?}");
    }
}

#[test]
fn provisioned_reply_requires_one_to_max_certificate_bytes_and_a_valid_challenge() {
    let invalid = Challenge {
        nonce: [0; 16],
        ..CHALLENGE
    };
    for (challenge, len, expected) in [
        (CHALLENGE, 0, Err(ProtocolError::InvalidComposeField)),
        (CHALLENGE, 1, Ok(())),
        (CHALLENGE, MAX_ORIGIN_CERT, Ok(())),
        (
            CHALLENGE,
            MAX_ORIGIN_CERT + 1,
            Err(ProtocolError::InvalidComposeField),
        ),
        (invalid, 1, Err(ProtocolError::InvalidChallenge)),
        (
            invalid,
            MAX_ORIGIN_CERT,
            Err(ProtocolError::InvalidChallenge),
        ),
        (invalid, 0, Err(ProtocolError::InvalidComposeField)),
        (
            invalid,
            MAX_ORIGIN_CERT + 1,
            Err(ProtocolError::InvalidComposeField),
        ),
    ] {
        let response = TrialResponse::DockerTrialProvisioned {
            challenge,
            certificate_der: vec![7; len],
        };
        assert_eq!(response.validate(), expected, "{len}");
    }
    assert_eq!(MAX_ORIGIN_CERT, 4096);
}

fn ready_health() -> Health {
    Health {
        recipe_layout: true,
        media_and_residue_absent: true,
        units_masked: true,
        units_inactive: true,
        swap_disabled: true,
        secret_tmpfs: true,
    }
}

#[test]
fn health_is_ready_only_when_every_observation_holds() {
    assert!(ready_health().ready());
    let flips: [fn(&mut Health); 6] = [
        |health| health.recipe_layout = false,
        |health| health.media_and_residue_absent = false,
        |health| health.units_masked = false,
        |health| health.units_inactive = false,
        |health| health.swap_disabled = false,
        |health| health.secret_tmpfs = false,
    ];
    for (index, flip) in flips.iter().enumerate() {
        let mut health = ready_health();
        flip(&mut health);
        assert!(!health.ready(), "observation {index}");
    }
    let mut none = ready_health();
    for flip in flips {
        flip(&mut none);
    }
    assert!(!none.ready());
}

#[test]
fn secret_mount_accepts_one_restricted_tmpfs_root_among_unrelated_mounts() {
    assert!(secret_mount_matches(SECRET_MOUNT));
    assert!(secret_mount_matches(&format!(
        "{ROOT_MOUNT}\n{PARENT_MOUNT}\n{SECRET_MOUNT}\n\
         40 24 0:3 / /run/user/0 rw,nosuid,nodev - tmpfs tmpfs rw"
    )));
    for line in [
        "36 24 0:2 / /run/arx-compose/secrets noexec,nodev,relatime,nosuid,rw - tmpfs tmpfs rw",
        "36 24 0:2 / /run/arx-compose/secrets rw,nosuid,nodev,noexec shared:5 - tmpfs tmpfs rw",
        "36 24 0:2 / /run/arx-compose/secrets rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=1024k,mode=700",
        // A malformed line without the separator is skipped, not fatal.
        "36 24 0:2 / /run/arx-compose/secrets rw,nosuid,nodev,noexec tmpfs tmpfs rw\n\
         36 24 0:2 / /run/arx-compose/secrets rw,nosuid,nodev,noexec - tmpfs tmpfs rw",
    ] {
        assert!(secret_mount_matches(line), "{line}");
    }
}

#[test]
fn secret_mount_refuses_absent_duplicate_and_malformed_mounts() {
    for mountinfo in [
        String::new(),
        PARENT_MOUNT.to_owned(),
        format!("{ROOT_MOUNT}\n{PARENT_MOUNT}"),
        format!("{SECRET_MOUNT}\n{SECRET_MOUNT}"),
        format!("{SECRET_MOUNT}\n{PARENT_MOUNT}\n{SECRET_MOUNT}"),
        // Missing ` - ` separator.
        "36 24 0:2 / /run/arx-compose/secrets rw,nosuid,nodev,noexec tmpfs tmpfs rw".to_owned(),
        // Missing options field, even when a valid line follows.
        "36 24 0:2 / /run/arx-compose/secrets - tmpfs tmpfs rw".to_owned(),
        format!("36 24 0:2 / /run/arx-compose/secrets - tmpfs tmpfs rw\n{SECRET_MOUNT}"),
        // Wrong mountpoints.
        "36 24 0:2 / /run/arx-compose/secrets/x rw,nosuid,nodev,noexec - tmpfs tmpfs rw".to_owned(),
        "36 24 0:2 / /run/arx-compose/secret rw,nosuid,nodev,noexec - tmpfs tmpfs rw".to_owned(),
        "36 24 0:2 / /run/arx-compose rw,nosuid,nodev,noexec - tmpfs tmpfs rw".to_owned(),
        // A bind of a subdirectory rather than the tmpfs root.
        "36 24 0:2 /sub /run/arx-compose/secrets rw,nosuid,nodev,noexec - tmpfs tmpfs rw"
            .to_owned(),
        // Non-tmpfs filesystems.
        "36 24 8:1 / /run/arx-compose/secrets rw,nosuid,nodev,noexec - ext4 /dev/vda1 rw"
            .to_owned(),
        "36 24 0:2 / /run/arx-compose/secrets rw,nosuid,nodev,noexec - tmpfs2 tmpfs rw".to_owned(),
        "36 24 0:2 / /run/arx-compose/secrets rw,nosuid,nodev,noexec - ".to_owned(),
        // A duplicate after a rejected line still fails closed.
        format!(
            "36 24 0:2 / /run/arx-compose/secrets ro,nosuid,nodev,noexec - tmpfs tmpfs ro\n{SECRET_MOUNT}"
        ),
    ] {
        assert!(!secret_mount_matches(&mountinfo), "{mountinfo}");
    }
}

#[test]
fn secret_mount_requires_each_exact_mount_option() {
    let required = ["rw", "nosuid", "nodev", "noexec"];
    for missing in required {
        let kept = required.into_iter().filter(|option| *option != missing);
        let variants = [
            None,
            Some(format!("{missing}2")),
            Some(format!("x{missing}")),
            Some(missing.to_uppercase()),
        ];
        for variant in variants {
            let options: Vec<String> = kept
                .clone()
                .map(str::to_owned)
                .chain(variant.clone())
                .chain(["relatime".to_owned()])
                .collect();
            let line = format!(
                "36 24 0:2 / /run/arx-compose/secrets {} - tmpfs tmpfs rw",
                options.join(",")
            );
            assert!(!secret_mount_matches(&line), "{line}");
        }
    }
    assert!(!secret_mount_matches(
        "36 24 0:2 / /run/arx-compose/secrets ro,nosuid,nodev,noexec - tmpfs tmpfs rw"
    ));
}

struct Recorder {
    packages: Option<[u8; 32]>,
    certificate: Option<Vec<u8>>,
    health_calls: u8,
    provisioned: Vec<Challenge>,
}

impl Bootstrap for Recorder {
    fn health(&mut self) -> Option<[u8; 32]> {
        self.health_calls += 1;
        self.packages
    }

    fn provision(&mut self, challenge: Challenge) -> Option<Vec<u8>> {
        self.provisioned.push(challenge);
        self.certificate.clone()
    }
}

fn recorder() -> Recorder {
    Recorder {
        packages: Some([11; 32]),
        certificate: Some(CERTIFICATE.into()),
        health_calls: 0,
        provisioned: Vec::new(),
    }
}

/// Runs one exchange and returns the result, the reply bytes and the count
/// of input bytes left unread.
fn run(
    mode: BootMode,
    input: &[u8],
    guest: &mut Recorder,
) -> (Result<(), ProtocolError>, Vec<u8>, usize) {
    let mut reader = input;
    let mut reply = Vec::new();
    let result = serve(mode, &mut reader, &mut reply, guest);
    (result, reply, reader.len())
}

fn healthy_frame() -> Vec<u8> {
    let mut out = Vec::new();
    encode(
        &mut out,
        &TrialResponse::DockerTrialHealthy {
            challenge: CHALLENGE,
            packages: [11; 32],
        },
    );
    out
}

fn provisioned_frames() -> Vec<u8> {
    let mut out = healthy_frame();
    encode(
        &mut out,
        &TrialResponse::DockerTrialProvisioned {
            challenge: CHALLENGE,
            certificate_der: CERTIFICATE.into(),
        },
    );
    out
}

fn health_and_provision() -> Vec<u8> {
    let mut input = Vec::new();
    encode(&mut input, &HEALTH);
    encode(&mut input, &PROVISION);
    input
}

#[test]
fn serve_refuses_a_missing_or_wrong_first_frame_before_health() {
    let zero_generation = raw_frame(&format!(
        r#"{{"type":"DockerTrialHealth","challenge":{{"generation":0,"nonce":{:?}}}}}"#,
        [42_u8; 16]
    ));
    let mut provision_first = Vec::new();
    encode(&mut provision_first, &PROVISION);
    encode(&mut provision_first, &HEALTH);
    let mut hello_first = Vec::new();
    encode(&mut hello_first, &compose_hello(CHALLENGE));
    for mode in [BootMode::Detached, BootMode::Endpoint] {
        for (input, expected) in [
            (Vec::new(), ProtocolError::UnexpectedRequest),
            (provision_first.clone(), ProtocolError::UnexpectedRequest),
            (hello_first.clone(), ProtocolError::InvalidJson),
            (zero_generation.clone(), ProtocolError::InvalidChallenge),
        ] {
            let mut guest = recorder();
            let (result, reply, _) = run(mode, &input, &mut guest);
            assert_eq!(result, Err(expected), "{mode:?}");
            assert!(reply.is_empty());
            assert_eq!(guest.health_calls, 0);
            assert!(guest.provisioned.is_empty());
        }
    }
}

#[test]
fn serve_refuses_an_unhealthy_guest_without_replying() {
    for mode in [BootMode::Detached, BootMode::Endpoint] {
        let mut guest = Recorder {
            packages: None,
            ..recorder()
        };
        let (result, reply, _) = run(mode, &health_and_provision(), &mut guest);
        assert_eq!(result, Err(ProtocolError::UnexpectedRequest), "{mode:?}");
        assert!(reply.is_empty());
        assert_eq!(guest.health_calls, 1);
        assert!(guest.provisioned.is_empty());
    }
}

#[test]
fn detached_serve_answers_health_once_and_reads_nothing_more() {
    let mut first = Vec::new();
    encode(&mut first, &HEALTH);
    let mut input = health_and_provision();
    encode(&mut input, &compose_hello(CHALLENGE));
    for input in [first.clone(), input] {
        let mut guest = recorder();
        let (result, reply, unread) = run(BootMode::Detached, &input, &mut guest);
        assert_eq!(result, Ok(()));
        assert_eq!(reply, healthy_frame());
        assert_eq!(unread, input.len() - first.len());
        assert_eq!(guest.health_calls, 1);
        assert!(guest.provisioned.is_empty());
    }
}

#[test]
fn endpoint_serve_requires_the_matching_provision_frame() {
    let mut seconds = vec![Vec::new()];
    for second in [
        HEALTH,
        TrialRequest::DockerTrialProvision {
            challenge: Challenge {
                generation: 5,
                ..CHALLENGE
            },
        },
        TrialRequest::DockerTrialProvision {
            challenge: Challenge {
                nonce: [43; 16],
                ..CHALLENGE
            },
        },
    ] {
        let mut frame = Vec::new();
        encode(&mut frame, &second);
        seconds.push(frame);
    }
    for second in seconds {
        let mut input = Vec::new();
        encode(&mut input, &HEALTH);
        input.extend_from_slice(&second);
        let mut guest = recorder();
        let (result, reply, _) = run(BootMode::Endpoint, &input, &mut guest);
        assert_eq!(result, Err(ProtocolError::UnexpectedRequest));
        assert_eq!(reply, healthy_frame());
        assert_eq!(guest.health_calls, 1);
        assert!(guest.provisioned.is_empty());
    }
}

#[test]
fn endpoint_serve_refuses_a_failed_provision() {
    let mut guest = Recorder {
        certificate: None,
        ..recorder()
    };
    let mut input = health_and_provision();
    encode(&mut input, &compose_hello(CHALLENGE));
    let (result, reply, _) = run(BootMode::Endpoint, &input, &mut guest);
    assert_eq!(result, Err(ProtocolError::UnexpectedRequest));
    assert_eq!(reply, healthy_frame());
    assert_eq!(guest.provisioned, [CHALLENGE]);
}

#[test]
fn endpoint_serve_requires_the_exact_compose_hello() {
    let mut thirds = vec![Vec::new()];
    let status = ComposeRequest::ComposeStatus {
        id: 7,
        project_id: "demo".into(),
    };
    for third in [
        hello(3, CHALLENGE_HEX, 5, &CAPABILITIES),
        hello(3, MIXED_HEX, 4, &CAPABILITIES),
        status,
    ] {
        let mut frame = Vec::new();
        encode(&mut frame, &third);
        thirds.push(frame);
    }
    for third in thirds {
        let mut input = health_and_provision();
        input.extend_from_slice(&third);
        let mut guest = recorder();
        let (result, reply, _) = run(BootMode::Endpoint, &input, &mut guest);
        assert_eq!(result, Err(ProtocolError::ExpectedComposeHello));
        assert_eq!(reply, provisioned_frames());
        assert_eq!(guest.provisioned, [CHALLENGE]);
    }
}

#[test]
fn endpoint_serve_acknowledges_the_hello_then_holds_until_eof() {
    let mut input = health_and_provision();
    encode(&mut input, &hello(3, CHALLENGE_HEX, 4, &CAPABILITIES));
    let mut guest = recorder();
    let (result, reply, unread) = run(BootMode::Endpoint, &input, &mut guest);
    assert_eq!(result, Ok(()));
    let mut expected = provisioned_frames();
    encode(&mut expected, &expected_ack());
    assert_eq!(reply, expected);
    assert_eq!(unread, 0);
    assert_eq!(guest.health_calls, 1);
    assert_eq!(guest.provisioned, [CHALLENGE]);

    for trailing in [HEALTH, PROVISION] {
        let mut late = input.clone();
        encode(&mut late, &trailing);
        let mut guest = recorder();
        let (result, reply, _) = run(BootMode::Endpoint, &late, &mut guest);
        assert_eq!(result, Err(ProtocolError::UnexpectedRequest));
        assert_eq!(reply, expected);
        assert_eq!(guest.provisioned, [CHALLENGE]);
    }
}

#[test]
fn compose_hello_pins_version_challenge_generation_and_capabilities() {
    let challenge = Challenge {
        generation: 9,
        nonce: MIXED_NONCE,
    };
    assert!(compose_hello(challenge) == hello(3, MIXED_HEX, 9, &CAPABILITIES));
    assert!(compose_hello(CHALLENGE) == hello(3, CHALLENGE_HEX, 4, &CAPABILITIES));
    assert_eq!(compose_hello(challenge).validate(), Ok(()));
    assert_eq!(COMPOSE_PROTOCOL_VERSION, 3);
    assert_eq!(capability_names(), CAPABILITIES);
}

#[test]
fn compose_ack_reports_a_clean_session_for_the_same_challenge() {
    assert_eq!(compose_ack(CHALLENGE), expected_ack());
    assert_eq!(compose_ack(CHALLENGE).validate(), Ok(()));
    assert!(matches_compose_ack(CHALLENGE, &expected_ack()));
    assert!(matches_compose_ack(
        Challenge {
            generation: 9,
            nonce: MIXED_NONCE,
        },
        &ack(3, MIXED_HEX, 9, &CAPABILITIES, 0, 0)
    ));
    let mut reordered = CAPABILITIES;
    reordered.swap(0, 1);
    for mismatched in [
        ack(2, CHALLENGE_HEX, 4, &CAPABILITIES, 0, 0),
        ack(3, MIXED_HEX, 4, &CAPABILITIES, 0, 0),
        ack(3, CHALLENGE_HEX, 5, &CAPABILITIES, 0, 0),
        ack(3, CHALLENGE_HEX, 4, &CAPABILITIES[..5], 0, 0),
        ack(3, CHALLENGE_HEX, 4, &[], 0, 0),
        ack(3, CHALLENGE_HEX, 4, &reordered, 0, 0),
        ack(3, CHALLENGE_HEX, 4, &CAPABILITIES, 1, 0),
        ack(3, CHALLENGE_HEX, 4, &CAPABILITIES, 0, 1),
        ComposeResponse::ComposeRoutesInstalled {
            id: 1,
            generation: 4,
        },
    ] {
        assert!(
            !matches_compose_ack(CHALLENGE, &mismatched),
            "{mismatched:?}"
        );
    }
    assert!(!matches_compose_ack(
        Challenge {
            nonce: [43; 16],
            ..CHALLENGE
        },
        &expected_ack()
    ));
}
