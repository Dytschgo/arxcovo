use super::*;

#[test]
fn custody_distinguishes_file_and_directory_handles() {
    use std::fs;

    #[cfg(unix)]
    let fixture = fixtures::private_dir();
    #[cfg(windows)]
    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path().join("policy.txt");
    fs::write(&path, b"policy").unwrap();
    let directory = custody::directory(fixture.path()).unwrap();
    let file = custody::read_only(&path).unwrap();

    let directory_id = custody::directory_identity(&directory).unwrap();
    assert_eq!(
        custody::directory_identity(&custody::directory(fixture.path()).unwrap()).unwrap(),
        directory_id
    );
    let file_id = custody::identity(&file).unwrap();
    assert_eq!(file_id.volume, directory_id.volume);
    assert_ne!(file_id.file, directory_id.file);
    assert!(custody::directory_identity(&file).is_err());
    assert_eq!(
        custody::identity(&directory).unwrap_err().to_string(),
        "single-link file required"
    );
}

#[test]
fn custody_rejects_both_names_of_a_hard_link() {
    use std::fs;

    #[cfg(unix)]
    let fixture = fixtures::private_dir();
    #[cfg(windows)]
    let fixture = tempfile::tempdir().unwrap();
    let original = fixture.path().join("policy.txt");
    let alias = fixture.path().join("alias.txt");
    fs::write(&original, b"policy").unwrap();
    let original_id = custody::identity(&custody::read_only(&original).unwrap()).unwrap();

    fs::hard_link(&original, &alias).unwrap();
    for path in [&original, &alias] {
        let file = custody::read_only(path).unwrap();
        assert_eq!(
            custody::identity(&file).unwrap_err().to_string(),
            "single-link file required"
        );
    }
    fs::remove_file(alias).unwrap();
    assert_eq!(
        custody::identity(&custody::read_only(&original).unwrap()).unwrap(),
        original_id
    );
}

#[cfg(unix)]
#[test]
fn custody_rejects_group_or_other_permissions_on_owned_file() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let directory = fixtures::private_dir();
    let fixture = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
    let file = fixture.as_file();
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .unwrap();
    custody::private(file).unwrap();
    for mode in [0o640, 0o604] {
        file.set_permissions(fs::Permissions::from_mode(mode))
            .unwrap();
        assert_eq!(
            custody::private(file).unwrap_err().to_string(),
            "owner-only permissions required"
        );
    }
}

fn pin(byte: u8) -> ArtifactPin {
    ArtifactPin {
        size: 1000 + u64::from(byte),
        sha256: [byte; 32],
    }
}

fn binary() -> EgressBinaryPin {
    EgressBinaryPin {
        qemu: pin(1),
        receipt: pin(3),
    }
}

fn review(binary: EgressBinaryPin) -> [ReviewedEgressBuild; 1] {
    [ReviewedEgressBuild {
        qemu: binary.qemu,
        receipt: binary.receipt,
        ..REVIEWED_EGRESS_BUILDS[0]
    }]
}

#[test]
fn frozen_table_is_canonical_and_the_stock_constants_decode() {
    assert!(
        FROZEN_DENY
            .iter()
            .all(|entry| Ipv4Cidr::parse(&entry.to_string()) == Some(*entry))
    );
    assert_eq!(STOCK_QEMU_1113.sha256[..2], [0x0e, 0xff]);
    assert_eq!(STOCK_RECEIPT_1113_SHA256[31], 0x2e);
}

#[test]
fn reviewed_e1a_build_requires_the_exact_executable_and_receipt_pins() {
    let reviewed = EgressBinaryPin {
        qemu: ArtifactPin {
            size: 28_692_871,
            sha256: hex32("8a9ba75905f7026003a4c4bf87cfb70a5099f18500969f185590e742b367b0ee"),
        },
        receipt: ArtifactPin {
            size: 5_192,
            sha256: hex32("68cbd5c35db0f270b82808ed7167920823e7d678667cefe9357191f0eded5402"),
        },
    };
    assert_eq!(
        REVIEWED_EGRESS_BUILDS,
        &[E1A_EGRESS_BUILD, MODES_EGRESS_BUILD]
    );
    assert_eq!(
        reviewed.qualify().map(QualifiedEgressBinary::pin),
        Ok(reviewed)
    );
    // The E1a build stays pinned for policy v1 only.
    assert_eq!(
        reviewed.qualify().map(|binary| binary.max_policy_version),
        Ok(POLICY_VERSION)
    );

    for (change_executable, expected) in [(true, reviewed.qemu), (false, reviewed.receipt)] {
        for other in [
            ArtifactPin {
                sha256: [0x42; 32],
                ..expected
            },
            ArtifactPin {
                size: expected.size + 1,
                ..expected
            },
        ] {
            let mut configured = reviewed;
            if change_executable {
                configured.qemu = other;
            } else {
                configured.receipt = other;
            }
            assert_eq!(configured.qualify(), Err(EgressRefusal::BinaryUnqualified));
        }
    }

    let stock_executable = EgressBinaryPin {
        qemu: STOCK_QEMU_1113,
        ..reviewed
    };
    assert_eq!(stock_executable.qualify(), Err(EgressRefusal::BinaryStock));
    let stock_receipt = EgressBinaryPin {
        receipt: ArtifactPin {
            sha256: STOCK_RECEIPT_1113_SHA256,
            ..reviewed.receipt
        },
        ..reviewed
    };
    assert_eq!(stock_receipt.qualify(), Err(EgressRefusal::BinaryStock));
}

/// ADR 0087 amendment 2: the shared build qualifies for policy v2 by its own
/// executable and receipt. A pin that mixes the two reviewed builds selects
/// neither, and each build keeps its own held inventory.
#[test]
fn reviewed_builds_qualify_only_their_own_pins_and_policy_versions() {
    let pins = |build: ReviewedEgressBuild| EgressBinaryPin {
        qemu: build.qemu,
        receipt: build.receipt,
    };
    let (e1a, modes) = (pins(E1A_EGRESS_BUILD), pins(MODES_EGRESS_BUILD));
    let v1 = PublicEgressPolicy::parse(fixtures::policy_text().as_bytes()).unwrap();
    let open = PublicEgressPolicy::parse(fixtures::open_policy_text().as_bytes()).unwrap();
    let locked = PublicEgressPolicy::parse(fixtures::locked_policy_text().as_bytes()).unwrap();

    let qualified = modes.qualify().unwrap();
    assert_eq!(qualified.pin(), modes);
    assert_eq!(qualified.max_policy_version, POLICY_VERSION_MODES);
    for policy in [&v1, &open, &locked] {
        assert_eq!(qualified.supports(policy), Ok(()));
    }
    let e1a = e1a.qualify().unwrap();
    assert_eq!(e1a.supports(&v1), Ok(()));
    assert_eq!(e1a.supports(&open), Err(EgressRefusal::PolicyUnsupported));
    assert_eq!(e1a.supports(&locked), Err(EgressRefusal::PolicyUnsupported));

    for mixed in [
        EgressBinaryPin {
            qemu: E1A_EGRESS_BUILD.qemu,
            receipt: MODES_EGRESS_BUILD.receipt,
        },
        EgressBinaryPin {
            qemu: MODES_EGRESS_BUILD.qemu,
            receipt: E1A_EGRESS_BUILD.receipt,
        },
    ] {
        assert_eq!(mixed.qualify(), Err(EgressRefusal::BinaryUnqualified));
    }

    // The executables, manifest and receipt differ, so the held inventories
    // differ. Unchanged firmware blobs may be byte-identical across builds.
    let (a, b) = (E1A_EGRESS_BUILD, MODES_EGRESS_BUILD);
    assert_ne!(a.dependency_inventory(), b.dependency_inventory());
    assert_ne!(a.qemu, b.qemu);
    assert_ne!(a.manifest, b.manifest);
    assert_ne!(a.receipt, b.receipt);
    assert!(b.payload_count > 0 && b.qemu.size > 0 && b.receipt.size > 0);
}

/// The trace receipt binds the shared build's inputs and payload pins.
#[test]
fn shipped_trace_receipt_binds_the_modes_build_pins() {
    const RECEIPT: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/qemu/public-egress-refusal-trace-receipt.json"
    ));
    const PATCH: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/qemu/arxcovo-public-egress-v2.patch"
    ));
    const TRACE_PATCH: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/qemu/arxcovo-refusal-trace.patch"
    ));
    const BUILD_SCRIPT: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/qemu/build-public-egress-v2.ps1"
    ));
    const EXTRACT: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/qemu/extract-source.py"
    ));
    const E1A_RECEIPT: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/qemu/public-egress-receipt.json"
    ));
    const E1A_PATCH: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/qemu/arxcovo-public-egress.patch"
    ));
    const RETIRED_RECEIPT: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/qemu/public-egress-v2-receipt.json"
    ));
    let receipt: serde_json::Value = serde_json::from_slice(RECEIPT).unwrap();
    let sha = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
    let pin = |record: &serde_json::Value| ArtifactPin {
        size: record["size"].as_u64().unwrap(),
        sha256: hex::decode(record["sha256"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    };
    let named = |receipt: &serde_json::Value, hash: &str, size: &str| {
        pin(&serde_json::json!({"size": receipt[size], "sha256": receipt[hash]}))
    };
    let build = MODES_EGRESS_BUILD;
    assert_eq!(receipt["build"], "11.1.3-arx-egress-4");
    assert_eq!(receipt["manifest_id"], EGRESS_MANIFEST);
    assert_eq!(receipt["max_policy_version"], build.max_policy_version);
    assert_eq!(receipt["patch_sha256"], sha(PATCH));
    assert_eq!(receipt["refusal_trace"]["wire_version"], 2);
    assert_eq!(receipt["refusal_trace"]["patch_sha256"], sha(TRACE_PATCH));
    assert_eq!(receipt["build_script_sha256"], sha(BUILD_SCRIPT));
    assert_eq!(receipt["extract_script_sha256"], sha(EXTRACT));
    assert_eq!(pin(&receipt["qemu_system"]), build.qemu);
    assert_eq!(pin(&receipt["qemu_img"]), build.qemu_img);
    assert_eq!(pin(&receipt["firmware_code"]), build.firmware_code);
    assert_eq!(pin(&receipt["firmware_vars"]), build.firmware_vars);
    assert_eq!(
        named(&receipt, "receipt_sha256", "receipt_size"),
        build.receipt
    );
    assert_eq!(
        named(&receipt, "manifest_sha256", "manifest_size"),
        build.manifest
    );
    assert_eq!(receipt["payload_file_count"], build.payload_count);
    // The pinned receipt reproduces across build roots: no root, job count
    // or random harness seed.
    assert!(receipt["configure"].get("jobs").is_none());
    assert!(
        receipt["configure"]["arguments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|argument| argument == "--extra-cflags=-ffile-prefix-map=<root>=/arx")
    );
    assert!(!String::from_utf8_lossy(RECEIPT).contains("D:/Temp"));
    assert_eq!(receipt["test_seed"], "R02S00000000000000000000000000000000");
    let e1a: serde_json::Value = serde_json::from_slice(E1A_RECEIPT).unwrap();
    assert_eq!(e1a["patch_sha256"], sha(E1A_PATCH));
    assert_eq!(
        e1a["receipt_sha256"],
        hex::encode(E1A_EGRESS_BUILD.receipt.sha256)
    );

    let retired: serde_json::Value = serde_json::from_slice(RETIRED_RECEIPT).unwrap();
    let retired_pin = EgressBinaryPin {
        qemu: pin(&retired["qemu_system"]),
        receipt: named(&retired, "receipt_sha256", "receipt_size"),
    };
    assert_eq!(retired_pin.qualify(), Err(EgressRefusal::BinaryUnqualified));
}

/// The MSYS2 MINGW-packages revision whose `mingw-w64-libslirp/PKGBUILD`
/// hashes to the pinned recipe digest (checked against upstream for PR 2a).
const MODES_RECIPE_COMMIT: &str = "9e6d9cf944bcef12dfa1af20cb37a90ae01a6ba7";
const MODES_RECIPE_SHA256: &str =
    "a5ed73ec3656c530a2c92dd136a0ecdb7ed15c0087f1c3630141829e420bbebc";

/// Review 457b finding 2: the build script copies the recipe sidecar into
/// both receipts. The pinned text receipt (the only bytes native admission
/// accepts) and the JSON receipt must name exactly the pinned revision on one
/// line, and the committed sidecar must be that revision byte-for-byte. A
/// rebuild from any other sidecar yields different receipt bytes and fails
/// closed against the receipt pin.
#[test]
fn v2_receipts_record_exactly_the_pinned_recipe_revision() {
    const RECEIPT_TEXT: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/qemu/public-egress-refusal-trace-RECEIPT.txt"
    ));
    const RECEIPT_JSON: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/qemu/public-egress-refusal-trace-receipt.json"
    ));
    const SIDECAR: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/qemu/PKGBUILD.libslirp.commit"
    ));
    let digest: [u8; 32] = Sha256::digest(RECEIPT_TEXT).into();
    assert_eq!(
        ArtifactPin {
            size: RECEIPT_TEXT.len() as u64,
            sha256: digest,
        },
        MODES_EGRESS_BUILD.receipt
    );
    let text = std::str::from_utf8(RECEIPT_TEXT).unwrap();
    assert!(!text.contains('\r'));
    let lines: Vec<&str> = text.split('\n').collect();
    let provenance: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].contains("recipe"))
        .collect();
    assert_eq!(provenance.len(), 1, "one recipe line");
    let line = provenance[0];
    assert_eq!(
        lines[line],
        format!(
            "libslirp provenance: MSYS2 4.9.7-2 recipe at {MODES_RECIPE_COMMIT}, \
             recipe SHA-256 {MODES_RECIPE_SHA256}"
        )
    );
    // Nothing injected around it: the receipt's fixed neighbours follow.
    assert!(lines[line - 1].starts_with("libslirp archive libslirp-v4.9.7.tar.bz2 SHA-256 "));
    assert!(lines[line + 1].starts_with("Patch tools/qemu/arxcovo-public-egress-v2.patch "));

    let receipt: serde_json::Value = serde_json::from_slice(RECEIPT_JSON).unwrap();
    let source = &receipt["libslirp_source"];
    assert_eq!(source["msys2_recipe_commit"], MODES_RECIPE_COMMIT);
    assert_eq!(source["msys2_recipe_sha256"], MODES_RECIPE_SHA256);
    assert_eq!(SIDECAR, format!("{MODES_RECIPE_COMMIT}\n").as_bytes());
}

/// A reviewed receipt vouches only for its own executable bytes.
#[test]
fn only_a_reviewed_executable_and_receipt_pair_qualifies() {
    let reviewed = review(binary());
    assert_eq!(binary().qualify(), Err(EgressRefusal::BinaryUnqualified));
    assert_eq!(
        binary()
            .qualify_against(&reviewed)
            .map(QualifiedEgressBinary::pin),
        Ok(binary())
    );
    for other in [
        EgressBinaryPin {
            qemu: pin(9),
            ..binary()
        },
        EgressBinaryPin {
            qemu: ArtifactPin { size: 7, ..pin(1) },
            ..binary()
        },
        EgressBinaryPin {
            receipt: pin(8),
            ..binary()
        },
    ] {
        assert_eq!(
            other.qualify_against(&reviewed),
            Err(EgressRefusal::BinaryUnqualified)
        );
    }
    let mut stock = binary();
    stock.qemu = STOCK_QEMU_1113;
    assert_eq!(
        stock.qualify_against(&review(stock)),
        Err(EgressRefusal::BinaryStock)
    );
    let mut stock = binary();
    stock.receipt.sha256 = STOCK_RECEIPT_1113_SHA256;
    assert_eq!(
        stock.qualify_against(&review(stock)),
        Err(EgressRefusal::BinaryStock)
    );
    let mut empty = binary();
    empty.qemu.size = 0;
    assert_eq!(
        empty.qualify_against(&review(empty)),
        Err(EgressRefusal::BinaryMissing)
    );
}

/// POSIX custody has no drive path, so it can never seal or bind a plan.
#[cfg(unix)]
#[test]
fn posix_custody_cannot_name_a_plan_input() {
    let dir = fixtures::private_dir();
    let body = fixtures::policy_text();
    let expected = fixtures::write_private(dir.path(), "policy.txt", body.as_bytes());
    let custodied = CustodiedPolicy::open(dir.path(), "policy.txt", expected).unwrap();
    assert_eq!(
        custodied.artifact().unwrap_err(),
        EgressRefusal::PolicyCustody
    );
    let exe = fixtures::write_executable(dir.path(), "qemu", b"patched");
    let held = HeldExecutable::open(&dir.path().join("qemu"), exe).unwrap();
    assert_eq!(held.artifact().unwrap_err(), EgressRefusal::BinaryCustody);
}

/// The positive path uses a fixture build pinned through the private seam.
#[cfg(windows)]
fn assert_plan_input_mismatches(
    admit_plan: &impl Fn(
        &Artifact,
        &Artifact,
        EgressEvidence<'_>,
    ) -> Result<QualifiedEgressBinary, EgressRefusal>,
    held: (&Artifact, &Artifact),
    identities: (FileIdentity, ArtifactPin, FileIdentity, ArtifactPin),
    twins: (&CustodiedPolicy, &HeldExecutable, &HeldExecutable),
    evidence: EgressEvidence<'_>,
) {
    use EgressRefusal::*;
    let (image, policy) = held;
    let (policy_id, policy_pin, exe_id, exe_pin) = identities;
    let (same_digest, copy, other) = twins;
    let held_policy_path = policy
        .path_for(ArtifactRole::PublicEgressPolicy)
        .unwrap()
        .as_str()
        .to_owned();
    let held_image_path = image
        .path_for(ArtifactRole::PublicEgressQemu)
        .unwrap()
        .as_str()
        .to_owned();
    let advertise = |role, path: &str, identity, pin| {
        Artifact::new(role, LocalPath::parse(path).unwrap())
            .unwrap()
            .with_identity(identity)
            .with_pin(pin)
    };
    let fake = FileIdentity {
        volume: 1,
        file: [7; 16],
    };
    let twin_policy = same_digest.artifact().unwrap();
    let copy_image = copy.artifact().unwrap();
    let (policy_role, image_role) = (
        ArtifactRole::PublicEgressPolicy,
        ArtifactRole::PublicEgressQemu,
    );
    let twin_policy_path = twin_policy.path_for(policy_role).unwrap().as_str();
    let copy_image_path = copy_image.path_for(image_role).unwrap().as_str();
    let case_policy = advertise(
        policy_role,
        &held_policy_path.replace("policy.txt", "POLICY.TXT"),
        policy_id,
        policy_pin,
    );
    let moved_policy = advertise(policy_role, twin_policy_path, policy_id, policy_pin);
    let forged_policy = advertise(policy_role, &held_policy_path, fake, policy_pin);
    let case_image = advertise(
        image_role,
        &held_image_path.replace("qemu.exe", "QEMU.EXE"),
        exe_id,
        exe_pin,
    );
    let moved_image = advertise(image_role, copy_image_path, exe_id, exe_pin);
    let forged_image = advertise(image_role, &held_image_path, fake, exe_pin);
    let cases = [
        (
            image,
            &case_policy,
            PolicyMismatch,
            "policy path in another case",
        ),
        (
            image,
            &moved_policy,
            PolicyMismatch,
            "policy path of the twin",
        ),
        (
            image,
            &forged_policy,
            PolicyMismatch,
            "forged policy identity",
        ),
        (
            &case_image,
            policy,
            BinaryMismatch,
            "image path in another case",
        ),
        (
            &moved_image,
            policy,
            BinaryMismatch,
            "image path of the copy",
        ),
        (
            &forged_image,
            policy,
            BinaryMismatch,
            "forged image identity",
        ),
    ];
    for (img, pol, refusal, label) in cases {
        assert_eq!(admit_plan(img, pol, evidence), Err(refusal), "{label}");
    }
    let other_image = other.artifact().unwrap();
    let faithful = EgressEvidence {
        executable: Some(other),
        ..evidence
    };
    assert_eq!(
        admit_plan(&other_image, policy, faithful),
        Err(BinaryMismatch)
    );
}

#[cfg(windows)]
fn assert_egress_evidence_refusals(
    plan: &crate::vm::qemu_args::CommandPlan<'_>,
    evidence: EgressEvidence<'_>,
    reviewed: &[ReviewedEgressBuild],
    pins: (ArtifactPin, ArtifactPin, EgressBinaryPin),
    twins: (&CustodiedPolicy, &HeldExecutable, &HeldExecutable),
) {
    use EgressRefusal::*;
    let (policy_pin, other_pin, configured) = pins;
    let (same_digest, copy, other) = twins;
    let unenrolled = fixtures::profile(None);
    let other_policy = fixtures::profile(Some((pin(4), configured)));
    let unrelated = fixtures::profile(Some((
        policy_pin,
        EgressBinaryPin {
            qemu: other_pin,
            ..configured
        },
    )));
    for (case, refusal, label) in [
        (
            EgressEvidence {
                profile: None,
                ..evidence
            },
            Unenrolled,
            "no profile",
        ),
        (
            EgressEvidence {
                profile: Some(&unenrolled),
                ..evidence
            },
            Unenrolled,
            "profile without a public-egress enrollment",
        ),
        (
            EgressEvidence {
                profile: Some(&other_policy),
                ..evidence
            },
            PolicyMismatch,
            "profile enrolls another policy pin",
        ),
        (
            EgressEvidence {
                profile: Some(&unrelated),
                ..evidence
            },
            BinaryUnqualified,
            "receipt reused for another executable",
        ),
        (
            EgressEvidence {
                policy: Some(same_digest),
                ..evidence
            },
            PolicyMismatch,
            "same-digest policy at another path",
        ),
        (
            EgressEvidence {
                executable: Some(copy),
                ..evidence
            },
            BinaryMismatch,
            "same-bytes executable at another path",
        ),
        (
            EgressEvidence {
                executable: Some(other),
                ..evidence
            },
            BinaryMismatch,
            "different executable bytes",
        ),
        (
            EgressEvidence {
                executable: None,
                ..evidence
            },
            BinaryMissing,
            "no held executable",
        ),
    ] {
        assert_eq!(admit_against(plan, case, reviewed), Err(refusal), "{label}");
    }
}

/// Every mismatch keeps the same digest, bytes, identity or pin where it
/// can, so only the binding under test refuses it.
#[cfg(windows)]
fn build_egress_static_artifacts() -> (Artifact, Artifact, Artifact, Artifact) {
    let artifact = |role, path: &str| Artifact::new(role, LocalPath::parse(path).unwrap()).unwrap();
    (
        artifact(ArtifactRole::Data, "D:/egress/share"),
        artifact(ArtifactRole::FirmwareCode, "D:/firmware/code.fd"),
        artifact(ArtifactRole::StaticVars, "D:/vm/vars.fd"),
        artifact(ArtifactRole::StaticDisk, "D:/vm/disk.qcow2"),
    )
}

#[cfg(windows)]
fn build_egress_static_recipe<'a>(
    artifacts: &'a [Artifact; 4],
    header: &'a [u8],
    serial: &'a crate::vm::qemu_args::SerialName,
    lease: &'a OriginPortLease,
    image: &'a Artifact,
    policy: &'a Artifact,
) -> crate::vm::qemu_args::BootRecipe<'a> {
    use crate::vm::qemu_args::{BootPurpose, BootRecipe, StaticNetwork};
    BootRecipe {
        image,
        data: &artifacts[0],
        firmware: &artifacts[1],
        vars: &artifacts[2],
        disk: &artifacts[3],
        disk_header: header,
        backing: None,
        backing_header: None,
        serial,
        boot: BootPurpose::InstalledStaticWeb(lease, StaticNetwork::PublicEgress(policy)),
        ram_mib: 4096,
        vcpus: 2,
    }
}

#[cfg(windows)]
#[test]
fn admission_binds_the_held_objects_to_the_exact_plan_inputs() {
    use crate::vm::qemu_args::SerialName;
    use EgressRefusal::*;
    let dir = fixtures::private_dir();
    let twin = fixtures::private_dir();
    let body = fixtures::policy_text();
    let policy_pin = fixtures::write_private(dir.path(), "policy.txt", body.as_bytes());
    fixtures::write_private(twin.path(), "policy.txt", body.as_bytes());
    let custodied = CustodiedPolicy::open(dir.path(), "policy.txt", policy_pin).unwrap();
    let same_digest = CustodiedPolicy::open(twin.path(), "policy.txt", policy_pin).unwrap();
    let exe_pin = fixtures::write_executable(dir.path(), "qemu.exe", b"patched qemu");
    fixtures::write_executable(twin.path(), "qemu.exe", b"patched qemu");
    let other_pin = fixtures::write_executable(dir.path(), "other.exe", b"other qemu");
    let executable = HeldExecutable::open(&dir.path().join("qemu.exe"), exe_pin).unwrap();
    let copy = HeldExecutable::open(&twin.path().join("qemu.exe"), exe_pin).unwrap();
    let other = HeldExecutable::open(&dir.path().join("other.exe"), other_pin).unwrap();

    let lease = OriginPortLease::acquire().unwrap();
    let policy = custodied.artifact().unwrap();
    let image = executable.artifact().unwrap();
    let (data, firmware, vars, disk) = build_egress_static_artifacts();
    let static_artifacts = [data, firmware, vars, disk];
    let header = fixtures::qcow2_header();
    let serial = SerialName::generate().unwrap();
    let sealed =
        build_egress_static_recipe(&static_artifacts, &header, &serial, &lease, &image, &policy);
    let plan = sealed.plan().unwrap();
    let route = fixtures::route();
    let configured = EgressBinaryPin {
        qemu: exe_pin,
        receipt: pin(3),
    };
    let reviewed = review(configured);
    let enrolled = fixtures::profile(Some((policy_pin, configured)));
    let evidence = EgressEvidence {
        policy: Some(&custodied),
        profile: Some(&enrolled),
        route: Some(&route),
        executable: Some(&executable),
        bound: Some(EgressMode::PublicOnly),
        registry: None,
    };
    assert_eq!(
        admit_against(&plan, evidence, &reviewed).map(QualifiedEgressBinary::pin),
        Ok(configured)
    );
    let fixture = sealed
        .open_minimal_fixture(
            EgressMode::Open,
            Some(qualification::SealProfile::OpenMinimal),
        )
        .unwrap();
    assert_eq!(
        admit_against(&fixture, evidence, &reviewed),
        Err(EgressRefusal::PlanMismatch)
    );
    assert_eq!(
        admit(&plan, evidence),
        Err(EgressRefusal::BinaryUnqualified)
    );

    assert_egress_evidence_refusals(
        &plan,
        evidence,
        &reviewed,
        (policy_pin, other_pin, configured),
        (&same_digest, &copy, &other),
    );
    let admit_plan = |img: &Artifact, pol: &Artifact, ev: EgressEvidence<'_>| {
        let altered =
            build_egress_static_recipe(&static_artifacts, &header, &serial, &lease, img, pol);
        let plan = altered.plan().unwrap();
        admit_against(&plan, ev, &reviewed)
    };
    assert_plan_input_mismatches(
        &admit_plan,
        (&image, &policy),
        (
            custodied.identity(),
            policy_pin,
            executable.identity(),
            exe_pin,
        ),
        (&same_digest, &copy, &other),
        evidence,
    );
    fixtures::set_dacl(dir.path(), "(A;;FA;;;{u})(A;;FA;;;SY)");
    assert_eq!(
        admit_against(&plan, evidence, &reviewed),
        Err(PolicyCustody),
        "anchor gained a second entry"
    );
    fixtures::set_dacl(dir.path(), "(A;;FA;;;{u})");
    assert!(admit_against(&plan, evidence, &reviewed).is_ok());
}

/// ADR 0087: the VM's own bound mode must be the held policy's, the
/// reviewed build must implement the policy version, and a production boot
/// never admits a host port before the registry listener can be held. The
/// E1a build implements only v1, so an open policy is refused until a
/// reviewed v2 backend is pinned.
#[cfg(windows)]
#[test]
fn admission_binds_the_vm_mode_the_build_version_and_the_host_port_gate() {
    use EgressMode::{Open, PublicOnly};
    use EgressRefusal::*;
    let dir = fixtures::private_dir();
    let exe_pin = fixtures::write_executable(dir.path(), "qemu.exe", b"patched qemu");
    let executable = HeldExecutable::open(&dir.path().join("qemu.exe"), exe_pin).unwrap();
    let configured = EgressBinaryPin {
        qemu: exe_pin,
        receipt: pin(3),
    };
    let v1_build = review(configured);
    let v2_build = [ReviewedEgressBuild {
        max_policy_version: POLICY_VERSION_MODES,
        ..v1_build[0]
    }];
    let v1 = fixtures::policy_text();
    let open = fixtures::open_policy_text();
    let open_port = fixtures::open_port_policy_text();
    let route = fixtures::route();
    for (body, bound, build, expected, label) in [
        (&v1, None, &v1_build, Err(Unenrolled), "no bound mode"),
        (
            &v1,
            Some(Open),
            &v1_build,
            Err(ModeUnqualified),
            "open VM, v1 policy",
        ),
        (
            &v1,
            Some(PublicOnly),
            &v1_build,
            Ok(configured),
            "locked VM, v1 policy",
        ),
        (
            &open,
            Some(Open),
            &v1_build,
            Err(PolicyUnsupported),
            "v2 on a v1-only build",
        ),
        (
            &open,
            Some(PublicOnly),
            &v2_build,
            Err(ModeUnqualified),
            "locked VM, open policy",
        ),
        (
            &open,
            Some(Open),
            &v2_build,
            Ok(configured),
            "open VM, open policy",
        ),
        (
            &open_port,
            Some(Open),
            &v2_build,
            Err(HostPortUnheld),
            "host port, no listener",
        ),
    ] {
        let policy_pin = fixtures::write_private(dir.path(), "policy.txt", body.as_bytes());
        let custodied = CustodiedPolicy::open(dir.path(), "policy.txt", policy_pin).unwrap();
        let profile = fixtures::profile(Some((policy_pin, configured)));
        let evidence = EgressEvidence {
            policy: Some(&custodied),
            profile: Some(&profile),
            route: Some(&route),
            executable: Some(&executable),
            bound,
            registry: None,
        };
        let (checked, reviewed) = fixtures::admit_static_web(evidence, build);
        assert_eq!(checked.map(QualifiedEgressBinary::pin), expected, "{label}");
        // The fixture executable is in no checked-in reviewed build.
        assert_eq!(reviewed, Err(BinaryUnqualified), "{label}");
    }
}

/// ADR 0087: two owner static VMs bind their own modes, and neither
/// selection changes the other's network. Each recipe runs only the network
/// its qualified boot supports; anything else is refused, never replaced.
#[test]
fn each_static_vm_binds_its_own_egress_selection() {
    use BoundEgress::{Policy, Restricted};
    use EgressMode::{Open, PublicOnly};
    use RecipeNetwork as R;
    let (open_vm, locked_vm, web_vm, unlisted) = ([0xaa; 16], [0xbb; 16], [0xcc; 16], [0xdd; 16]);
    let selection: EgressSelection = serde_json::from_value(serde_json::json!([
        {"vm_id": "aa".repeat(16), "mode": "open"},
        {"vm_id": "bb".repeat(16), "mode": "public_only"},
        {"vm_id": "cc".repeat(16), "mode": "restricted"},
    ]))
    .unwrap();
    assert_eq!(selection.validate(), Ok(()));
    let recipe = Err(EgressRefusal::RecipeEgress);
    for (vm, network, expected, label) in [
        (open_vm, R::Policy, Ok(Policy(Open)), "open Compose VM"),
        (
            locked_vm,
            R::Policy,
            Ok(Policy(PublicOnly)),
            "locked Compose VM",
        ),
        (
            unlisted,
            R::Policy,
            Ok(Policy(Open)),
            "unlisted Compose VM: owner default",
        ),
        (web_vm, R::Policy, recipe, "Compose cannot run restricted"),
        (web_vm, R::Restricted, Ok(Restricted), "restricted Web VM"),
        (unlisted, R::Restricted, Ok(Restricted), "unlisted Web VM"),
        (open_vm, R::Restricted, recipe, "Web cannot honour open"),
        (
            locked_vm,
            R::Restricted,
            recipe,
            "Web cannot honour public_only",
        ),
    ] {
        assert_eq!(selection.bind(vm, network), expected, "{label}");
    }
    // Each VM's boot is gated against the held policy with its own mode:
    // with one public-only policy qualified, the locked VM boots and the
    // open VM is refused without changing either selection.
    let v1 = PublicEgressPolicy::parse(fixtures::policy_text().as_bytes()).unwrap();
    let open = PublicEgressPolicy::parse(fixtures::open_policy_text().as_bytes()).unwrap();
    let bound = |vm| match selection.bind(vm, R::Policy) {
        Ok(Policy(mode)) => mode,
        other => panic!("{other:?}"),
    };
    assert_eq!(production_policy(bound(locked_vm), &v1, None), Ok(()));
    assert_eq!(
        production_policy(bound(open_vm), &v1, None),
        Err(EgressRefusal::ModeUnqualified)
    );
    assert_eq!(production_policy(bound(open_vm), &open, None), Ok(()));
    assert_eq!(
        production_policy(bound(locked_vm), &open, None),
        Err(EgressRefusal::ModeUnqualified)
    );

    let duplicate: EgressSelection = serde_json::from_value(serde_json::json!([
        {"vm_id": "aa".repeat(16), "mode": "open"},
        {"vm_id": "aa".repeat(16), "mode": "public_only"},
    ]))
    .unwrap();
    assert_eq!(duplicate.validate(), Err(EgressRefusal::SelectionMalformed));
    assert_eq!(
        EgressSelection::default().bind(open_vm, R::Policy),
        Ok(Policy(Open))
    );
}

/// A scripted registry check: the refusal it returns for every port, and
/// the ports it was asked about.
struct Custody(Result<(), EgressRefusal>, std::cell::RefCell<Vec<u16>>);

impl HostPortCustody for Custody {
    fn verify(&self, port: u16) -> Result<(), EgressRefusal> {
        self.1.borrow_mut().push(port);
        self.0
    }
}

/// ADR 0087 production gate (PR 4a): a host-port policy boots, in either
/// mode, only while the held registry passes its listener-ownership check
/// on exactly the policy's port. Without a registry, and on every failed
/// check, it stays closed with the registry's own refusal. A policy without
/// a host port never consults the registry.
#[test]
fn production_opens_a_host_port_only_through_the_held_registry_check() {
    for (body, mode) in [
        (fixtures::open_port_policy_text(), EgressMode::Open),
        (fixtures::locked_policy_text(), EgressMode::PublicOnly),
    ] {
        let policy = PublicEgressPolicy::parse(body.as_bytes()).unwrap();
        let port = policy.host_port().unwrap();
        assert_eq!(
            production_policy(mode, &policy, None),
            Err(EgressRefusal::HostPortUnheld)
        );
        let held = Custody(Ok(()), std::cell::RefCell::default());
        assert_eq!(production_policy(mode, &policy, Some(&held)), Ok(()));
        assert_eq!(*held.1.borrow(), [port]);
        for refusal in [
            EgressRefusal::HostPortUnheld,
            EgressRefusal::HostPortForeign,
            EgressRefusal::HostPortLost,
            EgressRefusal::HostPortMismatch,
        ] {
            let failed = Custody(Err(refusal), std::cell::RefCell::default());
            assert_eq!(
                production_policy(mode, &policy, Some(&failed)),
                Err(refusal)
            );
        }
        // The mode binding is checked before the registry.
        let other = match mode {
            EgressMode::Open => EgressMode::PublicOnly,
            EgressMode::PublicOnly => EgressMode::Open,
        };
        let unused = Custody(Ok(()), std::cell::RefCell::default());
        assert_eq!(
            production_policy(other, &policy, Some(&unused)),
            Err(EgressRefusal::ModeUnqualified)
        );
        assert!(unused.1.borrow().is_empty());
    }
    let open = PublicEgressPolicy::parse(fixtures::open_policy_text().as_bytes()).unwrap();
    let refusing = Custody(
        Err(EgressRefusal::HostPortLost),
        std::cell::RefCell::default(),
    );
    assert_eq!(
        production_policy(EgressMode::Open, &open, Some(&refusing)),
        Ok(())
    );
    assert!(refusing.1.borrow().is_empty());
}

/// ADR 0087 PR 3: release validation follows the held policy's host port and
/// grants no network. The `public_only` and restricted bindings and their
/// production gates are unchanged. A v1 policy and the restricted Web network
/// enroll no host port, so a host-alias image is refused there.
#[test]
fn guest_registry_pull_leaves_public_only_and_restricted_unchanged() {
    use crate::vm::compose_registry::{RegistryRefusal, admit};
    let digest = "ab".repeat(32);
    let alias = format!("10.0.2.2:5000/calm-life@sha256:{digest}");
    let public = format!("registry.example.test/calm/web@sha256:{digest}");
    let selection: EgressSelection = serde_json::from_value(serde_json::json!([
        {"vm_id": "bb".repeat(16), "mode": "public_only"},
        {"vm_id": "cc".repeat(16), "mode": "restricted"},
    ]))
    .unwrap();
    assert_eq!(
        selection.bind([0xbb; 16], RecipeNetwork::Policy),
        Ok(BoundEgress::Policy(EgressMode::PublicOnly))
    );
    assert_eq!(
        selection.bind([0xcc; 16], RecipeNetwork::Restricted),
        Ok(BoundEgress::Restricted)
    );
    assert_eq!(
        selection.bind([0xbb; 16], RecipeNetwork::Restricted),
        Err(EgressRefusal::RecipeEgress)
    );

    let v1 = PublicEgressPolicy::parse(fixtures::policy_text().as_bytes()).unwrap();
    assert_eq!((v1.mode(), v1.host_port()), (EgressMode::PublicOnly, None));
    assert_eq!(production_policy(EgressMode::PublicOnly, &v1, None), Ok(()));
    // A restricted Web VM holds no policy, so it enrolls no host port either.
    for held in [v1.host_port(), None] {
        assert_eq!(admit(&alias, held), Err(RegistryRefusal::HostPort));
        assert_eq!(admit(&public, held), Ok(()));
    }
    // An enrolled port admits the image, but production still refuses the
    // policy in both modes without a held registry.
    for (body, mode) in [
        (fixtures::open_port_policy_text(), EgressMode::Open),
        (fixtures::locked_policy_text(), EgressMode::PublicOnly),
    ] {
        let policy = PublicEgressPolicy::parse(body.as_bytes()).unwrap();
        assert_eq!(admit(&alias, policy.host_port()), Ok(()));
        assert_eq!(
            production_policy(mode, &policy, None),
            Err(EgressRefusal::HostPortUnheld)
        );
    }
}

#[test]
fn only_a_v2_build_supports_a_v2_policy() {
    let v1 = PublicEgressPolicy::parse(fixtures::policy_text().as_bytes()).unwrap();
    let v2 = PublicEgressPolicy::parse(fixtures::open_policy_text().as_bytes()).unwrap();
    let e1a = QualifiedEgressBinary {
        pin: binary(),
        max_policy_version: POLICY_VERSION,
    };
    let modes = QualifiedEgressBinary {
        max_policy_version: POLICY_VERSION_MODES,
        ..e1a
    };
    assert_eq!(e1a.supports(&v1), Ok(()));
    assert_eq!(e1a.supports(&v2), Err(EgressRefusal::PolicyUnsupported));
    assert_eq!(modes.supports(&v1), Ok(()));
    assert_eq!(modes.supports(&v2), Ok(()));
    let versions: Vec<_> = REVIEWED_EGRESS_BUILDS
        .iter()
        .map(|build| build.max_policy_version)
        .collect();
    assert_eq!(
        versions,
        [POLICY_VERSION, POLICY_VERSION_MODES],
        "E1a stays v1 and the shared build supports v2"
    );
}

#[test]
fn the_public_only_qualifier_refuses_open_and_host_port_policies() {
    let v1 = PublicEgressPolicy::parse(fixtures::policy_text().as_bytes()).unwrap();
    let open = PublicEgressPolicy::parse(fixtures::open_policy_text().as_bytes()).unwrap();
    let open_port =
        PublicEgressPolicy::parse(fixtures::open_port_policy_text().as_bytes()).unwrap();
    let locked_port = PublicEgressPolicy::parse(fixtures::locked_policy_text().as_bytes()).unwrap();
    let e1a = QualifiedEgressBinary {
        pin: binary(),
        max_policy_version: POLICY_VERSION,
    };
    let modes = QualifiedEgressBinary {
        max_policy_version: POLICY_VERSION_MODES,
        ..e1a
    };
    let unsupported = Err(EgressRefusal::PolicyUnsupported);
    for (policy, binary, expected, label) in [
        (&v1, e1a, Ok(()), "public-only v1"),
        (&v1, modes, Ok(()), "v1 on a v2 build"),
        (&open, e1a, unsupported, "open on the E1a build"),
        (&open, modes, unsupported, "open matrix not yet qualified"),
        (
            &open_port,
            modes,
            unsupported,
            "open host port not yet qualified",
        ),
        (&locked_port, e1a, unsupported, "v2 on the E1a build"),
        (
            &locked_port,
            modes,
            unsupported,
            "host port not yet qualified",
        ),
    ] {
        assert_eq!(
            public_only_qualification(policy, binary),
            expected,
            "{label}"
        );
    }
}

mod fixtures {
    use super::*;

    #[cfg(windows)]
    pub(super) fn route() -> RouteObservation {
        RouteObservation {
            interface_index: 12,
            interface_luid: 1_689_399_632_478_208,
            source: Ipv4Addr::new(192, 168, 1, 20),
            gateway: Ipv4Addr::new(192, 168, 1, 1),
            default_route: true,
        }
    }

    pub(super) fn policy_text() -> String {
        seal(
            "version=1\ninterface_index=12\ninterface_luid=1689399632478208\nsource=192.168.1.20\ngateway=192.168.1.1\ndeny=45.12.8.0/24\n",
        )
    }

    /// An ADR 0087 open policy without a host port. The host's own uplink
    /// address is enrolled; the router is not.
    pub(super) fn open_policy_text() -> String {
        seal(
            "version=2\nmode=open\ninterface_index=12\ninterface_luid=1689399632478208\nsource=192.168.1.20\ngateway=192.168.1.1\ndeny=192.168.1.20/32\n",
        )
    }

    /// As [`open_policy_text`], with one enrolled host port.
    pub(super) fn open_port_policy_text() -> String {
        seal(
            "version=2\nmode=open\ninterface_index=12\ninterface_luid=1689399632478208\nsource=192.168.1.20\ngateway=192.168.1.1\nhost_port=5000\ndeny=192.168.1.20/32\n",
        )
    }

    /// A v2 public-only policy that still enrolls the host port.
    pub(super) fn locked_policy_text() -> String {
        seal(
            "version=2\nmode=public_only\ninterface_index=12\ninterface_luid=1689399632478208\nsource=192.168.1.20\ngateway=192.168.1.1\nhost_port=5000\n",
        )
    }

    fn seal(body: &str) -> String {
        let digest = hex::encode(Sha256::digest(body.as_bytes()));
        format!("{body}fingerprint={digest}\n")
    }

    pub(super) struct PrivateDir(tempfile::TempDir);

    impl PrivateDir {
        pub(super) fn path(&self) -> &Path {
            self.0.path()
        }
    }

    /// 0700, or `TokenUser` owner with a protected TokenUser-only DACL.
    pub(super) fn private_dir() -> PrivateDir {
        let root = std::env::temp_dir().canonicalize().unwrap();
        #[cfg(windows)]
        let root = PathBuf::from(
            root.to_str()
                .and_then(|path| path.strip_prefix(r"\\?\"))
                .unwrap(),
        );
        let dir = tempfile::tempdir_in(root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        #[cfg(windows)]
        protect(dir.path());
        PrivateDir(dir)
    }

    fn digest(body: &[u8]) -> ArtifactPin {
        ArtifactPin {
            size: body.len() as u64,
            sha256: Sha256::digest(body).into(),
        }
    }

    pub(super) fn write_private(dir: &Path, name: &str, body: &[u8]) -> ArtifactPin {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(windows)]
        protect(&path);
        digest(body)
    }

    pub(super) fn write_executable(dir: &Path, name: &str, body: &[u8]) -> ArtifactPin {
        std::fs::write(dir.join(name), body).unwrap();
        digest(body)
    }

    /// `TokenUser` owner and a protected DACL with one explicit,
    /// non-inheritable `TokenUser` `FullControl` entry.
    #[cfg(windows)]
    fn protect(path: &Path) {
        set_dacl(path, "(A;;FA;;;{u})");
    }

    /// Admits `evidence` for an installed static boot whose plan names the
    /// evidence's held policy and executable, against `reviewed` and against
    /// the checked-in reviewed list.
    #[cfg(windows)]
    pub(super) fn admit_static_web(
        evidence: EgressEvidence<'_>,
        reviewed: &[ReviewedEgressBuild],
    ) -> (
        Result<QualifiedEgressBinary, EgressRefusal>,
        Result<QualifiedEgressBinary, EgressRefusal>,
    ) {
        use crate::vm::qemu_args::{BootPurpose, BootRecipe, SerialName, StaticNetwork};
        let artifact =
            |role, path: &str| Artifact::new(role, LocalPath::parse(path).unwrap()).unwrap();
        let lease = OriginPortLease::acquire().unwrap();
        let policy = evidence.policy.unwrap().artifact().unwrap();
        let recipe = BootRecipe {
            image: &evidence.executable.unwrap().artifact().unwrap(),
            data: &artifact(ArtifactRole::Data, "D:/egress/share"),
            firmware: &artifact(ArtifactRole::FirmwareCode, "D:/firmware/code.fd"),
            vars: &artifact(ArtifactRole::StaticVars, "D:/vm/vars.fd"),
            disk: &artifact(ArtifactRole::StaticDisk, "D:/vm/disk.qcow2"),
            disk_header: &qcow2_header(),
            backing: None,
            backing_header: None,
            serial: &SerialName::generate().unwrap(),
            boot: BootPurpose::InstalledStaticWeb(&lease, StaticNetwork::PublicEgress(&policy)),
            ram_mib: 4096,
            vcpus: 2,
        };
        let plan = recipe.plan().unwrap();
        (
            admit_against(&plan, evidence, reviewed),
            admit(&plan, evidence),
        )
    }

    /// A validated profile, optionally enrolling a policy pin and a
    /// patched-binary pin.
    #[cfg(windows)]
    pub(super) fn profile(
        enrollment: Option<(ArtifactPin, EgressBinaryPin)>,
    ) -> crate::config::VmRuntimeProfile {
        let pin = |pin: ArtifactPin| serde_json::json!({"length": pin.size, "sha256": hex::encode(pin.sha256)});
        let mut value = serde_json::json!({
            "enabled": true, "owner_sid": "S-1-5-21-1-2-3-1001",
            "supervisor_sid": "S-1-5-21-1-2-3-1002", "bundle": "E:/pinned bundle",
            "volume": "D:/", "state": "D:/test_vms/state",
            "disk_ceiling_bytes": 10_737_418_240_u64, "manifest": "qemu-11.1.3-windows-x64",
        });
        if let Some((policy, binary)) = enrollment {
            value["public_egress"] = serde_json::json!({
                "manifest": EGRESS_MANIFEST,
                "qemu": pin(binary.qemu),
                "receipt": pin(binary.receipt),
                "policy": pin(policy),
            });
        }
        crate::config::VmRuntimeProfile::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
    }

    /// `TokenUser` owner and a protected DACL `aces`, where `{u}` names
    /// `TokenUser`.
    #[cfg(windows)]
    pub(super) fn set_dacl(path: &Path, aces: &str) {
        use std::{os::windows::ffi::OsStrExt, ptr};
        use windows_sys::Win32::{
            Foundation::{CloseHandle, LocalFree},
            Security::{Authorization::*, *},
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };
        // SAFETY: The token query writes to aligned storage, which keeps the
        // SID live. The converted SID text is NUL-terminated, and the
        // descriptor stays live while its DACL is used. The path and SDDL
        // are NUL-terminated and all out-pointers are writable.
        unsafe {
            let mut token = ptr::null_mut();
            assert_ne!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token),
                0
            );
            let mut len = 0;
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &raw mut len);
            let mut user = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                user.as_mut_ptr().cast(),
                len,
                &raw mut len,
            );
            CloseHandle(token);
            assert_ne!(ok, 0);
            let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            let mut text = ptr::null_mut();
            assert_ne!(ConvertSidToStringSidW(sid, &raw mut text), 0);
            let n = (0..184).find(|i| *text.add(*i) == 0).unwrap();
            let sid_text = String::from_utf16(std::slice::from_raw_parts(text, n)).unwrap();
            LocalFree(text.cast());
            let sddl: Vec<u16> = format!("D:P{}", aces.replace("{u}", &sid_text))
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let mut descriptor = ptr::null_mut();
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &raw mut descriptor,
                    ptr::null_mut()
                ),
                0
            );
            let (mut present, mut defaulted, mut acl) = (0, 0, ptr::null_mut());
            assert_ne!(
                GetSecurityDescriptorDacl(
                    descriptor,
                    &raw mut present,
                    &raw mut acl,
                    &raw mut defaulted
                ),
                0
            );
            let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let dacl = SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                acl,
                ptr::null_mut(),
            );
            LocalFree(descriptor);
            assert_eq!(dacl, 0);
            let owner = SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                sid,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            );
            assert_eq!(owner, 0);
        }
    }

    /// An unbacked 11.1.x qcow2 v3 header: magic, version 3, cluster bits
    /// 16, 1 MiB size, refcount order 4 and a 112-byte header length.
    #[cfg(windows)]
    pub(super) fn qcow2_header() -> Vec<u8> {
        let mut header = vec![0; crate::vm::qemu_img::CLUSTER];
        header[..4].copy_from_slice(&[b'Q', b'F', b'I', 0xfb]);
        for (at, val) in [(4, 3u32), (20, 16), (96, 4), (100, 112)] {
            header[at..at + 4].copy_from_slice(&val.to_be_bytes());
        }
        header[24..32].copy_from_slice(&(32_u64 << 30).to_be_bytes());
        header
    }
}
