use super::*;
use crate::store::vm::{VmStore, sealed_pair};
use crate::vm::{
    AssetPin, UbuntuRecipe,
    paths::ArtifactPin,
    qemu_args::{MACHINE, QEMU_VERSION},
    qemu_distribution::{
        ARCH_LINUX_X86_64_KVM, ARCH_LINUX_X86_64_KVM_11_1_2, STOCK, WITNESSED, distribution_pin,
        verify_payload,
    },
    runtime::{InstallerBudget, InstallerRecipe},
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufStream, duplex, sink, split};

const RECEIPT: &[u8] = br#"{
    "distribution":"qemu-11.1.4-1-arch-linux-x86_64",
    "package":"qemu-system-x86",
    "package_release":"11.1.4-1",
    "machine":"pc-q35-11.1",
    "accelerator":"kvm",
    "closure":"fixture"
}"#;
const CAPABILITIES: &str = "{\"execute\":\"qmp_capabilities\",\"id\":1}\r\n";
const CAPABILITIES_REPLY: &str = "{\"return\":{},\"id\":1}\r\n";

fn bytes_pin(bytes: &[u8]) -> ArtifactPin {
    ArtifactPin {
        size: bytes.len() as u64,
        sha256: Sha256::digest(bytes).into(),
    }
}

fn enrolled() -> EnrolledLinuxDistribution {
    EnrolledLinuxDistribution::from_receipt(Some(bytes_pin(RECEIPT)), RECEIPT).unwrap()
}

#[test]
fn linux_distribution_requires_the_exact_enrolled_receipt() {
    let pin = enrolled().pin();
    assert_eq!(pin, ARCH_LINUX_X86_64_KVM);
    assert_eq!(pin.qmp_version, [11, 1, 4]);
    assert_eq!(pin.machine, MACHINE);
    assert_eq!(pin.accelerator, "kvm");
    for identifier in [pin.distribution, pin.package, pin.package_release, "arch"] {
        assert_eq!(distribution_pin(identifier), None);
    }

    let approved = Some(bytes_pin(RECEIPT));
    assert_eq!(EnrolledLinuxDistribution::from_receipt(None, RECEIPT), None);
    assert_eq!(EnrolledLinuxDistribution::from_receipt(approved, b""), None);
    let changed = std::str::from_utf8(RECEIPT)
        .unwrap()
        .replace("fixture", "Fixture");
    assert_eq!(
        EnrolledLinuxDistribution::from_receipt(approved, changed.as_bytes()),
        None
    );
    assert_eq!(
        EnrolledLinuxDistribution::from_receipt(Some(STOCK.receipt), RECEIPT),
        None
    );
    assert_eq!(
        EnrolledLinuxDistribution::from_receipt(
            Some(WITNESSED.receipt),
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tools/qemu/witness-receipt.json"
            )),
        ),
        None
    );
}

#[test]
fn enrolled_receipt_must_name_the_reviewed_linux_distribution() {
    let receipt: Value = serde_json::from_slice(RECEIPT).unwrap();
    for (field, wrong) in [
        ("distribution", "arch"),
        ("package", "qemu-system-aarch64"),
        ("package_release", "11.1.4-2"),
        ("package_release", "11.1.5-1"),
        ("machine", "pc-q35-11.0"),
        ("accelerator", "whpx"),
        ("accelerator", "tcg"),
    ] {
        let mut wrong_receipt = receipt.clone();
        wrong_receipt[field] = Value::from(wrong);
        let bytes = serde_json::to_vec(&wrong_receipt).unwrap();
        assert_eq!(
            EnrolledLinuxDistribution::from_receipt(Some(bytes_pin(&bytes)), &bytes),
            None,
            "{field}={wrong}",
        );
    }
    let sequence =
        br#"["qemu-11.1.4-1-arch-linux-x86_64","qemu-system-x86","11.1.4-1","pc-q35-11.1","kvm"]"#;
    assert_eq!(
        EnrolledLinuxDistribution::from_receipt(Some(bytes_pin(sequence)), sequence),
        None,
    );
}

fn greeting([major, minor, micro]: [u16; 3], package: &str, capabilities: &[String]) -> String {
    let value = serde_json::json!({
        "QMP": {
            "version": {
                "qemu": { "major": major, "minor": minor, "micro": micro },
                "package": package,
            },
            "capabilities": capabilities,
        }
    });
    format!("{value}\r\n")
}

#[tokio::test(start_paused = true)]
async fn every_handshake_entry_point_uses_its_exact_version() {
    let [major, minor, micro] = DEFAULT_QMP_VERSION;
    assert_eq!(format!("{major}.{minor}.{micro}"), QEMU_VERSION);
    let cancel = Shutdown::default();
    let cutoff = Instant::now() + SETUP;
    let windows = InstallerBudget::start(InstallerRecipe::Windows)
        .stage(InstallerPhase::WindowsSetup, SETUP)
        .unwrap();
    let ubuntu = InstallerBudget::start(InstallerRecipe::Ubuntu)
        .stage(InstallerPhase::UbuntuInstall, SETUP)
        .unwrap();
    let distribution = enrolled();

    for (version, package, default, linux) in [
        (
            [11, 1, 3],
            "qemu-system-x86 11.1.4-1",
            Ok(()),
            Err(ChannelError::Invalid),
        ),
        ([11, 1, 4], "", Err(ChannelError::Invalid), Ok(())),
        (
            [11, 1, 5],
            "qemu-system-x86 11.1.4-1",
            Err(ChannelError::Invalid),
            Err(ChannelError::Invalid),
        ),
    ] {
        let greeting_record = greeting(version, package, &[]);
        let transcript = format!("{greeting_record}{CAPABILITIES_REPLY}");
        let input = transcript.as_bytes();
        assert_eq!(
            Qmp::handshake(input, sink(), &cancel).await.map(drop),
            default
        );
        assert_eq!(
            Qmp::handshake_prelaunch(input, sink(), &cancel, cutoff)
                .await
                .map(drop),
            default
        );
        assert_eq!(
            Qmp::installer_handshake(input, sink(), &cancel, windows)
                .await
                .map(drop),
            default
        );
        assert_eq!(
            Qmp::handshake_with_distribution(input, sink(), &cancel, distribution)
                .await
                .map(drop),
            linux
        );
        assert_eq!(
            Qmp::handshake_prelaunch_with_distribution(
                input,
                sink(),
                &cancel,
                cutoff,
                distribution
            )
            .await
            .map(drop),
            linux
        );
        assert_eq!(
            Qmp::installer_handshake_with_distribution(
                input,
                sink(),
                &cancel,
                ubuntu,
                distribution
            )
            .await
            .map(drop),
            linux
        );
    }
}

#[tokio::test(start_paused = true)]
async fn each_enrolled_arch_release_negotiates_only_its_own_qmp_version() {
    let cancel = Shutdown::default();
    let cutoff = Instant::now() + SETUP;
    let ubuntu = InstallerBudget::start(InstallerRecipe::Ubuntu)
        .stage(InstallerPhase::UbuntuInstall, SETUP)
        .unwrap();
    let older = std::str::from_utf8(RECEIPT)
        .unwrap()
        .replace("11.1.4-1", "11.1.2-1");
    let older = older.as_bytes();
    let older = EnrolledLinuxDistribution::from_receipt(Some(bytes_pin(older)), older).unwrap();
    assert_eq!(older.pin(), ARCH_LINUX_X86_64_KVM_11_1_2);
    assert_eq!(older.pin().qmp_version, [11, 1, 2]);
    assert_eq!(older.pin().machine, MACHINE);

    for (distribution, accepted) in [(enrolled(), [11, 1, 4]), (older, [11, 1, 2])] {
        for version in [[11, 1, 2], [11, 1, 3], [11, 1, 4], [11, 1, 5]] {
            let expected = if version == accepted {
                Ok(())
            } else {
                Err(ChannelError::Invalid)
            };
            let hello = greeting(version, "", &[]);
            let transcript = format!("{hello}{CAPABILITIES_REPLY}");
            let input = transcript.as_bytes();
            assert_eq!(
                Qmp::handshake_with_distribution(input, sink(), &cancel, distribution)
                    .await
                    .map(drop),
                expected,
                "{version:?} against {accepted:?}",
            );
            assert_eq!(
                Qmp::handshake_prelaunch_with_distribution(
                    input,
                    sink(),
                    &cancel,
                    cutoff,
                    distribution
                )
                .await
                .map(drop),
                expected,
                "{version:?} against {accepted:?}",
            );
            assert_eq!(
                Qmp::installer_handshake_with_distribution(
                    input,
                    sink(),
                    &cancel,
                    ubuntu,
                    distribution
                )
                .await
                .map(drop),
                expected,
                "{version:?} against {accepted:?}",
            );
        }
    }
}

fn receipt_with_assets(pins: &BTreeMap<&str, ArtifactPin>, revision: u8) -> Vec<u8> {
    // The fixture puts the independently measured asset pins inside the exact
    // bytes signed off at enrollment. Its closure fields are fixture data.
    let mut receipt: Value = serde_json::from_slice(RECEIPT).unwrap();
    let closure: serde_json::Map<String, Value> = pins
        .iter()
        .map(|(&name, pin)| {
            (
                name.to_owned(),
                serde_json::json!({"size": pin.size, "sha256": hex::encode(pin.sha256)}),
            )
        })
        .collect();
    receipt["closure"] = Value::Object(closure);
    receipt["revision"] = Value::from(revision);
    serde_json::to_vec(&receipt).unwrap()
}

fn ubuntu_recipe(receipt: &[u8]) -> UbuntuRecipe {
    fn pin(bytes: &[u8]) -> AssetPin {
        let pin = bytes_pin(bytes);
        AssetPin {
            length: pin.size,
            sha256: pin.sha256,
        }
    }

    UbuntuRecipe {
        iso: Some(AssetPin {
            length: 19,
            sha256: UbuntuRecipe::ISO_SHA256,
        }),
        kernel: Some(pin(b"fixture kernel A")),
        initrd: Some(pin(b"fixture initrd")),
        guest: Some(pin(b"fixture guest")),
        service: Some(pin(UbuntuRecipe::SERVICE)),
        finalize: Some(pin(UbuntuRecipe::FINALIZE)),
        nocloud_schema: Some(UbuntuRecipe::NOCLOUD_PROFILE_PIN),
        firmware_code: Some(pin(b"fixture OVMF code")),
        firmware_vars: Some(pin(b"fixture OVMF vars")),
        qemu_receipt: Some(pin(receipt)),
    }
}

fn record_fixture_golden(store: &VmStore, recipe: &str, digest: [u8; 32]) {
    store
        .transact(|db| {
            db.execute(
                "INSERT INTO vm_templates (id,guest,recipe_digest,disk_digest,vars_digest,bytes)
                 VALUES (zeroblob(16),1,?1,zeroblob(32),zeroblob(32),2)",
                [digest],
            )?;
            db.execute(
                "INSERT INTO vm_build_intents
                    (id,recipe_id,recipe_digest,staging_bytes,template_id,health_verified,state)
                 VALUES (zeroblob(16),?1,?2,0,zeroblob(16),1,'sealed')",
                rusqlite::params![recipe, digest],
            )?;
            db.execute_batch(
                "INSERT INTO vm_generations (id,build_id,generation,active)
                 VALUES (zeroblob(16),zeroblob(16),1,1);
                 INSERT INTO vm_artifacts
                    (generation_id,role,object_key,state,volume_id,directory_id,file_id,
                     content_digest,bytes)
                 VALUES
                    (zeroblob(16),'disk',zeroblob(16),'sealed',zeroblob(8),zeroblob(16),
                     zeroblob(16),zeroblob(32),1),
                    (zeroblob(16),'vars',X'00000000000000000000000000000001','sealed',
                     zeroblob(8),zeroblob(16),X'00000000000000000000000000000001',zeroblob(32),1);",
            )?;
            Ok(())
        })
        .unwrap();
}

fn assert_stale_golden(store: &VmStore, recipe_id: &str, recipe: &UbuntuRecipe, changed: &str) {
    let digest = recipe.test_recipe_digest().unwrap();
    assert!(
        store
            .read_only(|db| sealed_pair(db, recipe_id, digest))
            .unwrap()
            .is_none(),
        "the sealed golden was returned after changing {changed}",
    );
}

#[tokio::test(start_paused = true)]
async fn matching_linux_greeting_cannot_qualify_changed_assets_or_reuse_a_stale_golden() {
    let assets: BTreeMap<&str, &[u8]> = BTreeMap::from([
        ("package", b"fixture signed package A".as_slice()),
        ("elf", b"fixture QEMU ELF A".as_slice()),
        ("bios", b"fixture SeaBIOS A".as_slice()),
    ]);
    let pins: BTreeMap<_, _> = assets
        .iter()
        .map(|(&name, &bytes)| (name, bytes_pin(bytes)))
        .collect();
    let receipt = receipt_with_assets(&pins, 1);
    let approved = Some(bytes_pin(&receipt));
    let distribution = EnrolledLinuxDistribution::from_receipt(approved, &receipt).unwrap();
    let hello = greeting([11, 1, 4], "qemu-system-x86 11.1.4-1", &[]);
    let transcript = format!("{hello}{CAPABILITIES_REPLY}");
    let cancel = Shutdown::default();
    let input = transcript.as_bytes();
    assert!(
        Qmp::handshake_with_distribution(input, sink(), &cancel, distribution)
            .await
            .is_ok()
    );
    assert!(verify_payload(&pins, |name| assets.get(name).copied()));

    let recipe = ubuntu_recipe(&receipt);
    let digest = recipe.test_recipe_digest().unwrap();
    let recipe_id = hex::encode(&digest[..16]);
    let dir = crate::service::application::tests::private_temp();
    let store = VmStore::open(dir.path(), 1).unwrap();
    record_fixture_golden(&store, &recipe_id, digest);
    assert!(
        store
            .read_only(|db| sealed_pair(db, &recipe_id, digest))
            .unwrap()
            .is_some()
    );

    for (name, replacement) in [
        ("package", b"fixture signed package B".as_slice()),
        ("elf", b"fixture QEMU ELF B".as_slice()),
        ("bios", b"fixture SeaBIOS B".as_slice()),
    ] {
        let held = |role: &str| {
            if role == name {
                Some(replacement)
            } else {
                assets.get(role).copied()
            }
        };
        assert_eq!(replacement.len(), assets[name].len());
        assert!(!verify_payload(&pins, held), "{name}");
        let mut changed_pins = pins.clone();
        changed_pins.insert(name, bytes_pin(replacement));
        assert!(verify_payload(&changed_pins, held), "{name}");
        let changed_receipt = receipt_with_assets(&changed_pins, 1);
        assert_eq!(
            EnrolledLinuxDistribution::from_receipt(approved, &changed_receipt),
            None
        );
        let reenrolled = EnrolledLinuxDistribution::from_receipt(
            Some(bytes_pin(&changed_receipt)),
            &changed_receipt,
        )
        .unwrap();
        assert!(
            Qmp::handshake_with_distribution(input, sink(), &cancel, reenrolled)
                .await
                .is_ok()
        );
        assert_stale_golden(&store, &recipe_id, &ubuntu_recipe(&changed_receipt), name);
    }

    let changed_receipt = receipt_with_assets(&pins, 2);
    assert_eq!(
        EnrolledLinuxDistribution::from_receipt(approved, &changed_receipt),
        None
    );
    assert_stale_golden(
        &store,
        &recipe_id,
        &ubuntu_recipe(&changed_receipt),
        "receipt",
    );

    let mut changed_recipe = recipe;
    changed_recipe.kernel.as_mut().unwrap().sha256[0] ^= 1;
    assert_stale_golden(&store, &recipe_id, &changed_recipe, "Ubuntu kernel pin");
    assert!(
        store
            .read_only(|db| sealed_pair(db, &recipe_id, digest))
            .unwrap()
            .is_some()
    );
}

#[tokio::test(start_paused = true)]
async fn enrolled_linux_prelaunch_requires_active_kvm() {
    const ACCELERATORS: &str = "{\"execute\":\"query-accelerators\",\"id\":2}\r\n";
    const STATUS: &str = "{\"execute\":\"query-status\",\"id\":3}\r\n";
    const PRELAUNCH_REPLY: &str =
        "{\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":3}\r\n";

    let cancel = Shutdown::default();
    let cutoff = Instant::now() + SETUP;
    let hello = greeting([11, 1, 4], "", &[]);
    for (accelerator, expected, status) in [
        ("kvm", Ok(()), STATUS),
        ("whpx", Err(ChannelError::Unexpected), ""),
        ("tcg", Err(ChannelError::Unexpected), ""),
    ] {
        let reply = format!(
            "{{\"return\":{{\"enabled\":\"{accelerator}\",\"present\":[\"kvm\",\"tcg\",\"whpx\"]}},\"id\":2}}\r\n"
        );
        let transcript = format!("{hello}{CAPABILITIES_REPLY}{reply}{PRELAUNCH_REPLY}");
        let mut output = Vec::new();
        let mut qmp = Qmp::handshake_prelaunch_with_distribution(
            transcript.as_bytes(),
            &mut output,
            &cancel,
            cutoff,
            enrolled(),
        )
        .await
        .unwrap();
        assert_eq!(qmp.observe_kvm_prelaunch(&cancel, cutoff).await, expected);
        drop(qmp);
        assert_eq!(
            output,
            format!("{CAPABILITIES}{ACCELERATORS}{status}").as_bytes()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn enrolled_linux_greeting_preserves_package_and_capability_bounds() {
    let cancel = Shutdown::default();
    for (package, capabilities) in [
        ("x".repeat(257), Vec::new()),
        (String::new(), vec!["x".to_owned(); 17]),
        (String::new(), vec!["x".repeat(65)]),
    ] {
        let hello = greeting([11, 1, 4], &package, &capabilities);
        let mut output = Vec::new();
        let result =
            Qmp::handshake_with_distribution(hello.as_bytes(), &mut output, &cancel, enrolled())
                .await;
        assert_eq!(result.err(), Some(ChannelError::Invalid));
        assert!(output.is_empty());
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[tokio::test(start_paused = true)]
async fn windows_greeting_refusals_keep_their_serialized_diagnostics() {
    let windows = [11, 1, 3];
    let oversized_package = "x".repeat(257);
    let oversized_capabilities = vec!["x".to_owned(); 17];
    for (input, diagnostic) in [
        (
            greeting([11, 1, 4], &oversized_package, &[]),
            r#"{"check":"qmp_greeting_version","measured":[11,1,4],"required":[11,1,3]}"#,
        ),
        (
            greeting([11, 1, 5], "", &[]),
            r#"{"check":"qmp_greeting_version","measured":[11,1,5],"required":[11,1,3]}"#,
        ),
        (
            greeting(windows, &oversized_package, &[]),
            r#"{"check":"qmp_greeting_package_bytes","measured_bytes":257,"maximum_bytes":256}"#,
        ),
        (
            greeting(windows, "", &oversized_capabilities),
            r#"{"check":"qmp_greeting_capability_count","measured_count":17,"maximum_count":16}"#,
        ),
        (
            greeting(windows, "", &[String::new()]),
            r#"{"check":"qmp_greeting_capability_bytes","measured_bytes":0,"minimum_bytes":1,"maximum_bytes":64}"#,
        ),
        (
            "{}\r\n".to_owned(),
            r#"{"check":"qmp_channel","step":"greeting","error":"invalid"}"#,
        ),
    ] {
        let cancel = Shutdown::default();
        let mut diagnostics = Vec::new();
        let mut negotiation_started = false;
        let mut output = Vec::new();
        let result = Qmp::handshake_diagnosed(
            input.as_bytes(),
            &mut output,
            &cancel,
            || negotiation_started = true,
            |failure| diagnostics.push(failure),
        )
        .await;
        assert_eq!(result.err(), Some(ChannelError::Invalid));
        assert!(!negotiation_started);
        assert!(output.is_empty());
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(serde_json::to_string(&diagnostics[0]).unwrap(), diagnostic);
    }
}

#[tokio::test(start_paused = true)]
async fn duplex_negotiation_writes_only_after_the_selected_greeting() {
    let cancel = Shutdown::default();
    for (micro, linux, accepted) in [
        (3, false, true),
        (4, false, false),
        (3, true, false),
        (4, true, true),
        (5, true, false),
    ] {
        let (client, mut peer) = duplex(4096);
        let (reader, writer) = split(client);
        let (result, commands) = tokio::join!(
            async {
                if linux {
                    Qmp::handshake_with_distribution(reader, writer, &cancel, enrolled()).await
                } else {
                    Qmp::handshake(reader, writer, &cancel).await
                }
                .map(drop)
            },
            async {
                let hello = greeting([11, 1, micro], "", &[]);
                peer.write_all(hello.as_bytes()).await.unwrap();
                if accepted {
                    peer.write_all(CAPABILITIES_REPLY.as_bytes()).await.unwrap();
                }
                let mut commands = String::new();
                peer.read_to_string(&mut commands).await.unwrap();
                commands
            },
        );
        if accepted {
            assert_eq!(result, Ok(()));
            assert_eq!(commands, CAPABILITIES);
        } else {
            assert_eq!(result, Err(ChannelError::Invalid));
            assert!(commands.is_empty());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn enrolled_guest_powerdown_requires_the_guest_shutdown_event() {
    let cancel = Shutdown::default();
    for (guest, reason) in [
        (false, "guest-shutdown"),
        (true, "host-qmp-quit"),
        (true, "guest-shutdown"),
    ] {
        let (client, peer) = duplex(4096);
        let (reader, writer) = split(client);
        let (result, ()) = tokio::join!(
            async {
                let mut qmp = Qmp::handshake_with_distribution(reader, writer, &cancel, enrolled())
                    .await
                    .unwrap();
                qmp.observe_kvm_prelaunch(&cancel, Instant::now() + SETUP)
                    .await
                    .unwrap();
                qmp.release_startup_hold(&cancel, || true).await.unwrap();
                qmp.powerdown(&cancel).await
            },
            async {
                let mut peer = BufStream::new(peer);
                let hello = greeting([11, 1, 4], "", &[]);
                peer.write_all(hello.as_bytes()).await.unwrap();
                peer.flush().await.unwrap();
                for (id, (command, response)) in [
                    ("qmp_capabilities", "{}"),
                    (
                        "query-accelerators",
                        r#"{"enabled":"kvm","present":["kvm"]}"#,
                    ),
                    ("query-status", r#"{"running":false,"status":"prelaunch"}"#),
                    ("query-status", r#"{"running":false,"status":"prelaunch"}"#),
                    ("cont", "{}"),
                    ("system_powerdown", "{}"),
                ]
                .into_iter()
                .enumerate()
                {
                    let id = id + 1;
                    let mut line = String::new();
                    peer.read_line(&mut line).await.unwrap();
                    assert_eq!(
                        line,
                        format!("{{\"execute\":\"{command}\",\"id\":{id}}}\r\n")
                    );
                    let reply = format!("{{\"return\":{response},\"id\":{id}}}\r\n");
                    peer.write_all(reply.as_bytes()).await.unwrap();
                    peer.flush().await.unwrap();
                }
                let event = serde_json::json!({
                    "event": "SHUTDOWN",
                    "data": { "guest": guest, "reason": reason }
                });
                peer.write_all(format!("{event}\r\n").as_bytes())
                    .await
                    .unwrap();
                peer.flush().await.unwrap();
            },
        );
        assert_eq!(
            result.is_ok(),
            guest && reason == "guest-shutdown",
            "{result:?}",
        );
    }
}
