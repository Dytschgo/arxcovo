use super::*;
use crate::vm::{
    paths::ArtifactPin,
    qemu_args::{MACHINE, QEMU_VERSION},
    qemu_distribution::{ARCH_LINUX_X86_64_KVM, STOCK, WITNESSED, distribution_pin},
    runtime::{InstallerBudget, InstallerRecipe},
};
use sha2::{Digest, Sha256};
use tokio::io::sink;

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
