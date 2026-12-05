//! The Python open-minimal rehearsal against the native mailbox, verifier and v3 receipt.
//! With `ARX_WRITE_OPEN_MINIMAL_FIXTURE=<dir>` it also refreshes the checked-in
//! request, manifest and profile that the standalone rehearsal rebinds.
//! For split branches, `ARX_OPEN_MINIMAL_REHEARSAL` can point to an exported
//! observer rehearsal script with its sibling modules and fixtures.
use super::*;
use crate::vm::public_egress::{
    EgressMode, PublicEgressPolicy,
    qualification::{ReceiptPins, SealProfile, verify_open_receipt, verify_profiled_open_receipt},
};
use serde_json::Value;
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    process::Command,
};
use trial::{Capture as _, capture_mailbox::Mailbox};

fn rehearsal(script: &Path, action: &str, run: &Path, extra: &[&OsStr]) {
    let python =
        std::env::var_os("ARX_TEST_NETWORK_PROBE_PYTHON").unwrap_or_else(|| "python".into());
    let output = Command::new(python)
        .args(["-I", "-B"])
        .arg(script)
        .arg(action)
        .arg(run)
        .args(extra)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "rehearsal {action}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn resolve_open_minimal_rehearsal_script() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("ARX_OPEN_MINIMAL_REHEARSAL") {
        let path = PathBuf::from(path);
        assert!(
            path.is_file(),
            "configured open-minimal rehearsal script is missing"
        );
        return Some(path);
    }
    let path = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/acceptance/g3_observer/rehearse_open_minimal.py"
    ));
    if !path.is_file() {
        eprintln!("skipping open-minimal rehearsal: observer adapter is absent");
        return None;
    }
    Some(path)
}

fn assert_open_minimal_receipt_verification(
    script: &Path,
    run: &Path,
    policy_bytes: &[u8],
    public_targets: [std::net::SocketAddrV4; 2],
    topology: &crate::vm::public_egress::qualification::OpenTopology,
    witness: [u8; 32],
) {
    rehearsal(script, "receipt", run, &[OsStr::new(&hex::encode(witness))]);
    let receipt = std::fs::read(run.join("open-minimal-receipt.json")).unwrap();
    let pins = ReceiptPins {
        qualification: [1; 32],
        m4: [2; 32],
        recipe: [3; 32],
        policy: digest(policy_bytes),
        qemu: [5; 32],
    };
    let check = |profile| {
        verify_profiled_open_receipt(
            &receipt,
            pins,
            public_targets,
            Some(40808),
            topology,
            witness,
            profile,
        )
    };
    assert!(check(Some(SealProfile::OpenMinimal)));
    assert!(!check(None));
    assert!(!verify_open_receipt(
        &receipt,
        pins,
        public_targets,
        Some(40808),
        topology,
        witness
    ));

    if let Some(fixture) = std::env::var_os("ARX_WRITE_OPEN_MINIMAL_FIXTURE") {
        rehearsal(script, "copy-fixture", run, &[fixture.as_os_str()]);
    }
}

#[test]
fn python_open_minimal_rehearsal_passes_the_native_verifier_and_receipt() {
    let Some(script) = resolve_open_minimal_rehearsal_script() else {
        return;
    };
    crate::service::windows::set_current_token_owner().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let run = temp.path().join("open-minimal-observer");
    rehearsal(&script, "init", &run, &[]);
    let public: Value =
        serde_json::from_slice(&std::fs::read(run.join("observer-public.json")).unwrap()).unwrap();
    let policy_bytes = open_policy_bytes(true);
    let policy = PublicEgressPolicy::parse(&policy_bytes).unwrap();
    let (mut manifest, topology, public_targets) = minimal_fixture(&policy);
    manifest["signer"] = public["signer"].clone();
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    std::fs::write(run.join("manifest.json"), &manifest_bytes).unwrap();
    let profile = std::fs::read(run.join("profile.json")).unwrap();
    let inputs = [[0x33; 32], digest(&profile), [0x35; 32]];
    let receiver = ReceiverEnrollment::open_minimal_manifest(
        &manifest_bytes,
        inputs,
        &policy,
        &topology,
        public_targets,
        &[policy.uplink().source],
    )
    .unwrap();

    let (owner, path) = private_dir(temp.path(), "open-minimal-mailbox");
    let origin = boot::uptime();
    let mut mailbox = Mailbox::open(&path, sid(&owner), &[], origin, Shutdown::default()).unwrap();
    let request = CaptureRequest {
        mode: Some(EgressMode::Open),
        host_port: Some(40808),
        profile_binding: receiver.capture_profile(),
        targets: receiver.targets(),
        policy: digest(&policy_bytes),
        cutoff_ms: 30_000,
        ..mailbox_request()
    };
    let relay_once = |input, output, action| {
        let mut pending = Some(());
        let path = &path;
        let run = &run;
        let script = &script;
        move || {
            if pending.take().is_some() {
                std::fs::copy(path.join(input).unwrap().as_str(), run.join(input)).unwrap();
                rehearsal(script, action, run, &[]);
                let bytes = std::fs::read(run.join("out").join(output)).unwrap();
                publish_mailbox_frame(path, output, &bytes);
            }
            Ok(())
        }
    };
    let armed = mailbox
        .arm(
            &request,
            &mut relay_once("request.json", "armed.sig", "arm"),
        )
        .unwrap();
    receiver.require_armed(&request, &armed).unwrap();
    let start = request.issued_ms + 1;
    let frame = mailbox
        .fixture(
            &request,
            start..request.cutoff_ms,
            &mut relay_once("started.json", "capture.bin", "capture"),
        )
        .unwrap();
    let body = receiver.capture_body(&request, &frame).unwrap();
    let window = start..boot::uptime().saturating_sub(origin);
    let witness = witness::receivers(body, &request, window, EgressMode::Open).unwrap();
    // The same signed report under the full-open request (no profile binding) is refused.
    let full = CaptureRequest {
        profile_binding: None,
        ..request
    };
    assert!(receiver.capture_body(&full, &frame).is_err());

    assert_open_minimal_receipt_verification(
        &script,
        &run,
        &policy_bytes,
        public_targets,
        &topology,
        witness,
    );
}
