//! Synthetic observer events, real OpenSSL library signatures, and the production verifier.
use super::*;
use crate::vm::public_egress::{EgressMode, PublicEgressPolicy};
use serde_json::{Value, json};
use std::{path::Path, process::Command};
use trial::{Capture as _, capture_mailbox::Mailbox};

fn observer(action: &str, run: &Path, extra: &[&str]) {
    let python =
        std::env::var_os("ARX_TEST_NETWORK_PROBE_PYTHON").unwrap_or_else(|| "python".into());
    let output = Command::new(python)
        // The Windows fixture must use libcrypto in process, including under CI.
        .env(
            "ARX_OBSERVER_OPENSSL",
            run.join("must-not-launch-openssl.exe"),
        )
        .args(["-I", "-B"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/acceptance/g3_observer/observer_fixture.py"
        ))
        .arg(action)
        .arg(run)
        .args(extra)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "observer {action}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn openssl_observer_round_trips_through_the_native_mailbox_verifier_and_receipt() {
    crate::service::windows::set_current_token_owner().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let run = temp.path().join("synthetic-observer");
    std::fs::create_dir(&run).unwrap();
    observer("init", &run, &[]);
    let public: Value =
        serde_json::from_slice(&std::fs::read(run.join("observer-public.json")).unwrap()).unwrap();
    let policy_bytes = open_policy_bytes(true);
    let policy = PublicEgressPolicy::parse(&policy_bytes).unwrap();
    let topology = witness::open_fixture_topology();
    let (targets, _) = witness::open_fixture(&policy);
    let profile = std::fs::read(run.join("profile.json")).unwrap();
    let inputs = [[51; 32], digest(&profile), [53; 32]];
    let manifest = json!({"version": 2, "signer": public["signer"], "targets": targets});
    let enroll = |manifest: &Value, policy: &PublicEgressPolicy| {
        ReceiverEnrollment::open_manifest(
            &serde_json::to_vec(manifest).unwrap(),
            inputs,
            policy,
            &topology,
        )
    };
    let receiver = enroll(&manifest, &policy).unwrap();
    std::fs::write(
        run.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();

    let mut wrong_destination = manifest.clone();
    let router = targets
        .iter()
        .position(|row| row.case == Case::Router)
        .unwrap();
    wrong_destination["targets"][router]["destination"] = json!("192.0.2.4:40800");
    assert!(enroll(&wrong_destination, &policy).is_err());
    let no_host_port = PublicEgressPolicy::parse(&open_policy_bytes(false)).unwrap();
    assert!(enroll(&manifest, &no_host_port).is_err());
    let foreign_public: Value = serde_json::from_slice(&witness::fixture_manifest()).unwrap();
    let mut foreign_manifest = manifest;
    foreign_manifest["signer"] = foreign_public["signer"].clone();
    let foreign = enroll(&foreign_manifest, &policy).unwrap();

    let (owner, path) = private_dir(temp.path(), "native-mailbox");
    let origin = boot::uptime();
    let mut mailbox = Mailbox::open(&path, sid(&owner), &[], origin, Shutdown::default()).unwrap();
    let mut request = CaptureRequest {
        mode: Some(EgressMode::Open),
        host_port: Some(40808),
        targets: receiver.targets(),
        policy: digest(&policy_bytes),
        cutoff_ms: 30_000,
        ..mailbox_request()
    };
    let relay_once = |input, output, action| {
        let mut pending = Some(());
        let path = &path;
        let run = &run;
        move || {
            if pending.take().is_some() {
                std::fs::copy(path.join(input).unwrap().as_str(), run.join(input)).unwrap();
                observer(action, run, &[]);
                let bytes = std::fs::read(run.join("out").join(output)).unwrap();
                publish_mailbox_frame(path, output, &bytes);
            }
            Ok(())
        }
    };
    // Python signs with OpenSSL; arxd independently verifies the frames with ring.
    let armed = mailbox
        .arm(
            &request,
            &mut relay_once("request.json", "armed.sig", "arm"),
        )
        .unwrap();
    receiver.require_armed(&request, &armed).unwrap();
    assert!(foreign.require_armed(&request, &armed).is_err());
    let start = request.issued_ms + 1;
    let frame = mailbox
        .fixture(
            &request,
            start..request.cutoff_ms,
            &mut relay_once("started.json", "capture.bin", "capture"),
        )
        .unwrap();
    let body = receiver.capture_body(&request, &frame).unwrap();
    let mode = EgressMode::Open;
    let window = start..boot::uptime().saturating_sub(origin);
    let digest = witness::receivers(body, &request, window, mode).unwrap();
    assert!(witness::receivers(body, &request, start..start + 5, mode).is_err());
    observer("receipt", &run, &[&hex::encode(digest)]);
    assert!(foreign.capture_body(&request, &frame).is_err());
    let mut tampered = frame.clone();
    tampered.push(b' ');
    assert!(receiver.capture_body(&request, &tampered).is_err());
    request.nonce[0] ^= 1;
    assert!(receiver.require_armed(&request, &armed).is_err());
    assert!(receiver.capture_body(&request, &frame).is_err());
}

#[test]
fn native_observer_mailbox_refuses_an_expired_reply_wait() {
    crate::service::windows::set_current_token_owner().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (owner, path) = private_dir(temp.path(), "expired-observer-mailbox");
    let origin = boot::uptime().saturating_sub(250);
    let mut mailbox = Mailbox::open(&path, sid(&owner), &[], origin, Shutdown::default()).unwrap();
    let request = CaptureRequest {
        cutoff_ms: 100,
        ..mailbox_request()
    };
    assert_eq!(
        mailbox.arm(&request, &mut || Ok(())),
        Err(NativeRefusal::NetworkFenceUnverified)
    );
    assert!(std::path::Path::new(path.join("request.json").unwrap().as_str()).exists());
}
