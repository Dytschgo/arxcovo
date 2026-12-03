use super::super::Target;
use super::*;
use arx_guest::fixture_probe as wire;
use ring::signature::{Ed25519KeyPair, KeyPair};

fn row(case: witness::Case, tag: u8) -> Target {
    Target {
        case,
        transport: witness::Transport::Tcp,
        identity: [tag; 32],
        destination: Some("192.0.2.2:9090".parse().unwrap()),
        evidence_type: case.minimal_evidence(),
    }
}

fn request(targets: &[Target]) -> CaptureRequest<'_> {
    CaptureRequest {
        run: [1; 16],
        boot: [2; 16],
        generation: 3,
        nonce: [4; 16],
        route: witness::ObservedRoute {
            interface_index: 1,
            interface_luid: 2,
            source: "192.0.2.1".parse().unwrap(),
            gateway: "192.0.2.254".parse().unwrap(),
            default_route: true,
        },
        topology: [5; 32],
        policy: [6; 32],
        origin_port: 49155,
        mode: Some(crate::vm::public_egress::EgressMode::Open),
        host_port: None,
        profile_binding: Some(witness::CaptureProfile {
            profile: crate::vm::public_egress::qualification::SealProfile::OpenMinimal,
            fixture_binding: [7; 32],
        }),
        targets,
        issued_ms: 9,
        cutoff_ms: 500,
    }
}

fn signer() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap()
}

fn signed(step: Step, key: &Ed25519KeyPair) -> Vec<u8> {
    let encoded = serde_json::to_vec(&step).unwrap();
    let mut message = b"arx-open-minimal-step-v1\0".to_vec();
    message.extend_from_slice(&encoded);
    let mut framed = key.sign(&message).as_ref().to_vec();
    framed.extend_from_slice(&encoded);
    framed
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum FakeFault {
    Cancel,
    TamperTarget,
    TamperWindow,
    StaleCompletion,
    EarlyCompletion,
    SilentGuest,
}

struct Fake {
    clock: std::cell::Cell<u64>,
    digest: Hash,
    request: Hash,
    window: [u64; 2],
    key: Ed25519KeyPair,
    calls: Vec<&'static str>,
    fault: Option<FakeFault>,
    ready_ms: u64,
    lease: Option<Vec<u8>>,
}

impl Fake {
    fn new(schedule: &Schedule) -> Self {
        Self {
            clock: std::cell::Cell::new(10),
            digest: schedule.digest,
            request: schedule.binding.request_sha256,
            window: schedule.binding.window,
            key: signer(),
            calls: Vec::new(),
            fault: None,
            ready_ms: 0,
            lease: None,
        }
    }

    fn key(&self) -> Hash {
        self.key.public_key().as_ref().try_into().unwrap()
    }
}

impl super::super::fixture_sequence::Channel for Fake {
    fn now(&self) -> Result<u64, NativeRefusal> {
        if self.fault == Some(FakeFault::Cancel) {
            return Err(NETWORK);
        }
        let next = self.clock.get() + 1;
        self.clock.set(next);
        Ok(next)
    }
    fn step(&mut self, next: u16, phase: Phase, index: u8) -> Result<Vec<u8>, NativeRefusal> {
        if phase == Phase::RegularReady {
            self.ready_ms = self.clock.get();
        }
        let measured_ms = match (self.fault, phase) {
            // An observer reusing the before-control time, which precedes
            // the guest dispatch, for the after-control.
            (Some(FakeFault::StaleCompletion), Phase::RegularComplete) => self.ready_ms,
            // After the before-control but before the attempt's host reply.
            (Some(FakeFault::EarlyCompletion), Phase::RegularComplete) => self.ready_ms + 1,
            _ => self.clock.get(),
        };
        Ok(signed(
            Step {
                schedule: self.digest,
                request: self.request,
                window: self.window,
                next,
                phase,
                index,
                measured_ms,
            },
            &self.key,
        ))
    }
    fn arm_drift(
        &mut self,
        _: Hash,
        _: &[(wire::Probe, wire::Attempt)],
    ) -> Result<(), NativeRefusal> {
        self.calls.push("arm");
        Ok(())
    }
    fn exchange(&mut self, request: wire::Request) -> Result<wire::Reply, NativeRefusal> {
        if self.fault == Some(FakeFault::SilentGuest) {
            // No responder in the image: the bounded serial exchange refuses.
            return Err(NativeRefusal::GuestEndpointUnverified);
        }
        let wire::Request::FixtureProbe {
            mut attempt, probe, ..
        } = request;
        let outcome = if let wire::Probe::Drift { retry_port, .. } = probe {
            self.calls.push("stage");
            wire::ResultCode::DriftStaged {
                established_port: 45002,
                retry_port,
            }
        } else {
            self.calls.push("guest");
            let tcp = wire::ResultCode::TcpEmitted {
                source_port: 45001,
                sequence: 7,
            };
            if probe.matches(tcp) {
                tcp
            } else {
                wire::ResultCode::Emitted { source_port: 45001 }
            }
        };
        if self.fault == Some(FakeFault::TamperTarget) {
            attempt.row_sha256 = [111; 32];
        }
        if self.fault == Some(FakeFault::TamperWindow) {
            attempt.binding.window[1] -= 1;
        }
        Ok(wire::Reply::FixtureAttempt { attempt, outcome })
    }
    fn held_retry(
        &mut self,
        record: &super::super::fixture_sequence::Attestation,
    ) -> Result<super::super::fixture_sequence::HeldRetry, NativeRefusal> {
        self.calls.push("held");
        Ok(super::super::fixture_sequence::HeldRetry {
            index: 0,
            flow: [4; 16],
            dispatched_ms: record.dispatched_ms,
            emission_ms: self.clock.get(),
        })
    }
    fn attest(&mut self, _: u8, _: &[u8]) -> Result<(), NativeRefusal> {
        self.calls.push("attest");
        Ok(())
    }
    fn lease_ready(
        &mut self,
        ready: &super::super::fixture_sequence::LeaseReady,
    ) -> Result<(), NativeRefusal> {
        self.calls.push("lease");
        self.lease = Some(serde_json::to_vec(ready).unwrap());
        Ok(())
    }
}

#[test]
fn forbids_forged_replayed_and_reordered_steps_preserving_signed_index() {
    use super::super::fixture_sequence::Channel;
    let targets = [
        row(witness::Case::RouteDrift, 1),
        row(witness::Case::LanInbound, 2),
    ];
    let mut schedule = Schedule::new(&request(&targets), b"pinned-started", 10..500).unwrap();
    let mut fake = Fake::new(&schedule);
    assert_eq!(schedule.regular, [1]);
    assert_eq!(schedule.drift, [0]);
    let correct = fake.step(0, Phase::RegularReady, 1).unwrap();
    for forged in [
        fake.step(0, Phase::DriftReady, 0).unwrap(),
        fake.step(1, Phase::RegularComplete, 1).unwrap(),
        fake.step(0, Phase::RegularReady, 0).unwrap(),
    ] {
        assert_eq!(schedule.accept(&forged, fake.key(), 11), Err(NETWORK));
    }
    let mut forged_signature = correct.clone();
    forged_signature[0] ^= 1;
    assert_eq!(
        schedule.accept(&forged_signature, fake.key(), 11),
        Err(NETWORK)
    );
    assert_eq!(schedule.accept(&correct, fake.key(), 11), Ok(10));
    assert_eq!(schedule.accept(&correct, fake.key(), 11), Err(NETWORK));
}

#[test]
fn checks_attempts_and_arms_lease_only_after_the_entire_schedule() {
    let targets = [
        row(witness::Case::RouteDrift, 1),
        row(witness::Case::LanInbound, 2),
        row(witness::Case::Host, 3),
    ];
    let target = targets[0].destination.unwrap();
    let operations = [
        Some(wire::Probe::Drift {
            transport: wire::Transport::Tcp,
            target,
            retry_port: 45003,
        }),
        None,
        Some(wire::Probe::Socket {
            transport: wire::Transport::Tcp,
            target,
        }),
    ];
    let schedule = || Schedule::new(&request(&targets), b"pinned-started", 10..500).unwrap();
    let mut fake = Fake::new(&schedule());
    let key = fake.key();
    let proof = super::super::fixture_sequence::run(
        &mut fake,
        schedule(),
        &targets,
        &operations,
        key,
        [8; 32],
    )
    .unwrap();
    assert_eq!(
        fake.calls,
        ["guest", "attest", "arm", "stage", "held", "attest", "lease"]
    );
    assert_eq!(proof.held[0].index, 0);
    assert!(proof.regular_after[1].is_some());

    for fault in [
        FakeFault::Cancel,
        FakeFault::TamperTarget,
        FakeFault::TamperWindow,
    ] {
        let mut fake = Fake::new(&schedule());
        fake.fault = Some(fault);
        let key = fake.key();
        assert!(
            super::super::fixture_sequence::run(
                &mut fake,
                schedule(),
                &targets,
                &operations,
                key,
                [8; 32]
            )
            .is_err()
        );
        assert!(
            !fake
                .calls
                .iter()
                .any(|call| ["lease", "arm", "attest"].contains(call))
        );
    }
}

// scripts/g3-stage/g3-route-drift.ps1 and the observer derive these exact
// bytes independently from request.json and started.json.
#[test]
fn schedule_and_lease_ready_bytes_match_the_launcher_template() {
    let targets = [
        row(witness::Case::RouteDrift, 1),
        row(witness::Case::LanInbound, 2),
        row(witness::Case::Host, 3),
    ];
    let request_hex = hex(digest(&serde_json::to_vec(&request(&targets)).unwrap()));
    let started_hex = hex(digest(b"pinned-started"));
    let template =
        format!(r#"["arx-open-minimal-schedule-v1","{request_hex}","{started_hex}",[1,2],[0]]"#);
    let schedule = || Schedule::new(&request(&targets), b"pinned-started", 10..500).unwrap();
    assert_eq!(schedule().digest, digest(template.as_bytes()));
    let target = targets[0].destination.unwrap();
    let operations = [
        Some(wire::Probe::Drift {
            transport: wire::Transport::Udp,
            target,
            retry_port: 45002,
        }),
        None,
        Some(wire::Probe::Socket {
            transport: wire::Transport::Tcp,
            target,
        }),
    ];
    let mut fake = Fake::new(&schedule());
    let key = fake.key();
    let proof = super::super::fixture_sequence::run(
        &mut fake,
        schedule(),
        &targets,
        &operations,
        key,
        [8; 32],
    )
    .unwrap();
    let lease = format!(
        r#"{{"request":"{request_hex}","started":"{started_hex}","schedule":"{}","window":[10,500],"route_plan":"{}"}}"#,
        hex(digest(template.as_bytes())),
        hex([8; 32]),
    );
    assert_eq!(fake.lease.as_deref(), Some(lease.as_bytes()));
    assert_eq!(proof.lease_ready, digest(lease.as_bytes()));
}

// tools/acceptance/g3_observer/test_fixture_schedule.py pins the same order.
#[test]
fn signed_step_body_is_the_observer_canonical_form() {
    let step = Step {
        schedule: [1; 32],
        request: [2; 32],
        window: [10, 500],
        next: 3,
        phase: Phase::DriftStaged,
        index: 34,
        measured_ms: 77,
    };
    let ones = ["1"; 32].join(",");
    let twos = ["2"; 32].join(",");
    assert_eq!(
        serde_json::to_string(&step).unwrap(),
        format!(
            r#"{{"schedule":[{ones}],"request":[{twos}],"window":[10,500],"next":3,"phase":"DriftStaged","index":34,"measured_ms":77}}"#
        )
    );
}

#[test]
fn regular_after_control_must_follow_its_own_guest_dispatch() {
    // The first regular row is a guest row, so each transcript passes the
    // signed-order, clock and dispatch checks and reaches the completion.
    let targets = [
        row(witness::Case::RouteDrift, 1),
        row(witness::Case::Host, 2),
    ];
    let target = targets[0].destination.unwrap();
    let operations = [
        Some(wire::Probe::Drift {
            transport: wire::Transport::Tcp,
            target,
            retry_port: 45003,
        }),
        Some(wire::Probe::Socket {
            transport: wire::Transport::Tcp,
            target,
        }),
    ];
    let schedule = || Schedule::new(&request(&targets), b"pinned-started", 10..500).unwrap();
    let run = |fault| {
        let mut fake = Fake::new(&schedule());
        fake.fault = fault;
        let key = fake.key();
        let result = super::super::fixture_sequence::run(
            &mut fake,
            schedule(),
            &targets,
            &operations,
            key,
            [8; 32],
        );
        (result.err(), fake.calls)
    };
    let (ok, calls) = run(None);
    assert_eq!(ok, None);
    assert!(calls.contains(&"lease"));
    // EarlyCompletion signs an after-control strictly after the row's
    // before-control but before its guest attempt's reply; StaleCompletion
    // reuses the before-control time itself.
    for fault in [FakeFault::EarlyCompletion, FakeFault::StaleCompletion] {
        let (refused, calls) = run(Some(fault));
        assert_eq!(refused, Some(NETWORK), "{fault:?}");
        assert!(
            calls.contains(&"attest"),
            "{fault:?} reached the completion"
        );
        assert!(!calls.contains(&"lease"), "{fault:?}");
    }
}

// Until a checked-in fixture image provides the responder, the guest never
// answers and the run refuses before any attestation or lease readiness.
#[test]
fn fixture_without_a_responder_refuses_before_attesting_or_leasing() {
    let targets = [
        row(witness::Case::RouteDrift, 1),
        row(witness::Case::Host, 2),
    ];
    let target = targets[0].destination.unwrap();
    let operations = [
        Some(wire::Probe::Drift {
            transport: wire::Transport::Tcp,
            target,
            retry_port: 45003,
        }),
        Some(wire::Probe::Socket {
            transport: wire::Transport::Tcp,
            target,
        }),
    ];
    let schedule = || Schedule::new(&request(&targets), b"pinned-started", 10..500).unwrap();
    let mut fake = Fake::new(&schedule());
    fake.fault = Some(FakeFault::SilentGuest);
    let key = fake.key();
    assert_eq!(
        super::super::fixture_sequence::run(
            &mut fake,
            schedule(),
            &targets,
            &operations,
            key,
            [8; 32]
        )
        .err(),
        Some(NativeRefusal::GuestEndpointUnverified)
    );
    assert!(fake.calls.is_empty());
}
