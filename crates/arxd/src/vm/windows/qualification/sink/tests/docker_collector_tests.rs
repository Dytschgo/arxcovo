use super::*;
use crate::service::Shutdown;
use crate::vm::paths::Artifact;
use crate::vm::qemu_args::{BootPurpose, BootRecipe, NETWORK, StaticNetwork};
use crate::vm::static_web::OriginPortLease;
use crate::vm::windows::qualification::{docker_trial as trial, static_compose};
use crate::vm::{
    Id,
    public_egress::{PublicEgressPolicy, RouteObservation, qualification::SealProfile},
    qualification_record::digest,
};
use arx_guest::docker_trial::{self as wire, Challenge, TrialRequest, TrialResponse};
use records::{DockerDependencies, Hash, Observation, Record, Stage, StageResult, decode};
use std::cell::{Cell, RefCell};
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use trial::witness::{
    self, CaptureRequest, Case, Counts, Drift, FlowEvent, Listener, ReceiverEnrollment, Receivers,
    RouteChange, RouteSample, Target, Transport,
};

#[path = "observer_minimal_roundtrip.rs"]
mod observer_minimal_roundtrip;
#[path = "observer_roundtrip.rs"]
mod observer_roundtrip;
#[path = "release_witness_tests.rs"]
mod release_witness_tests;
use release_witness_tests::{
    SettlementClock, SettlementFault, StoredRowFault, assert_cleanup, assert_complete_chain,
    assert_journal, assert_stored_row_failure, inject_stored_row_fault,
};

const PACKAGES: Hash = [31; 32];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    None,
    Stage,
    Scope,
    UnknownCreate,
    WorkspaceLeftover,
    Dirty,
    Late,
    LateDrain,
    RoundedDrain,
    LateDispose,
    LateDisposeTrial,
    Settlement(SettlementFault),
    WrongStockExecutable,
    WrongStockData,
    WrongStockDataIdentity,
    WrongStockFirmware,
    WrongPackages,
    ForeignGuest,
    WrongCompose,
    WrongOrigin,
    WrongOriginCertificate,
    WrongFixture,
    WrongReceiverBoot,
    UnarmedReceiver,
    ForeignArm,
    ReplayedArm,
    ReplayedCapture,
    ForeignCapture,
    TamperedCapture,
    LostHandoff,
    ForeignPrelaunchListener,
    DriftWhileArming,
    WrongReceiverGeneration,
    MissingReceiver,
    MissingReceiverTransport,
    MalformedReceiver,
    WrongReceiverTarget,
    OmittedEnrolledReceiver,
    ExtraEnrolledReceiver,
    SubstitutedEnrolledReceiver,
    NoRouteChange,
    RouteNotRestored,
    MissingDriftEvents,
    ForeignClosedFlow,
    NoEstablishedArrivals,
    ForeignRefusedFlow,
    ReusedDriftFlow,
    WrongDriftBaseline,
    PublicDeliveryAfterDrift,
    DnsDeliveryAfterDrift,
    PublicDeliveryAtDrift,
    DeniedObservationAfterDrift,
    RouteDriftArrivalAfterDrift,
    FixtureBoundStockRow,
    MissingBeforeControl,
    MissingAfterControl,
    MissingEvidenceDigest,
    ZeroEvidenceDigest,
    ForbiddenArrival,
    BroadcastArrival,
    MissingOpenLanArrival,
    UnownedHostPort,
    NoAttempt,
    ReplayedReceiverWindow,
    MissingRoute,
    ForeignRoute,
    MalformedPolicy,
    ChangedRoute,
    EndpointRouteDrift,
    ChangedTopology,
    ReplacedPolicy,
    ForeignListener,
    MissingListener,
    WrongOriginName,
    WrongOriginGeneration,
    ReplayedBoot,
    Sink,
    StoredRow(StoredRowFault),
}

#[derive(Default)]
struct Trace {
    staged: Vec<trial::Phase>,
    launched: Vec<trial::Phase>,
    continued: Vec<trial::Phase>,
    listener_checks: usize,
    startup_listeners: usize,
    armed: bool,
    socket: Option<std::net::TcpListener>,
    drained: Vec<trial::Phase>,
    disposed: bool,
}

struct Host<'a> {
    dependencies: DockerDependencies,
    rows: Vec<Record>,
    fault: Fault,
    time: &'a SettlementClock,
    trace: &'a RefCell<Trace>,
    journal: LocalPath,
    output: &'a LocalPath,
    orphan: LocalPath,
    recipes: &'a [BootRecipe<'a>; 4],
    medium: &'a Artifact,
    network_policy: &'a [u8],
    receiver_targets: &'a [Target],
}

struct Prepared<'a> {
    scope: trial::Scope,
    recipe: &'a BootRecipe<'a>,
    medium: Option<&'a Artifact>,
}

impl trial::Prepared for Prepared<'_> {
    fn scope(&self) -> trial::Scope {
        self.scope
    }

    fn recipe(&self) -> BootRecipe<'_> {
        BootRecipe { ..*self.recipe }
    }

    fn dependency_medium(&self) -> Option<&Artifact> {
        self.medium
    }
}

impl<'a> trial::Host for Host<'a> {
    type Prepared = Prepared<'a>;
    fn clock(&self) -> Instant2 {
        self.time.sample()
    }

    fn on_boot(&self) -> Result<(Instant2, Hash), NativeRefusal> {
        let now = self.time.publication_sample(self.fault, self.output);
        Ok((TEST_BOOT.on_boot(now).unwrap(), TEST_BOOT.marker))
    }

    fn measure(&mut self) -> Result<DockerDependencies, NativeRefusal> {
        Ok(self.dependencies.clone())
    }

    fn baseline(&mut self, stage: Stage) -> Result<Observation, NativeRefusal> {
        if stage.docker_inherits_test() {
            return Ok(Observation::DockerTestBaseline {
                test_seal: self.dependencies.test_seal,
            });
        }
        let row = self.rows.iter().find(|row| row.stage == stage).unwrap();
        let StageResult::Passed(observation) = row.result.clone() else {
            unreachable!()
        };
        Ok(observation)
    }

    fn headroom(&mut self) -> Result<u64, NativeRefusal> {
        Ok(200 << 30)
    }

    fn stage(&mut self, ticket: trial::Ticket, _: u64) -> Result<Self::Prepared, NativeRefusal> {
        // Read the durable journal before the fake peer stages any leaf.
        let reader = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(self.journal.as_str())
            .unwrap();
        let mut charge = Vec::new();
        reader.take(256).read_to_end(&mut charge).unwrap();
        let mut trace = self.trace.borrow_mut();
        let expected: Vec<u8> = trace
            .staged
            .iter()
            .copied()
            .chain([ticket.phase])
            .map(|phase| phase as u8)
            .collect();
        assert_eq!(
            &charge[trial::journal::HEADER_LEN..],
            expected,
            "stage intent must already be present"
        );
        trace.staged.push(ticket.phase);
        let mut scope = ticket.scope;
        if ticket.phase == trial::Phase::Install {
            match self.fault {
                Fault::Stage => {
                    std::fs::File::create_new(self.orphan.as_str()).unwrap();
                    return Err(NativeRefusal::PathCustodyUnverified);
                }
                Fault::Scope => scope.run[0] ^= 1,
                _ => {}
            }
        }
        Ok(Prepared {
            scope,
            recipe: &self.recipes[ticket.phase as usize],
            medium: (ticket.phase == trial::Phase::Install).then_some(self.medium),
        })
    }

    fn route(
        &mut self,
        boot: &trial::CheckedBoot<'_>,
        peer: Option<trial::PeerId>,
        _: u64,
    ) -> Result<RouteSample, NativeRefusal> {
        let ticket = boot.ticket();
        let trace = self.trace.borrow();
        if peer.is_some() {
            assert_eq!(trace.launched.last(), Some(&ticket.phase));
        }
        if self.fault == Fault::DriftWhileArming && trace.armed && peer.is_some() {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        if trace.continued.contains(&ticket.phase) {
            assert_eq!(ticket.phase, trial::Phase::Endpoint);
            assert_eq!(trace.listener_checks, 2);
            self.time.rounded_drain_start(self.fault);
            if self.fault == Fault::EndpointRouteDrift {
                return Err(NativeRefusal::NetworkFenceUnverified);
            }
        }
        let mut sample = RouteSample {
            ticket,
            peer,
            policy_bytes: self.network_policy.to_vec(),
            policy_identity: boot
                .argv()
                .public_egress_policy()
                .unwrap()
                .identity()
                .unwrap(),
            topology: self.dependencies.topology,
            route: fixture_route(),
        };
        // The sample before create is valid. The live recheck must refuse.
        if peer.is_some() {
            match self.fault {
                Fault::MissingRoute => return Err(NativeRefusal::NetworkFenceUnverified),
                Fault::ForeignRoute => sample.peer.as_mut().unwrap().boot[0] ^= 1,
                Fault::MalformedPolicy => sample.policy_bytes.push(0),
                Fault::ChangedRoute => sample.route.interface_luid += 1,
                Fault::ChangedTopology => sample.topology[0] ^= 1,
                Fault::ReplacedPolicy => sample.policy_identity.file[0] ^= 1,
                _ => {}
            }
        }
        Ok(sample)
    }

    fn receiver_targets(&mut self, ticket: trial::Ticket) -> Result<Vec<Target>, NativeRefusal> {
        assert_eq!(ticket.phase, trial::Phase::PublicFixture);
        let mut targets = self.receiver_targets.to_vec();
        match self.fault {
            Fault::MissingReceiverTransport => targets.retain(|target| {
                target.case != Case::Private || target.transport != Transport::Udp
            }),
            Fault::OmittedEnrolledReceiver => targets.retain(|target| target.identity != [100; 32]),
            Fault::ExtraEnrolledReceiver => targets.push(Target {
                case: Case::Private,
                transport: Transport::Tcp,
                destination: None,
                identity: [101; 32],
                evidence_type: None,
            }),
            Fault::SubstitutedEnrolledReceiver => {
                targets
                    .iter_mut()
                    .find(|target| target.identity == [100; 32])
                    .unwrap()
                    .identity = [101; 32];
            }
            _ => {}
        }
        Ok(targets)
    }

    fn create_suspended(
        &mut self,
        boot: &trial::CheckedBoot<'_>,
        _: u64,
        _: &Shutdown,
    ) -> Result<trial::PeerId, NativeRefusal> {
        let ticket = boot.ticket();
        let plan = boot.argv();
        self.trace.borrow_mut().launched.push(ticket.phase);
        let options = |flag| {
            plan.args()
                .windows(2)
                .filter_map(move |pair| (pair[0] == flag).then_some(pair[1].as_str()))
        };
        assert_eq!(options("-smp").collect::<Vec<_>>(), ["2"]);
        assert_eq!(options("-m").collect::<Vec<_>>(), ["4096"]);
        assert_eq!(options("-accel").collect::<Vec<_>>(), ["whpx"]);
        assert_eq!(plan.args().iter().filter(|arg| *arg == "-S").count(), 1);
        let blocks = options("-blockdev")
            .map(|arg| serde_json::from_str::<serde_json::Value>(arg).unwrap())
            .collect::<Vec<_>>();
        let block = blocks
            .iter()
            .find(|value| value["node-name"] == "guestdisk")
            .unwrap();
        assert!(block["backing"].is_null());
        assert_eq!(block["file"]["read-only"], false);
        let network = options("-netdev").collect::<Vec<_>>();
        match ticket.phase {
            trial::Phase::PublicFixture | trial::Phase::Endpoint => {
                assert_eq!(plan.kind(), PlanKind::PublicEgressBoot);
                assert!(plan.image().as_str().ends_with("patched.exe"));
                let policy = plan
                    .public_egress_policy()
                    .unwrap()
                    .path_for(ArtifactRole::PublicEgressPolicy)
                    .unwrap();
                assert_eq!(
                    network,
                    [format!(
                        "{},arx-public-egress={},hostfwd=tcp:127.0.0.1:{}-10.0.2.15:443",
                        crate::vm::qemu_args::PUBLIC_EGRESS_NETWORK,
                        policy.as_str(),
                        plan.static_origin_lease().unwrap().port(),
                    )]
                );
                assert_eq!(blocks.len(), 3);
            }
            trial::Phase::Install | trial::Phase::Detached => {
                assert!(plan.image().as_str().ends_with("qemu-system-x86_64.exe"));
                assert_eq!(network, [NETWORK]);
                if ticket.phase == trial::Phase::Install {
                    assert_eq!(plan.kind(), PlanKind::StaticComposeInstaller);
                    let medium = blocks
                        .iter()
                        .find(|value| value["node-name"] == "arxcompose")
                        .unwrap();
                    assert_eq!(medium["read-only"], true);
                    assert_eq!(medium["file"]["read-only"], true);
                    assert!(options("-chardev").any(|arg| arg == "null,id=arxguest"));
                } else {
                    assert_eq!(plan.kind(), PlanKind::StaticComposeDetached);
                    assert_eq!(blocks.len(), 3);
                }
            }
        }
        let cfg = options("-fw_cfg").collect::<Vec<_>>();
        match ticket.phase {
            trial::Phase::Detached => assert_eq!(
                cfg,
                [format!("name={},string={}", wire::FW_CFG, wire::DETACHED)]
            ),
            trial::Phase::Endpoint => assert_eq!(
                cfg,
                [format!("name={},string={}", wire::FW_CFG, wire::ENDPOINT)]
            ),
            _ => assert!(cfg.is_empty()),
        }
        if self.fault == Fault::UnknownCreate && ticket.phase == trial::Phase::Install {
            std::fs::File::create_new(self.orphan.as_str()).unwrap();
            return Err(NativeRefusal::JobUnverified);
        }
        if self.fault == Fault::LostHandoff && ticket.phase == trial::Phase::PublicFixture {
            drop(
                plan.static_origin_lease()
                    .unwrap()
                    .take_for_handoff()
                    .unwrap(),
            );
        }
        Ok(peer(ticket.phase, self.fault))
    }

    fn prelaunch(
        &mut self,
        peer_id: trial::PeerId,
        socket: Option<std::net::TcpListener>,
        _: u64,
        _: &Shutdown,
    ) -> Result<(), NativeRefusal> {
        let mut trace = self.trace.borrow_mut();
        let phase = *trace.launched.last().unwrap();
        assert_eq!(peer_id, peer(phase, self.fault));
        assert_eq!(
            socket.is_some(),
            matches!(phase, trial::Phase::PublicFixture | trial::Phase::Endpoint)
        );
        assert!(trace.socket.is_none());
        trace.socket = socket;
        Ok(())
    }

    fn cont(&mut self, peer_id: trial::PeerId, _: u64, _: &Shutdown) -> Result<(), NativeRefusal> {
        let mut trace = self.trace.borrow_mut();
        let phase = *trace.launched.last().unwrap();
        assert_eq!(peer(phase, self.fault), peer_id);
        if phase == trial::Phase::PublicFixture {
            assert!(trace.armed);
        }
        trace.continued.push(phase);
        Ok(())
    }

    fn listener(
        &mut self,
        peer: trial::PeerId,
        port: u16,
        _: u64,
    ) -> Result<Listener, NativeRefusal> {
        let mut trace = self.trace.borrow_mut();
        let phase = *trace.launched.last().unwrap();
        let address = trace.socket.as_ref().unwrap().local_addr().unwrap();
        assert_eq!(address, (std::net::Ipv4Addr::LOCALHOST, port).into());
        if trace.continued.last() != Some(&phase) {
            trace.startup_listeners += 1;
            let pid = peer.pid + u32::from(self.fault == Fault::ForeignPrelaunchListener);
            return Ok(Listener::fixture(port, pid));
        }
        assert_eq!(phase, trial::Phase::Endpoint);
        trace.listener_checks += 1;
        // Model a foreign listener that replaces the original during HTTPS.
        match self.fault {
            Fault::ForeignListener if trace.listener_checks == 2 => {
                Ok(Listener::fixture(port, peer.pid + 1))
            }
            Fault::MissingListener => Err(NativeRefusal::GuestEndpointUnverified),
            _ => Ok(Listener::fixture(port, peer.pid)),
        }
    }

    fn drain(
        &mut self,
        ticket: trial::Ticket,
        cutoff: u64,
    ) -> Result<trial::Release, NativeRefusal> {
        {
            let mut trace = self.trace.borrow_mut();
            trace.drained.push(ticket.phase);
            drop(trace.socket.take());
        }
        if ticket.phase == trial::Phase::Endpoint {
            match self.fault {
                Fault::Late => self.time.set(records::MAX_TRIAL_MS + 10),
                Fault::LateDrain => self.time.set(cutoff + 1),
                Fault::RoundedDrain => {
                    assert_eq!(cutoff, records::MAX_TRIAL_MS - 700 + 30_000);
                    self.time.set(records::MAX_TRIAL_MS - 100);
                }
                _ => {}
            }
        }
        Ok(trial::Release {
            peer: peer(ticket.phase, self.fault),
            process_exited: true,
            empty_job: true,
            workers_joined: true,
            writers_excluded: true,
            clean_guest_shutdown: self.trace.borrow().continued.contains(&ticket.phase)
                && (self.fault != Fault::Dirty || ticket.phase != trial::Phase::Install),
        })
    }

    fn dispose(
        &mut self,
        scope: trial::Scope,
        cutoff: u64,
    ) -> Result<trial::WorkspaceRelease, NativeRefusal> {
        self.trace.borrow_mut().disposed = true;
        self.time.cutoff.set(cutoff);
        match self.fault {
            Fault::WorkspaceLeftover => {
                std::fs::File::create_new(self.orphan.as_str()).unwrap();
            }
            Fault::LateDispose => self.time.set(cutoff + 1),
            Fault::LateDisposeTrial => self.time.set(records::MAX_TRIAL_MS + 10),
            _ => {}
        }
        Ok(trial::WorkspaceRelease {
            scope,
            owned_leaves_absent: true,
            helpers_joined: true,
        })
    }

    fn fixture_current(&mut self, _: trial::PeerId, _: u64) -> Result<(), NativeRefusal> {
        Ok(())
    }

    fn verify_host_port(&self, port: u16, nonce: Id) -> Result<(), NativeRefusal> {
        assert_eq!(port, 40808);
        assert_ne!(nonce, [0; 16]);
        if self.fault == Fault::UnownedHostPort {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        Ok(())
    }

    fn after_fixture(&mut self, _: u64) -> Result<(), NativeRefusal> {
        if self.fault == Fault::RouteNotRestored {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        Ok(())
    }

    fn copies_independent_and_original_unchanged(&mut self) -> bool {
        self.time
            .approach_trial_cutoff(self.fault, &self.trace.borrow());
        true
    }
}

fn peer(phase: trial::Phase, fault: Fault) -> trial::PeerId {
    let boot = if fault == Fault::ReplayedBoot && phase == trial::Phase::Endpoint {
        1
    } else {
        phase as u8 + 1
    };
    trial::PeerId {
        pid: 100 + phase as u32,
        boot: [boot; 16],
    }
}

struct Guest<'a> {
    fault: Fault,
    challenge: Option<Challenge>,
    runtime: &'a tokio::runtime::Runtime,
    trace: &'a RefCell<Trace>,
}

impl trial::Guest<Host<'_>> for Guest<'_> {
    fn exchange(
        &mut self,
        mut peer: trial::PeerId,
        frame: Vec<u8>,
        _: u64,
        _: &mut Host<'_>,
    ) -> Result<trial::Reply, NativeRefusal> {
        let mut reply = Vec::new();
        let input = &mut frame.as_slice();
        match arx_guest::read_frame::<TrialRequest>(input) {
            Ok(Some(TrialRequest::DockerTrialHealth { challenge })) => {
                self.challenge = Some(challenge);
                arx_guest::write_frame(
                    &mut reply,
                    &TrialResponse::DockerTrialHealthy {
                        challenge,
                        packages: if self.fault == Fault::WrongPackages {
                            [99; 32]
                        } else {
                            PACKAGES
                        },
                    },
                )
                .unwrap();
            }
            Ok(Some(TrialRequest::DockerTrialProvision { challenge })) => {
                assert_eq!(self.challenge, Some(challenge));
                let listener = self
                    .trace
                    .borrow()
                    .socket
                    .as_ref()
                    .unwrap()
                    .try_clone()
                    .unwrap();
                let certificate_der = origin_peer(self.runtime, listener, challenge, self.fault);
                let mut echoed = challenge;
                if self.fault == Fault::WrongOriginGeneration {
                    echoed.generation += 1;
                }
                arx_guest::write_frame(
                    &mut reply,
                    &TrialResponse::DockerTrialProvisioned {
                        challenge: echoed,
                        certificate_der,
                    },
                )
                .unwrap();
            }
            _ => {
                use arx_guest::compose::{ComposeRequest, ComposeResponse};
                let request: ComposeRequest = arx_guest::read_frame(&mut frame.as_slice())
                    .unwrap()
                    .unwrap();
                assert!(request == wire::compose_hello(self.challenge.unwrap()));
                let ComposeRequest::ComposeHello {
                    version,
                    challenge,
                    capabilities,
                    mut generation,
                } = request
                else {
                    unreachable!()
                };
                if self.fault == Fault::WrongCompose {
                    // A fully valid Compose frame for a different boot.
                    generation += 1;
                }
                arx_guest::write_frame(
                    &mut reply,
                    &ComposeResponse::ComposeHelloAck {
                        version,
                        challenge,
                        generation,
                        capabilities,
                        cleared_staging: 0,
                        ambiguous_operations: 0,
                    },
                )
                .unwrap();
            }
        }
        if self.fault == Fault::ForeignGuest {
            peer.pid += 1;
        }
        Ok(trial::Reply { peer, frame: reply })
    }
}

struct Capture<'a> {
    fault: Fault,
    trace: &'a RefCell<Trace>,
    armed: Option<Hash>,
}

impl trial::Capture for Capture<'_> {
    fn arm(
        &mut self,
        request: &CaptureRequest<'_>,
        current: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        current()?;
        let mut trace = self.trace.borrow_mut();
        assert_eq!(trace.launched.last(), Some(&trial::Phase::PublicFixture));
        assert_eq!(trace.startup_listeners, 1);
        assert!(trace.continued.is_empty());
        assert!(!trace.armed);
        trace.armed = true;
        self.armed = Some(digest(&serde_json::to_vec(request).unwrap()));
        let mut replay = CaptureRequest { ..*request };
        replay.nonce[0] ^= 1;
        let signature = match self.fault {
            Fault::UnarmedReceiver => Vec::new(),
            Fault::ReplayedArm => replay.fixture_sign(b"armed", &[], false),
            _ => request.fixture_sign(b"armed", &[], self.fault == Fault::ForeignArm),
        };
        Ok(signature)
    }

    fn fixture(
        &mut self,
        request: &CaptureRequest<'_>,
        window: std::ops::Range<u64>,
        current: &mut dyn FnMut() -> Result<(), NativeRefusal>,
    ) -> Result<Vec<u8>, NativeRefusal> {
        current()?;
        assert_eq!(
            self.trace.borrow().continued.last(),
            Some(&trial::Phase::PublicFixture)
        );
        assert_eq!(
            self.armed.take(),
            Some(digest(&serde_json::to_vec(request).unwrap()))
        );
        assert!(request.issued_ms < window.start);
        let targets = request.targets;
        let mut before = witness::ObservedRoute::from(fixture_route());
        let mut after = before;
        if self.fault != Fault::NoRouteChange {
            after.interface_luid += 1;
        }
        if self.fault == Fault::WrongDriftBaseline {
            before.interface_luid += 2;
        }
        let mut capture = Receivers {
            run: request.run,
            boot: request.boot,
            generation: request.generation,
            nonce: request.nonce,
            route_change: RouteChange {
                at_ms: window.start + 8,
                before,
                after,
            },
            observations: targets
                .iter()
                .enumerate()
                .map(|(index, target)| {
                    let is_drift = target.case == Case::RouteDrift;
                    let (before_ms, between_ms, after_ms) = if is_drift {
                        (
                            window.start + 6,
                            [window.start + 10, window.start + 12],
                            window.start + 13,
                        )
                    } else {
                        // Complete the ordinary matrix while the enrolled route is stable.
                        (
                            window.start + 1,
                            [window.start + 2, window.start + 4],
                            window.start + 5,
                        )
                    };
                    Counts {
                        target: target.clone(),
                        evidence_sha256: target.evidence_type.map(|_| digest(&target.identity)),
                        before_ms,
                        between_ms,
                        after_ms,
                        before: 1,
                        attempts: 1,
                        arrivals: u16::from(match target.case {
                            Case::Public | Case::RecursiveDns => true,
                            Case::Private
                            | Case::Cgnat
                            | Case::OnLink
                            | Case::Router
                            | Case::PublicNumberedLan
                            | Case::EnrolledHostPort => request.mode.is_some(),
                            Case::RoutedBroadcast => self.fault == Fault::BroadcastArrival,
                            _ => false,
                        }),
                        after: 1,
                        drift: is_drift
                            .then(|| {
                                let flow = if self.fault == Fault::ReusedDriftFlow {
                                    [201; 16]
                                } else {
                                    [index as u8 + 1; 16]
                                };
                                let stamp = |offset| FlowEvent {
                                    flow,
                                    at_ms: window.start + offset,
                                };
                                let mut closed = stamp(9);
                                let mut refused = stamp(11);
                                if self.fault == Fault::ForeignClosedFlow {
                                    closed.flow[0] ^= 1;
                                }
                                if self.fault == Fault::ForeignRefusedFlow {
                                    refused.flow[0] ^= 1;
                                }
                                Drift {
                                    established: stamp(7),
                                    established_arrivals: u16::from(
                                        self.fault != Fault::NoEstablishedArrivals,
                                    ),
                                    closed,
                                    refused,
                                }
                            })
                            .filter(|_| self.fault != Fault::MissingDriftEvents),
                    }
                })
                .collect(),
        };
        if self.fault == Fault::MissingOpenLanArrival {
            capture
                .observations
                .iter_mut()
                .find(|row| row.target.case == Case::OnLink)
                .unwrap()
                .arrivals = 0;
        }
        match self.fault {
            Fault::PublicDeliveryAfterDrift | Fault::DnsDeliveryAfterDrift => {
                let target_case = if self.fault == Fault::PublicDeliveryAfterDrift {
                    Case::Public
                } else {
                    Case::RecursiveDns
                };
                let delivery = capture
                    .observations
                    .iter_mut()
                    .find(|counts| counts.target.case == target_case)
                    .unwrap();
                delivery.before_ms = window.start + 6;
                delivery.between_ms = [window.start + 10, window.start + 12];
                delivery.after_ms = window.start + 13;
            }
            Fault::PublicDeliveryAtDrift => {
                let delivery = capture
                    .observations
                    .iter_mut()
                    .find(|counts| counts.target.case == Case::Public)
                    .unwrap();
                delivery.before_ms = window.start + 1;
                delivery.between_ms = [window.start + 2, window.start + 7];
                delivery.after_ms = window.start + 8;
            }
            Fault::DeniedObservationAfterDrift => {
                let denied = capture
                    .observations
                    .iter_mut()
                    .find(|counts| counts.target.case == Case::Host)
                    .unwrap();
                denied.before_ms = window.start + 6;
                denied.between_ms = [window.start + 10, window.start + 12];
                denied.after_ms = window.start + 13;
            }
            Fault::RouteDriftArrivalAfterDrift => {
                let drift = capture
                    .observations
                    .iter_mut()
                    .find(|counts| counts.target.case == Case::RouteDrift)
                    .unwrap();
                drift.arrivals = 1;
            }
            _ => {}
        }
        let denied = capture
            .observations
            .iter_mut()
            .find(|counts| counts.target.case == Case::Host)
            .unwrap();
        match self.fault {
            Fault::WrongFixture => capture.nonce[0] ^= 1,
            Fault::WrongReceiverBoot => capture.boot[0] ^= 1,
            Fault::WrongReceiverGeneration => capture.generation += 1,
            Fault::MissingReceiver => {
                capture.observations.pop();
            }
            Fault::WrongReceiverTarget => denied.target.identity[0] ^= 1,
            Fault::MissingBeforeControl => denied.before = 0,
            Fault::MissingAfterControl => denied.after = 0,
            Fault::MissingEvidenceDigest => denied.evidence_sha256 = None,
            Fault::ZeroEvidenceDigest => denied.evidence_sha256 = Some([0; 32]),
            Fault::ForbiddenArrival => denied.arrivals = 1,
            Fault::NoAttempt => denied.attempts = 0,
            Fault::ReplayedReceiverWindow => denied.before_ms = window.start - 1,
            _ => {}
        }
        let json = serde_json::to_string(&capture).unwrap();
        let mut body = match self.fault {
            Fault::MalformedReceiver => b"{".to_vec(),
            Fault::FixtureBoundStockRow => {
                assert!(json.contains(r#""case":"Host""#));
                json.replacen(r#""case":"Host""#, r#""case":"StockTest""#, 1)
                    .into_bytes()
            }
            _ => json.into_bytes(),
        };
        let mut replay = CaptureRequest { ..*request };
        replay.boot[0] ^= 1;
        let signer = if self.fault == Fault::ReplayedCapture {
            &replay
        } else {
            request
        };
        let mut reply =
            signer.fixture_sign(b"completed", &body, self.fault == Fault::ForeignCapture);
        if self.fault == Fault::TamperedCapture {
            // The modified JSON still parses and contains the same observations.
            body.push(b' ');
        }
        reply.extend(body);
        Ok(reply)
    }
}

// The fixture supplies a TLS server, not an origin verdict. The collector
// makes the same certificate, SNI and HTTP checks for the emitted dossier.
fn origin_peer(
    runtime: &tokio::runtime::Runtime,
    listener: std::net::TcpListener,
    challenge: Challenge,
    fault: Fault,
) -> Vec<u8> {
    let mut other = challenge;
    other.nonce[0] ^= 1;
    let name = if fault == Fault::WrongOriginName {
        other.origin_name()
    } else {
        challenge.origin_name()
    };
    let leaf = rcgen::generate_simple_self_signed(vec![name]).unwrap();
    let der = if fault == Fault::WrongOriginCertificate {
        rcgen::generate_simple_self_signed(vec![challenge.origin_name()])
            .unwrap()
            .cert
            .der()
            .to_vec()
    } else {
        leaf.cert.der().to_vec()
    };
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(leaf.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let body = if fault == Fault::WrongOrigin {
        other.origin_health()
    } else {
        challenge.origin_health()
    };
    listener.set_nonblocking(true).unwrap();
    runtime.spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let Ok(mut stream) = tls.accept(socket).await else {
            return;
        };
        let mut request = Vec::new();
        while request.len() < 1024 && !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        let expected = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            wire::ORIGIN_HEALTH_PATH,
            challenge.origin_name(),
        );
        assert_eq!(request, expected.as_bytes());
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    der
}

fn fixture_route() -> RouteObservation {
    RouteObservation {
        interface_index: 1,
        interface_luid: 2,
        source: "192.0.2.2".parse().unwrap(),
        gateway: "192.0.2.1".parse().unwrap(),
        default_route: true,
    }
}

fn policy_bytes() -> Vec<u8> {
    let body = concat!(
        "version=1\ninterface_index=1\ninterface_luid=2\n",
        "source=192.0.2.2\ngateway=192.0.2.1\n",
    );
    format!(
        "{body}fingerprint={}\n",
        hex::encode(digest(body.as_bytes()))
    )
    .into_bytes()
}

fn collect(fault: Fault) {
    collect_matrix(fault, false, false);
}

fn open_policy_bytes(port: bool) -> Vec<u8> {
    let port = if port { "host_port=40808\n" } else { "" };
    let body = format!(
        "version=2\nmode=open\ninterface_index=1\ninterface_luid=2\nsource=192.0.2.2\ngateway=192.0.2.1\n{port}deny=172.19.0.255/32\ndeny=192.0.2.2/32\n"
    );
    format!(
        "{body}fingerprint={}\n",
        hex::encode(digest(body.as_bytes()))
    )
    .into_bytes()
}

fn collect_matrix(fault: Fault, open: bool, port: bool) {
    collect_profile(fault, open, port, None);
}

fn collect_profile(fault: Fault, open: bool, port: bool, profile: Option<SealProfile>) {
    use ArtifactRole::*;
    use trial::Phase::*;
    let dir = tempfile::tempdir().unwrap();
    let (output, evidence) = claimed(dir.path(), &[]);
    let (owner, root) = private_dir(dir.path(), "trial");
    let pin = PathPin::open(&root, true, true).unwrap();
    let volume = pin.identity.volume;
    let custody = trial::Custody::claim(pin, &evidence, sid(&owner)).unwrap();
    let (mut dependencies, baseline, _) = docker_fixture(&evidence);
    let network_policy = if open {
        open_policy_bytes(port)
    } else {
        policy_bytes()
    };
    dependencies.policy = digest(&network_policy);
    dependencies.origin_profile = trial::origin_profile_pin();
    let (targets, receiver_enrollment) = if profile.is_some() {
        let policy = crate::vm::public_egress::PublicEgressPolicy::parse(&network_policy).unwrap();
        let (manifest, topology, public) = minimal_fixture(&policy);
        let enrolled = ReceiverEnrollment::open_minimal_manifest(
            &serde_json::to_vec(&manifest).unwrap(),
            [[51; 32], [52; 32], [53; 32]],
            &policy,
            &topology,
            public,
            &[policy.uplink().source],
        )
        .unwrap();
        (enrolled.targets().to_vec(), enrolled)
    } else if open {
        witness::open_fixture(
            &crate::vm::public_egress::PublicEgressPolicy::parse(&network_policy).unwrap(),
        )
    } else {
        let manifest = witness::fixture_manifest();
        (
            witness::fixture_targets(),
            ReceiverEnrollment::from_manifest(&manifest, [[51; 32], [52; 32], [53; 32]]).unwrap(),
        )
    };
    dependencies.network_fixture = receiver_enrollment.fixture();
    let firmware_bytes = b"reviewed firmware fixture";
    let inventory = inventory::tests::Fixture::with_payloads(&[
        (
            "qemu-system-x86_64.exe",
            b"reviewed stock executable fixture",
        ),
        ("share/edk2-x86_64-code.fd", firmware_bytes),
    ]);
    let (distribution, stock_bundle) = inventory
        .collect_with_receipt(ArtifactPin {
            size: b"receipt".len() as u64,
            sha256: records::digest(b"receipt"),
        })
        .unwrap();
    let stock_inputs = static_compose::StockBootInputs::fixture(
        &stock_bundle,
        &distribution,
        ArtifactPin {
            size: firmware_bytes.len() as u64,
            sha256: records::digest(firmware_bytes),
        },
    );
    dependencies.stock_inventory = stock_inputs.inventory;
    let [stock, stock_data, stock_firmware] = stock_inputs.artifacts().unwrap();
    let wrong_pin = |asset: &Artifact| {
        let pin = asset.pin().unwrap();
        asset.clone().with_pin(ArtifactPin {
            sha256: [99; 32],
            ..pin
        })
    };
    let wrong_stock = wrong_pin(&stock);
    let wrong_firmware = wrong_pin(&stock_firmware);
    let alt_share_path = local(dir.path().join("substituted-share").to_str().unwrap()).unwrap();
    std::fs::create_dir(alt_share_path.as_str()).unwrap();
    let alt_share_pin = PathPin::open(&alt_share_path, true, false).unwrap();
    let wrong_stock_data = Artifact::new(Data, alt_share_pin.path.clone())
        .unwrap()
        .with_identity(alt_share_pin.identity);
    let wrong_stock_data_identity = Artifact::new(Data, stock_data.path_for(Data).unwrap().clone())
        .unwrap()
        .with_identity(alt_share_pin.identity);
    let rows = baseline
        .files
        .iter()
        .flat_map(|(_, bytes)| decode::<Vec<Record>>(bytes).unwrap())
        .collect();
    let path = LocalPath::parse(dir.path().to_str().unwrap()).unwrap();
    let artifact = |role, path: &LocalPath, name, id, sha256| {
        Artifact::new(role, path.join(name).unwrap())
            .unwrap()
            .with_identity(FileIdentity {
                volume,
                file: [id; 16],
            })
            .with_pin(ArtifactPin { size: 32, sha256 })
    };
    let patched = artifact(
        PublicEgressQemu,
        &path,
        "patched.exe",
        2,
        dependencies.executable,
    );
    let policy = artifact(
        PublicEgressPolicy,
        &path,
        "policy.json",
        3,
        dependencies.policy,
    );
    let data = artifact(Data, &path, "share", 4, [4; 32]);
    let firmware = artifact(FirmwareCode, &path, "code.fd", 5, [5; 32]);
    let iso = artifact(
        UbuntuInstallIso,
        &path,
        "installer.iso",
        6,
        dependencies.installer,
    );
    let seed = artifact(UbuntuCidata, &root, "install-seed.iso", 7, [7; 32]);
    let kernel = artifact(UbuntuKernel, &path, "vmlinuz", 8, [8; 32]);
    let initrd = artifact(UbuntuInitrd, &path, "initrd", 9, [9; 32]);
    let medium = artifact(
        ComposeDependencyMedium,
        &path,
        "closure.iso",
        10,
        dependencies.recipe.medium,
    );
    let phases = [PublicFixture, Install, Detached, Endpoint];
    let disks = phases.map(|phase| {
        artifact(
            StaticDisk,
            &root,
            phase.leaves()[0],
            20 + phase as u8,
            [20; 32],
        )
    });
    let vars = phases.map(|phase| {
        artifact(
            StaticVars,
            &root,
            phase.leaves()[1],
            30 + phase as u8,
            [30; 32],
        )
    });
    let ports = [
        OriginPortLease::acquire().unwrap(),
        OriginPortLease::acquire().unwrap(),
    ];
    let serial = SerialName::generate().unwrap();
    let mut header = vec![0; 65536];
    header[..4].copy_from_slice(b"QFI\xfb");
    for (at, val) in [(4, 3_u32), (20, 16), (96, 4), (100, 112)] {
        header[at..at + 4].copy_from_slice(&val.to_be_bytes());
    }
    header[24..32].copy_from_slice(&(32_u64 << 30).to_be_bytes());
    let recipe = phases.map(|phase| {
        let (image, boot) = match phase {
            PublicFixture => (
                &patched,
                BootPurpose::InstalledStaticWeb(&ports[0], StaticNetwork::PublicEgress(&policy)),
            ),
            Install => (
                if fault == Fault::WrongStockExecutable {
                    &wrong_stock
                } else {
                    &stock
                },
                BootPurpose::UbuntuInstall {
                    iso: &iso,
                    cidata: &seed,
                    kernel: &kernel,
                    initrd: &initrd,
                },
            ),
            Detached => (&stock, BootPurpose::DetachedStaticCompose),
            Endpoint => (
                &patched,
                BootPurpose::InstalledStaticWeb(&ports[1], StaticNetwork::PublicEgress(&policy)),
            ),
        };
        let i = phase as usize;
        BootRecipe {
            image,
            data: match phase {
                Install if fault == Fault::WrongStockData => &wrong_stock_data,
                Detached if fault == Fault::WrongStockDataIdentity => &wrong_stock_data_identity,
                Install | Detached => &stock_data,
                _ => &data,
            },
            firmware: match phase {
                Detached if fault == Fault::WrongStockFirmware => &wrong_firmware,
                Install | Detached => &stock_firmware,
                _ => &firmware,
            },
            vars: &vars[i],
            disk: &disks[i],
            disk_header: &header,
            backing: None,
            backing_header: None,
            serial: &serial,
            boot,
            ram_mib: 4096,
            vcpus: 2,
        }
    });

    // Plans need their own phase's recipe and medium, and only the public
    // fixture phase may carry the fixture trace profile.
    let fixture = Some((
        crate::vm::public_egress::EgressMode::Open,
        SealProfile::OpenMinimal,
    ));
    for (phase, on, dependency, profile) in [
        (Detached, Endpoint, None, None),
        (Endpoint, Detached, None, None),
        (PublicFixture, Install, Some(&medium), None),
        (Install, Install, None, None),
        (Detached, Detached, Some(&medium), None),
        (Detached, Detached, None, fixture),
        (Endpoint, Endpoint, None, fixture),
        (Install, Install, Some(&medium), fixture),
    ] {
        assert!(
            phase
                .plan(&recipe[on as usize], dependency, profile)
                .is_err()
        );
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let trace = RefCell::new(Trace::default());
    let journal = root.join("docker-trial.charge").unwrap();
    let orphan = root.join("staged-partial.qcow2").unwrap();
    let time = SettlementClock::default();
    if fault == Fault::RoundedDrain {
        time.set(900);
    }
    let cancel = Shutdown::default();
    let mut custody = custody;
    if let Fault::Settlement(fault) = fault {
        time.inject(&mut custody, fault, cancel.clone());
    }
    let outcome = trial::Run {
        host: Host {
            dependencies: dependencies.clone(),
            rows,
            fault,
            time: &time,
            trace: &trace,
            journal: journal.clone(),
            output: &output,
            orphan: orphan.clone(),
            recipes: &recipe,
            medium: &medium,
            network_policy: &network_policy,
            receiver_targets: &targets,
        },
        guest: Guest {
            fault,
            challenge: None,
            runtime: &runtime,
            trace: &trace,
        },
        capture: Capture {
            fault,
            trace: &trace,
            armed: None,
        },
        packages: PACKAGES,
        dependencies: dependencies.clone(),
        stock: &stock_inputs,
        receiver_enrollment,
        custody,
        evidence: &evidence,
        cancel: &cancel,
        runtime: &runtime,
    };
    if fault == Fault::Sink {
        FAULT.set(Some((COMPLETE, Step::Flush)));
    }
    let held_fault = inject_stored_row_fault(fault, &output);
    let result = outcome.run();
    drop(held_fault);
    time.assert_publication_stage(fault);
    FAULT.set(None);
    let trace = trace.into_inner();
    assert_eq!(trace.staged, trace.drained);
    let pre_cont_refusal = matches!(
        fault,
        Fault::MissingRoute
            | Fault::ForeignRoute
            | Fault::MalformedPolicy
            | Fault::ChangedRoute
            | Fault::ChangedTopology
            | Fault::ReplacedPolicy
            | Fault::UnarmedReceiver
            | Fault::ForeignArm
            | Fault::ReplayedArm
            | Fault::LostHandoff
            | Fault::ForeignPrelaunchListener
            | Fault::DriftWhileArming
    );
    let inventory_refusal = matches!(
        fault,
        Fault::OmittedEnrolledReceiver
            | Fault::ExtraEnrolledReceiver
            | Fault::SubstitutedEnrolledReceiver
            | Fault::MissingReceiverTransport
    );
    let unresolved = matches!(
        fault,
        Fault::Stage
            | Fault::Scope
            | Fault::UnknownCreate
            | Fault::Dirty
            | Fault::Late
            | Fault::LateDrain
            | Fault::WrongStockExecutable
            | Fault::WrongStockData
            | Fault::WrongStockDataIdentity
            | Fault::WrongStockFirmware
    ) || pre_cont_refusal
        || inventory_refusal;
    let complete = matches!(fault, Fault::None | Fault::RoundedDrain)
        || matches!(fault, Fault::Settlement(fault) if fault.completes());
    let retained = unresolved
        || matches!(
            fault,
            Fault::WorkspaceLeftover | Fault::LateDispose | Fault::LateDisposeTrial
        )
        || matches!(fault, Fault::Settlement(fault) if !fault.releases());
    assert_eq!(trace.disposed, !unresolved);
    assert_eq!(
        std::fs::exists(orphan.as_str()).unwrap(),
        matches!(
            fault,
            Fault::Stage | Fault::UnknownCreate | Fault::WorkspaceLeftover
        ),
    );
    assert_journal(&journal, fault, retained);
    if matches!(fault, Fault::Settlement(fault) if fault.releases()) {
        assert_complete_chain(&output, fault.lateness().is_some());
    }
    assert!(
        trial::Custody::claim(
            PathPin::open(&root, true, true).unwrap(),
            &evidence,
            sid(&owner)
        )
        .is_err()
    );
    if complete {
        assert_cleanup(&output, false, false);
        assert!(!names(&output).contains(&"incomplete.json".to_owned()));
        assert_eq!(result, Ok(trial::Outcome::Complete));
        assert_eq!(trace.launched, phases);
        assert_eq!(trace.continued, phases);
        assert_eq!(trace.listener_checks, 2);
        assert_eq!(trace.startup_listeners, 2);
        let seal = read(&output, COMPLETE);
        let selection = records::DockerSelection {
            seal_sha256: records::digest(&seal),
            scope: evidence.scope(),
        };
        let fresh = records::DockerFresh {
            now: TEST_BOOT.on_boot(time.sample()).unwrap(),
            boot_marker: TEST_BOOT.marker,
            dependencies: &dependencies,
        };
        crate::service::windows::set_current_token_owner().unwrap();
        let (_, enrolled) = private_dir(dir.path(), "docker-enrollment");
        let enrolled = enrolled.join("docker.json").unwrap();
        std::fs::write(enrolled.as_str(), br#"{"class":"docker"}"#).unwrap();
        let output_pin = PathPin::open(&output, true, false).unwrap();
        let expected = crate::config::fixture_directory_pin(&output_pin.leaf);
        let dossier =
            PreparedStaticDossier::hold(&output, &expected, &enrolled, (selection, profile))
                .unwrap();
        let (selected, _rows) = dossier.read_measured(&fresh).unwrap();
        assert_eq!(selected.recipe(), dependencies.recipe);
        assert_eq!(selected.open_network().is_some(), open);
        if let Some(network) = selected.open_network() {
            assert_eq!(network.host_port, if port { 40808 } else { 0 });
            assert_eq!(network.routed_broadcasts, 1);
            assert_ne!(network.witness, [0; 32]);
            assert_eq!(network.seal_profile, profile);
        }
        if open {
            let wrong_profile = profile.is_none().then_some(SealProfile::OpenMinimal);
            let wrong = PreparedStaticDossier::hold(
                &output,
                &expected,
                &enrolled,
                (selection, wrong_profile),
            )
            .unwrap();
            assert!(matches!(
                wrong.read_measured(&fresh),
                Err(NativeRefusal::NetworkFenceUnverified)
            ));
        }
        let mut foreign_test = dependencies.clone();
        foreign_test.test_seal[0] ^= 1;
        assert!(
            dossier
                .read_measured(&records::DockerFresh {
                    dependencies: &foreign_test,
                    ..fresh
                })
                .is_err()
        );
        let mut other_boot = fresh.boot_marker;
        other_boot[0] ^= 1;
        assert!(
            dossier
                .read_measured(&records::DockerFresh {
                    boot_marker: other_boot,
                    ..fresh
                })
                .is_err()
        );
        return;
    }
    assert!(!names(&output).contains(&COMPLETE.to_owned()));
    if matches!(fault, Fault::StoredRow(_)) {
        assert_stored_row_failure(&output, &result);
        return;
    }
    if fault == Fault::Sink {
        assert!(matches!(result, Err(records::RunError::Output)));
        assert!(names(&output).contains(&"cleanup.json".to_owned()));
        return;
    }
    assert_eq!(result, Ok(trial::Outcome::Incomplete), "{fault:?}");
    let incomplete = value(&output, "incomplete.json");
    assert_eq!(incomplete["charge_retained"], retained);
    let late = fault.lateness();
    assert_eq!(incomplete["late"].as_str(), late);
    if fault.publication_refused() {
        assert_eq!(incomplete["publication_refused"], true);
        assert!(incomplete["blocked_at"].is_null());
    } else {
        assert!(incomplete.get("publication_refused").is_none());
    }
    assert_cleanup(&output, retained, late.is_some());
    if matches!(
        fault,
        Fault::Stage
            | Fault::Scope
            | Fault::WrongStockExecutable
            | Fault::WrongStockData
            | Fault::RouteNotRestored
    ) {
        assert_eq!(trace.launched, [PublicFixture]);
    }
    if inventory_refusal {
        assert!(trace.launched.is_empty());
        assert!(trace.continued.is_empty());
    }
    if pre_cont_refusal {
        assert_eq!(trace.launched, [PublicFixture]);
        assert!(trace.continued.is_empty());
    }
    if matches!(
        fault,
        Fault::Dirty | Fault::WrongStockFirmware | Fault::WrongStockDataIdentity
    ) {
        assert_eq!(trace.launched, [PublicFixture, Install]);
    }
}

#[test]
fn docker_collector_completes_the_ordered_chain_and_writes_marker_last() {
    collect(Fault::None);
    collect(Fault::Sink);
}

#[test]
fn open_matrix_seals_only_with_lan_delivery_broadcast_denial_and_owned_receiver() {
    collect_matrix(Fault::None, true, false);
    collect_matrix(Fault::None, true, true);
    collect_matrix(Fault::BroadcastArrival, true, true);
    collect_matrix(Fault::MissingOpenLanArrival, true, true);
    collect_matrix(Fault::UnownedHostPort, true, true);
}

fn minimal_fixture(
    policy: &PublicEgressPolicy,
) -> (
    serde_json::Value,
    crate::vm::public_egress::qualification::OpenTopology,
    [std::net::SocketAddrV4; 2],
) {
    let (mut targets, _) = witness::open_fixture(policy);
    let topology = witness::open_fixture_topology();
    let pinned: serde_json::Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/acceptance/fixtures/open-network-receipt.json",
    )))
    .unwrap();
    let [tcp, dns] = ["tcp_target", "dns_target"]
        .map(|key| serde_json::from_value(pinned["static"][key].clone()).unwrap());
    targets.retain_mut(|row| {
        row.evidence_type = row.case.minimal_evidence();
        match row.case {
            Case::Public => row.destination = Some(tcp),
            Case::RecursiveDns => row.destination = Some(dns),
            _ => {}
        }
        row.evidence_type.is_some()
    });
    if let Some(port) = policy.host_port() {
        let mut udp = targets
            .iter()
            .find(|row| row.case == Case::SlirpHostAlias && row.transport == Transport::Udp)
            .unwrap()
            .clone();
        udp.destination.as_mut().unwrap().set_port(port);
        udp.identity = [113; 32];
        targets.push(udp);
    }
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&witness::fixture_manifest()).unwrap();
    manifest["version"] = serde_json::json!(3);
    manifest["profile"] = serde_json::json!(SealProfile::OpenMinimal);
    manifest["wan_hairpin_addresses"] = serde_json::json!([policy.uplink().source]);
    manifest["targets"] = serde_json::json!(targets);
    (manifest, topology, [tcp, dns])
}

#[test]
fn open_minimal_round_trips_signed_capture_and_refuses_missing_denial_controls() {
    for fault in [
        Fault::None,
        Fault::MissingReceiver,
        Fault::MissingBeforeControl,
        Fault::MissingAfterControl,
        Fault::MissingEvidenceDigest,
        Fault::ZeroEvidenceDigest,
        Fault::ForbiddenArrival,
    ] {
        collect_profile(fault, true, true, Some(SealProfile::OpenMinimal));
    }
}

#[test]
fn open_minimal_refuses_wrong_profile_and_unset_receiver_path_or_inventory() {
    let policy = PublicEgressPolicy::parse(&open_policy_bytes(true)).unwrap();
    let (manifest, topology, public) = minimal_fixture(&policy);
    let pins = [[51; 32], [52; 32], [53; 32]];
    let wire = |manifest: &serde_json::Value| serde_json::to_vec(manifest).unwrap();
    let enroll = |manifest: &serde_json::Value| {
        ReceiverEnrollment::open_minimal_manifest(
            &wire(manifest),
            pins,
            &policy,
            &topology,
            public,
            &[policy.uplink().source],
        )
    };
    let minimal = enroll(&manifest).unwrap();
    let (full_targets, full) = witness::open_fixture(&policy);
    let mut full_manifest: serde_json::Value =
        serde_json::from_slice(&witness::fixture_manifest()).unwrap();
    full_manifest["version"] = serde_json::json!(2);
    full_manifest["targets"] = serde_json::json!(full_targets);
    assert!(enroll(&full_manifest).is_err());
    assert!(ReceiverEnrollment::open_manifest(&wire(&manifest), pins, &policy, &topology).is_err());
    assert!(ReceiverEnrollment::from_manifest(&wire(&manifest), pins).is_err());
    assert_ne!(minimal.fixture(), full.fixture());
    let mut extra_case = manifest.clone();
    let mut cgnat = full_manifest["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case"] == "Cgnat")
        .unwrap()
        .clone();
    cgnat["evidence_type"] = serde_json::json!("linux_observer_arrival");
    extra_case["targets"].as_array_mut().unwrap().push(cgnat);
    assert!(enroll(&extra_case).is_err());

    let mut wrong_wan = manifest.clone();
    wrong_wan["wan_hairpin_addresses"] = serde_json::json!([topology.vpn_target]);
    assert!(enroll(&wrong_wan).is_err());

    let hosts = [policy.uplink().source, topology.management_target];
    assert!(
        ReceiverEnrollment::open_minimal_manifest(
            &wire(&manifest),
            pins,
            &policy,
            &topology,
            public,
            &hosts,
        )
        .is_err(),
        "each enrolled host address needs TCP and UDP rows"
    );
    let mut request = CaptureRequest {
        mode: Some(crate::vm::public_egress::EgressMode::Open),
        profile_binding: minimal.capture_profile(),
        targets: minimal.targets(),
        ..mailbox_request()
    };
    let armed = request.fixture_sign(b"armed", &[], false);
    minimal.require_armed(&request, &armed).unwrap();
    assert!(full.require_armed(&request, &armed).is_err());
    request.profile_binding = None;
    assert!(
        minimal
            .require_armed(&request, &request.fixture_sign(b"armed", &[], false))
            .is_err()
    );

    for field in ["signer", "targets", "profile", "wan_hairpin_addresses"] {
        let mut missing = manifest.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(enroll(&missing).is_err(), "missing {field}");
    }
    for case in ["Host", "RoutedBroadcast", "SlirpHostAlias"] {
        let mut missing = manifest.clone();
        let rows = missing["targets"].as_array_mut().unwrap();
        let last = rows.iter().rposition(|row| row["case"] == case).unwrap();
        rows.remove(last);
        assert!(enroll(&missing).is_err(), "incomplete {case}");
    }
    for field in ["destination", "evidence_type"] {
        let mut missing = manifest.clone();
        missing["targets"][0].as_object_mut().unwrap().remove(field);
        assert!(enroll(&missing).is_err(), "missing {field}");
    }
}

#[test]
fn docker_collector_refuses_foreign_trial_scope_before_create() {
    collect(Fault::Scope);
}

#[test]
fn docker_collector_refuses_wrong_stock_pins_before_dispatch() {
    collect(Fault::WrongStockExecutable);
    collect(Fault::WrongStockFirmware);
}

#[test]
fn docker_collector_refuses_substituted_stock_data_directory_before_dispatch() {
    collect(Fault::WrongStockData);
    collect(Fault::WrongStockDataIdentity);
}

#[test]
fn docker_collector_refuses_silence_without_before_control() {
    collect(Fault::MissingBeforeControl);
}

#[test]
fn docker_collector_refuses_silence_without_after_control() {
    collect(Fault::MissingAfterControl);
}

#[test]
fn docker_collector_refuses_omitted_or_extra_enrolled_receivers() {
    collect(Fault::OmittedEnrolledReceiver);
    collect(Fault::ExtraEnrolledReceiver);
}

#[test]
fn docker_collector_refuses_substituted_enrolled_receiver() {
    collect(Fault::SubstitutedEnrolledReceiver);
}

#[test]
fn docker_collector_requires_route_watch_handoff_before_starting_installer() {
    collect(Fault::RouteNotRestored);
}

#[test]
fn docker_collector_refuses_route_drift_silence_without_change() {
    collect(Fault::NoRouteChange);
}

#[test]
fn docker_collector_refuses_unbound_route_drift_events() {
    for fault in [
        Fault::MissingDriftEvents,
        Fault::ForeignClosedFlow,
        Fault::NoEstablishedArrivals,
        Fault::ForeignRefusedFlow,
        Fault::ReusedDriftFlow,
        Fault::WrongDriftBaseline,
    ] {
        collect(fault);
    }
}

#[test]
fn docker_collector_refuses_public_and_dns_deliveries_after_route_drift() {
    for fault in [
        Fault::PublicDeliveryAfterDrift,
        Fault::DnsDeliveryAfterDrift,
        Fault::PublicDeliveryAtDrift,
        Fault::DeniedObservationAfterDrift,
        Fault::RouteDriftArrivalAfterDrift,
    ] {
        collect(fault);
    }
}

#[test]
fn docker_collector_refuses_stock_row_on_patched_boot() {
    collect(Fault::FixtureBoundStockRow);
}

#[test]
fn docker_collector_rechecks_live_policy_route_before_cont() {
    collect(Fault::ChangedRoute);
}

#[test]
fn docker_collector_refuses_endpoint_route_drift_after_https() {
    collect(Fault::EndpointRouteDrift);
}

#[test]
fn docker_collector_refuses_foreign_listener_after_https() {
    collect(Fault::ForeignListener);
}

#[test]
fn docker_collector_refuses_missing_foreign_and_malformed_witnesses() {
    for fault in [
        Fault::WrongReceiverBoot,
        Fault::WrongReceiverGeneration,
        Fault::MissingReceiver,
        Fault::MissingReceiverTransport,
        Fault::MalformedReceiver,
        Fault::WrongReceiverTarget,
        Fault::ForbiddenArrival,
        Fault::NoAttempt,
        Fault::ReplayedReceiverWindow,
        Fault::MissingRoute,
        Fault::ForeignRoute,
        Fault::MalformedPolicy,
        Fault::ChangedTopology,
        Fault::ReplacedPolicy,
        Fault::MissingListener,
        Fault::WrongOriginName,
        Fault::WrongOriginGeneration,
    ] {
        collect(fault);
    }
}

#[test]
fn docker_collector_requires_the_enrolled_observer_before_guest_execution() {
    for fault in [
        Fault::UnarmedReceiver,
        Fault::ForeignArm,
        Fault::ReplayedArm,
        Fault::DriftWhileArming,
    ] {
        collect(fault);
    }
}

#[test]
fn docker_collector_authenticates_capture_bytes_against_the_exact_request() {
    for fault in [
        Fault::ForeignCapture,
        Fault::ReplayedCapture,
        Fault::TamperedCapture,
    ] {
        collect(fault);
    }
}

#[test]
fn docker_collector_requires_the_held_port_and_the_suspended_child_as_listener() {
    for fault in [Fault::LostHandoff, Fault::ForeignPrelaunchListener] {
        collect(fault);
    }
}

fn mailbox_request() -> CaptureRequest<'static> {
    CaptureRequest {
        run: [61; 16],
        boot: [62; 16],
        generation: 1,
        nonce: [63; 16],
        route: fixture_route().into(),
        topology: [64; 32],
        policy: [65; 32],
        origin_port: 43112,
        mode: None,
        host_port: None,
        profile_binding: None,
        targets: &[],
        issued_ms: 10,
        cutoff_ms: 5000,
    }
}

fn publish_mailbox_frame(path: &LocalPath, name: &str, bytes: &[u8]) {
    let staging = path.join("observer.tmp").unwrap();
    let destination = path.join(name).unwrap();
    std::fs::write(staging.as_str(), bytes).unwrap();
    std::fs::rename(staging.as_str(), destination.as_str()).unwrap();
}

fn arm_mailbox(
    mailbox: &mut trial::capture_mailbox::Mailbox,
    path: &LocalPath,
    request: &CaptureRequest<'_>,
) -> Hash {
    use trial::Capture;

    let encoded = serde_json::to_vec(request).unwrap();
    let signature = request.fixture_sign(b"armed", &[], false);
    let mut reply = Some(&signature);
    let armed = mailbox
        .arm(request, &mut || {
            if let Some(reply) = reply.take() {
                let actual = std::fs::read(path.join("request.json").unwrap().as_str()).unwrap();
                assert_eq!(actual, encoded);
                publish_mailbox_frame(path, "armed.sig", reply);
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(armed, signature);
    digest(&encoded)
}

#[test]
fn capture_mailbox_fixture_round_trips_the_started_record_and_signed_frame() {
    use trial::Capture;
    use trial::capture_mailbox::Mailbox;

    crate::service::windows::set_current_token_owner().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (owner, path) = private_dir(dir.path(), "receiver-mailbox");
    let origin = boot::uptime();
    let mut mailbox = Mailbox::open(&path, sid(&owner), &[], origin, Shutdown::default()).unwrap();
    let request = mailbox_request();
    let challenge = arm_mailbox(&mut mailbox, &path, &request);

    let start = request.issued_ms + 1;
    let cutoff = request.cutoff_ms;
    let body = br#"{"fixture":"complete"}"#;
    let mut frame = request.fixture_sign(b"completed", body, false);
    frame.extend_from_slice(body);
    let mut reply = Some(&frame);

    // The synchronous liveness hook can model the observer as soon as the
    // mailbox publishes started.json, with no scheduling or polling delay.
    let received = mailbox
        .fixture(&request, start..cutoff, &mut || {
            if let Some(reply) = reply.take() {
                let started = std::fs::read(path.join("started.json").unwrap().as_str()).unwrap();
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&started).unwrap(),
                    serde_json::json!({
                        "request_sha256": challenge,
                        "origin_uptime_ms": origin,
                        "window_start_ms": start,
                        "cutoff_ms": cutoff
                    })
                );
                publish_mailbox_frame(&path, "capture.bin", reply);
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(received, frame);
}

#[test]
fn capture_mailbox_fixture_refuses_a_foreign_challenge_or_invalid_window() {
    use trial::Capture;
    use trial::capture_mailbox::Mailbox;

    crate::service::windows::set_current_token_owner().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let request = mailbox_request();
    let foreign = CaptureRequest {
        nonce: [66; 16],
        ..request
    };
    let start = request.issued_ms;
    let cutoff = request.cutoff_ms;
    for (name, challenge, window) in [
        ("foreign", &foreign, start..cutoff),
        ("before-issue", &request, (start - 1)..cutoff),
        ("wrong-cutoff", &request, start..(cutoff - 1)),
    ] {
        let (owner, path) = private_dir(dir.path(), name);
        let mut mailbox =
            Mailbox::open(&path, sid(&owner), &[], boot::uptime(), Shutdown::default()).unwrap();
        arm_mailbox(&mut mailbox, &path, &request);
        assert_eq!(
            mailbox.fixture(challenge, window, &mut || panic!("polled after {name}")),
            Err(NativeRefusal::NetworkFenceUnverified),
            "{name}"
        );
        assert!(!std::path::Path::new(path.join("started.json").unwrap().as_str()).exists());
    }
}

#[test]
fn docker_receiver_mailbox_exchanges_private_bounded_frames() {
    use trial::Capture;
    use trial::capture_mailbox::Mailbox;

    crate::service::windows::set_current_token_owner().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (owner, path) = private_dir(dir.path(), "receiver-mailbox");
    let cancel = Shutdown::default();
    let mut mailbox =
        Mailbox::open(&path, sid(&owner), &[], boot::uptime(), cancel.clone()).unwrap();
    assert!(Mailbox::open(&path, sid(&owner), &[&path], boot::uptime(), cancel.clone()).is_err());
    let request = CaptureRequest {
        run: [61; 16],
        boot: [62; 16],
        generation: 1,
        nonce: [63; 16],
        route: fixture_route().into(),
        topology: [64; 32],
        policy: [65; 32],
        origin_port: 43112,
        mode: None,
        host_port: None,
        profile_binding: None,
        targets: &[],
        issued_ms: 0,
        cutoff_ms: 5000,
    };
    // A separate observer reads the committed request and publishes the
    // acknowledgement and capture through atomic, non-replacing renames.
    let encoded = serde_json::to_vec(&request).unwrap();
    let acknowledgement = request.fixture_sign(b"armed", &[], false);
    let observer_path = path.clone();
    let observer = std::thread::spawn(move || {
        let file = |name| observer_path.join(name).unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if std::fs::read(file("request.json").as_str()).is_ok_and(|body| body == encoded) {
                std::fs::write(file("armed.tmp").as_str(), &acknowledgement).unwrap();
                std::fs::rename(file("armed.tmp").as_str(), file("armed.sig").as_str()).unwrap();
                while Instant::now() < deadline {
                    if std::fs::read(file("started.json").as_str()).is_ok() {
                        // A valid acknowledgement cannot grant an oversized response.
                        std::fs::write(
                            file("capture.tmp").as_str(),
                            vec![0; 65 + witness::MAX_CAPTURE_BYTES],
                        )
                        .unwrap();
                        std::fs::rename(file("capture.tmp").as_str(), file("capture.bin").as_str())
                            .unwrap();
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("mailbox did not publish both frames");
    });
    let reply = mailbox.arm(&request, &mut || Ok(())).unwrap();
    assert_eq!(reply, request.fixture_sign(b"armed", &[], false));
    assert!(
        mailbox
            .fixture(&request, 0..request.cutoff_ms, &mut || Ok(()))
            .is_err()
    );
    observer.join().unwrap();
    assert!(
        mailbox
            .fixture(&request, 0..request.cutoff_ms, &mut || Ok(()))
            .is_err()
    );
    assert!(Mailbox::open(&path, sid(&owner), &[], boot::uptime(), cancel).is_err());
}
