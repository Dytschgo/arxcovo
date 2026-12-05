use super::*;
use sha2::{Digest, Sha256};
use std::{future::pending, io::Cursor, sync::Mutex};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    task::JoinHandle,
};

const OWNER: Owner = Owner {
    uid: 1000,
    gid: 100,
};
const IMAGE: &[u8] = b"synthetic QEMU bytes";
const FIRMWARE: &[u8] = b"synthetic BIOS bytes";
const GREETING: &str = concat!(
    r#"{"QMP":{"version":{"qemu":{"major":11,"minor":1,"micro":3},"package":""},"capabilities":[]}}"#,
    "\r\n",
);
const CAPABILITIES: &str = "{\"execute\":\"qmp_capabilities\",\"id\":1}\r\n";
const ACCELERATORS: &str = "{\"execute\":\"query-accelerators\",\"id\":2}\r\n";
const STATUS: &str = "{\"execute\":\"query-status\",\"id\":3}\r\n";

fn pin(bytes: &[u8]) -> ArtifactPin {
    ArtifactPin {
        size: bytes.len().try_into().unwrap(),
        sha256: Sha256::digest(bytes).into(),
    }
}

type Asset = Cursor<&'static [u8]>;

fn assets() -> PinnedAssets<Asset> {
    let mut image = Cursor::new(IMAGE);
    image.set_position(3);
    PinnedAssets::verify((image, pin(IMAGE)), (Cursor::new(FIRMWARE), pin(FIRMWARE))).unwrap()
}

#[derive(Clone, Copy, Default)]
enum OwnerProof {
    #[default]
    Fresh,
    Missing,
    WrongOwner,
    Stale,
    Future,
    Stall,
}

#[derive(Clone, Copy, Default)]
enum Start {
    #[default]
    Kvm,
    Tcg,
    Silent,
    Resumed,
    ResumedAfterStatus,
    Refused,
    PauseUnavailable,
    Stall,
    PartialFailure,
}

#[derive(Default)]
struct Fixture {
    proof: OwnerProof,
    start: Start,
    reap_refused: bool,
    pause_unconfirmed: bool,
    reaped: Option<ReapEvidence>,
    start_delay: Duration,
    reap_delay: Duration,
    reported_uids: Option<[u32; 3]>,
    reported_executable: Option<ArtifactPin>,
    lost_after_greeting: bool,
    probes: usize,
    starts: usize,
    observations: usize,
    terminations: usize,
    reaps: usize,
    held: Option<(Asset, Asset)>,
    peer: Peer,
    commands: std::sync::Arc<Mutex<Vec<String>>>,
}

impl HeldChild for Fixture {
    type Asset = Asset;

    async fn owner_kvm(&mut self, mut owner: Owner) -> Option<OwnerKvmEvidence> {
        self.probes += 1;
        let now = HostInstant::now();
        let observed_since = match self.proof {
            OwnerProof::Fresh => now,
            OwnerProof::Missing => return None,
            OwnerProof::WrongOwner => {
                owner.uid += 1;
                now
            }
            OwnerProof::Stale => now.checked_sub(Duration::from_secs(1)).unwrap(),
            OwnerProof::Future => now + Duration::from_secs(1),
            OwnerProof::Stall => pending().await,
        };
        Some(OwnerKvmEvidence {
            owner,
            observed_since,
        })
    }

    async fn start(
        &mut self,
        plan: Launch<Asset>,
        qmp_peer: ChildTransport,
        _: &Shutdown,
        _: Instant,
    ) -> Result<(), Failure> {
        self.starts += 1;
        if self.start_delay != Duration::ZERO {
            tokio::time::sleep(self.start_delay).await;
        }
        match self.start {
            Start::Refused => return Err(Failure::Start),
            Start::PauseUnavailable => return Err(Failure::PauseUnconfirmed),
            _ => {}
        }
        assert!(self.held.is_none() && self.peer.0.is_none());
        assert!(plan.owner == OWNER);
        let (image, firmware) = plan.into_handles();
        assert_eq!((*image.get_ref(), image.position()), (IMAGE, 0));
        assert_eq!((*firmware.get_ref(), firmware.position()), (FIRMWARE, 0));
        self.held = Some((image, firmware));
        let commands = self.commands.clone();
        let behavior = self.start;
        self.peer.0 = Some(tokio::spawn(async move {
            serve(qmp_peer, &commands, behavior).await
        }));
        match behavior {
            Start::Stall => pending().await,
            Start::PartialFailure => Err(Failure::Start),
            _ => Ok(()),
        }
    }

    fn observe(&mut self) -> Option<ChildObservation> {
        self.observations += 1;
        if self.lost_after_greeting && self.observations > 1 {
            return None;
        }
        Some(ChildObservation {
            uids: self.reported_uids.unwrap_or([OWNER.uid; 3]),
            gids: [OWNER.gid; 3],
            executable: self.reported_executable.unwrap_or_else(|| pin(IMAGE)),
        })
    }

    fn terminate(&mut self) {
        self.terminations += 1;
    }

    async fn reap(&mut self) -> ReapEvidence {
        assert_eq!(self.terminations, 1);
        self.reaps += 1;
        if self.reap_delay != Duration::ZERO {
            tokio::time::sleep(self.reap_delay).await;
        }
        if self.reap_refused {
            return ReapEvidence::Unconfirmed;
        }
        if let Some(evidence) = self.reaped {
            return evidence;
        }
        let Some(peer) = self.peer.0.as_mut() else {
            assert!(self.held.is_none());
            return ReapEvidence::Undispatched;
        };
        let pause_intact = peer.await.unwrap();
        let evidence = if pause_intact && !self.pause_unconfirmed {
            ReapEvidence::ReapedPaused
        } else {
            ReapEvidence::ReapedPauseUnconfirmed
        };
        self.reaped = Some(evidence);
        evidence
    }

    fn release_holds(&mut self) {
        assert!(self.reaped.is_some());
        self.peer.0 = None;
        self.held = None;
    }
}

#[derive(Default)]
struct Peer(Option<JoinHandle<bool>>);

impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(peer) = self.0.take() {
            peer.abort();
        }
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    peer: S,
    commands: &Mutex<Vec<String>>,
    behavior: Start,
) -> bool {
    let mut pause_intact = true;
    let mut peer = BufReader::new(peer);
    if !matches!(
        behavior,
        Start::Silent | Start::Stall | Start::PartialFailure
    ) {
        // Refusals before the handshake may already have closed the channel.
        let _ = peer.write_all(GREETING.as_bytes()).await;
    }
    loop {
        let mut line = String::new();
        if peer.read_line(&mut line).await.unwrap_or_default() == 0 {
            break;
        }
        let reply = match line.as_str() {
            CAPABILITIES => "{\"return\":{},\"id\":1}\r\n",
            ACCELERATORS if matches!(behavior, Start::Tcg) => {
                "{\"return\":{\"enabled\":\"tcg\",\"present\":[\"kvm\",\"tcg\"]},\"id\":2}\r\n"
            }
            ACCELERATORS => {
                "{\"return\":{\"enabled\":\"kvm\",\"present\":[\"kvm\",\"tcg\"]},\"id\":2}\r\n"
            }
            STATUS if matches!(behavior, Start::ResumedAfterStatus) => {
                pause_intact = false;
                concat!(
                    "{\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":3}\r\n",
                    "{\"event\":\"RESUME\"}\r\n",
                )
            }
            STATUS => "{\"return\":{\"running\":false,\"status\":\"prelaunch\"},\"id\":3}\r\n",
            _ => panic!("unexpected QMP command in paused qualifier"),
        };
        if matches!(behavior, Start::Resumed) && line == CAPABILITIES {
            pause_intact = false;
            peer.write_all(b"{\"event\":\"RESUME\"}\r\n").await.unwrap();
        }
        commands.lock().unwrap().push(line);
        if peer.write_all(reply.as_bytes()).await.is_err() {
            break;
        }
    }
    pause_intact
}

async fn run(fixture: &mut Custody<Fixture>) -> Result<(), Refusal> {
    qualify(
        fixture,
        assets(),
        OWNER,
        &Shutdown::default(),
        Instant::now() + SETUP,
    )
    .await
}

fn assert_cleanup_finished(fixture: &Fixture) {
    assert_eq!(fixture.starts, 1);
    assert_eq!(fixture.terminations, 1);
    assert_eq!(fixture.reaps, 1);
    assert!(fixture.held.is_none() && fixture.peer.0.is_none());
}

fn assert_commands(fixture: &Fixture, expected: &[&str]) {
    assert_eq!(*fixture.commands.lock().unwrap(), expected);
}

#[test]
fn recipe_has_only_fixed_diskless_kvm_paused_arguments_and_pinned_bios_fd() {
    assert_eq!(
        Launch::<Asset>::ARGS,
        [
            "-no-user-config",
            "-nodefaults",
            "-display",
            "none",
            "-serial",
            "none",
            "-parallel",
            "none",
            "-monitor",
            "none",
            "-machine",
            "pc-q35-11.1",
            "-accel",
            "kvm",
            "-smp",
            "1",
            "-m",
            "256M",
            "-S",
            "-nic",
            "none",
            "-bios",
            "/proc/self/fd/3",
            "-chardev",
            "stdio,id=arxqmp,signal=off",
            "-mon",
            "chardev=arxqmp,mode=control",
        ]
    );
}

#[test]
fn rejects_unpinned_or_out_of_bound_held_bytes() {
    for wrong_pin in [
        pin(FIRMWARE),
        ArtifactPin {
            size: 0,
            ..pin(IMAGE)
        },
        ArtifactPin {
            size: MAX_IMAGE + 1,
            ..pin(IMAGE)
        },
        ArtifactPin {
            sha256: [0; 32],
            ..pin(IMAGE)
        },
    ] {
        let result = PinnedAssets::verify(
            (Cursor::new(IMAGE), wrong_pin),
            (Cursor::new(FIRMWARE), pin(FIRMWARE)),
        );
        assert_eq!(result.err(), Some(Failure::ImagePin));
    }
    let result = PinnedAssets::verify(
        (Cursor::new(IMAGE), pin(IMAGE)),
        (
            Cursor::new(FIRMWARE),
            ArtifactPin {
                size: MAX_FIRMWARE + 1,
                ..pin(FIRMWARE)
            },
        ),
    );
    assert_eq!(result.err(), Some(Failure::FirmwarePin));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test]
async fn native_transport_exchanges_prelaunch_qmp_on_the_live_clock() {
    let (parent, child) = private_pair().unwrap();
    assert!(parent.local_addr().unwrap().is_unnamed());
    assert!(parent.peer_addr().unwrap().is_unnamed());
    assert!(child.local_addr().unwrap().is_unnamed());
    assert!(child.peer_addr().unwrap().is_unnamed());

    child.set_nonblocking(true).unwrap();
    let child = tokio::net::UnixStream::from_std(child).unwrap();
    let commands = Mutex::new(Vec::new());
    let cutoff = Instant::now() + SETUP;
    let cancel = Shutdown::default();
    let (reader, writer) = split(parent);
    let ((), pause_intact) = timeout_at(cutoff, async {
        tokio::join!(
            async {
                let mut qmp = Qmp::handshake_prelaunch(reader, writer, &cancel, cutoff)
                    .await
                    .unwrap();
                qmp.observe_kvm_prelaunch(&cancel, cutoff).await.unwrap();
            },
            serve(child, &commands, Start::Kvm),
        )
    })
    .await
    .expect("Unix socket exchange and EOF before the live cutoff");
    assert!(pause_intact);
    assert_eq!(
        *commands.lock().unwrap(),
        [CAPABILITIES, ACCELERATORS, STATUS]
    );
}

#[tokio::test]
async fn valid_held_child_is_observed_and_reaped_without_cont() {
    let mut fixture = Custody::new(Fixture::default());
    assert_eq!(run(&mut fixture).await, Ok(()));
    assert_eq!(fixture.child.observations, 2);
    assert_commands(&fixture.child, &[CAPABILITIES, ACCELERATORS, STATUS]);
    assert_cleanup_finished(&fixture.child);
}

#[tokio::test(start_paused = true)]
async fn refuses_missing_mismatched_stale_future_or_late_owner_evidence_before_start() {
    for proof in [
        OwnerProof::Missing,
        OwnerProof::WrongOwner,
        OwnerProof::Stale,
        OwnerProof::Future,
        OwnerProof::Stall,
    ] {
        let mut fixture = Custody::new(Fixture {
            proof,
            ..Fixture::default()
        });
        assert_eq!(
            run(&mut fixture).await,
            Err(Refusal {
                reason: if matches!(proof, OwnerProof::Stall) {
                    Failure::Channel(ChannelError::Timeout)
                } else {
                    Failure::OwnerKvm
                },
                release: Release::Undispatched,
            })
        );
        assert_eq!(
            (
                fixture.child.probes,
                fixture.child.starts,
                fixture.child.terminations
            ),
            (1, 0, 0)
        );
    }
}

#[tokio::test]
async fn root_or_closed_cutoff_or_cancelled_request_cannot_probe_or_launch() {
    for reason in [
        Failure::Owner,
        Failure::Channel(ChannelError::Timeout),
        Failure::Channel(ChannelError::Cancelled),
    ] {
        let mut fixture = Custody::new(Fixture::default());
        let cancel = Shutdown::default();
        let mut cutoff = Instant::now() + SETUP;
        let mut owner = OWNER;
        match reason {
            Failure::Owner => owner.uid = 0,
            Failure::Channel(ChannelError::Timeout) => cutoff = Instant::now(),
            Failure::Channel(ChannelError::Cancelled) => cancel.cancel(),
            _ => unreachable!(),
        }
        assert_eq!(
            qualify(&mut fixture, assets(), owner, &cancel, cutoff).await,
            Err(Refusal {
                reason,
                release: Release::Undispatched
            })
        );
        assert_eq!(
            (
                fixture.child.probes,
                fixture.child.starts,
                fixture.child.terminations
            ),
            (0, 0, 0)
        );
    }
}

#[tokio::test]
async fn child_identity_is_required_before_handshake_and_after_qmp_evidence() {
    for fixture in [
        Fixture {
            reported_uids: Some([OWNER.uid, OWNER.uid, 0]),
            ..Fixture::default()
        },
        Fixture {
            reported_executable: Some(pin(FIRMWARE)),
            ..Fixture::default()
        },
        Fixture {
            lost_after_greeting: true,
            ..Fixture::default()
        },
    ] {
        let mut fixture = Custody::new(fixture);
        assert_eq!(
            run(&mut fixture).await,
            Err(Refusal {
                reason: Failure::ChildIdentity,
                release: Release::Reaped
            })
        );
        if fixture.child.lost_after_greeting {
            assert_commands(&fixture.child, &[CAPABILITIES, ACCELERATORS, STATUS]);
        } else {
            assert_commands(&fixture.child, &[]);
        }
        assert_cleanup_finished(&fixture.child);
    }
}

#[tokio::test(start_paused = true)]
async fn partial_start_and_qmp_refusals_keep_cleanup_under_custody() {
    for (start, reason, expected) in [
        (Start::PartialFailure, Failure::Start, &[][..]),
        (
            Start::Silent,
            Failure::Channel(ChannelError::Timeout),
            &[][..],
        ),
        (
            Start::Stall,
            Failure::Channel(ChannelError::Timeout),
            &[][..],
        ),
        (
            Start::Resumed,
            Failure::Channel(ChannelError::Unexpected),
            &[CAPABILITIES][..],
        ),
        (
            Start::Tcg,
            Failure::Channel(ChannelError::Unexpected),
            &[CAPABILITIES, ACCELERATORS][..],
        ),
    ] {
        let mut fixture = Custody::new(Fixture {
            start,
            start_delay: if matches!(start, Start::Silent) {
                Duration::from_millis(600)
            } else {
                Duration::ZERO
            },
            ..Fixture::default()
        });
        let begin = Instant::now();
        assert_eq!(
            qualify(
                &mut fixture,
                assets(),
                OWNER,
                &Shutdown::default(),
                begin + Duration::from_secs(1)
            )
            .await,
            Err(Refusal {
                reason,
                release: Release::Reaped
            })
        );
        if reason == Failure::Channel(ChannelError::Timeout) {
            let budget = Duration::from_secs(1);
            assert!((budget..=budget + Duration::from_millis(1)).contains(&begin.elapsed()));
        }
        assert_commands(&fixture.child, expected);
        assert_cleanup_finished(&fixture.child);
    }
}

#[tokio::test(start_paused = true)]
async fn refused_or_overdue_reap_keeps_custody_and_both_asset_holds() {
    for fixture in [
        Fixture {
            reap_refused: true,
            ..Fixture::default()
        },
        Fixture {
            reap_delay: CLEANUP,
            ..Fixture::default()
        },
        Fixture {
            reap_delay: CLEANUP + Duration::from_secs(1),
            ..Fixture::default()
        },
    ] {
        let mut fixture = Custody::new(fixture);
        assert_eq!(
            run(&mut fixture).await,
            Err(Refusal {
                reason: Failure::Cleanup,
                release: Release::Unconfirmed
            })
        );
        assert_eq!((fixture.child.terminations, fixture.child.reaps), (1, 1));
        assert_custody_refuses_reuse(&mut fixture).await;
        fixture.child.reap_delay = Duration::ZERO;
        fixture.child.reap_refused = false;
        assert_eq!(fixture.settle().await, ReapEvidence::ReapedPaused);
        assert!(fixture.child.held.is_none() && fixture.child.peer.0.is_none());
        assert_eq!(
            run(&mut fixture).await,
            Err(Refusal {
                reason: Failure::CustodyUsed,
                release: Release::Reaped,
            })
        );
    }
}

#[tokio::test]
async fn unconfirmed_release_keeps_the_original_launch_refusal() {
    let mut fixture = Custody::new(Fixture {
        start: Start::PartialFailure,
        reap_refused: true,
        ..Fixture::default()
    });
    assert_eq!(
        run(&mut fixture).await,
        Err(Refusal {
            reason: Failure::Start,
            release: Release::Unconfirmed,
        })
    );
    assert_eq!((fixture.child.terminations, fixture.child.reaps), (1, 1));
    assert!(fixture.child.held.is_some());
}

#[tokio::test(start_paused = true)]
async fn cleanup_still_runs_after_cancellation_and_late_reap_is_no_pass() {
    let mut fixture = Custody::new(Fixture {
        start: Start::Silent,
        ..Fixture::default()
    });
    let cancel = Shutdown::default();
    let (result, ()) = tokio::join!(
        qualify(
            &mut fixture,
            assets(),
            OWNER,
            &cancel,
            Instant::now() + SETUP
        ),
        async {
            tokio::task::yield_now().await;
            cancel.cancel();
        }
    );
    assert_eq!(
        result,
        Err(Refusal {
            reason: Failure::Channel(ChannelError::Cancelled),
            release: Release::Reaped
        })
    );
    assert_cleanup_finished(&fixture.child);

    let mut fixture = Custody::new(Fixture {
        reap_delay: Duration::from_secs(1),
        ..Fixture::default()
    });
    let cutoff = Instant::now() + Duration::from_secs(1);
    let result = qualify(&mut fixture, assets(), OWNER, &Shutdown::default(), cutoff).await;
    assert_eq!(
        result,
        Err(Refusal {
            reason: Failure::Channel(ChannelError::Timeout),
            release: Release::Reaped
        })
    );
    assert_cleanup_finished(&fixture.child);
}

#[tokio::test]
async fn dropping_the_launch_future_requests_termination_and_retains_custody() {
    let mut fixture = Custody::new(Fixture {
        start: Start::Stall,
        ..Fixture::default()
    });
    {
        let cancel = Shutdown::default();
        let mut trial = std::pin::pin!(qualify(
            &mut fixture,
            assets(),
            OWNER,
            &cancel,
            Instant::now() + SETUP,
        ));
        assert!(futures_util::poll!(&mut trial).is_pending());
    }
    assert_eq!(
        (
            fixture.child.starts,
            fixture.child.terminations,
            fixture.child.reaps
        ),
        (1, 1, 0)
    );
    assert!(fixture.child.held.is_some());
    assert_custody_refuses_reuse(&mut fixture).await;
    assert_eq!(fixture.settle().await, ReapEvidence::ReapedPaused);
    assert_cleanup_finished(&fixture.child);
}

#[tokio::test(start_paused = true)]
async fn dropping_qualification_during_reap_keeps_custody_recoverable() {
    let mut custody = Custody::new(Fixture {
        start: Start::PartialFailure,
        reap_delay: CLEANUP,
        ..Fixture::default()
    });
    {
        let cancel = Shutdown::default();
        let mut trial = std::pin::pin!(qualify(
            &mut custody,
            assets(),
            OWNER,
            &cancel,
            Instant::now() + SETUP,
        ));
        assert!(futures_util::poll!(&mut trial).is_pending());
    }

    assert_eq!((custody.child.terminations, custody.child.reaps), (1, 1));
    assert_custody_refuses_reuse(&mut custody).await;

    custody.child.reap_delay = Duration::ZERO;
    assert_eq!(custody.settle().await, ReapEvidence::ReapedPaused);
    assert!(custody.child.held.is_none() && custody.child.peer.0.is_none());
    assert_eq!(custody.settle().await, ReapEvidence::ReapedPaused);
    assert_eq!((custody.child.terminations, custody.child.reaps), (1, 2));
}

async fn assert_custody_refuses_reuse(custody: &mut Custody<Fixture>) {
    let identity = custody.child.peer.0.as_ref().unwrap().id();
    let reaps = custody.child.reaps;
    assert_eq!(
        run(custody).await,
        Err(Refusal {
            reason: Failure::CustodyUsed,
            release: Release::Unconfirmed,
        })
    );
    let child = &custody.child;
    assert_eq!(
        (child.probes, child.starts, child.terminations, child.reaps),
        (1, 1, 1, reaps)
    );
    assert_eq!(child.peer.0.as_ref().unwrap().id(), identity);
    let (image, firmware) = child.held.as_ref().unwrap();
    assert_eq!((*image.get_ref(), *firmware.get_ref()), (IMAGE, FIRMWARE));
}

#[tokio::test]
async fn transport_creation_failure_never_attempts_start_or_cleanup() {
    let mut custody = Custody::new(Fixture::default());
    assert_eq!(
        qualify_with_transport(
            &mut custody,
            assets(),
            OWNER,
            &Shutdown::default(),
            Instant::now() + SETUP,
            || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        )
        .await,
        Err(Refusal {
            reason: Failure::Transport,
            release: Release::Undispatched
        }),
    );
    let child = &custody.child;
    assert_eq!(
        (child.probes, child.starts, child.terminations, child.reaps),
        (1, 0, 0, 0)
    );
    assert!(child.held.is_none() && child.peer.0.is_none());
}

#[tokio::test(start_paused = true)]
async fn startup_refusal_or_timeout_before_retaining_a_peer_settles_as_undispatched() {
    for (start, delay, reason) in [
        (Start::Refused, Duration::ZERO, Failure::Start),
        (
            Start::PauseUnavailable,
            Duration::ZERO,
            Failure::PauseUnconfirmed,
        ),
        (
            Start::Kvm,
            SETUP * 2,
            Failure::Channel(ChannelError::Timeout),
        ),
    ] {
        let mut custody = Custody::new(Fixture {
            start,
            start_delay: delay,
            ..Fixture::default()
        });
        assert_eq!(
            run(&mut custody).await,
            Err(Refusal {
                reason,
                release: Release::Undispatched
            }),
        );
        assert_cleanup_finished(&custody.child);
        assert_commands(&custody.child, &[]);
    }
}

#[tokio::test]
async fn a_prelaunch_reply_cannot_substitute_for_continuous_pause_evidence() {
    for fixture in [
        Fixture {
            start: Start::ResumedAfterStatus,
            ..Fixture::default()
        },
        Fixture {
            pause_unconfirmed: true,
            ..Fixture::default()
        },
    ] {
        let mut custody = Custody::new(fixture);
        assert_eq!(
            run(&mut custody).await,
            Err(Refusal {
                reason: Failure::PauseUnconfirmed,
                release: Release::Reaped
            }),
        );
        assert_eq!(custody.child.observations, 2);
        assert_commands(&custody.child, &[CAPABILITIES, ACCELERATORS, STATUS]);
        assert_cleanup_finished(&custody.child);
    }
}
