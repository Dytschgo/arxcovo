//! Compose the actual supervisor and helper packet loops over Linux seqpacket.
#![forbid(unsafe_code)]

mod restart;

use super::{
    WriterLink,
    effect_wire::{Activation, Context, Record, Reply, Sequence, Work},
    peer::LivePeer,
    wire, worker,
};
use crate::vm::linux_storage::{DirectoryIdentity, clone::writer::ClaimScope};
use anyhow::Result;
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair, sockopt};
use std::{fs::File, os::fd::OwnedFd, sync::Arc, time::Instant};

pub(in crate::vm::linux_storage) struct Writer {
    socket: OwnedFd,
    client: LivePeer,
    qualification: wire::Qualification,
    active: Activation,
}

pub(in super::super) fn pair(scope: ClaimScope, active: Activation) -> (WriterLink, Writer) {
    pair_for(scope, active, [1; 16], [2; 16])
}

pub(in super::super) fn pair_for(
    scope: ClaimScope,
    active: Activation,
    supervisor: crate::vm::Id,
    invocation: crate::vm::Id,
) -> (WriterLink, Writer) {
    let (socket, helper) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let peer = |fd: &OwnedFd| {
        sockopt::set_socket_passcred(fd, true).unwrap();
        LivePeer::pin(sockopt::socket_peercred(fd).unwrap()).unwrap()
    };
    let request = || wire::Qualification {
        supervisor,
        helper: invocation,
        scope,
        anchor: DirectoryIdentity {
            mount: 1,
            device: (8, 0),
            inode: 456,
        },
    };
    let writer = Writer {
        client: peer(&helper),
        socket: helper,
        qualification: request(),
        active,
    };
    let link = WriterLink {
        peer: Arc::new(peer(&socket)),
        manager: Arc::new(peer(&socket)),
        socket,
        cgroup: File::open("/dev/null").unwrap().into(),
        request: request(),
        sequence: Sequence::qualified(),
        failed: false,
    };
    (link, writer)
}

impl Writer {
    pub(in super::super) fn serve_restart(
        self,
        by: Instant,
        mut open: impl FnMut(Work) -> Result<Vec<File>>,
    ) -> Result<()> {
        wire::respond(&self.socket, &self.client, &self.qualification, by, || {
            Ok(())
        })?;
        worker::serve_transfers(
            &self.socket,
            &self.client,
            &Context {
                qualification: &self.qualification,
                activation: self.active,
            },
            by,
            |record, fds, _| {
                assert!(fds.is_empty());
                // ADR 0101 B08-B: a measurement reply carries 32 bytes and no media.
                if let super::effect_wire::Effect::MeasureSeed {
                    generation,
                    volume,
                    file,
                    size,
                } = record.body.effect
                {
                    assert!(open(record.body)?.is_empty());
                    let verity = super::super::InstalledStorageCustody::fixture_seed_measurement(
                        generation,
                        crate::vm::paths::FileIdentity { volume, file },
                        size,
                    );
                    return Ok((Reply::Measured { verity }, None));
                }
                Ok((Reply::Media, Some(open(record.body)?)))
            },
        )
    }

    pub(in super::super) fn with_activation(mut self, active: Activation) -> Self {
        self.active = active;
        self
    }

    pub(in super::super) fn serve(
        self,
        by: Instant,
        mut effect: impl FnMut(Work, Vec<OwnedFd>, Instant) -> Result<Reply>,
    ) -> Result<()> {
        self.serve_interruptible(by, |work, fds, until| effect(work, fds, until).map(Some))
    }

    pub(in super::super) fn serve_interruptible(
        self,
        by: Instant,
        mut effect: impl FnMut(Work, Vec<OwnedFd>, Instant) -> Result<Option<Reply>>,
    ) -> Result<()> {
        self.serve_records(by, |record, fds, by| {
            if let Some(reply) = effect(record.body, fds, by)? {
                return Ok(reply);
            }
            rustix::net::shutdown(&self.socket, rustix::net::Shutdown::Both)?;
            Err(crate::vm::linux_storage::native::installed::UNCONFIRMED.into())
        })
    }

    fn serve_records(
        &self,
        by: Instant,
        effect: impl FnMut(Record<Work>, Vec<OwnedFd>, Instant) -> Result<Reply>,
    ) -> Result<()> {
        wire::respond(&self.socket, &self.client, &self.qualification, by, || {
            Ok(())
        })?;
        worker::serve_frames(
            &self.socket,
            &self.client,
            Context {
                qualification: &self.qualification,
                activation: self.active,
            },
            by,
            effect,
        )
    }

    pub(in crate::vm::linux_storage) fn serve_native_recovery(
        self,
        writer: crate::vm::linux_storage::native::effects::NativeWriter<'_>,
        pin: &crate::vm::linux_storage::native::effects::owner_authority::contract::LeasePin,
        facts: crate::vm::linux_storage::native::lease::GrantFacts,
        by: Instant,
        lose_seed_reply: Option<bool>,
    ) -> Result<()> {
        use super::effect_wire::{Effect, PreparedStep};
        use crate::vm::linux_storage::clone::writer::WriterEpoch;

        let active = self.active;
        let scope = self.qualification.scope;
        let mut session = super::operations::NativeSession::fixture(
            writer,
            pin,
            facts,
            WriterEpoch {
                number: active.epoch,
                binding: pin.assignment.enrollment.binding,
            },
        );
        let mut disconnected = false;
        let outcome = self.serve_interruptible(by, |work, fds, until| {
            let lose = (work.effect
                == Effect::RemovePrepared {
                    step: PreparedStep::Seed,
                })
            .then_some(lose_seed_reply)
            .flatten();
            if lose == Some(false) {
                disconnected = true;
                return Ok(None);
            }
            let reply = session.perform(active, scope, work, fds, until)?;
            if lose == Some(true) {
                disconnected = true;
                return Ok(None);
            }
            Ok(Some(reply))
        });
        if lose_seed_reply.is_some() {
            assert!(disconnected && outcome.is_err());
            Ok(())
        } else {
            outcome
        }
    }
}

pub(in super::super) fn connect(link: &WriterLink, active: Activation, by: Instant) -> Result<()> {
    qualify(link, by)?;
    link.await_ready(active, by)
}

pub(in super::super) fn qualify(link: &WriterLink, by: Instant) -> Result<()> {
    wire::exchange(&link.socket, &link.peer, &link.request, by)
}

pub(in super::super) fn require_provisioner() -> Result<()> {
    use std::os::fd::AsFd;
    let absent = File::open("/dev/null")?;
    super::resource::ResourcePort::from_activation(absent.as_fd())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::effect_wire::{self, CleanupAuthority, Effect, PreparedStep};
    use super::*;
    use crate::{
        store::vm::linux_test::{ReleaseOwner, ReleaseRoute, qualification::WriterPin},
        vm::{
            Id,
            linux_preparation::PreparationLeaf,
            linux_storage::{
                clone::writer::{ClaimAllocation, Denied},
                native::{
                    installed::UNCONFIRMED,
                    lease::{GrantFacts, tests::ALLOCATION},
                },
            },
        },
    };
    use anyhow::Context as _;
    use rustix::event::{PollFd, PollFlags, poll};
    use rustix::fs::{self, MemfdFlags, SealFlags};
    use sha2::{Digest, Sha256};
    use std::{
        io::Write,
        os::fd::{AsFd, AsRawFd},
        sync::mpsc,
        time::Duration,
    };

    #[test]
    fn invalid_input_carries_neither_a_packet_nor_rights() {
        let scope = ClaimScope {
            id: [3; 16],
            gid: 1002,
            anchor: [4; 16],
            baseline_objects: 1,
            baseline_bytes: 4096,
        };
        let active = Activation {
            epoch: 2,
            lease: [5; 16],
            generation: 1,
            previous_boot: None,
            cleanup: None,
        };
        let work = || Work {
            effect: Effect::WriteFlat {
                object: [8; 16],
                length: 4,
                sha256: Sha256::digest(b"data").into(),
            },
            allocation: ALLOCATION,
            grant: GrantFacts {
                unlinked_bytes: 0,
                reserved_bytes: 0,
                live_inodes: 1,
                peak: ClaimAllocation {
                    live_objects: 4,
                    charged_bytes: 8192,
                },
                legacy_mounts: [1, 2],
                backing: [6; 16],
            },
            owner: None,
            prepared: None,
        };
        let immutable = SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL;
        let input = |contents: &[u8], seals| {
            let fd = fs::memfd_create(c"fixture", MemfdFlags::ALLOW_SEALING).unwrap();
            let mut file = File::from(fd);
            file.write_all(contents).unwrap();
            fs::fcntl_add_seals(&file, seals).unwrap();
            File::open(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap()
        };
        for substitute in [
            File::open("/dev/null").unwrap(),
            input(b"data", immutable - SealFlags::GROW),
            input(b"data suffix", immutable),
        ] {
            let (mut link, helper) = pair(scope, active);
            assert!(
                link.perform(
                    active,
                    work(),
                    Some(substitute.into()),
                    Instant::now() + Duration::from_secs(2)
                )
                .is_err()
            );
            assert_eq!(
                rustix::net::recv(
                    &helper.socket,
                    &mut [0; 1],
                    rustix::net::RecvFlags::DONTWAIT
                ),
                Err(rustix::io::Errno::AGAIN)
            );
        }
    }

    const OUTSIDER: &str = "ARX_WRITER_FIXTURE_OUTSIDER";

    #[test]
    fn outsider_connects() {
        let Some(name) = std::env::var_os(OUTSIDER) else {
            return;
        };
        let socket = rustix::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).unwrap();
        let address =
            rustix::net::SocketAddrUnix::new_abstract_name(name.as_encoded_bytes()).unwrap();
        rustix::net::connect(&socket, &address).unwrap();
    }

    #[test]
    fn unrelated_first_connection_does_not_spend_the_rendezvous() {
        let name = format!(
            "arx-fixture-{}",
            hex::encode(super::super::manager::challenge().unwrap())
        );
        let address = rustix::net::SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap();
        let listener = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(&listener, &address).unwrap();
        rustix::net::listen(&listener, 2).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                concat!(module_path!(), "::outsider_connects").trim_start_matches("arxd::"),
            ])
            .env(OUTSIDER, name)
            .output()
            .unwrap();
        assert!(
            status.status.success() && String::from_utf8_lossy(&status.stdout).contains("1 passed")
        );
        let member = rustix::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).unwrap();
        rustix::net::connect(&member, &address).unwrap();
        let attempts = std::cell::Cell::new(0);
        let (_, peer) = super::super::accept_enrolled(
            &listener,
            Instant::now() + Duration::from_secs(2),
            |fd| {
                attempts.set(attempts.get() + 1);
                let observed = sockopt::socket_peercred(fd)?;
                anyhow::ensure!(observed.pid == rustix::process::getpid());
                LivePeer::pin(observed)
            },
        )
        .unwrap();
        assert_eq!(attempts.get(), 2);
        assert_eq!(peer.credentials.pid, rustix::process::getpid());
    }

    #[test]
    fn independent_helper_loop_rejects_stale_or_oversized_frames_and_extra_fds() {
        let scope = ClaimScope {
            id: [3; 16],
            gid: 1002,
            anchor: [4; 16],
            baseline_objects: 1,
            baseline_bytes: 4096,
        };
        let active = Activation {
            epoch: 2,
            lease: [5; 16],
            generation: 1,
            previous_boot: None,
            cleanup: None,
        };
        for fault in ["stale-epoch", "stale-sequence", "too-large", "extra-fds"] {
            let (link, writer) = pair(scope, active);
            let by = Instant::now() + Duration::from_secs(3);
            std::thread::scope(|threads| {
                let server = threads.spawn(move || {
                    writer.serve(by, |_, _, _| {
                        panic!("invalid request dispatched: {fault}");
                    })
                });
                connect(&link, active, by).unwrap();
                let context = Context {
                    qualification: &link.request,
                    activation: Activation {
                        epoch: if fault == "stale-epoch" { 1 } else { 2 },
                        ..active
                    },
                };
                let effect = Effect::InspectPreparationRoot;
                let work = Work {
                    effect,
                    allocation: ALLOCATION,
                    grant: GrantFacts {
                        unlinked_bytes: 0,
                        reserved_bytes: 0,
                        live_inodes: 1,
                        peak: ClaimAllocation {
                            live_objects: 4,
                            charged_bytes: 8192,
                        },
                        legacy_mounts: [1, 2],
                        backing: [6; 16],
                    },
                    owner: None,
                    prepared: None,
                };
                let record = Record {
                    operation: work.effect.opcode(),
                    sequence: if fault == "stale-sequence" { 3 } else { 2 },
                    deadline: effect_wire::deadline(by).unwrap(),
                    body: work,
                };
                let mut data = context.encode(&record, false).unwrap();
                if fault == "too-large" {
                    data.resize(8192, 0);
                }
                let descriptor = File::open("/dev/null").unwrap();
                let mut fds = Vec::new();
                if fault == "extra-fds" {
                    fds.extend([descriptor.as_fd(), descriptor.as_fd()]);
                }
                wire::send_rights(&link.socket, &data, &fds, by).unwrap();
                assert!(server.join().unwrap().is_err());
            });
        }
    }

    const CLEANUP_SCOPE: ClaimScope = ClaimScope {
        id: [3; 16],
        gid: 1002,
        anchor: [4; 16],
        baseline_objects: 1,
        baseline_bytes: 4096,
    };

    fn cleanup_activation(supervisor: Id, deadline: u64) -> Activation {
        let cleanup = CleanupAuthority {
            preparation: [8; 16],
            journal: [9; 32],
            allocation: ALLOCATION,
            scope: CLEANUP_SCOPE.id,
            anchor: CLEANUP_SCOPE.anchor,
            challenge: [10; 16],
            supervisor,
            deadline,
            owner: ReleaseOwner {
                activity: 11,
                route: ReleaseRoute::Staging,
                boot: None,
            },
            predecessor: WriterPin {
                helper: [12; 16],
                boot: [13; 16],
                binding: [14; 32],
                epoch: 2,
                lease: [15; 16],
                generation: 1,
            },
        };
        Activation {
            epoch: 2,
            lease: [16; 16],
            generation: 2,
            previous_boot: None,
            cleanup: Some(cleanup),
        }
    }

    fn cleanup_work(active: Activation, effect: Effect) -> Work {
        Work {
            effect,
            allocation: ALLOCATION,
            owner: Some(active.cleanup.unwrap().owner),
            prepared: None,
            grant: GrantFacts {
                unlinked_bytes: 0,
                reserved_bytes: 0,
                live_inodes: 1,
                peak: ClaimAllocation {
                    live_objects: 4,
                    charged_bytes: 8192,
                },
                legacy_mounts: [1, 2],
                backing: [6; 16],
            },
        }
    }

    #[test]
    fn cleanup_ready_requires_the_enrolled_supervisor() -> Result<()> {
        for supervisor in [[13; 16], [1; 16]] {
            let by = Instant::now() + Duration::from_secs(4);
            let active = cleanup_activation([13; 16], effect_wire::deadline(by)?);
            std::thread::scope(|threads| -> Result<()> {
                let (link, writer) = pair_for(CLEANUP_SCOPE, active, supervisor, [2; 16]);
                let child = threads.spawn(move || {
                    writer.serve(by, |_, _, _| panic!("READY must dispatch no work"))
                });
                qualify(&link, by)?;
                let ready = link.await_ready(active, by);
                drop(link);
                let served = child.join().unwrap();
                let matches = supervisor == [13; 16];
                assert_eq!(ready.is_ok(), matches, "READY for {supervisor:?}");
                assert_eq!(served.is_ok(), matches, "worker for {supervisor:?}");
                Ok(())
            })?;
        }
        Ok(())
    }

    fn send_cleanup_request(
        request: impl FnOnce(Activation) -> Activation,
        effect: Effect,
        sequence: u64,
    ) -> Result<()> {
        let by = Instant::now() + Duration::from_secs(4);
        let deadline = effect_wire::deadline(by)?;
        let active = cleanup_activation([1; 16], deadline);
        std::thread::scope(|threads| {
            // Drop the socket within this scope even if preparation or send fails.
            let (link, writer) = pair(CLEANUP_SCOPE, active);
            let (finished, done) = mpsc::channel();
            let child = threads.spawn(move || {
                let refusal = writer.serve(by, |_, _, _| {
                    panic!("refused cleanup work crossed the native dispatch boundary");
                });
                let _ = finished.send(refusal);
            });
            connect(&link, active, by).context("cleanup READY")?;
            let context = Context {
                qualification: &link.request,
                activation: request(active),
            };
            let needs_input = effect.takes_input();
            let record = Record {
                operation: effect.opcode(),
                sequence,
                deadline,
                body: cleanup_work(active, effect),
            };
            let packet = context
                .encode(&record, false)
                .context("encode cleanup request")?;
            let input = File::open("/dev/null")?;
            let fds = [input.as_fd()];
            wire::send_rights(
                &link.socket,
                &packet,
                if needs_input { &fds } else { &[] },
                by,
            )?;
            let refused = done.recv_timeout(by.saturating_duration_since(Instant::now()));
            drop(link);
            child.join().unwrap();
            let error = refused
                .context("worker did not refuse the sent cleanup request")?
                .unwrap_err();
            assert_eq!(
                error.downcast_ref::<Denied>().map(|denied| &denied.0),
                Some(&UNCONFIRMED.0)
            );
            Ok(())
        })
    }

    #[test]
    fn cleanup_encode_failure_after_ready_drains_worker() {
        let (finished, done) = mpsc::channel();
        let test = std::thread::spawn(move || {
            // Sequence 1 fails encoding after READY, before the request is sent.
            finished
                .send(send_cleanup_request(
                    |active| active,
                    Effect::SyncFlatAbsence,
                    1,
                ))
                .unwrap();
        });
        let result = done
            .recv_timeout(Duration::from_secs(6))
            .expect("cleanup worker did not drain");
        test.join().unwrap();
        assert_eq!(result.unwrap_err().to_string(), "encode cleanup request");
    }

    #[test]
    fn cleanup_lease_refuses_ordinary_verbs_and_stale_authority_in_worker_loop() -> Result<()> {
        for effect in [
            Effect::StageFlat,
            Effect::PublishFlat { object: [21; 16] },
            Effect::WriteFlat {
                object: [21; 16],
                length: 1,
                sha256: [22; 32],
            },
            Effect::InspectPreparationRoot,
            Effect::CreatePreparedSlot,
            Effect::CreatePreparedLeaf {
                role: PreparationLeaf::Disk,
                length: 1,
                sha256: [23; 32],
            },
            Effect::FinishPrepared,
            Effect::RemovePrepared {
                step: PreparedStep::Disk,
            },
            Effect::SyncPreparedAbsence,
        ] {
            send_cleanup_request(|active| active, effect, 2)?;
        }
        let stale: [fn(Activation) -> Activation; 5] = [
            |active| Activation {
                lease: [24; 16],
                ..active
            },
            |active| Activation {
                generation: active.generation + 1,
                ..active
            },
            |active| {
                let mut cleanup = active.cleanup.unwrap();
                cleanup.predecessor.helper = [25; 16];
                Activation {
                    cleanup: Some(cleanup),
                    ..active
                }
            },
            |active| {
                let mut cleanup = active.cleanup.unwrap();
                cleanup.challenge = [26; 16];
                Activation {
                    cleanup: Some(cleanup),
                    ..active
                }
            },
            |active| Activation {
                cleanup: None,
                ..active
            },
        ];
        for change in stale {
            send_cleanup_request(change, Effect::SyncFlatAbsence, 2)?;
        }
        Ok(())
    }

    /// Offers one raw cleanup frame to the worker loop and reports whether it reached the
    /// native dispatch. `lease` is the lifetime of the activation the worker holds.
    fn worker_dispatches(
        lease: Duration,
        frame: impl FnOnce(&wire::Qualification, Activation, u64) -> Result<Vec<u8>>,
    ) -> Result<bool> {
        let by = Instant::now() + Duration::from_secs(4);
        let expires = effect_wire::deadline(Instant::now() + lease)?;
        let active = cleanup_activation([1; 16], expires);
        std::thread::scope(|threads| {
            let (link, writer) = pair(CLEANUP_SCOPE, active);
            let child = threads.spawn(move || {
                let mut dispatched = 0;
                let outcome = writer.serve(by, |work, _, _| {
                    assert_eq!(work.effect, Effect::SyncFlatAbsence);
                    dispatched += 1;
                    Ok(Reply::Complete)
                });
                (dispatched, outcome)
            });
            connect(&link, active, by)?;
            let packet = frame(&link.request, active, expires)?;
            wire::send_rights(&link.socket, &packet, &[], by)?;
            // The worker answers a dispatched frame and hangs up on a refused one.
            let mut answer = [PollFd::new(&link.socket, PollFlags::IN)];
            let left = by.saturating_duration_since(Instant::now());
            assert_eq!(poll(&mut answer, Some(&left.try_into()?))?, 1);
            // Closing over an unread answer would reset the worker's side.
            let mut reply = [0; 8192];
            let (answered, _) =
                rustix::net::recv(&link.socket, &mut reply, rustix::net::RecvFlags::DONTWAIT)?;
            drop(link);
            let (dispatched, outcome) = child.join().unwrap();
            assert_eq!(answered > 0, dispatched == 1);
            if let Err(error) = outcome {
                assert_eq!(dispatched, 0, "{error:#}");
                assert_eq!(
                    error.downcast_ref::<Denied>().map(|denied| &denied.0),
                    Some(&UNCONFIRMED.0)
                );
                return Ok(false);
            }
            assert_eq!(dispatched, 1);
            Ok(true)
        })
    }

    #[test]
    fn worker_loop_refuses_a_cleanup_frame_of_another_epoch_or_past_its_lease() -> Result<()> {
        const EPOCH: std::ops::Range<usize> = 116..124;
        const DEADLINE: std::ops::Range<usize> = 148..156;
        let encode = |request: &wire::Qualification, activation, deadline| {
            let live = cleanup_activation([1; 16], deadline);
            let context = Context {
                qualification: request,
                activation,
            };
            context.encode(
                &Record {
                    operation: Effect::SyncFlatAbsence.opcode(),
                    sequence: 2,
                    deadline,
                    body: cleanup_work(live, Effect::SyncFlatAbsence),
                },
                false,
            )
        };
        let long = Duration::from_secs(4);
        assert!(worker_dispatches(long, encode)?, "the unchanged frame");

        // The encoder cannot produce another epoch for this predecessor, so the frame
        // carries it as a stale or misdirected sender would.
        for epoch in [1_i64, 3] {
            assert!(
                !worker_dispatches(long, |request, active, deadline| {
                    let mut packet = encode(request, active, deadline)?;
                    assert_eq!(packet[EPOCH], 2_i64.to_le_bytes());
                    packet[EPOCH].copy_from_slice(&epoch.to_le_bytes());
                    Ok(packet)
                })?,
                "epoch {epoch}"
            );
        }

        // The fenced writer of the same epoch still holds its own ordinary lease.
        assert!(
            !worker_dispatches(long, |request, active, deadline| {
                let fenced = active.cleanup.unwrap().predecessor;
                encode(
                    request,
                    Activation {
                        lease: fenced.lease,
                        generation: fenced.generation,
                        cleanup: None,
                        ..active
                    },
                    deadline,
                )
            })?,
            "the fenced predecessor"
        );

        // A frame deadline that is itself current cannot outlive the cleanup lease,
        // neither before that lease ends nor after it.
        let lease = Duration::from_millis(1_500);
        for expired in [false, true] {
            assert!(
                !worker_dispatches(lease, |request, active, deadline| {
                    let mut packet = encode(request, active, deadline)?;
                    while expired && let Ok(left) = effect_wire::remaining(deadline) {
                        // The lease end is the event under test, not another thread.
                        std::thread::sleep(left);
                    }
                    let late = effect_wire::deadline(Instant::now() + Duration::from_secs(3))?;
                    assert!(late > deadline);
                    packet[DEADLINE].copy_from_slice(&late.to_le_bytes());
                    Ok(packet)
                })?,
                "expired: {expired}"
            );
        }
        Ok(())
    }

    #[test]
    fn cleanup_frame_uses_the_earlier_cutoff() -> Result<()> {
        use rustix::time::{ClockId, clock_gettime};

        for (cleanup_ms, caller_ms) in [(2_500, 4_500), (4_500, 2_500)] {
            let start = Instant::now();
            let by = start + Duration::from_millis(caller_ms);
            let pinned = effect_wire::deadline(start + Duration::from_millis(cleanup_ms))?;
            let active = cleanup_activation([1; 16], pinned);
            std::thread::scope(|threads| -> Result<()> {
                let (mut link, writer) = pair(CLEANUP_SCOPE, active);
                let child = threads.spawn(move || -> Result<Vec<u64>> {
                    let mut deadlines = Vec::new();
                    writer.serve_records(by, |record, fds, _| {
                        assert_eq!(record.body.effect, Effect::SyncFlatAbsence);
                        assert!(fds.is_empty());
                        deadlines.push(record.deadline);
                        Ok(Reply::Complete)
                    })?;
                    Ok(deadlines)
                });
                connect(&link, active, by)?;
                // Sample in reverse order to bound the caller's rounded wire deadline.
                let remaining = by.saturating_duration_since(Instant::now());
                let now = clock_gettime(ClockId::Monotonic);
                let caller_ceiling = u64::try_from(now.tv_sec)? * 1_000
                    + u64::try_from(now.tv_nsec)? / 1_000_000
                    + u64::try_from(remaining.as_millis())?
                    + 1;
                let outcome = link.perform(
                    active,
                    cleanup_work(active, Effect::SyncFlatAbsence),
                    None,
                    by,
                );
                drop(link);
                let deadlines = child.join().unwrap()?;
                assert_eq!(outcome?, Reply::Complete);
                let [sent] = deadlines.as_slice() else {
                    panic!("expected one dispatched cleanup frame, saw {deadlines:?}");
                };
                if cleanup_ms < caller_ms {
                    assert_eq!(*sent, pinned);
                } else {
                    assert!(*sent <= caller_ceiling && caller_ceiling < pinned);
                }
                Ok(())
            })?;
        }
        assert_expired_cleanup_cutoff_cannot_send()
    }

    fn assert_expired_cleanup_cutoff_cannot_send() -> Result<()> {
        let by = Instant::now() + Duration::from_secs(4);
        let active = cleanup_activation([1; 16], effect_wire::deadline(by)?);
        std::thread::scope(|threads| -> Result<()> {
            let (mut link, writer) = pair(CLEANUP_SCOPE, active);
            let child = threads.spawn(move || {
                writer.serve(by, |_, _, _| panic!("expired cleanup work was dispatched"))
            });
            connect(&link, active, by)?;
            let expired = cleanup_activation([1; 16], 0);
            let mut authorized = false;
            let result = link.perform_guarded(
                expired,
                cleanup_work(expired, Effect::SyncFlatAbsence),
                None,
                by,
                || {
                    authorized = true;
                    Ok(())
                },
            );
            drop(link);
            child.join().unwrap()?;
            assert_eq!(
                result
                    .unwrap_err()
                    .downcast_ref::<Denied>()
                    .map(|denied| &denied.0),
                Some(&UNCONFIRMED.0)
            );
            assert!(!authorized);
            Ok(())
        })
    }
}
