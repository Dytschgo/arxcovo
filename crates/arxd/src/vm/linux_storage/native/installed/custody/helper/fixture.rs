//! Compose the actual supervisor and helper packet loops over Linux seqpacket.
#![forbid(unsafe_code)]

use super::{
    WriterLink,
    effect_wire::{Activation, Context, Reply, Sequence, Work},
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
    pair_for(scope, active, [2; 16])
}

pub(in super::super) fn pair_for(
    scope: ClaimScope,
    active: Activation,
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
        supervisor: [1; 16],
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
            |record, fds, by| {
                if let Some(reply) = effect(record.body, fds, by)? {
                    return Ok(reply);
                }
                rustix::net::shutdown(&self.socket, rustix::net::Shutdown::Both)?;
                Err(crate::vm::linux_storage::native::installed::UNCONFIRMED.into())
            },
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
    use super::super::effect_wire::{self, Effect, Record};
    use super::*;
    use crate::vm::linux_storage::{
        clone::writer::ClaimAllocation,
        native::lease::{GrantFacts, tests::ALLOCATION},
    };
    use rustix::fs::{self, MemfdFlags, SealFlags};
    use sha2::{Digest, Sha256};
    use std::{io::Write, os::fd::AsRawFd, time::Duration};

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
                    use std::os::fd::AsFd;
                    fds.extend([descriptor.as_fd(), descriptor.as_fd()]);
                }
                wire::send_rights(&link.socket, &data, &fds, by).unwrap();
                assert!(server.join().unwrap().is_err());
            });
        }
    }

    #[test]
    fn cleanup_lease_refuses_ordinary_verbs_and_stale_authority_in_worker_loop() {
        use crate::{
            store::vm::linux_test::{ReleaseOwner, ReleaseRoute, qualification::WriterPin},
            vm::linux_preparation::PreparationLeaf,
        };
        use effect_wire::{CleanupAuthority, PreparedStep};

        let scope = ClaimScope {
            id: [3; 16],
            gid: 1002,
            anchor: [4; 16],
            baseline_objects: 1,
            baseline_bytes: 4096,
        };
        let by = Instant::now() + Duration::from_secs(4);
        let cleanup = CleanupAuthority {
            preparation: [8; 16],
            journal: [9; 32],
            allocation: ALLOCATION,
            scope: scope.id,
            anchor: scope.anchor,
            challenge: [10; 16],
            supervisor: [1; 16],
            deadline: effect_wire::deadline(by).unwrap(),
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
        let active = Activation {
            epoch: 2,
            lease: [16; 16],
            generation: 2,
            previous_boot: None,
            cleanup: Some(cleanup),
        };
        let work = |effect| Work {
            effect,
            allocation: ALLOCATION,
            owner: Some(cleanup.owner),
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
        };
        let send = |request: Activation, work: Work| {
            let (link, writer) = pair(scope, active);
            std::thread::scope(|threads| {
                let child = threads.spawn(move || {
                    writer.serve(by, |_, _, _| {
                        panic!("refused cleanup work crossed the native dispatch boundary");
                    })
                });
                connect(&link, active, by).unwrap();
                let context = Context {
                    qualification: &link.request,
                    activation: request,
                };
                let needs_input = work.effect.takes_input();
                let record = Record {
                    operation: work.effect.opcode(),
                    sequence: 2,
                    deadline: effect_wire::deadline(by).unwrap(),
                    body: work,
                };
                let packet = context.encode(&record, false).unwrap();
                let input = File::open("/dev/null").unwrap();
                use std::os::fd::AsFd;
                let fds = [input.as_fd()];
                wire::send_rights(
                    &link.socket,
                    &packet,
                    if needs_input { &fds } else { &[] },
                    by,
                )
                .unwrap();
                assert!(child.join().unwrap().is_err());
            });
        };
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
            send(active, work(effect));
        }
        for stale in [
            Activation {
                lease: [24; 16],
                ..active
            },
            Activation {
                generation: active.generation + 1,
                ..active
            },
            Activation {
                cleanup: Some(CleanupAuthority {
                    predecessor: WriterPin {
                        helper: [25; 16],
                        ..cleanup.predecessor
                    },
                    ..cleanup
                }),
                ..active
            },
            Activation {
                cleanup: Some(CleanupAuthority {
                    challenge: [26; 16],
                    ..cleanup
                }),
                ..active
            },
            Activation {
                cleanup: None,
                ..active
            },
        ] {
            send(stale, work(Effect::SyncFlatAbsence));
        }
    }
}
