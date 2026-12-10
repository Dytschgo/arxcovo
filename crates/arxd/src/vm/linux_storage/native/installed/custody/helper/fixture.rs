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

pub(in super::super) struct Writer {
    socket: OwnedFd,
    client: LivePeer,
    qualification: wire::Qualification,
    active: Activation,
}

pub(in super::super) fn pair(scope: ClaimScope, active: Activation) -> (WriterLink, Writer) {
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
        helper: [2; 16],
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
    pub(in super::super) fn serve(
        self,
        by: Instant,
        mut effect: impl FnMut(Work, Vec<OwnedFd>, Instant) -> Result<Reply>,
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
            |record, fds, by| effect(record.body, fds, by),
        )
    }
}

pub(in super::super) fn connect(link: &WriterLink, active: Activation, by: Instant) -> Result<()> {
    wire::exchange(&link.socket, &link.peer, &link.request, by)?;
    link.await_ready(active, by)
}

#[cfg(test)]
mod tests {
    use super::super::effect_wire::{self, Effect, Record};
    use super::*;
    use crate::vm::linux_storage::{
        clone::writer::ClaimAllocation,
        native::lease::{GrantFacts, tests::ALLOCATION},
    };
    use std::time::Duration;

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
}
