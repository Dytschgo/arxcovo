//! One observer per lease. The manager retains the revocation end. No writer
//! descriptor or store handle is present in this process.
#![forbid(unsafe_code)]

use super::super::{peer::current_writer, resource::Ticket};
use super::{Activation, Role, TIMEOUT, UNCONFIRMED, directory, manager, sealed_bytes};
use crate::vm::{
    Id,
    linux_storage::{
        clone::writer::Allocation,
        native::{
            effects::owner_authority::contract::{Assignment, LeasePin},
            installed::{DirectoryPins, ProfilePins, StorageProfile},
            provisioning::mounts::QuotaViewPin,
            stock::quota::StockGroupQuota,
        },
    },
};
use anyhow::{Result, ensure};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs,
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvFlags, ReturnFlags, SocketType, recvmsg, sockopt,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    io::IoSliceMut,
    mem::MaybeUninit,
    os::{fd::AsFd, unix::net::UnixDatagram},
    time::Instant,
};
use zeroize::Zeroizing;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Grant {
    pub(in super::super) observer: Id,
    pub(in super::super) ticket: Ticket,
    pub(in super::super) profile: ProfilePins,
    pub(in super::super) allocation: Option<Allocation>,
    pub(in super::super) view: DirectoryPins,
    pub(in super::super) socket: (u64, u64),
    #[serde(default)]
    pub(in super::super) setup: Option<super::super::pair::Setup>,
}

impl Grant {
    pub(in super::super) fn pin(
        &self,
        invocation: Id,
        credentials: ((u32, u32), u32),
    ) -> Result<LeasePin> {
        let profile = StorageProfile::from_pins(&self.profile).map_err(|_| UNCONFIRMED)?;
        let ticket = self.ticket;
        ticket.activation.validate()?;
        ensure!(
            self.observer == invocation
                && invocation != [0; 16]
                && ticket.helper != [0; 16]
                && ticket.helper != invocation
                && ticket.supervisor == profile.enrollment.invocation
                && ticket.supervisor != invocation
                && ticket.scope == profile.scope.id
                && credentials == (self.profile.owner, profile.scope.gid),
            UNCONFIRMED
        );
        Ok(LeasePin {
            assignment: Assignment::new(
                profile.enrollment,
                self.allocation,
                profile.scope,
                profile.limits,
            )?,
            lease: ticket.activation.lease,
            generation: ticket.activation.generation,
        })
    }
}

pub(crate) fn observer_entry(args: &[OsString]) -> Option<i32> {
    if args
        .first()
        .is_none_or(|arg| arg != "linux-test-quota-observer")
    {
        return None;
    }
    Some(if args.len() == 1 {
        i32::from(run().is_err())
    } else {
        2
    })
}

fn run() -> Result<()> {
    let credentials = current_writer()?;
    let control = Activation::observer()?;
    let by = Instant::now() + TIMEOUT;
    let [manifest, view, key, socket] = control.request(Role::QuotaObserver, by)?;
    let grant: Grant = serde_json::from_slice(&sealed_bytes(&manifest, 16384)?)?;
    let pin = grant.pin(control.invocation, credentials)?;
    let stat = fs::fstat(&socket)?;
    ensure!(
        grant.socket == (stat.st_dev, stat.st_ino)
            && sockopt::socket_type(&socket)? == SocketType::DGRAM
            && sockopt::socket_domain(&socket)? == AddressFamily::UNIX,
        UNCONFIRMED
    );
    let secret = Zeroizing::new(sealed_bytes(&key, 32)?);
    drop(key);
    let quota = StockGroupQuota {
        mounts: control.mount_source()?,
        view: QuotaViewPin {
            identity: directory(&grant.view),
            path: grant.view.path,
        },
    };
    let endpoint = quota.endpoint(
        &pin,
        secret.as_slice().try_into()?,
        view.as_fd(),
        UnixDatagram::from(socket),
    )?;
    control.peer.check()?;
    if let Some(setup) = grant.setup {
        let ack = setup.observer(
            &grant.ticket,
            grant.allocation,
            &grant.profile,
            grant.socket,
            &secret,
        )?;
        manager::send_record(&control.socket, &ack, &[], by)?;
    } else {
        let (live_objects, charged_bytes) =
            crate::unix_ffi::storage::read_group_quota(view.as_fd(), credentials.1)?;
        manager::send_record(&control.socket, &grant.ticket, &[], by)?;
        manager::send_record(
            &control.socket,
            &crate::vm::linux_storage::clone::writer::ClaimAllocation {
                live_objects,
                charged_bytes,
            },
            &[],
            by,
        )?;
    }
    drop(secret);
    while next(&control.socket, &endpoint)? == Next::Serve {
        control.peer.check()?;
        ensure!(current_writer()? == credentials, UNCONFIRMED);
        endpoint.serve_one(Instant::now() + TIMEOUT)?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// The manager closed its control end: retire with success, so the unit ends inactive.
    Retire,
    /// One quota request is ready and the control end is silent.
    Serve,
}

/// Waits for the observer's next step. The control end is judged first, so its close,
/// revocation or any unexpected traffic retires the observer before another datagram is
/// served. Only a clean close with no record left is a normal end; all else refuses.
fn next(control: &impl AsFd, endpoint: &impl AsFd) -> Result<Next> {
    let mut ready = [
        PollFd::new(control, PollFlags::IN),
        PollFd::new(endpoint, PollFlags::IN),
    ];
    let count = poll(&mut ready, None)?;
    let closed = ready[0].revents();
    if closed.is_empty() {
        ensure!(
            count == 1 && ready[1].revents() == PollFlags::IN,
            UNCONFIRMED
        );
        return Ok(Next::Serve);
    }
    ensure!(
        closed.contains(PollFlags::HUP) && !closed.intersects(PollFlags::ERR | PollFlags::NVAL),
        UNCONFIRMED
    );
    ensure!(ended(control)?, UNCONFIRMED);
    Ok(Next::Retire)
}

/// The closed control end has no record left. An empty record also reads as zero bytes,
/// but with `SO_PASSCRED` (set by `manager::root_peer`, checked here) every record carries
/// its sender's credentials. Only the end of the stream carries no control message.
fn ended(control: &impl AsFd) -> Result<bool> {
    ensure!(sockopt::socket_passcred(control)?, UNCONFIRMED);
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1), ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let received = recvmsg(
        control,
        &mut [IoSliceMut::new(&mut [0; 1])],
        &mut ancillary,
        RecvFlags::DONTWAIT | RecvFlags::TRUNC | RecvFlags::CMSG_CLOEXEC,
    )?;
    Ok(received.bytes == 0
        && !received
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
        && ancillary.drain().next().is_none())
}

#[cfg(test)]
mod tests {
    use super::super::super::effect_wire::Activation as LeaseActivation;
    use super::*;
    #[test]
    fn only_exact_private_entry_can_request_observer_activation() {
        assert_eq!(observer_entry(&["linux-test-writer-helper".into()]), None);
        assert_eq!(
            observer_entry(&["linux-test-quota-observer".into(), "--gid=42".into()]),
            Some(2)
        );
    }

    #[test]
    fn only_a_clean_control_close_retires_the_observer_with_success() -> Result<()> {
        use rustix::net::{SendFlags, SocketFlags, send, socketpair};
        let control = || -> Result<_> {
            let (manager, held) = socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )?;
            sockopt::set_socket_passcred(&held, true)?;
            Ok((manager, held))
        };
        // A quota request with a silent, open control end is served.
        let (manager, held) = control()?;
        let (writer, endpoint) = UnixDatagram::pair()?;
        writer.send(b"request")?;
        assert_eq!(next(&held, &endpoint)?, Next::Serve);
        // A close wins over the waiting request, which stays unread.
        drop(manager);
        assert_eq!(next(&held, &endpoint)?, Next::Retire);
        let mut request = [0; 7];
        assert_eq!(endpoint.recv(&mut request)?, 7);
        // A close alone ends the observer too.
        assert_eq!(next(&held, &endpoint)?, Next::Retire);

        // Any control record refuses, before and after the close, request or not. An
        // empty record is no end of the stream, alone or ahead of another record.
        for records in [&[&b"x"[..]][..], &[b""], &[b"", b"x"], &[b"", b""]] {
            for (close, request) in [(false, false), (false, true), (true, false), (true, true)] {
                let (manager, held) = control()?;
                let (writer, endpoint) = UnixDatagram::pair()?;
                for record in records {
                    send(&manager, record, SendFlags::empty())?;
                }
                if request {
                    writer.send(b"request")?;
                }
                let _open = (!close).then_some(manager);
                assert!(
                    next(&held, &endpoint).is_err(),
                    "{records:?} {close} {request}"
                );
            }
        }

        // Without credentials an empty record could pass for the end, so even a clean
        // close refuses.
        let (manager, held) = control()?;
        let (_writer, endpoint) = UnixDatagram::pair()?;
        sockopt::set_socket_passcred(&held, false)?;
        drop(manager);
        assert!(next(&held, &endpoint).is_err());

        // A manager that closed on an unread record leaves a socket error: not a clean end.
        let (manager, held) = control()?;
        let (_writer, endpoint) = UnixDatagram::pair()?;
        send(&held, b"unread", SendFlags::empty())?;
        drop(manager);
        assert!(next(&held, &endpoint).is_err());
        Ok(())
    }

    #[test]
    fn observer_binds_the_manager_invocation_scope_and_exact_claim_group() {
        let vm = [3; 16];

        let profile = ProfilePins {
            binding: [1; 32],
            journal: [2; 32],
            issuer: [4; 16],
            invocation: [5; 16],
            boot: [6; 16],
            workspace: (1, (7, 1), 20),
            outer: (2, (7, 2), 21),
            outer_fsid: [7; 16],
            metadata_profile: 1,
            ext4_uuid: [8; 16],
            workspace_incarnation: [9; 16],
            owner: (1000, 1000),
            scope: (vm, 2001, [10; 16], 1, 4096),
            limits: (8, 65_536),
            obligated_bytes: 0,
            metadata_floor: 4096,
        };

        let mut grant = Grant {
            observer: [18; 16],
            ticket: Ticket {
                supervisor: profile.invocation,
                helper: [11; 16],
                scope: vm,
                activation: LeaseActivation {
                    epoch: 2,
                    lease: [12; 16],
                    generation: 1,
                    previous_boot: None,
                    cleanup: None,
                },
            },
            profile,
            allocation: None,
            view: DirectoryPins {
                path: "/observer".into(),
                identity: (3, (7, 1), 20),
            },
            socket: (9, 11),
            setup: None,
        };
        let credentials = (profile.owner, profile.scope.1);
        assert!(grant.pin(grant.observer, credentials).is_ok());
        assert!(grant.pin(grant.ticket.helper, credentials).is_err());
        assert!(
            grant
                .pin(grant.observer, ((1001, 1000), profile.scope.1))
                .is_err()
        );
        assert!(grant.pin(grant.observer, (profile.owner, 2002)).is_err());
        grant.ticket.scope = [22; 16];
        assert!(grant.pin(grant.observer, credentials).is_err());
        grant.ticket.scope = vm;
        grant.ticket.activation.generation = 0;
        assert!(grant.pin(grant.observer, credentials).is_err());
    }
}
