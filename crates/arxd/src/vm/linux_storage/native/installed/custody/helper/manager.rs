//! The supervisor client for the protected system-manager activation port.
//! The port owns unit launch, confinement and observer/descriptor provisioning.
#![forbid(unsafe_code)]

use super::{PeerEnrollment, WriterManager, WriterOffer, effect_wire::Activation, peer, wire};
use crate::{
    store::vm::linux_test::qualification::WriterPin,
    vm::{
        Id,
        linux_storage::{
            clone::writer::{Allocation, ClaimScope},
            native::installed::UNCONFIRMED,
        },
    },
};
use anyhow::{Result, ensure};
use rustix::{
    event::PollFlags,
    net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, listen, socket_with, sockopt,
    },
    process::{Pid, getpid},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    cell::Cell,
    os::fd::{AsFd, OwnedFd},
    sync::{Arc, Mutex},
    time::Instant,
};

use super::super::session::Target;

/// Kernel-pinned, root-owned provisioning channel supplied at service activation.
/// A manager reply never substitutes for the writer's own socket credentials.
pub(in crate::vm::linux_storage) struct ManagerPort {
    socket: OwnedFd,
    peer: Arc<peer::LivePeer>,
    invocation: Id,
    failed: Cell<bool>,
    sequence: Cell<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PeerRecord {
    pub(super) pid: i32,
    pub(super) start_ticks: u64,
    pub(super) invocation: Id,
    pub(super) observed_invocation: Id,
    pub(super) cgroup: String,
}

impl PeerRecord {
    pub(super) fn bind(self, descriptors: [OwnedFd; 2]) -> Result<PeerEnrollment> {
        let [executable, live_executable] = descriptors;
        Ok(PeerEnrollment {
            pid: Pid::from_raw(self.pid).ok_or(UNCONFIRMED)?,
            start_ticks: self.start_ticks,
            invocation: self.invocation,
            cgroup: self.cgroup,
            executable,
            process: Some(peer::ProcessImage {
                executable: live_executable,
                invocation: self.observed_invocation,
            }),
        })
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScopeRecord {
    id: Id,
    gid: u32,
    anchor: Id,
    baseline_objects: u64,
    baseline_bytes: u64,
}

impl From<ScopeRecord> for ClaimScope {
    fn from(value: ScopeRecord) -> Self {
        Self {
            id: value.id,
            gid: value.gid,
            anchor: value.anchor,
            baseline_objects: value.baseline_objects,
            baseline_bytes: value.baseline_bytes,
        }
    }
}

impl From<ClaimScope> for ScopeRecord {
    fn from(value: ClaimScope) -> Self {
        Self {
            id: value.id,
            gid: value.gid,
            anchor: value.anchor,
            baseline_objects: value.baseline_objects,
            baseline_bytes: value.baseline_bytes,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    ClaimScope {
        supervisor: Id,
        index: u8,
    },
    BindClone {
        ticket: super::resource::Ticket,
        allocation: Allocation,
    },
    CloneMedia {
        ticket: super::resource::Ticket,
        allocation: Allocation,
    },
    Activate {
        challenge: Id,
        supervisor: Id,
        scope: ScopeRecord,
        recovery: Option<Activation>,
        sweep: Option<Sweep>,
    },
    Deactivate {
        challenge: Id,
        supervisor: Id,
        helper: Id,
        scope: Id,
    },
    Prepare {
        supervisor: Id,
        helper: Id,
        scope: Id,
        activation: Activation,
        allocation: Option<Allocation>,
    },
    Bind {
        supervisor: Id,
        helper: Id,
        scope: Id,
        activation: Activation,
    },
}

/// Durable, service-authenticated context for one exclusive manager sweep.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm::linux_storage) struct Sweep {
    pub(in crate::vm::linux_storage) predecessor: Option<WriterPin>,
    pub(in crate::vm::linux_storage) last_started: Option<Id>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::vm::linux_storage) struct FenceProof {
    pub(in crate::vm::linux_storage) predecessor: WriterPin,
    pub(in crate::vm::linux_storage) challenge: Id,
    pub(in crate::vm::linux_storage) supervisor: Id,
    pub(in crate::vm::linux_storage) helper: Id,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Launch {
    pub(super) challenge: Id,
    pub(super) supervisor: Id,
    pub(super) scope: ScopeRecord,
    pub(super) helper: PeerRecord,
    pub(super) predecessor_fenced: bool,
    pub(super) fence: Option<FenceProof>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum LaunchReply {
    Started {
        launch: Box<Launch>,
    },
    NotSubmitted {
        challenge: Id,
        supervisor: Id,
        scope: Id,
    },
}

pub(in super::super) enum LaunchOutcome {
    Started(Box<(WriterOffer, Option<FenceProof>)>),
    NotSubmitted,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Drain {
    pub(super) challenge: Id,
    pub(super) supervisor: Id,
    pub(super) helper: Id,
    pub(super) scope: Id,
    pub(super) lease_revoked: bool,
    pub(super) writer_references_closed: bool,
    pub(super) observer_drained: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Control<T> {
    pub(super) sequence: u64,
    pub(super) deadline: u64,
    pub(super) message: T,
}

pub(super) fn root_peer(socket: &impl AsFd) -> Result<peer::LivePeer> {
    ensure!(
        sockopt::socket_type(socket)? == SocketType::SEQPACKET
            && sockopt::socket_domain(socket)? == AddressFamily::UNIX
            && !sockopt::socket_acceptconn(socket)?,
        UNCONFIRMED
    );
    let kernel = sockopt::socket_peercred(socket)?;
    ensure!(
        kernel.uid.is_root() && kernel.gid.as_raw() == 0 && kernel.pid != getpid(),
        UNCONFIRMED
    );
    sockopt::set_socket_passcred(socket, true)?;
    peer::LivePeer::pin(kernel)
}

pub(super) fn receive<T: DeserializeOwned, const N: usize>(
    socket: &impl AsFd,
    peer: &peer::LivePeer,
    by: Instant,
) -> Result<(T, [OwnedFd; N])> {
    let (record, fds) = receive_record(socket, peer, N, by)?;
    let fds = fds.try_into().map_err(|_| UNCONFIRMED)?;
    Ok((record, fds))
}

pub(super) fn receive_record<T: DeserializeOwned>(
    socket: &impl AsFd,
    peer: &peer::LivePeer,
    max_rights: usize,
    by: Instant,
) -> Result<(T, Vec<OwnedFd>)> {
    ensure!(max_rights <= wire::MAX_RIGHTS, UNCONFIRMED);
    wire::wait(socket, PollFlags::IN, by)?;
    peer.check()?;
    let mut data = [0; wire::MAX_BODY];
    let (count, fds) = wire::packet(socket, peer.credentials, &mut data, max_rights)?;
    let bytes = &data[..count];
    ensure!(
        bytes.first() == Some(&b'{') && bytes.last() == Some(&b'}'),
        UNCONFIRMED
    );
    let record = serde_json::from_slice(bytes)?;
    peer.check()?;
    ensure!(Instant::now() < by, UNCONFIRMED);
    Ok((record, fds))
}

pub(super) fn address(challenge: Id) -> Result<SocketAddrUnix> {
    ensure!(challenge != [0; 16], UNCONFIRMED);
    let name = format!("arxcovo-test-writer-{}", hex::encode(challenge));
    Ok(SocketAddrUnix::new_abstract_name(name.as_bytes())?)
}

pub(super) fn bootstrap_address(scope: Id) -> Result<SocketAddrUnix> {
    ensure!(scope != [0; 16], UNCONFIRMED);
    let name = format!("arxcovo-test-writer-bootstrap-{}", hex::encode(scope));
    Ok(SocketAddrUnix::new_abstract_name(name.as_bytes())?)
}

/// The custody facade carries only an OwnedFd across P0/P1. Keep the
/// original pidfd and kernel socket cookie here for the single handoff.
static DIRECT: Handoff = Handoff(Mutex::new(None));

#[derive(Default)]
pub(super) struct Handoff(Mutex<Option<(u64, Id, peer::LivePeer)>>);

impl Handoff {
    pub(super) fn remember(
        &self,
        socket: &OwnedFd,
        invocation: Id,
        peer: peer::LivePeer,
    ) -> Result<()> {
        peer.check()?;
        let mut slot = self.0.lock().map_err(|_| UNCONFIRMED)?;
        ensure!(
            slot.is_none()
                && invocation != [0; 16]
                && sockopt::socket_peercred(socket)? == peer.credentials,
            UNCONFIRMED
        );
        *slot = Some((sockopt::socket_cookie(socket)?, invocation, peer));
        Ok(())
    }

    pub(super) fn take(&self, socket: OwnedFd, invocation: Id) -> Result<ManagerPort> {
        let (cookie, bound, peer) = self
            .0
            .lock()
            .map_err(|_| UNCONFIRMED)?
            .take()
            .ok_or(UNCONFIRMED)?;
        ensure!(
            bound == invocation
                && sockopt::socket_cookie(&socket)? == cookie
                && sockopt::socket_peercred(&socket)? == peer.credentials,
            UNCONFIRMED
        );
        peer.check()?;
        Ok(ManagerPort {
            socket,
            peer: Arc::new(peer),
            invocation,
            failed: Cell::new(false),
            sequence: Cell::new(0),
        })
    }
}

/// First packet on the authenticated manager port, before writer requests.
pub(super) fn send_eligibility(
    socket: &OwnedFd,
    peer: peer::LivePeer,
    invocation: Id,
    by: Instant,
) -> Result<()> {
    let (record, reader) = crate::service::linux_test_installed::launch::observer::export()?;
    let reader = reader.ok_or(UNCONFIRMED)?;
    peer.check()?;
    send_record(socket, &record, &[reader.as_fd()], by)?;
    DIRECT.remember(socket, invocation, peer)
}

pub(super) fn send_record<T: Serialize>(
    socket: &impl AsFd,
    record: &T,
    fds: &[std::os::fd::BorrowedFd<'_>],
    by: Instant,
) -> Result<()> {
    let data = serde_json::to_vec(record)?;
    ensure!(data.len() <= wire::MAX_BODY, UNCONFIRMED);
    wire::send_rights(socket, &data, fds, by)
}

impl ManagerPort {
    pub(in crate::vm::linux_storage) fn new(socket: OwnedFd, invocation: Id) -> Result<Self> {
        DIRECT.take(socket, invocation)
    }

    fn call<T: DeserializeOwned, const N: usize>(
        &self,
        request: &Request,
        by: Instant,
    ) -> Result<(T, [OwnedFd; N])> {
        let (reply, descriptors) = self.call_bounded(request, N, by)?;
        let descriptors = descriptors.try_into().map_err(|_| {
            self.failed.set(true);
            UNCONFIRMED
        })?;
        Ok((reply, descriptors))
    }

    fn call_bounded<T: DeserializeOwned>(
        &self,
        request: &Request,
        max_rights: usize,
        by: Instant,
    ) -> Result<(T, Vec<OwnedFd>)> {
        ensure!(!self.failed.get(), UNCONFIRMED);
        let result = (|| {
            let sequence = self.sequence.get().checked_add(1).ok_or(UNCONFIRMED)?;
            self.sequence.set(sequence);
            let deadline = super::effect_wire::deadline(by)?;
            self.peer.check()?;
            send_record(
                &self.socket,
                &Control {
                    sequence,
                    deadline,
                    message: request,
                },
                &[],
                by,
            )?;
            let (reply, fds): (Control<T>, _) =
                receive_record(&self.socket, &self.peer, max_rights, by)?;
            ensure!(
                reply.sequence == sequence && reply.deadline == deadline,
                UNCONFIRMED
            );
            Ok((reply.message, fds))
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }

    pub(in super::super) fn claim_scope(
        &self,
        index: u8,
        by: Instant,
    ) -> Result<Option<ClaimScope>> {
        ensure!(index < 16, UNCONFIRMED);
        let (reply, []): (Option<ScopeRecord>, _) = self.call(
            &Request::ClaimScope {
                supervisor: self.invocation,
                index,
            },
            by,
        )?;
        Ok(reply.map(Into::into))
    }

    fn ticket(
        &self,
        link: &super::WriterLink,
        activation: &Activation,
    ) -> Result<super::resource::Ticket> {
        link.check()?;
        activation.validate()?;
        ensure!(
            activation.previous_boot.is_none() && activation.cleanup.is_none(),
            UNCONFIRMED
        );
        Ok(super::resource::Ticket {
            supervisor: self.invocation,
            helper: link.invocation(),
            scope: link.request.scope.id,
            activation: *activation,
        })
    }

    pub(in super::super) fn bind_clone(
        &self,
        link: &super::WriterLink,
        active: &Activation,
        allocation: Allocation,
        by: Instant,
    ) -> Result<()> {
        let ticket = self.ticket(link, active)?;
        let (reply, []): (super::pair::Bound, _) =
            self.call(&Request::BindClone { ticket, allocation }, by)?;
        ensure!(
            reply.ticket == ticket && reply.allocation == allocation,
            UNCONFIRMED
        );
        link.check()
    }

    pub(in super::super) fn media(
        &self,
        link: &super::WriterLink,
        active: &Activation,
        allocation: Allocation,
        by: Instant,
    ) -> Result<super::media::Inputs> {
        let ticket = self.ticket(link, active)?;
        let (reply, files): (super::media::Manifest, [OwnedFd; 3]) =
            self.call(&Request::CloneMedia { ticket, allocation }, by)?;
        ensure!(
            reply.ticket == ticket && reply.allocation == allocation,
            UNCONFIRMED
        );
        link.check()?;
        Ok(super::media::Inputs {
            files,
            golden: reply.golden,
            pins: reply.pins,
        })
    }

    pub(super) fn prepare(
        &self,
        scope: Id,
        helper: Id,
        activation: Activation,
        allocation: Option<Allocation>,
        by: Instant,
    ) -> Result<super::resource::Prepared> {
        activation.validate()?;
        let request = Request::Prepare {
            supervisor: self.invocation,
            helper,
            scope,
            activation,
            allocation,
        };
        let (reply, []): (super::resource::Prepared, _) = self.call(&request, by)?;
        ensure!(
            reply
                .ticket
                .matches(self.invocation, helper, scope, activation)
                && reply.allocation == allocation,
            UNCONFIRMED
        );
        Ok(reply)
    }

    pub(super) fn bind(
        &self,
        scope: Id,
        helper: Id,
        activation: Activation,
        by: Instant,
    ) -> Result<()> {
        activation.validate()?;
        let request = Request::Bind {
            supervisor: self.invocation,
            helper,
            scope,
            activation,
        };
        let (reply, []): (super::resource::Ticket, _) = self.call(&request, by)?;
        ensure!(
            reply.matches(self.invocation, helper, scope, activation),
            UNCONFIRMED
        );
        Ok(())
    }

    pub(in super::super) fn rendezvous_checked(
        &self,
        target: Target,
        recovery: Option<Activation>,
        challenge: Id,
        sweep: Option<Sweep>,
        by: Instant,
    ) -> Result<LaunchOutcome> {
        // The supervisor creates this listener so reverse SO_PEERCRED identifies
        // the supervisor rather than the manager that arranged the launch.
        let listener = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?;
        sockopt::set_socket_passcred(&listener, true)?;
        bind(&listener, &address(challenge)?)?;
        listen(&listener, 1)?;
        let request = Request::Activate {
            challenge,
            supervisor: self.invocation,
            scope: target.scope.into(),
            recovery,
            sweep,
        };
        let (reply, descriptors): (LaunchReply, _) = self.call_bounded(&request, 4, by)?;
        let reply = match reply {
            LaunchReply::Started { launch } => *launch,
            LaunchReply::NotSubmitted {
                challenge: echoed,
                supervisor,
                scope,
            } if descriptors.is_empty()
                && echoed == challenge
                && supervisor == self.invocation
                && scope == target.scope.id =>
            {
                return Ok(LaunchOutcome::NotSubmitted);
            }
            _ => {
                self.failed.set(true);
                return Err(UNCONFIRMED.into());
            }
        };
        let [anchor, cgroup, exe, live_exe] = descriptors.try_into().map_err(|_| UNCONFIRMED)?;
        let scope = reply.scope.into();
        let fence = sweep
            .and_then(|sweep| sweep.predecessor)
            .map(|predecessor| FenceProof {
                predecessor,
                challenge,
                supervisor: self.invocation,
                helper: reply.helper.invocation,
            });
        if reply.challenge != challenge
            || reply.supervisor != self.invocation
            || scope != target.scope
            || !reply.predecessor_fenced
            || reply.fence != fence
        {
            self.failed.set(true);
            return Err(UNCONFIRMED.into());
        }
        Ok(LaunchOutcome::Started(Box::new((
            WriterOffer {
                scope,
                anchor,
                listener,
                cgroup,
                peer: reply.helper.bind([exe, live_exe])?,
                manager: Arc::clone(&self.peer),
            },
            fence,
        ))))
    }
}

impl WriterManager for ManagerPort {
    fn rendezvous(
        &self,
        target: Target,
        recovery: Option<Activation>,
        by: Instant,
    ) -> Result<WriterOffer> {
        match self.rendezvous_checked(target, recovery, challenge()?, None, by)? {
            LaunchOutcome::Started(launched) => {
                let (offer, proof) = *launched;
                ensure!(proof.is_none(), UNCONFIRMED);
                Ok(offer)
            }
            LaunchOutcome::NotSubmitted => Err(UNCONFIRMED.into()),
        }
    }

    fn deactivate(&self, scope: Id, helper: Id, by: Instant) -> Result<()> {
        let challenge = challenge()?;
        let request = Request::Deactivate {
            challenge,
            supervisor: self.invocation,
            helper,
            scope,
        };
        let (reply, []): (Drain, _) = self.call(&request, by)?;
        if (reply.challenge, reply.supervisor, reply.helper, reply.scope)
            != (challenge, self.invocation, helper, scope)
            || !reply.lease_revoked
            || !reply.writer_references_closed
            || !reply.observer_drained
        {
            self.failed.set(true);
            return Err(UNCONFIRMED.into());
        }
        Ok(())
    }
}

pub(in crate::vm::linux_storage) fn challenge() -> Result<Id> {
    let mut challenge = [0; 16];
    getrandom::fill(&mut challenge).map_err(|_| UNCONFIRMED)?;
    ensure!(challenge != [0; 16], UNCONFIRMED);
    Ok(challenge)
}
