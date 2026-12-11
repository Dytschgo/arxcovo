//! The supervisor client for the protected system-manager activation port.
//! The port owns unit launch, confinement and observer/descriptor provisioning.
#![forbid(unsafe_code)]

use super::{PeerEnrollment, WriterManager, WriterOffer, effect_wire::Activation, peer, wire};
use crate::vm::{
    Id,
    linux_storage::{
        clone::writer::{Allocation, ClaimScope},
        native::installed::UNCONFIRMED,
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
    sync::Arc,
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
    Activate {
        challenge: Id,
        supervisor: Id,
        scope: ScopeRecord,
        recovery: Option<Activation>,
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Launch {
    pub(super) challenge: Id,
    pub(super) supervisor: Id,
    pub(super) scope: ScopeRecord,
    pub(super) helper: PeerRecord,
    pub(super) predecessor_fenced: bool,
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
        ensure!(invocation != [0; 16], UNCONFIRMED);
        let peer = root_peer(&socket)?;
        Ok(Self {
            socket,
            peer: Arc::new(peer),
            invocation,
            failed: Cell::new(false),
            sequence: Cell::new(0),
        })
    }

    fn call<T: DeserializeOwned, const N: usize>(
        &self,
        request: &Request,
        by: Instant,
    ) -> Result<(T, [OwnedFd; N])> {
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
            let (reply, fds): (Control<T>, _) = receive(&self.socket, &self.peer, by)?;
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
}

impl WriterManager for ManagerPort {
    fn rendezvous(
        &self,
        target: Target,
        recovery: Option<Activation>,
        by: Instant,
    ) -> Result<WriterOffer> {
        let challenge = challenge()?;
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
        };
        let (reply, [anchor, cgroup, exe, live_exe]): (Launch, _) = self.call(&request, by)?;
        let scope = reply.scope.into();
        if reply.challenge != challenge
            || reply.supervisor != self.invocation
            || scope != target.scope
            || !reply.predecessor_fenced
        {
            self.failed.set(true);
            return Err(UNCONFIRMED.into());
        }
        Ok(WriterOffer {
            scope,
            anchor,
            listener,
            cgroup,
            peer: reply.helper.bind([exe, live_exe])?,
            manager: Arc::clone(&self.peer),
        })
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

pub(super) fn challenge() -> Result<Id> {
    let mut challenge = [0; 16];
    getrandom::fill(&mut challenge).map_err(|_| UNCONFIRMED)?;
    ensure!(challenge != [0; 16], UNCONFIRMED);
    Ok(challenge)
}
