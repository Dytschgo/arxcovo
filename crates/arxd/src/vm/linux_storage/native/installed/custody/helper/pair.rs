//! The manager delivers fresh ARXQ endpoints over the two private setup channels.
//! Only the manager sees both ends. No socket, key or descriptor reaches the store.
#![forbid(unsafe_code)]

use super::{
    UNCONFIRMED,
    effect_wire::{self, Context},
    local_journal::LocalJournal,
    manager,
    operations::NativeSession,
    peer::LivePeer,
    resource::{ResourcePort, Ticket, sealed_bytes},
};
use crate::vm::linux_storage::{
    clone::writer::Allocation,
    native::{installed::ProfilePins, lease::QuotaChannel},
};
use anyhow::{Result, ensure};
use rustix::fs::{self, MemfdFlags, SealFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Write,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::net::UnixDatagram,
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Bound {
    pub(super) ticket: Ticket,
    pub(super) allocation: Allocation,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Setup {
    pub(super) bound: Bound,
    pub(super) profile: ProfilePins,
    client: (u64, u64),
    server: (u64, u64),
    digest: [u8; 32],
    deadline: u64,
}

#[derive(PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Ack {
    Observer { setup: Box<Setup> },
    Helper { setup: Box<Setup> },
    Bind { bound: Bound },
    Bound { bound: Bound },
    Retired { bound: Bound },
}

fn identity(fd: &impl AsFd) -> Result<(u64, u64)> {
    let stat = fs::fstat(fd)?;
    Ok((stat.st_dev, stat.st_ino))
}

impl Setup {
    pub(super) fn new(
        bound: Bound,
        profile: ProfilePins,
        ends: (&UnixDatagram, &UnixDatagram),
        digest: [u8; 32],
        by: Instant,
    ) -> Result<Self> {
        Ok(Self {
            bound,
            profile,
            client: identity(ends.0)?,
            server: identity(ends.1)?,
            digest,
            deadline: effect_wire::deadline(by)?,
        })
    }

    pub(super) fn observer(
        self,
        ticket: &Ticket,
        allocation: Option<Allocation>,
        profile: &ProfilePins,
        socket: (u64, u64),
        secret: &[u8],
    ) -> Result<Ack> {
        ensure!(
            self.bound.ticket == *ticket
                && Some(self.bound.allocation) == allocation
                && *profile == self.profile
                && socket == self.server
                && self.client != self.server
                && secret.len() == 32
                && <[u8; 32]>::from(Sha256::digest(secret)) == self.digest,
            UNCONFIRMED
        );
        effect_wire::remaining(self.deadline)?;
        Ok(Ack::Observer {
            setup: Box::new(self),
        })
    }
}

pub(super) fn key() -> Result<(OwnedFd, [u8; 32])> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *bytes).map_err(|_| UNCONFIRMED)?;
    ensure!(*bytes != [0; 32], UNCONFIRMED);
    let fd = fs::memfd_create(
        c"arx-quota",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?;
    let mut file = File::from(fd);
    file.write_all(&*bytes)?;
    fs::fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
    )?;
    let read = fs::open(
        format!("/proc/self/fd/{}", file.as_raw_fd()),
        fs::OFlags::RDONLY | fs::OFlags::CLOEXEC,
        fs::Mode::empty(),
    )?;
    Ok((read, Sha256::digest(*bytes).into()))
}

fn ready(setup: &Setup, observer: Ack, helper: Ack) -> Result<()> {
    ensure!(
        matches!(observer, Ack::Observer { setup: s } if *s == *setup)
            && matches!(helper, Ack::Helper { setup: s } if *s == *setup),
        UNCONFIRMED
    );
    Ok(())
}

pub(super) fn install(
    resource: &ResourcePort<'_>,
    socket: &OwnedFd,
    peer: &LivePeer,
    profile: &ProfilePins,
    bound: &Bound,
    by: Instant,
) -> Result<()> {
    let (client, server) = UnixDatagram::pair()?;
    let (sealed, digest) = key()?;
    let setup = Setup::new(*bound, *profile, (&client, &server), digest, by)?;
    let observer = resource.observer(&setup, [server.as_fd(), sealed.as_fd()], by)?;
    drop(server);
    peer.check()?;
    manager::send_record(socket, &setup, &[client.as_fd(), sealed.as_fd()], by)?;
    drop((client, sealed));
    let (helper, []): (Ack, _) = manager::receive(socket, peer, by)?;
    ready(&setup, observer, helper)?;
    manager::send_record(socket, &Ack::Bind { bound: *bound }, &[], by)?;
    let (reply, []): (Ack, _) = manager::receive(socket, peer, by)?;
    ensure!(reply == Ack::Bound { bound: *bound }, UNCONFIRMED);
    resource.retire_admission(bound, by)
}

pub(super) fn receive(
    (socket, manager, profile): (&OwnedFd, &LivePeer, &ProfilePins),
    context: &Context<'_>,
    journal: &LocalJournal,
    native: &mut NativeSession<'_>,
) -> Result<()> {
    let (setup, [client, key]): (Setup, [OwnedFd; 2]) =
        manager::receive(socket, manager, Instant::now() + Duration::from_secs(5))?;
    let by = Instant::now() + effect_wire::remaining(setup.deadline)?;
    let bound = setup.bound;
    let q = context.qualification;
    ensure!(
        bound
            .ticket
            .matches(q.supervisor, q.helper, q.scope.id, context.activation)
            && setup.profile == *profile
            && setup.client != setup.server
            && identity(&client)? == setup.client
            && rustix::net::sockopt::socket_domain(&client)? == rustix::net::AddressFamily::UNIX
            && rustix::net::sockopt::socket_type(&client)? == rustix::net::SocketType::DGRAM
            && rustix::net::getpeername(&client)?.is_some(),
        UNCONFIRMED
    );
    let bytes = Zeroizing::new(sealed_bytes(&key, 32)?);
    let key: [u8; 32] = bytes.as_slice().try_into()?;
    ensure!(
        key != [0; 32] && <[u8; 32]>::from(Sha256::digest(key)) == setup.digest,
        UNCONFIRMED
    );
    let quota = QuotaChannel {
        key,
        socket: UnixDatagram::from(client),
    };
    let _frame = journal.begin_bind(&context.activation, bound.allocation, quota, by)?;
    manager::send_record(
        socket,
        &Ack::Helper {
            setup: Box::new(setup),
        },
        &[],
        by,
    )?;
    let (command, []): (Ack, _) = manager::receive(socket, manager, by)?;
    ensure!(command == Ack::Bind { bound }, UNCONFIRMED);
    native.bind(bound.allocation)?;
    manager::send_record(socket, &Ack::Bound { bound }, &[], by)
}

#[cfg(test)]
pub(super) mod tests;
