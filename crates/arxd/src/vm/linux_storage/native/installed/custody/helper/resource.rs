//! Descriptor-only provisioning on the manager's private channels.
//! The helper constructs its native authority here, after dropping credentials.
#![forbid(unsafe_code)]

use super::super::{HostStorageProducers, StageCustodyPins, descriptors::Held};
use super::{
    effect_wire::{Activation, Context},
    local_journal::LocalJournal,
    manager,
    operations::NativeStart,
    peer::LivePeer,
    worker::{NamedRoles, serve_effects},
};
use crate::vm::{
    Id,
    linux_storage::{
        clone::writer::{Allocation, WriterEpoch},
        native::{
            PinnedDirectory, directory_identity,
            effects::owner_authority::contract::{Assignment, LeasePin},
            installed::{ProfilePins, StorageFactory, UNCONFIRMED},
            lease::{GrantFacts, ModeRole, QuotaChannel, SupervisorIssuer},
            provisioning::PinnedEnrollment,
        },
    },
};
use anyhow::{Result, ensure};
use rustix::fs::{self, FileType, OFlags, SealFlags};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::{fs::FileExt, net::UnixDatagram},
    },
    time::Instant,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ticket {
    pub(super) supervisor: Id,
    pub(super) helper: Id,
    pub(super) scope: Id,
    pub(super) activation: Activation,
}

impl Ticket {
    pub(super) fn matches(
        self,
        supervisor: Id,
        helper: Id,
        scope: Id,
        activation: Activation,
    ) -> bool {
        self == Self {
            supervisor,
            helper,
            scope,
            activation,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum ResourceCommand {
    Reconcile { supervisor: Id, challenge: Id },
    Provision { ticket: Ticket },
    Revoke { ticket: Ticket },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoked {
    ticket: Ticket,
    observer_drained: bool,
    references_closed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reconciled {
    supervisor: Id,
    challenge: Id,
    previous_leases_revoked: bool,
    observers_drained: bool,
    references_closed: bool,
}

pub(super) struct ResourcePort<'a> {
    socket: BorrowedFd<'a>,
    peer: LivePeer,
}

impl<'a> ResourcePort<'a> {
    /// The observer provisioner is reached only through the manager's
    /// pre-opened root-to-root activation endpoint.
    pub(super) fn from_activation(socket: BorrowedFd<'a>) -> Result<Self> {
        Ok(Self {
            socket,
            peer: manager::root_peer(&socket)?,
        })
    }

    pub(super) fn provision(&self, ticket: Ticket, by: Instant) -> Result<Vec<OwnedFd>> {
        self.peer.check()?;
        manager::send_record(
            &self.socket,
            &ResourceCommand::Provision { ticket },
            &[],
            by,
        )?;
        let (actual, descriptors): (Ticket, _) =
            manager::receive_record(&self.socket, &self.peer, 13, by)?;
        ensure!(
            actual == ticket && (12..=13).contains(&descriptors.len()),
            UNCONFIRMED
        );
        Ok(descriptors)
    }

    pub(super) fn reconcile(&self, supervisor: Id, by: Instant) -> Result<()> {
        let challenge = manager::challenge()?;
        self.peer.check()?;
        manager::send_record(
            &self.socket,
            &ResourceCommand::Reconcile {
                supervisor,
                challenge,
            },
            &[],
            by,
        )?;
        let (proof, []): (Reconciled, _) = manager::receive(&self.socket, &self.peer, by)?;
        ensure!(
            proof.supervisor == supervisor
                && proof.challenge == challenge
                && proof.previous_leases_revoked
                && proof.observers_drained
                && proof.references_closed,
            UNCONFIRMED
        );
        Ok(())
    }

    pub(super) fn revoke(&self, ticket: Ticket, by: Instant) -> Result<()> {
        self.peer.check()?;
        manager::send_record(&self.socket, &ResourceCommand::Revoke { ticket }, &[], by)?;
        let (reply, []): (Revoked, _) = manager::receive(&self.socket, &self.peer, by)?;
        ensure!(
            reply.ticket == ticket && reply.observer_drained && reply.references_closed,
            UNCONFIRMED
        );
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VolumeProfile {
    version: u8,
    ticket: Ticket,
    profile: ProfilePins,
    stage: StageCustodyPins,
    allocation: Option<Allocation>,
    facts: GrantFacts,
}

pub(super) fn serve(
    ticket: Ticket,
    mut fds: Vec<OwnedFd>,
    socket: &OwnedFd,
    service: &LivePeer,
    roles: &NamedRoles,
    context: Context<'_>,
    by: Instant,
) -> Result<()> {
    ensure!(
        ticket.matches(
            context.qualification.supervisor,
            context.qualification.helper,
            roles.scope.id,
            context.activation,
        ),
        UNCONFIRMED
    );
    let manifest = fds.pop().ok_or(UNCONFIRMED)?;
    let key = fds.pop().ok_or(UNCONFIRMED)?;
    let quota = fds.pop().ok_or(UNCONFIRMED)?;
    let local: VolumeProfile = serde_json::from_slice(&sealed_bytes(manifest, 16_384)?)?;
    let key = sealed_bytes(key, 32)?.as_slice().try_into()?;
    ensure!(
        local.version == 1 && local.ticket == ticket && key != [0; 32],
        UNCONFIRMED
    );
    let quota = QuotaChannel {
        key,
        socket: UnixDatagram::from(quota),
    };
    let producers = HostStorageProducers::stock_writer().ok_or(UNCONFIRMED)?;
    let names = roles.names()?;
    let held =
        Held::open(&local.profile, names, fds, local.stage, producers).map_err(|_| UNCONFIRMED)?;
    let directories = &held.descriptors;
    let workspace = directories.workspace.as_fd();
    directories
        .roles
        .recheck(workspace)
        .map_err(|_| UNCONFIRMED)?;
    let profile = directories.roles.profile();
    let pinned = directories.roles.pinned(workspace);
    ensure!(
        profile.scope == roles.scope
            && profile.enrollment.invocation == context.qualification.supervisor
            && directory_identity(pinned.anchor).map_err(|_| UNCONFIRMED)?
                == context.qualification.anchor,
        UNCONFIRMED
    );
    let enrollment = held.enrollment()?;
    let pin = LeasePin {
        assignment: Assignment {
            enrollment: profile.enrollment,
            allocation: local.allocation,
            scope: profile.scope,
            limits: profile.limits,
        },
        lease: context.activation.lease,
        generation: context.activation.generation,
    };
    let epoch = WriterEpoch {
        number: context.activation.epoch,
        binding: profile.enrollment.binding,
    };
    let journal = LocalJournal::new(&pin, local.facts, epoch, quota);
    let volume = held.volume();
    let mut modes = vec![
        (workspace, ModeRole::Private),
        (pinned.anchor, ModeRole::Anchor),
    ];
    modes.extend(pinned.runtime.map(|(_, fd)| (fd, ModeRole::Private)));
    let issuer = SupervisorIssuer {
        journal: &journal,
        volume: &volume,
        modes: &modes,
    };
    let factory = StorageFactory::open(
        profile,
        pinned,
        &issuer,
        Some(held.producers.allocator.as_ref()),
    )
    .map_err(|_| UNCONFIRMED)?;
    let authority = factory.authority(local.allocation)?;
    let native = PinnedEnrollment {
        enrollment: &enrollment,
        filesystem: held.filesystem(enrollment.scope)?,
        golden: PinnedDirectory::inspect(held.golden.as_fd()).map_err(|_| UNCONFIRMED)?,
        workspace_image: held.image(0),
        golden_image: held.image(1),
        authority: Some(&authority),
        metadata: Some(factory.metadata_observer()),
        trim_policy: Some(held.producers.trim.as_ref()),
    };
    serve_effects(
        socket,
        service,
        roles,
        context,
        &NativeStart {
            enrollment: &native,
            journal: &journal,
            pin,
            facts: local.facts,
            epoch,
        },
        by,
    )
}

fn sealed_bytes(fd: OwnedFd, maximum: usize) -> Result<Vec<u8>> {
    let stat = fs::fstat(&fd)?;
    let size: usize = stat.st_size.try_into()?;
    let flags = fs::fcntl_getfl(&fd)?;
    ensure!(
        (1..=maximum).contains(&size)
            && FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
            && !flags.intersects(OFlags::PATH | OFlags::ACCMODE)
            && fs::fcntl_get_seals(&fd)?
                .contains(SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL),
        UNCONFIRMED
    );
    let mut bytes = vec![0; size];
    File::from(fd).read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}
