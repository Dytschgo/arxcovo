//! Descriptor-only provisioning on the manager's private channels.
//! The helper constructs its native authority here, after dropping credentials.
#![forbid(unsafe_code)]

use super::super::HostStorageProducers;
use super::{
    effect_wire::{Activation, Context},
    local_journal::LocalJournal,
    manager,
    operations::NativeStart,
    operations::immutable_size,
    peer::{LivePeer, current_writer},
    worker::{NamedRoles, serve_effects},
};
use crate::vm::{
    Id,
    linux_storage::{
        clone::{
            enrollment::outer_access,
            writer::{Allocation, ClaimScope, Denied, WriterEpoch},
        },
        native::{
            directory_identity,
            effects::owner_authority::contract::{Assignment, LeasePin},
            installed::{ProfilePins, StorageFactory, StorageProfile, UNCONFIRMED},
            lease::{
                GrantFacts, ModeRole, QuotaChannel, SupervisorIssuer, VolumeFacts, VolumeProbe,
            },
        },
    },
};
use anyhow::{Result, ensure};
use rustix::{
    fs::{self, FileType, OFlags},
    net::{self, AddressFamily, SocketType, sockopt},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
pub(in super::super) struct Ticket {
    pub(super) supervisor: Id,
    pub(super) helper: Id,
    pub(super) scope: Id,
    pub(super) activation: Activation,
}

impl Ticket {
    pub(in super::super) fn matches(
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
pub(super) enum ResourceCommand {
    BoundObserver {
        setup: Box<super::pair::Setup>,
    },
    RetireAdmission {
        bound: super::pair::Bound,
    },
    CloneMedia {
        bound: super::pair::Bound,
    },
    Reconcile {
        supervisor: Id,
        challenge: Id,
    },
    Provision {
        ticket: Ticket,
        allocation: Option<Allocation>,
    },
    ScopeRoles {
        supervisor: Id,
        scope: Id,
        challenge: Id,
    },
    Revoke {
        ticket: Ticket,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Revoked {
    pub(super) ticket: Ticket,
    pub(super) observer_drained: bool,
    pub(super) references_closed: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reconciled {
    pub(super) supervisor: Id,
    pub(super) challenge: Id,
    pub(super) previous_leases_revoked: bool,
    pub(super) observers_drained: bool,
    pub(super) references_closed: bool,
}

pub(super) struct ResourcePort<'a> {
    socket: BorrowedFd<'a>,
    peer: LivePeer,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RoleReply {
    pub(super) supervisor: Id,
    pub(super) scope: Id,
    pub(super) challenge: Id,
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

    pub(super) fn observer(
        &self,
        setup: &super::pair::Setup,
        fds: [BorrowedFd<'_>; 2],
        by: Instant,
    ) -> Result<super::pair::Ack> {
        self.peer.check()?;
        manager::send_record(
            &self.socket,
            &ResourceCommand::BoundObserver {
                setup: Box::new(*setup),
            },
            &fds,
            by,
        )?;
        let (ack, []): (super::pair::Ack, _) = manager::receive(&self.socket, &self.peer, by)?;
        Ok(ack)
    }

    pub(super) fn retire_admission(&self, bound: &super::pair::Bound, by: Instant) -> Result<()> {
        self.peer.check()?;
        manager::send_record(
            &self.socket,
            &ResourceCommand::RetireAdmission { bound: *bound },
            &[],
            by,
        )?;
        let (reply, []): (super::pair::Ack, _) = manager::receive(&self.socket, &self.peer, by)?;
        ensure!(
            reply == super::pair::Ack::Retired { bound: *bound },
            UNCONFIRMED
        );
        Ok(())
    }

    pub(super) fn media(
        &self,
        bound: &super::pair::Bound,
        by: Instant,
    ) -> Result<(super::media::Manifest, [OwnedFd; 3])> {
        self.peer.check()?;
        manager::send_record(
            &self.socket,
            &ResourceCommand::CloneMedia { bound: *bound },
            &[],
            by,
        )?;
        let (reply, files): (super::media::Manifest, [OwnedFd; 3]) =
            manager::receive(&self.socket, &self.peer, by)?;
        ensure!(
            reply.ticket == bound.ticket && reply.allocation == bound.allocation,
            UNCONFIRMED
        );
        Ok((reply, files))
    }

    pub(super) fn provision(
        &self,
        ticket: Ticket,
        scope: ClaimScope,
        allocation: Option<Allocation>,
        by: Instant,
    ) -> Result<ScopedResources> {
        self.peer.check()?;
        manager::send_record(
            &self.socket,
            &ResourceCommand::Provision { ticket, allocation },
            &[],
            by,
        )?;
        let (actual, descriptors): (Ticket, [OwnedFd; ROLE_COUNT]) =
            manager::receive(&self.socket, &self.peer, by)?;
        ensure!(actual == ticket, UNCONFIRMED);
        let bundle = ScopedResources::check(ticket, scope, descriptors)?;
        ensure!(bundle.local.allocation == allocation, UNCONFIRMED);
        ensure!(
            (
                bundle.observer.credentials.pid,
                bundle.observer.credentials.uid,
                bundle.observer.credentials.gid
            ) == (
                self.peer.credentials.pid,
                self.peer.credentials.uid,
                self.peer.credentials.gid
            ) && fd_identity(&bundle.volume)? != fd_identity(&self.socket)?,
            UNCONFIRMED
        );
        Ok(bundle)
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

    pub(super) fn scope_roles(
        &self,
        supervisor: Id,
        scope: Id,
        runtime: bool,
        by: Instant,
    ) -> Result<(OwnedFd, Option<OwnedFd>)> {
        let challenge = manager::challenge()?;
        manager::send_record(
            &self.socket,
            &ResourceCommand::ScopeRoles {
                supervisor,
                scope,
                challenge,
            },
            &[],
            by,
        )?;
        let (proof, mut roles): (RoleReply, _) =
            manager::receive_record(&self.socket, &self.peer, 2, by)?;
        ensure!(
            (proof.supervisor, proof.scope, proof.challenge) == (supervisor, scope, challenge)
                && roles.len() == 1 + usize::from(runtime),
            UNCONFIRMED
        );
        let optional = if runtime { roles.pop() } else { None };
        Ok((roles.pop().ok_or(UNCONFIRMED)?, optional))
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

pub(super) const ROLE_COUNT: usize = 5;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScopedProfile {
    pub(super) version: u8,
    pub(super) ticket: Ticket,
    pub(super) profile: ProfilePins,
    pub(super) allocation: Option<Allocation>,
    pub(super) facts: GrantFacts,
    pub(super) volume_socket: (u64, u64),
    pub(super) quota_socket: (u64, u64),
    pub(super) metadata_margin_bytes: u64,
    pub(super) quota_key_sha256: [u8; 32],
}

/// Only the outer directory identity, separate observation and quota
/// sockets, and two sealed data records cross the provisioning boundary.
/// Backing images, loop devices, golden and state remain with provisioning.
pub(super) struct ScopedResources {
    outer: OwnedFd,
    volume: OwnedFd,
    quota: OwnedFd,
    key: OwnedFd,
    manifest: OwnedFd,
    observer: LivePeer,
    local: ScopedProfile,
}

pub(super) fn fd_identity(fd: &impl AsFd) -> Result<(u64, u64)> {
    let stat = fs::fstat(fd)?;
    Ok((stat.st_dev, stat.st_ino))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Prepared {
    pub(in super::super) ticket: Ticket,
    pub(in super::super) profile: ProfilePins,
    pub(in super::super) allocation: Option<Allocation>,
    pub(in super::super) facts: GrantFacts,
    pub(in super::super) metadata_margin_bytes: u64,
}

impl ScopedResources {
    pub(super) fn prepared(&self) -> Prepared {
        Prepared {
            ticket: self.local.ticket,
            profile: self.local.profile,
            allocation: self.local.allocation,
            facts: self.local.facts,
            metadata_margin_bytes: self.local.metadata_margin_bytes,
        }
    }

    fn check(ticket: Ticket, scope: ClaimScope, fds: [OwnedFd; ROLE_COUNT]) -> Result<Self> {
        let [outer, volume, quota, key, manifest] = fds;
        let local: ScopedProfile = serde_json::from_slice(&sealed_bytes(&manifest, 16_384)?)?;
        let profile = StorageProfile::from_pins(&local.profile).map_err(|_| UNCONFIRMED)?;
        ensure!(
            local.version == 1
                && local.ticket == ticket
                && ticket.scope == scope.id
                && profile.scope == scope
                && profile.enrollment.invocation == ticket.supervisor
                && path_only_outer(&outer, profile.enrollment.outer)?,
            UNCONFIRMED
        );
        let observer = manager::root_peer(&volume)?;
        ensure!(
            sockopt::socket_domain(&quota)? == AddressFamily::UNIX
                && sockopt::socket_type(&quota)? == SocketType::DGRAM
                && !sockopt::socket_acceptconn(&quota)?
                && net::getpeername(&quota)?.is_some()
                && fd_identity(&quota)? == local.quota_socket
                && fd_identity(&volume)? == local.volume_socket
                && local.quota_socket != local.volume_socket,
            UNCONFIRMED
        );
        let secret: [u8; 32] = sealed_bytes(&key, 32)?
            .try_into()
            .map_err(|_| UNCONFIRMED)?;
        let digest: [u8; 32] = Sha256::digest(secret).into();
        ensure!(
            secret != [0; 32] && digest == local.quota_key_sha256,
            UNCONFIRMED
        );
        Ok(Self {
            outer,
            volume,
            quota,
            key,
            manifest,
            observer,
            local,
        })
    }

    pub(super) fn rights(&self) -> [BorrowedFd<'_>; ROLE_COUNT] {
        [
            self.outer.as_fd(),
            self.volume.as_fd(),
            self.quota.as_fd(),
            self.key.as_fd(),
            self.manifest.as_fd(),
        ]
    }
}

fn path_only_outer(
    fd: &OwnedFd,
    expected: crate::vm::linux_storage::DirectoryIdentity,
) -> Result<bool> {
    Ok(fs::fcntl_getfl(fd)?.contains(OFlags::PATH)
        && FileType::from_raw_mode(fs::fstat(fd)?.st_mode) == FileType::Directory
        && directory_identity(fd.as_fd()).map_err(|_| UNCONFIRMED)? == expected)
}

fn reopen_outer(
    outer: &OwnedFd,
    expected: crate::vm::linux_storage::DirectoryIdentity,
) -> Result<OwnedFd> {
    let reopened = fs::openat(
        outer,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        fs::Mode::empty(),
    )?;
    ensure!(
        directory_identity(reopened.as_fd()).map_err(|_| UNCONFIRMED)? == expected,
        UNCONFIRMED
    );
    Ok(reopened)
}

fn reopen_enrolled_outer(
    outer: &OwnedFd,
    expected: crate::vm::linux_storage::DirectoryIdentity,
    primary_gid: u32,
) -> Result<OwnedFd> {
    let reopened = reopen_outer(outer, expected)?;
    let stat = fs::fstat(&reopened)?;
    ensure!(
        outer_access(reopened.as_fd(), &stat, primary_gid),
        UNCONFIRMED
    );
    Ok(reopened)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Observe {
    pub(super) ticket: Ticket,
    pub(super) nonce: Id,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sample {
    pub(super) ticket: Ticket,
    pub(super) nonce: Id,
    pub(super) facts: VolumeFacts,
}

struct ScopedVolume<'a> {
    ticket: Ticket,
    socket: &'a OwnedFd,
    peer: &'a LivePeer,
    journal: &'a LocalJournal,
}

impl VolumeProbe for ScopedVolume<'_> {
    fn observe(&self) -> Result<VolumeFacts, Denied> {
        self.sample().map_err(|_| UNCONFIRMED)
    }
}

impl ScopedVolume<'_> {
    fn sample(&self) -> Result<VolumeFacts> {
        let by = self.journal.deadline()?;
        let nonce = manager::challenge()?;
        manager::send_record(
            self.socket,
            &Observe {
                ticket: self.ticket,
                nonce,
            },
            &[],
            by,
        )?;
        let (sample, []): (Sample, _) = manager::receive(self.socket, self.peer, by)?;
        ensure!(
            sample.ticket == self.ticket && sample.nonce == nonce,
            UNCONFIRMED
        );
        Ok(sample.facts)
    }
}

pub(super) fn serve(
    ticket: Ticket,
    fds: Vec<OwnedFd>,
    (socket, service): (&OwnedFd, &LivePeer),
    roles: &NamedRoles,
    setup: (&OwnedFd, &LivePeer),
    context: Context<'_>,
    by: Instant,
) -> Result<()> {
    ensure!(
        ticket.matches(
            context.qualification.supervisor,
            context.qualification.helper,
            roles.scope.id,
            context.activation
        ),
        UNCONFIRMED
    );
    let ScopedResources {
        outer,
        volume,
        quota,
        key,
        observer,
        local,
        ..
    } = ScopedResources::check(
        ticket,
        roles.scope,
        fds.try_into().map_err(|_| UNCONFIRMED)?,
    )?;
    let key: [u8; 32] = sealed_bytes(&key, 32)?
        .try_into()
        .map_err(|_| UNCONFIRMED)?;
    let quota = QuotaChannel {
        key,
        socket: UnixDatagram::from(quota),
    };
    let profile = StorageProfile::from_pins(&local.profile).map_err(|_| UNCONFIRMED)?;
    ensure!(
        current_writer()? == (local.profile.owner, roles.scope.gid),
        UNCONFIRMED
    );
    let enrollment = profile.enrollment;
    let outer = reopen_enrolled_outer(&outer, enrollment.outer, enrollment.primary_gid)?;
    let allocator = HostStorageProducers::stock_writer(outer.as_fd(), local.metadata_margin_bytes)
        .ok_or(UNCONFIRMED)?;
    let pinned = roles.pinned(outer.as_fd());
    ensure!(
        directory_identity(pinned.workspace).map_err(|_| UNCONFIRMED)? == enrollment.workspace
            && directory_identity(pinned.anchor).map_err(|_| UNCONFIRMED)?
                == context.qualification.anchor,
        UNCONFIRMED
    );
    let pin = LeasePin {
        assignment: Assignment {
            enrollment,
            allocation: local.allocation,
            scope: profile.scope,
            limits: profile.limits,
        },
        lease: context.activation.lease,
        generation: context.activation.generation,
    };
    let epoch = WriterEpoch {
        number: context.activation.epoch,
        binding: enrollment.binding,
    };
    let journal = LocalJournal::new(&pin, local.facts, epoch, quota);
    let volume = ScopedVolume {
        ticket,
        socket: &volume,
        peer: &observer,
        journal: &journal,
    };
    let mut modes = vec![
        (pinned.workspace, ModeRole::Private),
        (pinned.anchor, ModeRole::Anchor),
    ];
    modes.extend(pinned.runtime.map(|(_, fd)| (fd, ModeRole::Private)));
    let issuer = SupervisorIssuer {
        journal: &journal,
        volume: &volume,
        modes: &modes,
    };
    let factory = StorageFactory::open(&profile, pinned, &issuer, Some(&allocator))
        .map_err(|_| UNCONFIRMED)?;
    let authority = factory.authority(local.allocation)?;
    serve_effects(
        socket,
        service,
        roles,
        context,
        (setup.0, setup.1, &local.profile),
        &NativeStart {
            authority: &authority,
            journal: &journal,
            pin,
            facts: local.facts,
            epoch,
        },
        by,
    )
}

pub(super) fn sealed_bytes(fd: &OwnedFd, maximum: usize) -> Result<Vec<u8>> {
    let size: usize = immutable_size(fd)?.try_into()?;
    ensure!((1..=maximum).contains(&size), UNCONFIRMED);
    let mut bytes = vec![0; size];
    File::from(fd.try_clone()?).read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests;
