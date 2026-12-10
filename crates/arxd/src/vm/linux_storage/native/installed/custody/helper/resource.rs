//! Descriptor-only provisioning on the manager's private channels.
//! The helper constructs its native authority here, after dropping credentials.
#![forbid(unsafe_code)]

use super::super::HostStorageProducers;
use super::{
    effect_wire::{Activation, Context},
    local_journal::LocalJournal,
    manager,
    operations::NativeStart,
    operations::validate_sealed,
    peer::LivePeer,
    worker::{NamedRoles, serve_effects},
};
use crate::vm::{
    Id,
    linux_storage::{
        clone::writer::{Allocation, ClaimScope, Denied, WriterEpoch},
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
    Reconcile {
        supervisor: Id,
        challenge: Id,
    },
    Provision {
        ticket: Ticket,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleReply {
    supervisor: Id,
    scope: Id,
    challenge: Id,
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

    pub(super) fn provision(
        &self,
        ticket: Ticket,
        scope: ClaimScope,
        by: Instant,
    ) -> Result<ScopedResources> {
        self.peer.check()?;
        manager::send_record(
            &self.socket,
            &ResourceCommand::Provision { ticket },
            &[],
            by,
        )?;
        let (actual, descriptors): (Ticket, [OwnedFd; ROLE_COUNT]) =
            manager::receive(&self.socket, &self.peer, by)?;
        ensure!(actual == ticket, UNCONFIRMED);
        let bundle = ScopedResources::check(ticket, scope, descriptors)?;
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

#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(deny_unknown_fields)]
struct ScopedProfile {
    version: u8,
    ticket: Ticket,
    profile: ProfilePins,
    allocation: Option<Allocation>,
    facts: GrantFacts,
    volume_socket: (u64, u64),
    quota_socket: (u64, u64),
    quota_key_sha256: [u8; 32],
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

fn fd_identity(fd: &impl AsFd) -> Result<(u64, u64)> {
    let stat = fs::fstat(fd)?;
    Ok((stat.st_dev, stat.st_ino))
}

impl ScopedResources {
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

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct Observe {
    ticket: Ticket,
    nonce: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    ticket: Ticket,
    nonce: Id,
    facts: VolumeFacts,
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
    let producers = HostStorageProducers::stock_writer().ok_or(UNCONFIRMED)?;
    let profile = StorageProfile::from_pins(&local.profile).map_err(|_| UNCONFIRMED)?;
    let pinned = roles.pinned(outer.as_fd());
    ensure!(
        directory_identity(pinned.workspace).map_err(|_| UNCONFIRMED)?
            == profile.enrollment.workspace
            && directory_identity(pinned.anchor).map_err(|_| UNCONFIRMED)?
                == context.qualification.anchor,
        UNCONFIRMED
    );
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
    let factory = StorageFactory::open(
        &profile,
        pinned,
        &issuer,
        Some(producers.allocator.as_ref()),
    )
    .map_err(|_| UNCONFIRMED)?;
    let authority = factory.authority(local.allocation)?;
    serve_effects(
        socket,
        service,
        roles,
        context,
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

fn sealed_bytes(fd: &OwnedFd, maximum: usize) -> Result<Vec<u8>> {
    let size: usize = fs::fstat(fd)?.st_size.try_into()?;
    ensure!((1..=maximum).contains(&size), UNCONFIRMED);
    validate_sealed(fd, size.try_into()?)?;
    let mut bytes = vec![0; size];
    File::from(fd.try_clone()?).read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::linux_storage::clone::writer::ClaimAllocation;

    #[test]
    fn outer_role_accepts_only_the_pinned_nonreadable_directory() {
        let temp = crate::service::application::tests::private_temp();
        let flags = OFlags::DIRECTORY | OFlags::CLOEXEC;
        let open = |path, mode| fs::open(path, flags | mode, fs::Mode::empty()).unwrap();
        let read = open(temp.path(), OFlags::RDONLY);
        let pinned = directory_identity(read.as_fd()).unwrap();
        let path = open(temp.path(), OFlags::PATH);
        assert!(path_only_outer(&path, pinned).unwrap());
        assert!(!path_only_outer(&read, pinned).unwrap());
        assert_eq!(
            rustix::io::read(&path, &mut [0; 1]),
            Err(rustix::io::Errno::BADF)
        );
        let other = crate::service::application::tests::private_temp();
        assert!(!path_only_outer(&open(other.path(), OFlags::PATH), pinned).unwrap());
        let backing = File::open("/dev/null").unwrap().into();
        assert!(!path_only_outer(&backing, pinned).unwrap());
    }

    #[test]
    fn vm_bundle_serializes_one_scope_and_refuses_a_probe_manifest() {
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
        let local = ScopedProfile {
            version: 1,
            ticket: Ticket {
                supervisor: profile.invocation,
                helper: [11; 16],
                scope: vm,
                activation: Activation {
                    epoch: 2,
                    lease: [12; 16],
                    generation: 1,
                    previous_boot: None,
                },
            },
            profile,
            allocation: None,
            facts: GrantFacts {
                unlinked_bytes: 0,
                reserved_bytes: 0,
                live_inodes: 1,
                peak: ClaimAllocation {
                    live_objects: 4,
                    charged_bytes: 4096,
                },
                legacy_mounts: [1, 2],
                backing: [13; 16],
            },
            volume_socket: (1, 2),
            quota_socket: (1, 3),
            quota_key_sha256: [14; 32],
        };
        let mut manifest = serde_json::to_value(local).unwrap();
        assert_eq!(
            serde_json::from_value::<ScopedProfile>(manifest.clone())
                .unwrap()
                .profile
                .scope
                .0,
            vm
        );
        assert!(manifest.get("stage").is_none() && manifest.get("designated_probe").is_none());
        manifest["designated_probe"] = serde_json::json!(([31; 16], 2002, [32; 16]));
        assert!(serde_json::from_value::<ScopedProfile>(manifest).is_err());
    }
}
