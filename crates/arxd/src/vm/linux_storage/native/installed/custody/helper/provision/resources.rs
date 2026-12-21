//! Root side of ResourcePort. All transitions are serialized with volume
//! samples. Lost or malformed packets drop the entire lease, including both
//! observer control endpoints.
#![forbid(unsafe_code)]

use super::{
    Allocation, ClaimScope, Id, LivePeer, ProfilePins, Storage, StorageProfile, TIMEOUT,
    UNCONFIRMED, activation, child, copy_media, descriptors, manager, media,
    observer::{self, Observer},
    observer_name,
    pair::{self, Ack, Bound, Setup},
    resource::{self, ResourceCommand, ScopedProfile, Ticket, fd_identity},
    responder::systemd,
    seal_record,
    stock::{channel, observer::Grant},
};
use crate::vm::{
    linux_storage::{
        UNKNOWN,
        clone::writer::ClaimAllocation,
        native::{
            effects::owner_authority::contract::Assignment,
            installed::{DirectoryPins, KernelVolume},
            lease::{GrantFacts, VolumeFacts, VolumeProbe, require_volume},
            provisioning::mounts::{MountSource, QuotaViewPin},
            stock::trim::StockTrimPolicy,
        },
    },
    paths::ArtifactPin,
};
use anyhow::{Result, ensure};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{self, Mode, OFlags},
    net::UCred,
    process::{Gid, Pid, Uid},
};
use std::{
    fs::File,
    io::Read,
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixDatagram,
    },
    sync::Arc,
    time::Instant,
};

pub(super) fn owner_peer(pid: Pid, owner: (u32, u32)) -> Result<LivePeer> {
    LivePeer::pin(UCred {
        pid,
        uid: Uid::from_raw(owner.0),
        gid: Gid::from_raw(owner.1),
    })
}

pub(super) fn run(socket: OwnedFd, storage: &Storage) -> Result<()> {
    let by = Instant::now() + TIMEOUT;
    let peer = channel::writer_peer(storage.pins.writer_manager, by)?;
    let (record, mut fds): (
        crate::service::linux_test_installed::launch::observer::Record,
        _,
    ) = manager::receive_record(&socket, &peer, 1, by)?;
    let reader = record.receive(&mut fds, 0)?.ok_or(UNCONFIRMED)?;
    let main = storage.inventory.main;
    reader.authenticate(
        Pid::from_raw(i32::try_from(main)?).ok_or(UNCONFIRMED)?,
        storage.profile.invocation,
        super::super::peer::start_ticks(&format!("/proc/{main}"))?,
    )?;
    storage
        .reader
        .set(Arc::new(reader))
        .map_err(|_| UNCONFIRMED)?;
    let mut session = Session::new(storage.profile.invocation);
    loop {
        if session.volume_ready(&socket, &peer)? {
            session.sample(storage, Instant::now() + TIMEOUT)?;
        } else {
            session.command(storage, &socket, &peer, Instant::now() + TIMEOUT)?;
        }
    }
}

pub(super) trait Host {
    fn reconcile(&self, by: Instant) -> Result<()>;
    fn roles(&self, scope: Id) -> Result<Vec<OwnedFd>>;
    fn writer(&self, ticket: Ticket, by: Instant) -> Result<(ProfilePins, LivePeer)>;
    fn outer(&self) -> Result<OwnedFd>;
    fn view(&self) -> Result<(DirectoryPins, OwnedFd)>;
    fn margin(&self) -> u64;
    fn launch(&self, grant: &mut Grant, by: Instant) -> Result<Observer>;
    fn drain(&self, observer: Observer, by: Instant) -> Result<()>;
    fn exited(&self, writer: &LivePeer, by: Instant) -> Result<()>;
    fn volume(&self) -> Result<VolumeFacts>;
    fn media(&self, bound: Bound, by: Instant) -> Result<(media::Manifest, [OwnedFd; 3])>;
}

impl Host for Storage {
    fn reconcile(&self, by: Instant) -> Result<()> {
        // The writer manager sweeps the writer units under its exclusive
        // manifest lock first. Never acknowledge a still populated unit.
        for scope in &self.enrollment.scopes {
            let id = ClaimScope::from(scope.claim).id;
            let writer = systemd::unit(&scope.unit, by)?;
            // Only the writer manager authenticates a failed predecessor.
            // Here independently require drained kernel resources.
            ensure!(writer.settled(), UNCONFIRMED);
            for bound in [false, true] {
                let name = observer_name(id, bound);
                // An observer that refused on its way out stays failed until its next
                // start. That is as settled as inactive once it is drained.
                systemd::require_ended(
                    &systemd::unit(&name, by)?,
                    systemd::Unit::settled,
                    || systemd::request_stop(&name, by),
                    || systemd::unit(&name, by),
                )?;
            }
        }
        Ok(())
    }
    fn roles(&self, scope: Id) -> Result<Vec<OwnedFd>> {
        self.roles(scope)
    }
    fn writer(&self, ticket: Ticket, by: Instant) -> Result<(ProfilePins, LivePeer)> {
        let profile = self.selected(ticket.scope)?;
        let unit = systemd::unit(&self.scope(ticket.scope)?.unit, by)?;
        ensure!(unit.invocation == ticket.helper, UNCONFIRMED);
        let peer = owner_peer(unit.pid.ok_or(UNCONFIRMED)?, profile.owner)?;
        unit.process(
            &peer,
            &systemd::installed_executable()?,
            Some((profile.owner, profile.scope.1)),
            None,
        )?;
        Ok((profile, peer))
    }
    fn outer(&self) -> Result<OwnedFd> {
        Ok(fs::openat(
            &self.outer,
            c".",
            OFlags::PATH | OFlags::CLOEXEC | OFlags::DIRECTORY,
            Mode::empty(),
        )?)
    }
    fn view(&self) -> Result<(DirectoryPins, OwnedFd)> {
        Ok((
            observer::view(&self.pins.quota_view),
            self.view.try_clone()?,
        ))
    }
    fn margin(&self) -> u64 {
        self.pins.metadata_margin_bytes
    }
    fn launch(&self, grant: &mut Grant, by: Instant) -> Result<Observer> {
        Observer::start(self, grant, by)
    }
    fn drain(&self, observer: Observer, by: Instant) -> Result<()> {
        observer.drain(by)
    }
    fn exited(&self, writer: &LivePeer, by: Instant) -> Result<()> {
        writer.wait_exited(by)
    }
    fn volume(&self) -> Result<VolumeFacts> {
        let inventory = Arc::clone(&self.inventory);
        let pins = &self.pins;
        let trim = StockTrimPolicy::new(
            (
                StorageProfile::from_pins(&self.profile)
                    .map_err(|_| UNCONFIRMED)?
                    .enrollment
                    .workspace,
                pins.workspace_path.clone(),
            ),
            pins.trim.mount_unit.clone(),
            pins.trim.unit_sha256,
            pins.authority_revision,
            MountSource::open(rustix::process::getpid()).map_err(|_| UNCONFIRMED)?,
            (
                self.view.try_clone()?,
                QuotaViewPin {
                    identity: descriptors::directory(&pins.quota_view),
                    path: pins.quota_view.path.clone(),
                },
            ),
            move || inventory.subjects().map_err(|_| UNKNOWN),
        )
        .map_err(|_| UNCONFIRMED)?
        .with_cache(self.trim_cache.clone())
        .for_supervisor(Arc::clone(self.reader.get().ok_or(UNCONFIRMED)?));
        Ok(KernelVolume {
            workspace: self.workspace.as_fd(),
            outer: self.outer.as_fd(),
            state: self.state.as_fd(),
            backing: self.backing[0].as_fd(),
            loop_device: self.device.as_fd(),
            trim: &trim,
            trim_revision: pins.authority_revision,
        }
        .observe()?)
    }
    fn media(&self, bound: Bound, by: Instant) -> Result<(media::Manifest, [OwnedFd; 3])> {
        let record = child(&self.golden, "clone-media.json", OFlags::empty())?;
        let st = fs::fstat(&record)?;
        ensure!(
            fs::FileType::from_raw_mode(st.st_mode) == fs::FileType::RegularFile
                && st.st_uid == 0
                && st.st_mode & 0o6022 == 0
                && st.st_nlink == 1,
            UNCONFIRMED
        );
        let mut bytes = Vec::new();
        ensure!(
            File::from(record).take(4097).read_to_end(&mut bytes)? <= 4096,
            UNCONFIRMED
        );
        let [seed, disk]: [ArtifactPin; 2] = serde_json::from_slice(&bytes)?;
        let golden = self.pins.golden_media;
        let pins = [seed, golden[1], disk];
        let files = [
            copy_media(&self.golden, "seed.iso", seed, by)?,
            copy_media(&self.golden, "vars.fd", golden[1], by)?,
            copy_media(&self.golden, "linked.qcow2", disk, by)?,
        ];
        Ok((
            media::Manifest {
                ticket: bound.ticket,
                allocation: bound.allocation,
                golden,
                pins,
            },
            files,
        ))
    }
}

struct Lease {
    ticket: Ticket,
    profile: ProfilePins,
    helper: LivePeer,
    volume: Option<OwnedFd>,
    admission: Option<Observer>,
    bound: Option<(Bound, Observer)>,
    may_bind: bool,
    media_sent: bool,
}

pub(super) struct Session {
    supervisor: Id,
    swept: bool,
    scope: Option<Id>,
    active: Option<Lease>,
}

impl Session {
    pub(super) fn new(supervisor: Id) -> Self {
        Self {
            supervisor,
            swept: false,
            scope: None,
            active: None,
        }
    }

    fn volume_ready(&mut self, socket: &OwnedFd, peer: &LivePeer) -> Result<bool> {
        let Some(lease) = self.active.as_mut() else {
            peer.wait_for_request(socket)?;
            return Ok(false);
        };
        let Some(volume) = lease.volume.as_ref() else {
            peer.wait_for_request(socket)?;
            return Ok(false);
        };
        let mut fds = [
            PollFd::new(socket, PollFlags::IN),
            PollFd::new(&peer.pidfd, PollFlags::IN),
            PollFd::new(volume, PollFlags::IN),
        ];
        poll(&mut fds, None)?;
        ensure!(fds[1].revents().is_empty(), UNCONFIRMED);
        if fds[0].revents().contains(PollFlags::IN) {
            return Ok(false);
        }
        if fds[2].revents().contains(PollFlags::HUP) {
            lease.volume = None;
            peer.wait_for_request(socket)?;
            return Ok(false);
        }
        ensure!(fds[2].revents() == PollFlags::IN, UNCONFIRMED);
        Ok(true)
    }

    pub(super) fn sample(&self, host: &impl Host, by: Instant) -> Result<()> {
        let lease = self.active.as_ref().ok_or(UNCONFIRMED)?;
        let socket = lease.volume.as_ref().ok_or(UNCONFIRMED)?;
        let (request, []): (resource::Observe, _) = manager::receive(socket, &lease.helper, by)?;
        ensure!(
            request.ticket == lease.ticket && request.nonce != [0; 16],
            UNCONFIRMED
        );
        let reply = resource::Sample {
            ticket: lease.ticket,
            nonce: request.nonce,
            facts: host.volume()?,
        };
        lease.helper.check()?;
        manager::send_record(socket, &reply, &[], by)
    }

    pub(super) fn command(
        &mut self,
        host: &impl Host,
        socket: &OwnedFd,
        peer: &LivePeer,
        by: Instant,
    ) -> Result<()> {
        let (command, fds): (ResourceCommand, _) = manager::receive_record(socket, peer, 2, by)?;
        ensure!(
            fds.len()
                == if matches!(&command, ResourceCommand::BoundObserver { .. }) {
                    2
                } else {
                    0
                },
            UNCONFIRMED
        );
        match command {
            ResourceCommand::Reconcile {
                supervisor,
                challenge,
            } => {
                ensure!(
                    supervisor == self.supervisor && challenge != [0; 16] && self.active.is_none(),
                    UNCONFIRMED
                );
                host.reconcile(by)?;
                self.scope = None;
                self.swept = true;
                manager::send_record(
                    socket,
                    &resource::Reconciled {
                        supervisor,
                        challenge,
                        previous_leases_revoked: true,
                        observers_drained: true,
                        references_closed: true,
                    },
                    &[],
                    by,
                )
            }
            ResourceCommand::ScopeRoles {
                supervisor,
                scope,
                challenge,
            } => {
                ensure!(
                    self.swept
                        && self.active.is_none()
                        && supervisor == self.supervisor
                        && scope != [0; 16]
                        && challenge != [0; 16],
                    UNCONFIRMED
                );
                let roles = host.roles(scope)?;
                ensure!((1..=2).contains(&roles.len()), UNCONFIRMED);
                self.scope = Some(scope);
                peer.check()?;
                manager::send_record(
                    socket,
                    &resource::RoleReply {
                        supervisor,
                        scope,
                        challenge,
                    },
                    &roles.iter().map(AsFd::as_fd).collect::<Vec<_>>(),
                    by,
                )
            }
            ResourceCommand::Provision { ticket, allocation } => {
                ensure!(
                    ticket.supervisor == self.supervisor
                        && ticket.helper != [0; 16]
                        && self.scope.take() == Some(ticket.scope)
                        && self.active.is_none(),
                    UNCONFIRMED
                );
                ticket.activation.validate()?;
                let (lease, rights) = Lease::open(host, ticket, allocation, by)?;
                self.active = Some(lease);
                peer.check()?;
                manager::send_record(socket, &ticket, &rights.each_ref().map(AsFd::as_fd), by)
            }
            ResourceCommand::BoundObserver { setup } => {
                let lease = self.active.as_mut().ok_or(UNCONFIRMED)?;
                let bound = setup.bound;
                ensure!(
                    lease.may_bind
                        && lease.ticket == bound.ticket
                        && lease.profile == setup.profile
                        && lease.bound.is_none(),
                    UNCONFIRMED
                );
                lease.helper.check()?;
                let rights = fds.try_into().map_err(|_| UNCONFIRMED)?;
                let (observer, None) = launch(
                    host,
                    lease.ticket,
                    lease.profile,
                    Some(bound.allocation),
                    Some(*setup),
                    &rights,
                    by,
                )?
                else {
                    return Err(UNCONFIRMED.into());
                };
                lease.bound = Some((bound, observer));
                lease.may_bind = false;
                manager::send_record(socket, &Ack::Observer { setup }, &[], by)
            }
            ResourceCommand::RetireAdmission { bound } => {
                let lease = self.active.as_mut().ok_or(UNCONFIRMED)?;
                lease.check_bound(bound)?;
                host.drain(lease.admission.take().ok_or(UNCONFIRMED)?, by)?;
                manager::send_record(socket, &Ack::Retired { bound }, &[], by)
            }
            ResourceCommand::CloneMedia { bound } => {
                let lease = self.active.as_mut().ok_or(UNCONFIRMED)?;
                lease.check_bound(bound)?;
                ensure!(lease.admission.is_none() && !lease.media_sent, UNCONFIRMED);
                let (manifest, files) = host.media(bound, by)?;
                lease.media_sent = true;
                lease.check_bound(bound)?;
                peer.check()?;
                manager::send_record(socket, &manifest, &files.each_ref().map(AsFd::as_fd), by)
            }
            ResourceCommand::Revoke { ticket } => {
                let lease = self.active.take().ok_or(UNCONFIRMED)?;
                ensure!(lease.ticket == ticket, UNCONFIRMED);
                host.exited(&lease.helper, by)?;
                drop(lease.volume);
                for observer in lease
                    .admission
                    .into_iter()
                    .chain(lease.bound.map(|(_, observer)| observer))
                {
                    host.drain(observer, by)?;
                }
                manager::send_record(
                    socket,
                    &resource::Revoked {
                        ticket,
                        observer_drained: true,
                        references_closed: true,
                    },
                    &[],
                    by,
                )
            }
        }
    }
}

fn launch(
    host: &impl Host,
    ticket: Ticket,
    profile: ProfilePins,
    allocation: Option<Allocation>,
    setup: Option<Setup>,
    rights: &[OwnedFd; 2],
    by: Instant,
) -> Result<(Observer, Option<ClaimAllocation>)> {
    let (view, fd) = host.view()?;
    let mut grant = Grant {
        observer: [0; 16],
        ticket,
        profile,
        allocation,
        view,
        socket: fd_identity(&rights[0])?,
        setup,
    };
    let observer = host.launch(&mut grant, by)?;
    let usage = observer.grant(&grant, &fd, rights, by)?;
    Ok((observer, usage))
}

impl Lease {
    fn check_bound(&self, expected: Bound) -> Result<()> {
        let (bound, observer) = self.bound.as_ref().ok_or(UNCONFIRMED)?;
        ensure!(*bound == expected, UNCONFIRMED);
        self.helper.check()?;
        observer.process.check()
    }

    fn open(
        host: &impl Host,
        ticket: Ticket,
        allocation: Option<Allocation>,
        by: Instant,
    ) -> Result<(Self, [OwnedFd; resource::ROLE_COUNT])> {
        let (profile, helper) = host.writer(ticket, by)?;
        let checked = StorageProfile::from_pins(&profile).map_err(|_| UNCONFIRMED)?;
        let assignment = Assignment::new(
            checked.enrollment,
            allocation,
            checked.scope,
            checked.limits,
        )?;
        let (client, server) = UnixDatagram::pair()?;
        let (key, digest) = pair::key()?;
        let rights = [server.into(), key.try_clone()?];
        let (observer, usage) = launch(host, ticket, profile, allocation, None, &rights, by)?;
        let usage = usage.ok_or(UNCONFIRMED)?;
        let above = usage.excluding(checked.scope).ok_or(UNCONFIRMED)?;
        let volume = host.volume()?;
        // Account for the entire observed excess as reserved until the
        // observer can distinguish delayed and unlinked charges.
        let facts = GrantFacts {
            unlinked_bytes: 0,
            reserved_bytes: above.charged_bytes,
            live_inodes: usage.live_objects,
            peak: ClaimAllocation {
                live_objects: profile
                    .limits
                    .0
                    .checked_sub(checked.scope.baseline_objects)
                    .ok_or(UNCONFIRMED)?,
                charged_bytes: profile
                    .limits
                    .1
                    .checked_sub(checked.scope.baseline_bytes)
                    .ok_or(UNCONFIRMED)?,
            },
            legacy_mounts: volume.legacy_mounts,
            backing: volume.backing,
        };
        facts.require(&assignment)?;
        require_volume(&volume, &assignment, &facts)?;
        let (local, remote) = activation::pair()?;
        let manifest = ScopedProfile {
            version: 1,
            ticket,
            profile,
            allocation,
            facts,
            volume_socket: fd_identity(&remote)?,
            quota_socket: fd_identity(&client)?,
            metadata_margin_bytes: host.margin(),
            quota_key_sha256: digest,
        };
        let roles = [
            host.outer()?,
            remote,
            client.into(),
            key,
            seal_record(&manifest, 16_384)?,
        ];
        helper.check()?;
        observer.process.check()?;
        Ok((
            Self {
                ticket,
                profile,
                helper,
                volume: Some(local),
                admission: Some(observer),
                bound: None,
                may_bind: allocation.is_none()
                    && ticket.activation.cleanup.is_none()
                    && ticket.activation.previous_boot.is_none(),
                media_sent: false,
            },
            roles,
        ))
    }
}
