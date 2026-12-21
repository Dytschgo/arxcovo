//! Root-side adapter for the installer-enrolled systemd writer units.
#![forbid(unsafe_code)]

use super::{
    accept_enrolled, anchor_matches, effect_wire,
    manager::{
        self, Control, Drain, FenceProof, Launch, LaunchReply, PeerRecord, Request, ScopeRecord,
        Sweep,
    },
    peer::LivePeer,
    require_empty,
    resource::{ResourcePort, Ticket},
    stock::channel::{Client, Endpoint, Server},
    wire,
    worker::Bootstrap,
};
use crate::service::linux_test_installed::launch::observer;
use crate::{
    service::owner_unix::{WriterManagerJob, writer_manager_systemctl},
    vm::{
        Id,
        linux_storage::{
            clone::writer::ClaimScope,
            native::{
                directory_identity,
                effects::file_identity,
                installed::{UNCONFIRMED, one_component},
                resolve_directory,
            },
        },
    },
};
use anyhow::{Result, ensure};
use rustix::{
    event::PollFlags,
    fs::{self, FileType, FlockOperation, Mode, OFlags},
    net::{
        AddressFamily, RecvFlags, SocketAddrUnix, SocketFlags, SocketType, bind, listen, recv,
        socket_with, sockopt,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    ffi::{CString, OsString},
    fs::File,
    io::Read,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(super) mod systemd;
use systemd::{SERVICE_UNIT, installed_executable, request_stop, stop, unit};

const ENTRY: &str = "linux-test-writer-manager";
const MANIFEST_PARENT: &str = "/run/arxcovo";
const MANIFEST: &str = "writer-manager.v1.json";
const COMMAND: Duration = Duration::from_secs(5);

/// This manifest is generated and installed by the owner alongside the
/// private units. Neither custody nor the installing-owner helper edits it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    version: u8,
    pub(super) owner: (u32, u32),
    pub(super) workspace: PathBuf,
    pub(super) workspace_pin: (u64, (u32, u32), u64),
    pub(super) scopes: Vec<EnrolledScope>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EnrolledScope {
    pub(super) claim: ScopeRecord,
    pub(super) unit: String,
    pub(super) anchor: String,
    pub(super) runtime: Option<super::worker::RuntimePin>,
}

impl EnrolledScope {
    fn check(&self, owner: (u32, u32)) -> Result<ClaimScope> {
        let scope = ClaimScope::from(self.claim);
        // Unit names are fixed by the generator. A requested string can
        // never become a system-manager argument.
        let unit = format!(
            "arxcovo-linux-test-writer-{}.service",
            hex::encode(scope.id)
        );
        let component = |name: &str| CString::new(name).is_ok_and(|name| one_component(&name));
        ensure!(
            scope.id != [0; 16]
                && scope.anchor != [0; 16]
                && scope.gid != 0
                && scope.gid != owner.1
                && self.unit == unit
                && component(&self.anchor)
                && self
                    .runtime
                    .as_ref()
                    .is_none_or(|runtime| runtime.name != self.anchor
                        && component(&runtime.name)
                        && runtime.incarnation != [0; 16]),
            UNCONFIRMED
        );
        Ok(scope)
    }

    fn descriptors(
        &self,
        resource: &ResourcePort<'_>,
        supervisor: Id,
        workspace: (u64, (u32, u32), u64),
        owner: (u32, u32),
        by: Instant,
    ) -> Result<(OwnedFd, Option<OwnedFd>)> {
        let (anchor, runtime) = resource.scope_roles(
            supervisor,
            ClaimScope::from(self.claim).id,
            self.runtime.is_some(),
            by,
        )?;
        let identity = super::worker::pinned_directory(&anchor)?;
        ensure!(
            identity.mount == workspace.0
                && identity.device == workspace.1
                && identity.inode != workspace.2
                && anchor_matches(anchor.as_fd(), workspace.0, self.claim.into())?,
            UNCONFIRMED
        );
        if let (Some(pin), Some(fd)) = (&self.runtime, &runtime) {
            let live = super::worker::pinned_directory(fd)?;
            ensure!(
                (live.mount, live.device, live.inode) == pin.identity
                    && live.mount == workspace.0
                    && live.device == workspace.1
                    && live.inode != workspace.2
                    && live != identity
                    && file_identity(fd.as_fd(), workspace.0)
                        .map_err(|_| UNCONFIRMED)?
                        .0
                        == pin.incarnation,
                UNCONFIRMED
            );
            super::worker::require_private(fd, owner)?;
        }
        Ok((anchor, runtime))
    }
}

pub(crate) fn manager_entry(args: &[OsString]) -> Option<i32> {
    if args.first().is_none_or(|arg| arg != ENTRY) {
        return None;
    }
    Some(if args.len() == 1 {
        i32::from(run().is_err())
    } else {
        2
    })
}

pub(super) fn require_null(control: &impl AsFd, provision: &impl AsFd) -> Result<()> {
    let st = fs::fstat(control)?;
    if FileType::from_raw_mode(st.st_mode) == FileType::Socket {
        let other = fs::fstat(provision)?;
        ensure!(
            (st.st_dev, st.st_ino) == (other.st_dev, other.st_ino)
                && arxcovo_b1::net::is_unix_seqpacket(control)
                && !sockopt::socket_acceptconn(control)?
                && rustix::net::getpeername(control)?.is_some(),
            UNCONFIRMED
        );
        return Ok(());
    }
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::CharacterDevice
            && (fs::major(st.st_rdev), fs::minor(st.st_rdev)) == (1, 3),
        UNCONFIRMED
    );
    Ok(())
}

fn run() -> Result<()> {
    crate::service::owner_unix::require_owner()?;
    require_null(&std::io::stdin(), &std::io::stdout())?;
    let activation = super::provision::activation::Writer::listen()?;
    let (manifest, exclusive) = manifest(true)?;
    let executable = installed_executable()?;
    let server = Server::ready(Endpoint::Writer)?;
    let client = server.accept()?;
    let provisioning = activation.receive(Instant::now() + COMMAND)?;
    let resource = ResourcePort::from_activation(provisioning.as_fd())?;
    let (record, mut fds): (observer::Record, _) =
        manager::receive_record(&client.socket, &client.peer, 1, Instant::now() + COMMAND)?;
    let eligibility = record.receive(&mut fds, 0)?;
    ensure!(fds.is_empty() && eligibility.is_some(), UNCONFIRMED);
    let service = unit(SERVICE_UNIT, Instant::now() + COMMAND)?;
    let (supervisor_record, supervisor_image) =
        service.process(&client.peer, &executable, None, eligibility.as_ref())?;
    client.check(supervisor_record.invocation, Instant::now() + COMMAND)?;
    let reader = eligibility.as_ref().ok_or(UNCONFIRMED)?;
    client.grant(
        &provisioning,
        &reader.record(),
        &[reader.descriptor()],
        Instant::now() + COMMAND,
    )?;
    let workspace = resolve_directory(&manifest.workspace, true).map_err(|_| UNCONFIRMED)?;
    super::worker::require_private(&workspace, manifest.owner)?;
    let live = directory_identity(workspace.as_fd()).map_err(|_| UNCONFIRMED)?;
    ensure!(
        (live.mount, live.device, live.inode) == manifest.workspace_pin,
        UNCONFIRMED
    );
    let mut broker = Broker {
        manifest,
        exclusive,
        executable,
        workspace,
        supervisor: supervisor_record,
        supervisor_image,
        eligibility,
        active: None,
        starting: None,
        swept: false,
        resource,
    };
    let result = broker.serve(&client);
    let cleanup = broker.close();
    result.and(cleanup)
}

struct Broker<'a> {
    manifest: Manifest,
    exclusive: File,
    executable: OwnedFd,
    workspace: OwnedFd,
    supervisor: PeerRecord,
    supervisor_image: OwnedFd,
    eligibility: Option<observer::Reader>,
    active: Option<Active>,
    starting: Option<String>,
    swept: bool,
    resource: ResourcePort<'a>,
}

struct Active {
    unit: String,
    scope: ClaimScope,
    boot: PeerRecord,
    peer: LivePeer,
    cgroup: OwnedFd,
    provisioning: OwnedFd,
    ticket: Option<Ticket>,
    admission: Option<crate::vm::linux_storage::native::installed::ProfilePins>,
    bound: Option<super::pair::Bound>,
    prepared: Option<super::resource::ScopedResources>,
    predecessor: Option<crate::store::vm::linux_test::qualification::WriterPin>,
    challenge: Id,
}

impl Broker<'_> {
    fn serve(&mut self, client: &Client) -> Result<()> {
        let socket = &client.socket;
        let supervisor = &client.peer;
        let mut next = 1u64;
        loop {
            supervisor.wait_for_request(socket)?;
            let limit = Instant::now() + COMMAND;
            let mut byte = [0; 1];
            if recv(socket, &mut byte, RecvFlags::DONTWAIT | RecvFlags::PEEK)?.0 == 0 {
                return Ok(());
            }
            let (
                Control {
                    sequence,
                    deadline,
                    message,
                },
                [],
            ): (Control<Request>, _) = manager::receive(socket, supervisor, limit)?;
            ensure!(sequence == next, UNCONFIRMED);
            next = next.checked_add(1).ok_or(UNCONFIRMED)?;
            let by = Instant::now() + effect_wire::remaining(deadline)?;
            let request_id = match &message {
                Request::BindClone { ticket, .. } | Request::CloneMedia { ticket, .. } => {
                    ticket.supervisor
                }
                Request::ClaimScope { supervisor, .. }
                | Request::Activate { supervisor, .. }
                | Request::Deactivate { supervisor, .. }
                | Request::Prepare { supervisor, .. }
                | Request::Bind { supervisor, .. } => *supervisor,
            };
            client.check(request_id, by)?;
            let reply_to = (sequence, deadline);
            match message {
                Request::ClaimScope { supervisor, index } => {
                    ensure!(
                        supervisor == self.supervisor.invocation && index < 16,
                        UNCONFIRMED
                    );
                    let claim = self
                        .manifest
                        .scopes
                        .get(usize::from(index))
                        .map(|s| s.claim);
                    respond(client, reply_to, claim, &[], by)?;
                }
                Request::BindClone { ticket, allocation } => {
                    let active = self.active.as_mut().ok_or(UNCONFIRMED)?;
                    ensure!(
                        active.ticket == Some(ticket)
                            && active.prepared.is_none()
                            && active.bound.is_none(),
                        UNCONFIRMED
                    );
                    let bound = super::pair::Bound { ticket, allocation };
                    super::pair::install(
                        &self.resource,
                        &active.provisioning,
                        &active.peer,
                        &active.admission.take().ok_or(UNCONFIRMED)?,
                        &bound,
                        by,
                    )?;
                    active.bound = Some(bound);
                    respond(client, reply_to, bound, &[], by)?;
                }
                Request::CloneMedia { ticket, allocation } => {
                    let active = self.active.as_mut().ok_or(UNCONFIRMED)?;
                    let bound = super::pair::Bound { ticket, allocation };
                    ensure!(active.bound.take() == Some(bound), UNCONFIRMED);
                    active.peer.check()?;
                    let (manifest, files) = self.resource.media(&bound, by)?;
                    respond(
                        client,
                        reply_to,
                        manifest,
                        &files.each_ref().map(AsFd::as_fd),
                        by,
                    )?;
                }
                Request::Activate {
                    challenge,
                    supervisor,
                    scope,
                    recovery,
                    sweep,
                } => {
                    ensure!(supervisor == self.supervisor.invocation, UNCONFIRMED);
                    if let Some(activation) = recovery {
                        activation.validate()?;
                        ensure!(
                            activation.previous_boot.is_some() && activation.cleanup.is_none(),
                            UNCONFIRMED
                        );
                    }
                    let scope = scope.into();
                    match self.start(client, challenge, scope, recovery, sweep, by) {
                        Ok((launch, descriptors)) => respond(
                            client,
                            reply_to,
                            LaunchReply::Started {
                                launch: Box::new(launch),
                            },
                            &descriptors.each_ref().map(AsFd::as_fd),
                            by,
                        )?,
                        Err(_) if self.starting.is_none() => respond(
                            client,
                            reply_to,
                            LaunchReply::NotSubmitted {
                                challenge,
                                supervisor,
                                scope: scope.id,
                            },
                            &[],
                            by,
                        )?,
                        Err(error) => return Err(error),
                    }
                }
                Request::Deactivate {
                    challenge,
                    supervisor,
                    helper,
                    scope,
                } => {
                    ensure!(
                        supervisor == self.supervisor.invocation && challenge != [0; 16],
                        UNCONFIRMED
                    );
                    let active = self.active.as_ref().ok_or(UNCONFIRMED)?;
                    ensure!(
                        active.scope.id == scope && active.boot.invocation == helper,
                        UNCONFIRMED
                    );
                    self.drain(by)?;
                    let reply = Drain {
                        challenge,
                        supervisor,
                        helper,
                        scope,
                        lease_revoked: true,
                        writer_references_closed: true,
                        observer_drained: true,
                    };
                    respond(client, reply_to, reply, &[], by)?;
                }
                Request::Prepare {
                    supervisor,
                    helper,
                    scope,
                    activation,
                    allocation,
                } => {
                    ensure!(supervisor == self.supervisor.invocation, UNCONFIRMED);
                    let ticket = Ticket {
                        supervisor,
                        helper,
                        scope,
                        activation,
                    };
                    let prepared = self.prepare(ticket, allocation, by)?;
                    respond(client, reply_to, prepared, &[], by)?;
                }
                Request::Bind {
                    supervisor,
                    helper,
                    scope,
                    activation,
                } => {
                    ensure!(supervisor == self.supervisor.invocation, UNCONFIRMED);
                    let ticket = Ticket {
                        supervisor,
                        helper,
                        scope,
                        activation,
                    };
                    self.bind(client, ticket, by)?;
                    respond(client, reply_to, ticket, &[], by)?;
                }
            }
        }
    }

    fn start(
        &mut self,
        client: &Client,
        challenge: Id,
        scope: ClaimScope,
        activation: Option<effect_wire::Activation>,
        sweep: Option<Sweep>,
        by: Instant,
    ) -> Result<(Launch, [OwnedFd; 4])> {
        ensure!(
            self.active.is_none() && self.starting.is_none() && challenge != [0; 16],
            UNCONFIRMED
        );
        let owner = self.manifest.owner;
        let enrolled = self
            .manifest
            .scopes
            .iter()
            .find(|role| ClaimScope::from(role.claim) == scope)
            .ok_or(UNCONFIRMED)?;
        let authenticated = sweep.and_then(|sweep| {
            sweep
                .last_started
                .or(sweep.predecessor.map(|pin| pin.helper))
        });
        if !self.swept || sweep.is_some_and(|sweep| sweep.predecessor.is_some()) {
            self.sweep(scope.id, authenticated, by)?;
            self.swept = true;
        }
        let (anchor, runtime) = enrolled.descriptors(
            &self.resource,
            self.supervisor.invocation,
            self.manifest.workspace_pin,
            owner,
            by,
        )?;
        let before = unit(&enrolled.unit, by)?;
        ensure!(
            before.inactive()
                || authenticated.is_some_and(|invocation| before.failed_drained(invocation)),
            UNCONFIRMED
        );
        let listener = bootstrap_listener(&manager::bootstrap_address(scope.id)?)?;
        client.check(self.supervisor.invocation, by)?;
        self.starting = Some(enrolled.unit.clone());
        writer_manager_systemctl(WriterManagerJob::Start(&self.exclusive), &enrolled.unit, by)?;
        let running = unit(&enrolled.unit, by)?;
        let (startup, (process, boot, live_exe)) = accept_startup(&listener, by, |socket| {
            let credentials = sockopt::socket_peercred(socket)?;
            ensure!(running.pid == Some(credentials.pid), UNCONFIRMED);
            let process = LivePeer::pin(credentials)?;
            let (boot, image) =
                running.process(&process, &self.executable, Some((owner, scope.gid)), None)?;
            Ok((process, boot, image))
        })?;
        let cgroup = running.open_cgroup()?;
        let record = Bootstrap {
            version: 2,
            eligibility: self
                .eligibility
                .as_ref()
                .map_or(observer::Record::Closed {}, observer::Reader::record),
            challenge,
            helper: boot.invocation,
            supervisor: self.supervisor.clone(),
            owner,
            scope: scope.into(),
            workspace: self.manifest.workspace_pin,
            anchor: enrolled.anchor.clone(),
            runtime: enrolled.runtime.clone(),
            activation,
            predecessor: sweep.and_then(|sweep| sweep.predecessor),
        };
        let inputs = [
            self.workspace.as_fd(),
            anchor.as_fd(),
            self.executable.as_fd(),
            self.supervisor_image.as_fd(),
        ]
        .into_iter()
        .chain(runtime.iter().map(AsFd::as_fd))
        .chain(self.eligibility.iter().map(observer::Reader::descriptor))
        .collect::<Vec<_>>();
        client.grant(&startup, &record, &inputs, by)?;
        let descriptors = [
            anchor,
            cgroup.try_clone()?,
            self.executable.try_clone()?,
            live_exe,
        ];
        self.active = Some(Active {
            unit: enrolled.unit.clone(),
            scope,
            boot: boot.clone(),
            peer: process,
            cgroup,
            provisioning: startup,
            ticket: None,
            admission: None,
            bound: None,
            prepared: None,
            predecessor: record.predecessor,
            challenge,
        });
        self.starting = None;
        let fence = sweep
            .and_then(|sweep| sweep.predecessor)
            .map(|predecessor| FenceProof {
                predecessor,
                challenge,
                supervisor: self.supervisor.invocation,
                helper: boot.invocation,
            });
        Ok((
            Launch {
                challenge,
                supervisor: self.supervisor.invocation,
                scope: scope.into(),
                helper: boot,
                predecessor_fenced: true,
                fence,
            },
            descriptors,
        ))
    }

    fn sweep(&self, scope: Id, authenticated: Option<Id>, by: Instant) -> Result<()> {
        // The manifest lock covers all enrolled units, the resource reconciliation,
        // and the successor launch. Each unit must have one fresh empty Job field.
        for enrolled in &self.manifest.scopes {
            let name = &enrolled.unit;
            let expected = (ClaimScope::from(enrolled.claim).id == scope)
                .then_some(authenticated)
                .flatten();
            drain_enrolled(name, expected, by)?;
        }
        self.resource.reconcile(self.supervisor.invocation, by)
    }

    fn prepare(
        &mut self,
        ticket: Ticket,
        allocation: Option<crate::vm::linux_storage::clone::writer::Allocation>,
        by: Instant,
    ) -> Result<super::resource::Prepared> {
        ticket.activation.validate()?;
        let active = self.active.as_mut().ok_or(UNCONFIRMED)?;
        ensure!(
            active.ticket.is_none()
                && active.scope.id == ticket.scope
                && active.boot.invocation == ticket.helper
                && active.predecessor
                    == ticket.activation.cleanup.map(|cleanup| cleanup.predecessor)
                && ticket.activation.cleanup.is_none_or(|cleanup| {
                    cleanup.challenge == active.challenge
                        && cleanup.supervisor == ticket.supervisor
                        && cleanup.scope == active.scope.id
                        && cleanup.anchor == active.scope.anchor
                        && Some(cleanup.allocation) == allocation
                }),
            UNCONFIRMED
        );
        active.peer.check()?;
        active.ticket = Some(ticket);
        let descriptors = self
            .resource
            .provision(ticket, active.scope, allocation, by)?;
        let prepared = descriptors.prepared();
        if allocation.is_none()
            && ticket.activation.previous_boot.is_none()
            && ticket.activation.cleanup.is_none()
        {
            active.admission = Some(prepared.profile);
        }
        active.prepared = Some(descriptors);
        Ok(prepared)
    }

    fn bind(&mut self, client: &Client, ticket: Ticket, by: Instant) -> Result<()> {
        let active = self.active.as_mut().ok_or(UNCONFIRMED)?;
        ensure!(active.ticket == Some(ticket), UNCONFIRMED);
        let descriptors = active.prepared.take().ok_or(UNCONFIRMED)?;
        active.peer.check()?;
        client.grant(&active.provisioning, &ticket, &descriptors.rights(), by)?;
        active.peer.check()
    }

    fn drain(&mut self, by: Instant) -> Result<()> {
        let active = self.active.as_mut().ok_or(UNCONFIRMED)?;
        // A refused transaction may leave an unconsumed setup bundle.
        drop(active.prepared.take());
        // The cgroup proof covers helper-local FDs. Supervisor restart media
        // stays under storage admission until the epoch transaction finishes.
        let current = unit(&active.unit, by)?;
        ensure!(
            current.pid.is_none()
                || (current.invocation == active.boot.invocation
                    && current.pid == Some(active.peer.credentials.pid)),
            UNCONFIRMED
        );
        // This lease's own writer may have failed instead of ending inactive.
        systemd::require_ended(
            &current,
            |unit| unit.inactive() || unit.failed_drained(active.boot.invocation),
            || request_stop(&active.unit, by),
            || unit(&active.unit, by),
        )?;
        active.peer.wait_exited(by)?;
        require_empty(&active.cgroup)?;
        if let Some(ticket) = active.ticket {
            self.resource.revoke(ticket, by)?;
        }
        self.active = None;
        Ok(())
    }

    fn close(&mut self) -> Result<()> {
        let by = Instant::now() + COMMAND;
        if self.active.is_some() {
            self.drain(by)?;
        }
        if let Some(starting) = self.starting.take() {
            stop(&starting, by)?;
        }
        Ok(())
    }
}

/// The writer's bootstrap listener. `SO_PASSCRED` is armed and read back before
/// `listen`, so every packet the writer queues, even before `accept`, carries
/// its kernel credentials (Linux 6.16+ copies the flag from the listener).
fn bootstrap_listener(address: &SocketAddrUnix) -> Result<OwnedFd> {
    let listener = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    sockopt::set_socket_passcred(&listener, true)?;
    ensure!(sockopt::socket_passcred(&listener)?, UNCONFIRMED);
    bind(&listener, address)?;
    listen(&listener, 8)?;
    Ok(listener)
}

/// Accept the enrolled writer's startup socket and arm, then read back, its
/// own `SO_PASSCRED` before `authenticate` or any receive.
fn accept_startup<T>(
    listener: &OwnedFd,
    by: Instant,
    authenticate: impl Fn(&OwnedFd) -> Result<T>,
) -> Result<(OwnedFd, T)> {
    accept_enrolled(listener, by, |socket| {
        sockopt::set_socket_passcred(socket, true)?;
        ensure!(sockopt::socket_passcred(socket)?, UNCONFIRMED);
        authenticate(socket)
    })
}

fn drain_enrolled(name: &str, expected: Option<Id>, by: Instant) -> Result<()> {
    let (failed, held) = loop {
        let seen = unit(name, by)?;
        if seen.inactive() {
            return Ok(());
        }
        if seen.job.is_some()
            || !seen.supported_drain_state()
            || (!seen.has_cgroup() && (!seen.failed() || seen.pid.is_some()))
        {
            wait_sweep(by)?;
            continue;
        }
        if seen.failed() {
            ensure!(
                expected == Some(seen.invocation) && seen.invocation != [0; 16],
                UNCONFIRMED
            );
        }
        if !seen.has_cgroup() {
            break (seen.failed(), None);
        }
        let Ok(cgroup) = seen.open_cgroup() else {
            // A disappearing cgroup needs a new complete readback. No stop
            // runs until the unit observation and held descriptors agree.
            wait_sweep(by)?;
            continue;
        };
        let process = seen
            .pid
            .map(|pid| rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::NONBLOCK))
            .transpose();
        match process {
            Ok(process) => break (seen.failed(), Some((cgroup, process))),
            Err(rustix::io::Errno::SRCH) => wait_sweep(by)?,
            Err(error) => return Err(error.into()),
        }
    };
    request_stop(name, by)?;
    if let Some((cgroup, process)) = held {
        if let Some(pidfd) = process {
            wire::wait(&pidfd, PollFlags::IN, by)?;
        }
        require_empty(&cgroup)?;
    }
    let now = unit(name, by)?;
    ensure!(
        if failed {
            expected.is_some_and(|invocation| now.failed_drained(invocation))
        } else {
            now.inactive()
        },
        UNCONFIRMED
    );
    Ok(())
}

fn wait_sweep(by: Instant) -> Result<()> {
    let remaining = by.saturating_duration_since(Instant::now());
    ensure!(remaining >= Duration::from_millis(15), UNCONFIRMED);
    std::thread::sleep(Duration::from_millis(10));
    Ok(())
}

fn respond(
    client: &Client,
    (sequence, deadline): (u64, u64),
    message: impl Serialize,
    descriptors: &[BorrowedFd<'_>],
    by: Instant,
) -> Result<()> {
    client.grant(
        &client.socket,
        &Control {
            sequence,
            deadline,
            message,
        },
        descriptors,
        by,
    )
}

pub(super) fn manifest(exclusive: bool) -> Result<(Manifest, File)> {
    let parent = resolve_directory(Path::new(MANIFEST_PARENT), true).map_err(|_| UNCONFIRMED)?;
    let stat = fs::fstat(&parent)?;
    ensure!(stat.st_uid == 0 && stat.st_mode & 0o022 == 0, UNCONFIRMED);
    let fd = fs::openat(
        &parent,
        MANIFEST,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let stat = fs::fstat(&fd)?;
    ensure!(
        FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
            && (
                stat.st_uid,
                stat.st_gid,
                stat.st_mode & 0o7777,
                stat.st_nlink
            ) == (0, 0, 0o400, 1),
        UNCONFIRMED
    );
    if exclusive {
        fs::flock(&fd, FlockOperation::NonBlockingLockExclusive)?;
    }
    let file = File::from(fd);
    let mut bytes = Vec::new();
    (&file).take(16_385).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 16_384, UNCONFIRMED);
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    ensure!(
        manifest.version == 1
            && manifest.owner.0 != 0
            && manifest.owner.1 != 0
            && (1..=16).contains(&manifest.scopes.len()),
        UNCONFIRMED
    );
    let mut ids = BTreeSet::new();
    let mut gids = BTreeSet::new();
    let mut anchors = BTreeSet::new();
    for enrolled in &manifest.scopes {
        let claim = enrolled.check(manifest.owner)?;
        ensure!(
            ids.insert(claim.id) && gids.insert(claim.gid) && anchors.insert(claim.anchor),
            UNCONFIRMED
        );
    }
    Ok((manifest, file))
}

#[cfg(test)]
#[test]
fn writer_manager_refuses_a_supervisor_socket_on_stdin() {
    let (socket, other) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    assert!(require_null(&socket, &other).is_err());
    require_null(&File::open("/dev/null").unwrap(), &other).unwrap();
}

#[cfg(test)]
#[test]
fn activation_accepts_only_a_duplicate_of_the_connected_provision_socket() -> Result<()> {
    let (socket, other) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    require_null(&socket.try_clone()?, &socket)?;
    assert!(require_null(&other, &socket).is_err());
    Ok(())
}

#[cfg(test)]
#[test]
fn the_bootstrap_listener_and_startup_socket_deliver_credentials_unaided() -> Result<()> {
    let mut scope = [0x5a; 16];
    scope[..4].copy_from_slice(&std::process::id().to_le_bytes());
    let address = manager::bootstrap_address(scope)?;
    let listener = bootstrap_listener(&address)?;
    assert!(sockopt::socket_passcred(&listener)?);
    // The writer side, as the fixture never arms SO_PASSCRED on it.
    let writer = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::net::connect(&writer, &address)?;
    assert!(!sockopt::socket_passcred(&writer)?);
    let by = Instant::now() + Duration::from_secs(5);
    // One packet is queued before the accept, one after it.
    wire::send_rights(&writer, b"queued", &[], by)?;
    let (startup, credentials) = accept_startup(&listener, by, |socket| {
        assert!(sockopt::socket_passcred(socket)?);
        Ok(sockopt::socket_peercred(socket)?)
    })?;
    assert_eq!(credentials.pid, rustix::process::getpid());
    wire::send_rights(&writer, b"after", &[], by)?;
    for expected in [&b"queued"[..], b"after"] {
        let mut body = [0; 16];
        let (length, fds) = wire::packet(&startup, credentials, &mut body, 0)?;
        assert_eq!((&body[..length], fds.len()), (expected, 0));
    }
    Ok(())
}
