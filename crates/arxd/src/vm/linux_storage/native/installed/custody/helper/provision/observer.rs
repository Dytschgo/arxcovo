//! One connected control endpoint per observer. A bound observer overlaps
//! admission only until the authenticated helper has confirmed the bind.
#![forbid(unsafe_code)]

use super::{
    LivePeer, Storage, UNCONFIRMED, activation, manager, observer_name, pair, resource,
    responder::systemd,
    seal_record,
    stock::{self, observer::Grant},
};
use crate::{
    service::owner_unix::{WriterManagerJob, writer_manager_systemctl},
    vm::linux_storage::{clone::writer::ClaimAllocation, native::installed::DirectoryPins},
};
use anyhow::{Result, ensure};
use rustix::{
    fs,
    net::{self, AddressFamily, SocketType, sockopt},
};
use std::{
    fs::File,
    os::fd::{AsFd, OwnedFd},
    time::Instant,
};
use zeroize::Zeroizing;

pub(super) struct Observer {
    pub(super) control: OwnedFd,
    pub(super) process: LivePeer,
    pub(super) name: String,
}

impl Observer {
    pub(super) fn start(storage: &Storage, grant: &mut Grant, by: Instant) -> Result<Self> {
        let profile = grant.profile;
        let name = observer_name(profile.scope.0, grant.setup.is_some());
        let listener = activation::observer_listener(profile.scope.0, profile.owner.1)?;
        let lock = File::from(
            super::resolve_directory(std::path::Path::new("/run/arxcovo-provision"), true)
                .map_err(|_| UNCONFIRMED)?,
        );
        fs::flock(&lock, fs::FlockOperation::NonBlockingLockExclusive)?;
        ensure!(systemd::unit(&name, by)?.inactive(), UNCONFIRMED);
        writer_manager_systemctl(WriterManagerJob::Start(&lock), &name, by)?;
        let running = systemd::unit(&name, by)?;
        grant.observer = running.invocation;
        let process = super::resources::owner_peer(running.pid.ok_or(UNCONFIRMED)?, profile.owner)?;
        let creds = (profile.owner, profile.scope.1);
        let executable = systemd::installed_executable()?;
        grant.pin(running.invocation, creds)?;
        ensure!(
            grant.ticket.supervisor == storage.profile.invocation,
            UNCONFIRMED
        );
        let (control, end) = activation::pair()?;
        activation::deliver(&listener, &process, &end, by, || {
            let current = systemd::unit(&name, by)?;
            ensure!(current.invocation == running.invocation, UNCONFIRMED);
            current.process(&process, &executable, Some(creds), None)?;
            Ok(())
        })?;
        Ok(Self {
            control,
            process,
            name,
        })
    }

    pub(super) fn grant(
        &self,
        grant: &Grant,
        view: &OwnedFd,
        rights: &[OwnedFd; 2],
        by: Instant,
    ) -> Result<Option<ClaimAllocation>> {
        let [server, key] = rights;
        let (request, []): (stock::Request, _) =
            manager::receive(&self.control, &self.process, by)?;
        ensure!(
            request.role == stock::Role::QuotaObserver
                && request.version == 1
                && request.invocation == grant.observer
                && request.challenge != [0; 16]
                && grant.socket == resource::fd_identity(server)?
                && sockopt::socket_domain(server)? == AddressFamily::UNIX
                && sockopt::socket_type(server)? == SocketType::DGRAM
                && net::getpeername(server)?.is_some(),
            UNCONFIRMED
        );
        let secret = Zeroizing::new(resource::sealed_bytes(key, 32)?);
        ensure!(
            secret.len() == 32 && secret.iter().any(|&byte| byte != 0),
            UNCONFIRMED
        );
        let expected = grant
            .setup
            .map(|setup| {
                setup.observer(
                    &grant.ticket,
                    grant.allocation,
                    &grant.profile,
                    grant.socket,
                    &secret,
                )
            })
            .transpose()?;
        let sealed = seal_record(grant, 16_384)?;
        self.process.check()?;
        manager::send_record(
            &self.control,
            &request,
            &[sealed.as_fd(), view.as_fd(), key.as_fd(), server.as_fd()],
            by,
        )?;
        if let Some(expected) = expected {
            let (reply, []): (pair::Ack, _) = manager::receive(&self.control, &self.process, by)?;
            ensure!(reply == expected, UNCONFIRMED);
            Ok(None)
        } else {
            let (ticket, []): (resource::Ticket, _) =
                manager::receive(&self.control, &self.process, by)?;
            ensure!(ticket == grant.ticket, UNCONFIRMED);
            let (usage, []) = manager::receive(&self.control, &self.process, by)?;
            Ok(Some(usage))
        }
    }

    pub(super) fn drain(self, by: Instant) -> Result<()> {
        let current = systemd::unit(&self.name, by)?;
        ensure!(
            current.pid == Some(self.process.credentials.pid),
            UNCONFIRMED
        );
        self.process.check()?;
        let cgroup = current.open_cgroup()?;
        systemd::stop(&self.name, by)?;
        self.process.wait_exited(by)?;
        super::super::require_empty(&cgroup)?;
        drop(self);
        Ok(())
    }
}

pub(super) fn view(pin: &DirectoryPins) -> DirectoryPins {
    DirectoryPins {
        path: pin.path.clone(),
        identity: pin.identity,
    }
}
