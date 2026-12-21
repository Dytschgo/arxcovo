//! The installing-owner entry for the private writer helper.
#![forbid(unsafe_code)]

use super::{
    anchor_matches,
    effect_wire::{self, Activation, Context, Record, Reply, Sequence, Work},
    manager::{self, PeerRecord, ScopeRecord},
    operations::{NativeSession, NativeStart},
    peer::{LivePeer, current_writer},
    resource::{self, Ticket},
    wire,
};
use crate::vm::{
    Id,
    linux_storage::{
        DirectoryIdentity,
        clone::writer::ClaimScope,
        native::{
            directory_identity,
            installed::{UNCONFIRMED, one_component},
        },
    },
};
use anyhow::{Result, ensure};
use rustix::{
    fs::{self, Mode, OFlags},
    net::{AddressFamily, RecvFlags, SocketFlags, SocketType, connect, recv, socket_with, sockopt},
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{CString, OsString},
    os::fd::{AsFd, OwnedFd},
    time::{Duration, Instant},
};

const ENTRY: &str = "linux-test-writer-helper";
const STARTUP: Duration = Duration::from_secs(5);
/// Between qualification and the ticket, the supervisor prepares the grant and
/// observes the volume itself. This wait spans its whole startup workflow.
const TICKET: Duration = Duration::from_secs(20);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Bootstrap {
    pub(super) version: u8,
    pub(super) challenge: Id,
    pub(super) helper: Id,
    pub(super) owner: (u32, u32),
    pub(super) scope: ScopeRecord,
    pub(super) supervisor: PeerRecord,
    pub(super) eligibility: crate::service::linux_test_installed::launch::observer::Record,
    pub(super) workspace: (u64, (u32, u32), u64),
    pub(super) anchor: String,
    pub(super) runtime: Option<RuntimePin>,
    pub(super) activation: Option<Activation>,
    pub(super) predecessor: Option<crate::store::vm::linux_test::qualification::WriterPin>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RuntimePin {
    pub(super) name: String,
    pub(super) identity: (u64, (u32, u32), u64),
    pub(super) incarnation: Id,
}

pub(crate) fn writer_entry(args: &[OsString]) -> Option<i32> {
    if args.first().is_none_or(|arg| arg != ENTRY) {
        return None;
    }
    Some(if args.len() == 1 {
        i32::from(run().is_err())
    } else {
        2
    })
}

fn run() -> Result<()> {
    // This precedes even the manager enrollment socket.
    let (owner, scope_gid) = current_writer()?;
    let mut selected = [0; 16];
    hex::decode_to_slice(std::env::var("ARXCOVO_WRITER_SCOPE")?, &mut selected)?;
    let startup = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    sockopt::set_socket_passcred(&startup, true)?;
    connect(&startup, &manager::bootstrap_address(selected)?)?;
    let manager = manager::root_peer(&startup)?;
    let by = Instant::now() + STARTUP;
    let (boot, mut fds): (Bootstrap, _) = manager::receive_record(&startup, &manager, 6, by)?;
    let scope: ClaimScope = boot.scope.into();
    let invocation = std::env::var("INVOCATION_ID")?;
    ensure!(
        boot.version == 2
            && owner == boot.owner
            && scope.id == selected
            && scope_gid == scope.gid
            && boot.helper != [0; 16]
            && invocation == hex::encode(boot.helper),
        UNCONFIRMED
    );
    let eligibility = boot
        .eligibility
        .receive(&mut fds, 4 + usize::from(boot.runtime.is_some()))?;
    let runtime = match boot.runtime {
        Some(pin) => {
            let fd = fds.pop().ok_or(UNCONFIRMED)?;
            ensure!(
                pinned_directory(&fd)? == directory(pin.identity)
                    && crate::vm::linux_storage::native::effects::file_identity(
                        fd.as_fd(),
                        pin.identity.0
                    )
                    .map_err(|_| UNCONFIRMED)?
                    .0 == pin.incarnation,
                UNCONFIRMED
            );
            Some(Named::new(&pin.name, fd)?)
        }
        None => None,
    };
    let [workspace, anchor, executable, live_exe]: [OwnedFd; 4] =
        fds.try_into().map_err(|_| UNCONFIRMED)?;
    let supervisor = boot.supervisor.bind([executable, live_exe])?;
    let roles = NamedRoles {
        owner,
        workspace,
        workspace_pin: directory(boot.workspace),
        anchor: Named::new(&boot.anchor, anchor)?,
        runtime,
        scope,
    };
    let anchor = roles.check()?;
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    sockopt::set_socket_passcred(&socket, true)?;
    connect(&socket, &manager::address(boot.challenge)?)?;
    let service = LivePeer::authenticate(&socket, &supervisor, (0, 0), None, eligibility.as_ref())?;
    manager.check()?;
    let qualification = wire::Qualification {
        supervisor: supervisor.invocation,
        helper: boot.helper,
        scope,
        anchor,
    };
    wire::respond(&socket, &service, &qualification, by, || {
        ensure!(roles.check()? == anchor, UNCONFIRMED);
        Ok(())
    })?;
    let (ticket, fds): (Ticket, _) = manager::receive_record(
        &startup,
        &manager,
        resource::ROLE_COUNT,
        Instant::now() + TICKET,
    )?;
    // Activation is a new step.
    let by = Instant::now() + STARTUP;
    ensure!(
        boot.activation
            .map_or(ticket.activation.previous_boot.is_none(), |expected| ticket
                .activation
                == expected)
            && boot.predecessor == ticket.activation.cleanup.map(|cleanup| cleanup.predecessor),
        UNCONFIRMED
    );
    if let Some(cleanup) = ticket.activation.cleanup {
        ensure!(
            cleanup.challenge == boot.challenge
                && cleanup.supervisor == supervisor.invocation
                && cleanup.scope == roles.scope.id
                && cleanup.anchor == roles.scope.anchor,
            UNCONFIRMED
        );
    }
    resource::serve(
        ticket,
        fds,
        (&socket, &service),
        &roles,
        (&startup, &manager),
        Context {
            qualification: &qualification,
            activation: ticket.activation,
        },
        by,
    )
}

pub(super) fn serve_effects(
    socket: &OwnedFd,
    service: &LivePeer,
    roles: &NamedRoles,
    context: Context<'_>,
    setup: (
        &OwnedFd,
        &LivePeer,
        &crate::vm::linux_storage::native::installed::ProfilePins,
    ),
    provisioned: &NativeStart<'_>,
    startup_deadline: Instant,
) -> Result<()> {
    context.activation.validate()?;
    let journal = provisioned.journal;
    let mut native = {
        let _frame = journal.begin_activation(context.activation, startup_deadline)?;
        NativeSession::open(provisioned, context.activation, roles.scope)?
    };
    service.check()?;
    wire::send_packet(socket, &context.ready()?, startup_deadline)?;
    let mut sequence = Sequence::qualified();
    loop {
        if service.setup_ready(socket, setup.0)? {
            ensure!(roles.check()? == context.qualification.anchor, UNCONFIRMED);
            super::pair::receive(setup, &context, journal, &mut native)?;
            continue;
        }
        if !frame(
            socket,
            service,
            &context,
            &mut sequence,
            |request, fds, by| {
                ensure!(roles.check()? == context.qualification.anchor, UNCONFIRMED);
                let _frame =
                    journal.begin(context.activation, request.sequence, &request.body, by)?;
                native.perform_frame(&context.activation, roles.scope, request.body, fds, by)
            },
        )? {
            return Ok(());
        }
    }
}

#[cfg(test)]
pub(super) fn serve_frames(
    socket: &OwnedFd,
    service: &LivePeer,
    context: Context<'_>,
    startup_deadline: Instant,
    mut perform: impl FnMut(Record<Work>, Vec<OwnedFd>, Instant) -> Result<Reply>,
) -> Result<()> {
    serve_transfers(
        socket,
        service,
        &context,
        startup_deadline,
        |record, descriptors, by| perform(record, descriptors, by).map(|reply| (reply, None)),
    )
}

#[cfg(test)]
pub(super) fn serve_transfers(
    socket: &OwnedFd,
    service: &LivePeer,
    context: &Context<'_>,
    startup_deadline: Instant,
    mut perform: impl FnMut(Record<Work>, Vec<OwnedFd>, Instant) -> Result<Completion>,
) -> Result<()> {
    service.check()?;
    wire::send_packet(socket, &context.ready()?, startup_deadline)?;
    let mut sequence = Sequence::qualified();
    loop {
        service.wait_for_request(socket)?;
        if !frame(socket, service, context, &mut sequence, &mut perform)? {
            return Ok(());
        }
    }
}

type Completion = (Reply, Option<Vec<std::fs::File>>);

fn frame(
    socket: &OwnedFd,
    service: &LivePeer,
    context: &Context<'_>,
    sequence: &mut Sequence,
    perform: impl FnOnce(Record<Work>, Vec<OwnedFd>, Instant) -> Result<Completion>,
) -> Result<bool> {
    let by = Instant::now() + STARTUP;
    let mut byte = [0; 1];
    let (count, _) = recv(socket, &mut byte, RecvFlags::PEEK | RecvFlags::DONTWAIT)?;
    if count == 0 {
        return Ok(false);
    }
    let (request, fds): (Record<Work>, _) =
        context.receive(socket, service, false, sequence.next()?, by)?;
    let op_by = Instant::now() + effect_wire::remaining(request.deadline)?;
    ensure!(
        request.operation == request.body.effect.opcode()
            && fds.len() == usize::from(request.body.effect.takes_input()),
        UNCONFIRMED
    );
    request.body.effect.check(context.activation)?;
    let (sequence, operation, deadline) = (request.sequence, request.operation, request.deadline);
    let (body, media) = perform(request, fds, op_by).unwrap_or((Reply::Refused, None));
    let mut reply = Record {
        operation,
        sequence,
        deadline,
        body,
    };
    if let Some(files) = media {
        ensure!(
            matches!(
                (operation, files.len()),
                (effect_wire::RESTART, 2) | (effect_wire::BIRTH, 3)
            ) && body == Reply::Media,
            UNCONFIRMED
        );
        service.check()?;
        wire::send_rights(
            socket,
            &context.encode(&reply, true)?,
            &files.iter().map(AsFd::as_fd).collect::<Vec<_>>(),
            op_by,
        )?;
        // Complete is a separate authenticated receipt, emitted only after
        // all helper copies and the operation-local readback are gone.
        drop(files);
        reply.body = Reply::Complete;
    }
    service.check()?;
    wire::send_packet(socket, &context.encode(&reply, true)?, op_by)?;
    // Keep the native lease across a successful completion transaction.
    // Refusal invalidates this session, including any local staged FD.
    ensure!(reply.body != Reply::Refused, UNCONFIRMED);
    Ok(true)
}

fn directory((mount, device, inode): (u64, (u32, u32), u64)) -> DirectoryIdentity {
    DirectoryIdentity {
        mount,
        device,
        inode,
    }
}

struct Named {
    name: CString,
    fd: OwnedFd,
}

impl Named {
    fn new(name: &str, fd: OwnedFd) -> Result<Self> {
        let name = CString::new(name)?;
        ensure!(one_component(&name), UNCONFIRMED);
        Ok(Self { name, fd })
    }

    fn check(&self, workspace: &OwnedFd, parent: DirectoryIdentity) -> Result<DirectoryIdentity> {
        let identity = pinned_directory(&self.fd)?;
        ensure!(
            identity.mount == parent.mount
                && identity.device == parent.device
                && identity.inode != parent.inode,
            UNCONFIRMED
        );
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let named = fs::openat(workspace, &self.name, flags, Mode::empty())?;
        ensure!(pinned_directory(&named)? == identity, UNCONFIRMED);
        Ok(identity)
    }
}

pub(super) struct NamedRoles {
    owner: (u32, u32),
    workspace: OwnedFd,
    workspace_pin: DirectoryIdentity,
    anchor: Named,
    runtime: Option<Named>,
    pub(super) scope: ClaimScope,
}

impl NamedRoles {
    pub(super) fn pinned<'a>(
        &'a self,
        outer: std::os::fd::BorrowedFd<'a>,
    ) -> crate::vm::linux_storage::native::installed::PinnedRoles<'a> {
        crate::vm::linux_storage::native::installed::PinnedRoles {
            workspace: self.workspace.as_fd(),
            anchor_name: &self.anchor.name,
            anchor: self.anchor.fd.as_fd(),
            runtime: self
                .runtime
                .as_ref()
                .map(|named| (named.name.as_c_str(), named.fd.as_fd())),
            outer,
        }
    }

    fn check(&self) -> Result<DirectoryIdentity> {
        let workspace = pinned_directory(&self.workspace)?;
        ensure!(workspace == self.workspace_pin, UNCONFIRMED);
        require_private(&self.workspace, self.owner)?;
        let anchor = self.anchor.check(&self.workspace, workspace)?;
        ensure!(
            anchor_matches(self.anchor.fd.as_fd(), workspace.mount, self.scope)?,
            UNCONFIRMED
        );
        if let Some(runtime) = &self.runtime {
            ensure!(
                runtime.name != self.anchor.name
                    && runtime.check(&self.workspace, workspace)? != anchor,
                UNCONFIRMED
            );
            require_private(&runtime.fd, self.owner)?;
        }
        Ok(anchor)
    }
}

pub(super) fn pinned_directory(fd: &OwnedFd) -> Result<DirectoryIdentity> {
    let flags = fs::fcntl_getfl(fd)?;
    ensure!(
        !flags.intersects(OFlags::PATH | OFlags::ACCMODE),
        UNCONFIRMED
    );
    directory_identity(fd.as_fd()).map_err(|_| UNCONFIRMED.into())
}

pub(super) fn require_private(fd: &OwnedFd, owner: (u32, u32)) -> Result<()> {
    let stat = fs::fstat(fd)?;
    ensure!(
        (stat.st_uid, stat.st_gid) == owner && stat.st_mode & 0o7777 == 0o700,
        UNCONFIRMED
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_anchor_and_runtime_names_refuse_links_and_substitution() {
        let scratch = crate::service::application::tests::private_temp();
        let workspace_path = scratch.path();
        for child in ["anchor", "runtime", "other"] {
            std::fs::create_dir(workspace_path.join(child)).unwrap();
        }
        let open = |path: &std::path::Path| {
            fs::open(path, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap()
        };
        let workspace = open(workspace_path);
        let parent = pinned_directory(&workspace).unwrap();
        let anchor = Named::new("anchor", open(&workspace_path.join("anchor"))).unwrap();
        assert!(anchor.check(&workspace, parent).is_ok());
        std::fs::rename(workspace_path.join("anchor"), workspace_path.join("held")).unwrap();
        std::os::unix::fs::symlink("held", workspace_path.join("anchor")).unwrap();
        assert!(anchor.check(&workspace, parent).is_err());
        let runtime = Named::new("runtime", open(&workspace_path.join("other"))).unwrap();
        assert!(runtime.check(&workspace, parent).is_err());
        assert!(Named::new("../runtime", open(&workspace_path.join("runtime"))).is_err());
    }
}
