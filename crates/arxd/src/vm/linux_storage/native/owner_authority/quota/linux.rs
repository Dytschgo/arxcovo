//! Fixed Linux observer endpoint and read-only ext4 usage producer.
#![forbid(unsafe_code)]

use super::{
    LeasePin, QuotaPort, REQUEST_BYTES, RESPONSE_BYTES, Request, Response, TAG_BYTES, UNCONFIRMED,
    authenticate_request, session_key, usage_reply,
};
use crate::{
    unix_ffi::{self, storage},
    vm::linux_storage::{
        clone::writer::{ClaimAllocation, Denied},
        native::{
            directory_identity,
            effects::{file_identity, owner_authority::QuotaLimits},
            filesystem_counters,
        },
    },
};
use ring::hmac;
use std::{
    cell::Cell,
    os::{
        fd::{AsFd, BorrowedFd},
        unix::net::UnixDatagram,
    },
    time::{Duration, Instant},
};

/// Only a qualified installed quota policy may report this readback. It must
/// inspect the enforcing limits and guarantee `GET_GROUP_QUOTA` includes
/// outstanding reservations on this installed kernel and ext4 configuration.
pub(in crate::vm::linux_storage) trait EnforcedGroupQuota {
    fn read_limits(&self, pin: &LeasePin, ext4: BorrowedFd<'_>) -> Result<QuotaLimits, Denied>;
}

pub(in crate::vm::linux_storage) struct GroupQuotaObserver<'a> {
    pin: LeasePin,
    key: hmac::Key,
    ext4: BorrowedFd<'a>,
    policy: &'a dyn EnforcedGroupQuota,
    last: Cell<u64>,
}

impl<'a> GroupQuotaObserver<'a> {
    pub(in crate::vm::linux_storage) fn new(
        pin: &LeasePin,
        key: &[u8; TAG_BYTES],
        ext4: BorrowedFd<'a>,
        policy: &'a dyn EnforcedGroupQuota,
    ) -> Result<Self, Denied> {
        let observer = Self {
            pin: *pin,
            key: session_key(key)?,
            ext4,
            policy,
            last: Cell::new(0),
        };
        observer.check()?;
        Ok(observer)
    }

    pub(in crate::vm::linux_storage) fn answer(
        &self,
        request: Request,
    ) -> Result<Response, Denied> {
        let sequence = authenticate_request(&self.key, &self.pin, self.last.get(), &request)?;
        // Consume before the syscall so a failed query cannot be replayed.
        self.last.set(sequence);
        self.check()?;
        let scope = self.pin.assignment.scope;
        let (live_objects, charged_bytes) =
            storage::read_group_quota(self.ext4, scope.gid).map_err(|_| UNCONFIRMED)?;
        self.check()?;
        self.pin.assignment.limits.check_usage(
            scope,
            ClaimAllocation {
                live_objects,
                charged_bytes,
            },
        )?;
        Ok(usage_reply(
            &self.key,
            &request,
            live_objects,
            charged_bytes,
        ))
    }

    fn check(&self) -> Result<(), Denied> {
        let flags = unix_ffi::status_flags(self.ext4).map_err(|_| UNCONFIRMED)?;
        let actual = directory_identity(self.ext4).map_err(|_| UNCONFIRMED)?;
        let enrolled = self.pin.assignment.enrollment;
        if flags & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY
            || storage::filesystem_type(self.ext4).map_err(|_| UNCONFIRMED)?
                != libc::EXT4_SUPER_MAGIC
            || !filesystem_counters(self.ext4)
                .map_err(|_| UNCONFIRMED)?
                .read_only
            || (actual.device, actual.inode)
                != (enrolled.workspace.device, enrolled.workspace.inode)
            || file_identity(self.ext4, actual.mount)
                .map_err(|_| UNCONFIRMED)?
                .0
                != enrolled.workspace_incarnation
            || self.policy.read_limits(&self.pin, self.ext4)? != self.pin.assignment.limits
        {
            return Err(UNCONFIRMED);
        }
        Ok(())
    }
}

/// One end of an unnamed connected datagram pair, held by the enrolled
/// caller or observer. Each endpoint has one owner and one outstanding
/// request. The installer delivers the other endpoint and lease key only to
/// the qualified observer.
pub(in crate::vm::linux_storage) struct QuotaDatagram(UnixDatagram);

impl QuotaDatagram {
    pub(in crate::vm::linux_storage) fn pair() -> Result<(Self, Self), Denied> {
        let (client, observer) = UnixDatagram::pair().map_err(|_| UNCONFIRMED)?;
        Ok((Self(client), Self(observer)))
    }

    /// Import the transferred end of the installed pair. Configured
    /// filesystem sockets are outside this protocol.
    pub(in crate::vm::linux_storage) fn from_enrolled_socket(
        socket: UnixDatagram,
    ) -> Result<Self, Denied> {
        if !socket.local_addr().map_err(|_| UNCONFIRMED)?.is_unnamed()
            || !socket.peer_addr().map_err(|_| UNCONFIRMED)?.is_unnamed()
        {
            return Err(UNCONFIRMED);
        }
        Ok(Self(socket))
    }

    pub(in crate::vm::linux_storage) fn serve_one(
        &self,
        observer: &GroupQuotaObserver<'_>,
        deadline: Instant,
    ) -> Result<(), Denied> {
        let mut buffer = [0; REQUEST_BYTES + TAG_BYTES + 1];
        let request = self.receive(&mut buffer, deadline)?;
        remaining(deadline)?;
        self.send(&observer.answer(request)?, deadline)
    }

    fn send(&self, packet: &[u8], deadline: Instant) -> Result<(), Denied> {
        self.0
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|_| UNCONFIRMED)?;
        if self.0.send(packet).map_err(|_| UNCONFIRMED)? != packet.len() {
            return Err(UNCONFIRMED);
        }
        Ok(())
    }

    fn receive<const N: usize>(
        &self,
        buffer: &mut [u8],
        deadline: Instant,
    ) -> Result<[u8; N], Denied> {
        self.0
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| UNCONFIRMED)?;
        let count = self.0.recv(buffer).map_err(|_| UNCONFIRMED)?;
        if count != N {
            return Err(UNCONFIRMED);
        }
        remaining(deadline)?;
        buffer[..N].try_into().map_err(|_| UNCONFIRMED)
    }
}

impl AsFd for QuotaDatagram {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl QuotaPort for QuotaDatagram {
    fn exchange(&self, request: Request, deadline: Instant) -> Result<Response, Denied> {
        self.send(&request, deadline)?;
        let mut buffer = [0; RESPONSE_BYTES + TAG_BYTES + 1];
        self.receive(&mut buffer, deadline)
    }
}

/// Answers the authenticated requests of one lease with `usage` until `socket` shuts down.
#[cfg(test)]
pub(in crate::vm::linux_storage) fn fixture_serve(
    socket: &UnixDatagram,
    pin: &LeasePin,
    key: &[u8; TAG_BYTES],
    usage: ClaimAllocation,
) {
    let key = session_key(key).unwrap();
    let mut request: Request = [0; REQUEST_BYTES + TAG_BYTES];
    let mut last = 0;
    while socket.recv(&mut request).unwrap() == request.len() {
        last = authenticate_request(&key, pin, last, &request).unwrap();
        let reply = usage_reply(&key, &request, usage.live_objects, usage.charged_bytes);
        socket.send(&reply).unwrap();
    }
}

fn remaining(deadline: Instant) -> Result<Duration, Denied> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(UNCONFIRMED)
}

#[cfg(test)]
#[path = "descriptor_tests.rs"]
mod descriptor_tests;
