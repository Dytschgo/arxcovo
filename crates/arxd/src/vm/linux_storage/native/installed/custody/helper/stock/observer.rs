//! One observer per lease. The manager retains the revocation end. No writer
//! descriptor or store handle is present in this process.
#![forbid(unsafe_code)]

use super::super::{peer::current_writer, resource::Ticket};
use super::{Activation, Role, TIMEOUT, UNCONFIRMED, directory, manager, sealed_bytes};
use crate::vm::{
    Id,
    linux_storage::{
        clone::writer::Allocation,
        native::{
            effects::owner_authority::contract::{Assignment, LeasePin},
            installed::{DirectoryPins, ProfilePins, StorageProfile},
            provisioning::mounts::QuotaViewPin,
            stock::quota::StockGroupQuota,
        },
    },
};
use anyhow::{Result, ensure};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs,
    net::{AddressFamily, SocketType, sockopt},
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    os::{fd::AsFd, unix::net::UnixDatagram},
    time::Instant,
};
use zeroize::Zeroizing;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Grant {
    pub(in super::super) observer: Id,
    pub(in super::super) ticket: Ticket,
    pub(in super::super) profile: ProfilePins,
    pub(in super::super) allocation: Option<Allocation>,
    pub(in super::super) view: DirectoryPins,
    pub(in super::super) socket: (u64, u64),
    #[serde(default)]
    pub(in super::super) setup: Option<super::super::pair::Setup>,
}

impl Grant {
    pub(in super::super) fn pin(
        &self,
        invocation: Id,
        credentials: ((u32, u32), u32),
    ) -> Result<LeasePin> {
        let profile = StorageProfile::from_pins(&self.profile).map_err(|_| UNCONFIRMED)?;
        let ticket = self.ticket;
        ticket.activation.validate()?;
        ensure!(
            self.observer == invocation
                && invocation != [0; 16]
                && ticket.helper != [0; 16]
                && ticket.helper != invocation
                && ticket.supervisor == profile.enrollment.invocation
                && ticket.supervisor != invocation
                && ticket.scope == profile.scope.id
                && credentials == (self.profile.owner, profile.scope.gid),
            UNCONFIRMED
        );
        Ok(LeasePin {
            assignment: Assignment::new(
                profile.enrollment,
                self.allocation,
                profile.scope,
                profile.limits,
            )?,
            lease: ticket.activation.lease,
            generation: ticket.activation.generation,
        })
    }
}

pub(crate) fn observer_entry(args: &[OsString]) -> Option<i32> {
    if args
        .first()
        .is_none_or(|arg| arg != "linux-test-quota-observer")
    {
        return None;
    }
    Some(if args.len() == 1 {
        i32::from(run().is_err())
    } else {
        2
    })
}

fn run() -> Result<()> {
    let credentials = current_writer()?;
    let control = Activation::observer()?;
    let by = Instant::now() + TIMEOUT;
    let [manifest, view, key, socket] = control.request(Role::QuotaObserver, by)?;
    let grant: Grant = serde_json::from_slice(&sealed_bytes(&manifest, 16384)?)?;
    let pin = grant.pin(control.invocation, credentials)?;
    let stat = fs::fstat(&socket)?;
    ensure!(
        grant.socket == (stat.st_dev, stat.st_ino)
            && sockopt::socket_type(&socket)? == SocketType::DGRAM
            && sockopt::socket_domain(&socket)? == AddressFamily::UNIX,
        UNCONFIRMED
    );
    let secret = Zeroizing::new(sealed_bytes(&key, 32)?);
    drop(key);
    let quota = StockGroupQuota {
        mounts: control.mount_source()?,
        view: QuotaViewPin {
            identity: directory(&grant.view),
            path: grant.view.path,
        },
    };
    let endpoint = quota.endpoint(
        &pin,
        secret.as_slice().try_into()?,
        view.as_fd(),
        UnixDatagram::from(socket),
    )?;
    control.peer.check()?;
    if let Some(setup) = grant.setup {
        let ack = setup.observer(
            &grant.ticket,
            grant.allocation,
            &grant.profile,
            grant.socket,
            &secret,
        )?;
        manager::send_record(&control.socket, &ack, &[], by)?;
    } else {
        let (live_objects, charged_bytes) =
            crate::unix_ffi::storage::read_group_quota(view.as_fd(), credentials.1)?;
        manager::send_record(&control.socket, &grant.ticket, &[], by)?;
        manager::send_record(
            &control.socket,
            &crate::vm::linux_storage::clone::writer::ClaimAllocation {
                live_objects,
                charged_bytes,
            },
            &[],
            by,
        )?;
    }
    drop(secret);
    loop {
        // EOF, revocation, peer loss or any unexpected traffic retires the
        // observer before processing another datagram.
        let mut ready = [
            PollFd::new(&control.socket, PollFlags::IN),
            PollFd::new(&endpoint, PollFlags::IN),
        ];
        ensure!(
            poll(&mut ready, None)? == 1
                && ready[0].revents().is_empty()
                && ready[1].revents() == PollFlags::IN,
            UNCONFIRMED
        );
        control.peer.check()?;
        ensure!(current_writer()? == credentials, UNCONFIRMED);
        endpoint.serve_one(Instant::now() + TIMEOUT)?;
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::effect_wire::Activation as LeaseActivation;
    use super::*;
    #[test]
    fn only_exact_private_entry_can_request_observer_activation() {
        assert_eq!(observer_entry(&["linux-test-writer-helper".into()]), None);
        assert_eq!(
            observer_entry(&["linux-test-quota-observer".into(), "--gid=42".into()]),
            Some(2)
        );
    }

    #[test]
    fn observer_binds_the_manager_invocation_scope_and_exact_claim_group() {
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

        let mut grant = Grant {
            observer: [18; 16],
            ticket: Ticket {
                supervisor: profile.invocation,
                helper: [11; 16],
                scope: vm,
                activation: LeaseActivation {
                    epoch: 2,
                    lease: [12; 16],
                    generation: 1,
                    previous_boot: None,
                    cleanup: None,
                },
            },
            profile,
            allocation: None,
            view: DirectoryPins {
                path: "/observer".into(),
                identity: (3, (7, 1), 20),
            },
            socket: (9, 11),
            setup: None,
        };
        let credentials = (profile.owner, profile.scope.1);
        assert!(grant.pin(grant.observer, credentials).is_ok());
        assert!(grant.pin(grant.ticket.helper, credentials).is_err());
        assert!(
            grant
                .pin(grant.observer, ((1001, 1000), profile.scope.1))
                .is_err()
        );
        assert!(grant.pin(grant.observer, (profile.owner, 2002)).is_err());
        grant.ticket.scope = [22; 16];
        assert!(grant.pin(grant.observer, credentials).is_err());
        grant.ticket.scope = vm;
        grant.ticket.activation.generation = 0;
        assert!(grant.pin(grant.observer, credentials).is_err());
    }
}
