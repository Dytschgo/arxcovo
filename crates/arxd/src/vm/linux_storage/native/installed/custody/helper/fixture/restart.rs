//! Bad transfers must fence the link and close every received reference.
#![forbid(unsafe_code)]

use super::super::effect_wire::Effect;
use super::*;
use crate::vm::{
    linux_storage::native::{
        installed::custody::journal::tests::candidate,
        lease::tests::{ALLOCATION, assignment},
    },
    paths::ArtifactPin,
};
use rustix::net::{RecvFlags, recv};
use std::{os::fd::AsFd, time::Duration};

#[test]
fn short_extra_stale_and_unacknowledged_rights_are_drained() -> Result<()> {
    for fault in ["short", "extra", "epoch", "peer", "no-close", "extra-close"] {
        let a = assignment();
        let active = Activation {
            epoch: 4,
            lease: [7; 16],
            generation: 2,
            previous_boot: None,
            cleanup: None,
        };
        let (mut link, writer) = pair(a.scope, active);
        let by = Instant::now() + Duration::from_secs(4);
        let (read, write) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        std::thread::scope(|threads| -> Result<()> {
            let peer = threads.spawn(move || -> Result<()> {
                let mut qualification = writer.qualification;
                let context = Context {
                    qualification: &qualification,
                    activation: active,
                };
                let (request, _): (Record<Work>, _) =
                    context.receive(&writer.socket, &writer.client, false, 2, by)?;
                let mut activation = active;
                if fault == "epoch" {
                    activation.epoch += 1;
                }
                if fault == "peer" {
                    qualification.helper[0] ^= 1;
                }
                let context = Context {
                    qualification: &qualification,
                    activation,
                };
                let mut record = Record {
                    operation: request.operation,
                    sequence: request.sequence,
                    deadline: request.deadline,
                    body: Reply::Media,
                };
                let count = match fault {
                    "short" => 1,
                    "extra" => 3,
                    _ => 2,
                };
                wire::send_rights(
                    &writer.socket,
                    &context.encode(&record, true)?,
                    &vec![write.as_fd(); count],
                    by,
                )?;
                if fault == "extra-close" {
                    record.body = Reply::Complete;
                    wire::send_rights(
                        &writer.socket,
                        &context.encode(&record, true)?,
                        &[write.as_fd()],
                        by,
                    )?;
                }
                Ok(())
            });
            let work = Work {
                effect: Effect::RestartMedia {
                    seed: ArtifactPin {
                        size: 1,
                        sha256: [2; 32],
                    },
                },
                allocation: ALLOCATION,
                grant: candidate(a, 7, 2).facts,
                owner: None,
                prepared: None,
            };
            assert!(
                link.restart_media(a.scope, &active, work, by).is_err(),
                "{fault}"
            );
            assert!(link.check().is_err());
            peer.join().unwrap()?;
            // The socket itself stays open. No queued or received descriptor
            // may still keep the other end of the transferred pair alive.
            assert_eq!(
                recv(&read, &mut [0; 1], RecvFlags::DONTWAIT)?.0,
                0,
                "{fault}"
            );
            Ok(())
        })?;
    }
    Ok(())
}
