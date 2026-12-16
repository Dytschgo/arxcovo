//! The authenticated storage manager forwards the controller's read-only
//! description and its activation binding to the writer.
#![forbid(unsafe_code)]

use super::{
    Binding, CellKind, EligibilitySource, boot_id, eligibility, eligibility_reader, unit_revision,
};
use crate::service::launch_uapi::{self, check_received};
use anyhow::{Context, Result, ensure};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub(crate) enum Record {
    Closed {},
    Published {
        main: u32,
        binding: Binding,
        identity: (u64, u64, u64),
    },
}

pub(crate) fn export() -> Result<(Record, Option<OwnedFd>)> {
    let Some((fd, binding)) = eligibility_reader()? else {
        return Ok((Record::Closed {}, None));
    };
    let record = Record::Published {
        main: std::process::id(),
        binding,
        identity: launch_uapi::identity(&fd)?,
    };
    Ok((record, Some(fd)))
}

pub(crate) struct Reader {
    record: Record,
    fd: OwnedFd,
    pidfd: OwnedFd,
    main: u32,
    binding: Binding,
}

impl Record {
    /// The cell is last. The caller must account for every remaining descriptor.
    pub(crate) fn receive(self, fds: &mut Vec<OwnedFd>, other: usize) -> Result<Option<Reader>> {
        ensure!(
            fds.len() == other + usize::from(matches!(self, Self::Published { .. })),
            "eligibility descriptor count"
        );
        let Self::Published {
            main,
            binding,
            identity,
        } = self
        else {
            return Ok(None);
        };
        let fd = fds.pop().context("missing eligibility cell")?;
        ensure!(
            rustix::fs::fstat(&fd)?.st_nlink == 0,
            "named eligibility object"
        );
        check_received(fd.as_fd(), CellKind::Eligibility, identity)?;
        let pid = Pid::from_raw(i32::try_from(main)?).context("invalid eligibility main")?;
        let reader = Reader {
            record: self,
            fd,
            pidfd: pidfd_open(pid, PidfdFlags::NONBLOCK)?,
            main,
            binding,
        };
        eligibility::bracket(Some(&reader), |_| Ok(()))?;
        Ok(Some(reader))
    }
}

impl Reader {
    pub(crate) fn record(&self) -> Record {
        self.record
    }

    pub(crate) fn descriptor(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// The caller pins the socket peer and independently enrolls its invocation
    /// and start. Both observers check the local boot and unit.
    pub(crate) fn authenticate(
        &self,
        pid: Pid,
        invocation: [u8; 16],
        main_start: u64,
    ) -> Result<()> {
        self.matches(
            pid,
            Binding {
                invocation,
                main_start,
                boot: boot_id()?,
                unit_revision: unit_revision()?,
            },
        )
    }

    fn matches(&self, pid: Pid, binding: Binding) -> Result<()> {
        ensure!(
            self.main == pid.as_raw_nonzero().get().cast_unsigned()
                && self.binding == binding
                && self.main_live(),
            "eligibility activation mismatch"
        );
        Ok(())
    }
}

impl EligibilitySource for Reader {
    fn word(&self) -> Option<u64> {
        launch_uapi::read_word(self.fd.as_fd(), CellKind::Eligibility).ok()
    }

    fn main(&self) -> u32 {
        self.main
    }

    fn main_live(&self) -> bool {
        arxcovo_b1::net::pidfd_live(&self.pidfd)
            && super::proc_text(&format!("/proc/{}/task/{}/stat", self.main, self.main))
                .ok()
                .and_then(|stat| arxcovo_b1::protocol::stat_start_ticks(&stat))
                == Some(self.binding.main_start)
    }

    fn binding(&self) -> Option<Binding> {
        Some(self.binding)
    }
}

/// Real sealed cell with a test unit revision, for the cross-process manager test.
#[cfg(test)]
pub(crate) fn fixture(invocation: [u8; 16]) -> Result<(Record, OwnedFd)> {
    let word = eligibility::encode(eligibility::Snapshot {
        revision: 1,
        state: eligibility::State::Eligible,
    })
    .context("snapshot")?;
    let cell = launch_uapi::SealedCell::create(CellKind::Eligibility, word)?;
    Ok((
        Record::Published {
            main: std::process::id(),
            binding: Binding {
                invocation,
                boot: boot_id()?,
                unit_revision: [3; 32],
                main_start: super::own_start_ticks()?,
            },
            identity: cell.identity()?,
        },
        cell.open_read_only()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::launch::eligibility::{Snapshot, State, bracket, encode};
    use rustix::{fs, process::getpid};

    fn word(revision: u64, state: State) -> u64 {
        encode(Snapshot { revision, state }).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            invocation: [1; 16],
            boot: [2; 16],
            unit_revision: [3; 32],
            main_start: super::super::own_start_ticks().unwrap(),
        }
    }

    fn transfer(record: Record, descriptors: &[BorrowedFd<'_>]) -> (Record, Vec<OwnedFd>) {
        use arxcovo_b1::net;
        use rustix::net::{AddressFamily, RecvFlags, SocketFlags, SocketType, socketpair, sockopt};
        let (tx, rx) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        sockopt::set_socket_passcred(&rx, true).unwrap();
        net::send(&tx, &serde_json::to_vec(&record).unwrap(), descriptors).unwrap();
        let message = net::receive(&rx, 4096, descriptors.len(), RecvFlags::DONTWAIT).unwrap();
        assert_eq!(message.credentials, sockopt::socket_peercred(&rx).unwrap());
        (serde_json::from_slice(&message.bytes).unwrap(), message.fds)
    }

    #[test]
    fn closed_is_explicit_and_cannot_hide_a_published_cell() {
        let (record, mut fds) = transfer(Record::Closed {}, &[]);
        assert!(record.receive(&mut fds, 0).unwrap().is_none());
        assert!(serde_json::from_str::<Record>(r#"{"kind":"Closed","main":1}"#).is_err());
    }

    #[test]
    fn both_readers_follow_the_one_controller_and_reject_crossed_evidence() {
        let cell = launch_uapi::SealedCell::create(CellKind::Eligibility, word(1, State::Eligible))
            .unwrap();
        let record = Record::Published {
            main: std::process::id(),
            binding: binding(),
            identity: cell.identity().unwrap(),
        };
        let fd = || cell.open_read_only().unwrap();
        let (received, mut manager_fds) = transfer(record, &[fd().as_fd()]);
        assert!(received.receive(&mut vec![], 0).is_err());
        assert!(received.receive(&mut vec![fd(), fd()], 0).is_err());
        assert!((Record::Closed {}).receive(&mut vec![fd()], 0).is_err());
        let manager = received.receive(&mut manager_fds, 0).unwrap().unwrap();
        let (forwarded, mut fds) =
            transfer(manager.record(), &[fd().as_fd(), manager.descriptor()]);
        let writer = forwarded.receive(&mut fds, 1).unwrap().unwrap();
        assert_eq!(fds.len(), 1);
        for reader in [&manager, &writer] {
            reader.matches(getpid(), binding()).unwrap();
            for crossed in [
                Binding {
                    invocation: [8; 16],
                    ..binding()
                },
                Binding {
                    boot: [8; 16],
                    ..binding()
                },
                Binding {
                    unit_revision: [8; 32],
                    ..binding()
                },
                Binding {
                    main_start: binding().main_start + 1,
                    ..binding()
                },
            ] {
                assert!(reader.matches(getpid(), crossed).is_err());
            }
            assert_eq!(bracket(Some(reader), Ok).unwrap(), State::Eligible);
        }
        assert!(
            bracket(Some(&manager), |_| {
                cell.store(word(2, State::Eligible));
                Ok(())
            })
            .is_err()
        );
        cell.store(word(3, State::InTransition));
        assert!(bracket(Some(&writer), Ok).is_err());
        cell.store(word(4, State::Closed));
        assert_eq!(bracket(Some(&writer), Ok).unwrap(), State::Closed);
        cell.store(0);
        assert!(bracket(Some(&manager), Ok).is_err());
    }

    #[test]
    fn unsealed_or_substituted_cell_never_downgrades_to_closed() {
        let unsealed = fs::memfd_create("unsealed", fs::MemfdFlags::ALLOW_SEALING).unwrap();
        fs::ftruncate(&unsealed, launch_uapi::CELL_SIZE).unwrap();
        let record = Record::Published {
            main: std::process::id(),
            binding: binding(),
            identity: launch_uapi::identity(&unsealed).unwrap(),
        };
        assert!(record.receive(&mut vec![unsealed], 0).is_err());
        let cell = launch_uapi::SealedCell::create(CellKind::Eligibility, word(1, State::Eligible))
            .unwrap();
        assert!(
            record
                .receive(&mut vec![cell.open_read_only().unwrap()], 0)
                .is_err()
        );
    }
}
