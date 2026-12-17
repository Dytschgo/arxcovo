//! Kernel observation of a manager-enrolled writer peer.
#![forbid(unsafe_code)]

use super::{PeerEnrollment, manager::PeerRecord};
use crate::service::{
    launch::eligibility::{self, EligibilitySource},
    linux_test_installed::launch::observer::Reader,
};
use crate::vm::linux_storage::native::{installed::UNCONFIRMED, provisioning::kernel_text};
use anyhow::{Result, ensure};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{self, FileType, fstat, fstatfs},
    net::{UCred, sockopt},
    process::{PidfdFlags, pidfd_open},
};
use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, OwnedFd},
};

const PROC_MAX: u64 = 64 * 1024;
const THREAD_MAX: usize = 64;

pub(super) struct ProcessImage {
    pub(super) executable: OwnedFd,
    pub(super) invocation: [u8; 16],
}

pub(super) struct LivePeer {
    pub(super) credentials: UCred,
    pub(super) pidfd: OwnedFd,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Binding<'a> {
    start_ticks: u64,
    cgroup: &'a str,
    invocation: [u8; 16],
    image: (u64, u64),
}

fn credential_ids(credentials: UCred, owner: (u32, u32)) -> bool {
    (credentials.uid.as_raw(), credentials.gid.as_raw()) == owner
}

impl LivePeer {
    pub(super) fn validate_record(
        &self,
        record: &PeerRecord,
        writer: Option<((u32, u32), u32)>,
        reader: Option<&Reader>,
    ) -> Result<()> {
        let (owner, scope) = writer.map_or(((0, 0), None), |(owner, gid)| (owner, Some(gid)));
        ensure!(
            record.pid == self.credentials.pid.as_raw_nonzero().get()
                && credential_ids(self.credentials, owner)
                && valid_peer_cgroup(&record.cgroup, scope.is_none()),
            UNCONFIRMED
        );
        let base = format!("/proc/{}", record.pid);
        self.check()?;
        let source = supervisor_source(
            reader,
            self.credentials,
            record.invocation,
            record.start_ticks,
            scope,
        )?;
        require_task_roster(
            &base,
            &format!("0::{}\n", record.cgroup),
            owner,
            scope,
            source,
        )?;
        ensure!(start_ticks(&base)? == record.start_ticks, UNCONFIRMED);
        self.check()
    }

    pub(super) fn authenticate(
        socket: &impl AsFd,
        pins: &PeerEnrollment,
        owner: (u32, u32),
        scope_gid: Option<u32>,
        reader: Option<&Reader>,
    ) -> Result<Self> {
        let credentials = sockopt::socket_peercred(socket)?;
        ensure!(
            credentials.pid == pins.pid
                && credential_ids(credentials, owner)
                && scope_gid.map_or(owner == (0, 0), |gid| {
                    owner.0 != 0 && owner.1 != 0 && gid != 0 && gid != owner.1
                })
                && pins.start_ticks != 0
                && pins.invocation != [0; 16]
                && valid_peer_cgroup(&pins.cgroup, scope_gid.is_none()),
            UNCONFIRMED
        );
        let base = format!("/proc/{}", pins.pid.as_raw_nonzero());
        ensure!(start_ticks(&base)? == pins.start_ticks, UNCONFIRMED);
        let live = Self::pin(credentials)?;
        ensure!(start_ticks(&base)? == pins.start_ticks, UNCONFIRMED);
        let cgroup = format!("0::{}\n", pins.cgroup);
        let observed_cgroup = proc_text(&format!("{base}/cgroup"))?;
        let (actual, seen_invocation) = match &pins.process {
            Some(image) => (fstat(&image.executable)?, image.invocation),
            None => (
                fs::stat(format!("{base}/exe"))?,
                read_invocation(File::open(format!("{base}/environ"))?)?,
            ),
        };
        let enrolled = fstat(&pins.executable)?;
        ensure!(
            FileType::from_raw_mode(enrolled.st_mode) == FileType::RegularFile
                && enrolled.st_uid == 0
                && enrolled.st_mode & 0o6022 == 0,
            UNCONFIRMED
        );
        let source = supervisor_source(
            reader,
            credentials,
            pins.invocation,
            pins.start_ticks,
            scope_gid,
        )?;
        require_task_roster(&base, &cgroup, owner, scope_gid, source)?;
        let expected = Binding {
            start_ticks: pins.start_ticks,
            cgroup: &cgroup,
            invocation: pins.invocation,
            image: (enrolled.st_dev, enrolled.st_ino),
        };
        let observed = Binding {
            start_ticks: start_ticks(&base)?,
            cgroup: &observed_cgroup,
            invocation: seen_invocation,
            image: (actual.st_dev, actual.st_ino),
        };
        ensure!(expected == observed, UNCONFIRMED);
        live.check()?;
        Ok(live)
    }

    /// Keep the kernel handle from connect, even if the numeric PID is reused.
    pub(super) fn from_socket(socket: &impl AsFd, credentials: UCred) -> Result<Self> {
        use arxcovo_b1::net;
        let pidfd = net::peer_pidfd(socket)?;
        let named = pidfd_open(credentials.pid, PidfdFlags::NONBLOCK)?;
        ensure!(
            net::pidfd_identity(&pidfd)? == net::pidfd_identity(&named)?,
            UNCONFIRMED
        );
        let peer = Self { credentials, pidfd };
        peer.check()?;
        Ok(peer)
    }

    pub(super) fn pin(credentials: UCred) -> Result<Self> {
        let pidfd = pidfd_open(credentials.pid, PidfdFlags::NONBLOCK)?;
        let live = Self { credentials, pidfd };
        live.check()?;
        Ok(live)
    }

    /// Local liveness observation. This never sends to or waits for the peer.
    pub(super) fn check(&self) -> Result<()> {
        let mut fd = [PollFd::new(&self.pidfd, PollFlags::IN)];
        ensure!(poll(&mut fd, Some(&Timespec::default()))? == 0, UNCONFIRMED);
        Ok(())
    }

    pub(super) fn wait_exited(&self, by: std::time::Instant) -> Result<()> {
        super::wire::wait(&self.pidfd, PollFlags::IN, by)
    }

    pub(super) fn setup_ready(&self, socket: &OwnedFd, setup: &OwnedFd) -> Result<bool> {
        let mut fds = [
            PollFd::new(socket, PollFlags::IN),
            PollFd::new(setup, PollFlags::IN),
            PollFd::new(&self.pidfd, PollFlags::IN),
        ];
        loop {
            match poll(&mut fds, None) {
                Ok(1) if fds[1].revents() == PollFlags::IN => return Ok(true),
                Ok(1) if fds[0].revents().contains(PollFlags::IN) => return Ok(false),
                Err(rustix::io::Errno::INTR) => {}
                _ => return Err(UNCONFIRMED.into()),
            }
        }
    }

    /// Wait between requests without expiring an otherwise valid session.
    /// The original peer's pidfd also wakes the wait if its socket survives.
    pub(super) fn wait_for_request(&self, socket: &impl AsFd) -> Result<()> {
        let mut fds = [
            PollFd::new(socket, PollFlags::IN),
            PollFd::new(&self.pidfd, PollFlags::IN),
        ];
        loop {
            match poll(&mut fds, None) {
                Ok(_)
                    if fds[1].revents().is_empty() && fds[0].revents().contains(PollFlags::IN) =>
                {
                    return Ok(());
                }
                Err(rustix::io::Errno::INTR) => {}
                _ => return Err(UNCONFIRMED.into()),
            }
        }
    }
}

fn supervisor_source(
    reader: Option<&Reader>,
    credentials: UCred,
    invocation: [u8; 16],
    start: u64,
    scope: Option<u32>,
) -> Result<Option<&dyn EligibilitySource>> {
    let Some(reader) = reader else {
        return Ok(eligibility::stock());
    };
    ensure!(
        scope.is_none() && credential_ids(credentials, (0, 0)),
        UNCONFIRMED
    );
    reader.authenticate(credentials.pid, invocation, start)?;
    Ok(Some(reader))
}

/// Only the authenticated supervisor's pinned main can hold P8.
fn require_task_roster(
    base: &str,
    cgroup: &str,
    owner: (u32, u32),
    scope_gid: Option<u32>,
    eligibility: Option<&dyn EligibilitySource>,
) -> Result<()> {
    check_roster(base, cgroup, owner, scope_gid, eligibility, proc_text)
}

fn check_roster(
    base: &str,
    cgroup: &str,
    owner: (u32, u32),
    scope_gid: Option<u32>,
    eligibility: Option<&dyn EligibilitySource>,
    read: impl Fn(&str) -> Result<String>,
) -> Result<()> {
    eligibility::bracket(eligibility, |state| {
        let main = eligibility.map_or(0, EligibilitySource::main);
        let threads = thread_ids(base)?;
        ensure!(
            eligibility.is_none() || threads.contains(&main),
            UNCONFIRMED
        );
        for thread in &threads {
            let path = format!("{base}/task/{thread}");
            let status = read(&format!("{path}/status"))?;
            ensure!(
                scope_gid.map_or_else(
                    || {
                        supervisor_credentials(&status)
                            || (eligibility::may_hold_setpcap(state, *thread, main)
                                && crate::service::unix::bootstrap::eligible_main_status(&status))
                    },
                    |gid| writer_credentials(&status, owner, gid),
                ) && read(&format!("{path}/cgroup"))? == cgroup,
                UNCONFIRMED
            );
        }
        ensure!(thread_ids(base)? == threads, UNCONFIRMED);
        Ok(())
    })
}

pub(super) fn valid_unit(path: &str) -> bool {
    let Some(path) = path.strip_prefix('/') else {
        return false;
    };
    path.len() <= 512
        && path.ends_with(".service")
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.@".contains(&byte))
        })
}

fn valid_peer_cgroup(path: &str, supervisor: bool) -> bool {
    if supervisor {
        path.strip_suffix("/arxd.service/supervisor").is_some()
            && path.strip_suffix("/supervisor").is_some_and(valid_unit)
    } else {
        valid_unit(path)
    }
}

fn proc_text(path: &str) -> Result<String> {
    kernel_text(path, libc::PROC_SUPER_MAGIC, PROC_MAX).map_err(|_| UNCONFIRMED.into())
}

pub(super) fn start_ticks(base: &str) -> Result<u64> {
    proc_text(&format!("{base}/stat"))?
        .rsplit_once(')')
        .and_then(|(_, fields)| fields.split_ascii_whitespace().nth(19))
        .and_then(|ticks| ticks.parse().ok())
        .ok_or_else(|| UNCONFIRMED.into())
}

pub(super) fn read_invocation(file: File) -> Result<[u8; 16]> {
    ensure!(
        fstatfs(file.as_fd())?.f_type == libc::PROC_SUPER_MAGIC,
        UNCONFIRMED
    );
    let mut bytes = Vec::new();
    let count = file.take(PROC_MAX + 1).read_to_end(&mut bytes)?;
    ensure!(u64::try_from(count)? <= PROC_MAX, UNCONFIRMED);
    let mut fields = bytes
        .split(|byte| *byte == 0)
        .filter_map(|field| field.strip_prefix(b"INVOCATION_ID="));
    let value = fields.next().ok_or(UNCONFIRMED)?;
    ensure!(
        fields.next().is_none()
            && value.len() == 32
            && value
                .iter()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        UNCONFIRMED
    );
    let mut id = [0; 16];
    hex::decode_to_slice(value, &mut id)?;
    Ok(id)
}

/// ADR 0100 post-exec attestation at writer and observer role entry, before
/// any endpoint is used. The process and the calling thread must each show the
/// owner in all four ID slots, exactly the one claim group, NNP and five zero
/// capability sets. A leaked primary or NSS group fails closed.
pub(super) fn current_writer() -> Result<((u32, u32), u32)> {
    let owner = (
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    );
    let process = attest_writer(&proc_text("/proc/self/status")?, owner)?;
    ensure!(
        attest_writer(&proc_text("/proc/thread-self/status")?, owner)? == process,
        UNCONFIRMED
    );
    Ok(process)
}

fn attest_writer(status: &str, owner: (u32, u32)) -> Result<((u32, u32), u32)> {
    let gid = exactly(status, "Groups:")
        .and_then(|value| value.parse().ok())
        .ok_or(UNCONFIRMED)?;
    ensure!(
        owner.0 != 0
            && owner.1 != 0
            && gid != 0
            && gid != owner.1
            && writer_credentials(status, owner, gid),
        UNCONFIRMED
    );
    Ok((owner, gid))
}

fn supervisor_credentials(status: &str) -> bool {
    crate::service::unix::bootstrap::supervisor_status(status)
}

fn thread_ids(base: &str) -> Result<Vec<u32>> {
    let mut threads = Vec::new();
    for entry in std::fs::read_dir(format!("{base}/task"))?.take(THREAD_MAX + 1) {
        let name = entry?.file_name();
        let tid: u32 = name.to_str().ok_or(UNCONFIRMED)?.parse()?;
        ensure!(tid != 0, UNCONFIRMED);
        threads.push(tid);
    }
    ensure!(
        !threads.is_empty() && threads.len() <= THREAD_MAX,
        UNCONFIRMED
    );
    threads.sort_unstable();
    Ok(threads)
}

fn exactly<'a>(text: &'a str, field: &str) -> Option<&'a str> {
    let mut matches = text.lines().filter_map(|line| line.strip_prefix(field));
    let value = matches.next()?;
    matches.next().is_none().then_some(value.trim())
}

fn writer_credentials(text: &str, owner: (u32, u32), scope_gid: u32) -> bool {
    exact_ids(text, "Uid:", owner.0)
        && exact_ids(text, "Gid:", owner.1)
        && exactly(text, "Groups:").and_then(|group| group.parse().ok()) == Some(scope_gid)
        && exactly(text, "NoNewPrivs:") == Some("1")
        && ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"]
            .into_iter()
            .all(|cap| exactly(text, cap) == Some("0000000000000000"))
}

fn exact_ids(text: &str, field: &str, expected: u32) -> bool {
    exactly(text, field).is_some_and(|value| {
        value
            .split_ascii_whitespace()
            .map(|id| id.parse::<u32>().ok())
            .eq([Some(expected); 4])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervisor_roster_needs_the_pinned_eligible_main_and_stable_revision() {
        use eligibility::{Cell, EligibilitySink, Slot, Snapshot, State, encode};
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().to_str().unwrap();
        for tid in [17, 18] {
            std::fs::create_dir_all(tmp.path().join(format!("task/{tid}"))).unwrap();
        }
        let cell = Cell::new(17);
        let mut slot = Slot::open(&cell, true).unwrap();
        let inspect = |elevated: u32, change: bool| {
            check_roster(base, "group", (0, 0), None, Some(&cell), |path| {
                if path.ends_with("cgroup") {
                    if change {
                        cell.commit(
                            encode(Snapshot {
                                revision: 2,
                                state: State::Eligible,
                            })
                            .unwrap(),
                        )?;
                    }
                    return Ok("group".into());
                }
                let mask = if path.ends_with(&format!("/{elevated}/status")) {
                    "01c1"
                } else {
                    "00c1"
                };
                Ok(format!(
                    "Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nNoNewPrivs:\t1\nCapInh:\t0000000000000000\nCapAmb:\t0000000000000000\nCapBnd:\t00000000000001c1\nCapPrm:\t000000000000{mask}\nCapEff:\t0000000000000041\n"
                ))
            })
        };
        inspect(17, false).unwrap();
        assert!(inspect(18, false).is_err());
        assert!(inspect(17, true).is_err());
        slot.begin().unwrap();
        assert!(inspect(0, false).is_err());
        slot.close().unwrap();
        assert!(inspect(17, false).is_err());
        inspect(0, false).unwrap();
    }

    #[test]
    fn uid_gid_and_each_launch_binding_field_must_match() {
        use rustix::process::{Gid, Pid, Uid};
        let cred = UCred {
            pid: Pid::INIT,
            uid: Uid::from_raw(1000),
            gid: Gid::from_raw(1001),
        };
        assert!(credential_ids(cred, (1000, 1001)));
        assert!(!credential_ids(cred, (1001, 1001)));
        assert!(!credential_ids(cred, (1000, 1002)));
        let enrolled = Binding {
            start_ticks: 42,
            cgroup: "0::/system.slice/writer.service\n",
            invocation: [3; 16],
            image: (1, 2),
        };
        for forged in [
            Binding {
                start_ticks: 43,
                ..enrolled
            },
            Binding {
                cgroup: "0::/system.slice/other.service\n",
                ..enrolled
            },
            Binding {
                invocation: [4; 16],
                ..enrolled
            },
            Binding {
                image: (2, 2),
                ..enrolled
            },
            Binding {
                image: (1, 3),
                ..enrolled
            },
        ] {
            assert!(enrolled != forged);
        }
    }

    #[test]
    fn a_socket_from_the_wrong_process_cannot_use_an_enrolled_pid() {
        use rustix::{
            net::{AddressFamily, SocketFlags, SocketType, socketpair},
            process::{Pid, getgid, getpid, getuid},
        };
        let (_client, server) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let pid = if getpid() == Pid::INIT {
            Pid::from_raw(2).unwrap()
        } else {
            Pid::INIT
        };
        let enrollment = PeerEnrollment {
            pid,
            start_ticks: 1,
            invocation: [7; 16],
            cgroup: "/system.slice/test-writer.service".into(),
            executable: File::open("/proc/self/exe").unwrap().into(),
            process: None,
        };
        let owner = (getuid().as_raw(), getgid().as_raw());
        assert!(LivePeer::authenticate(&server, &enrollment, owner, Some(1600), None).is_err());
    }

    #[test]
    fn idle_request_wait_refuses_a_dead_peer_even_when_the_socket_survives() {
        use rustix::{
            net::{AddressFamily, SocketFlags, SocketType, socketpair},
            process::{Pid, getgid, getuid},
        };
        let (_held, waiting) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let mut child = std::process::Command::new("/usr/bin/sleep")
            .arg("10")
            .spawn()
            .unwrap();
        let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let peer = LivePeer::pin(UCred {
            pid,
            uid: getuid(),
            gid: getgid(),
        })
        .unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(peer.wait_for_request(&waiting).is_err());
    }

    #[test]
    fn requires_all_four_ids_exact_group_nnp_and_every_zero_cap_field() {
        let valid = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1001\t1001\t1001\t1001\n\
                     Groups:\t1600 \nNoNewPrivs:\t1\nCapInh:\t0000000000000000\n\
                     CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
                     CapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\n";
        let matches = |status: &str| writer_credentials(status, (1000, 1001), 1600);
        assert!(matches(valid));
        for (old, bad) in [
            ("Uid:\t1000", "Uid:\t0"),
            ("Gid:\t1001", "Gid:\t1600"),
            ("1600 ", "1600 1001 "),
            ("1600 ", "1601 "),
            ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
        ] {
            assert!(!matches(&valid.replace(old, bad)));
        }
        for cap in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
            assert!(!matches(&valid.replace(
                &format!("{cap}:\t0000000000000000"),
                &format!("{cap}:\t0000000000000001"),
            )));
        }
        assert!(!matches(&valid.replace(
            "CapBnd:\t0000000000000000",
            "CapBnd:\t0000000000000100"
        )));
        assert!(!matches(&format!("{valid}Groups: 1600\n")));
    }

    /// The setpriv launch must leave exactly `[claim_gid]`. systemd's own
    /// group setup would add the primary GID and any NSS memberships.
    #[test]
    fn role_entry_attests_exactly_the_claim_group_after_setpriv() {
        const OWNER: (u32, u32) = (1000, 1001);
        let status = |groups: &str| {
            format!(
                "Name:\tarxd\nUid:\t1000\t1000\t1000\t1000\nGid:\t1001\t1001\t1001\t1001\n\
                 FDSize:\t64\nGroups:\t{groups}\nNoNewPrivs:\t1\nSeccomp:\t0\n\
                 CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n\
                 CapEff:\t0000000000000000\nCapBnd:\t0000000000000000\n\
                 CapAmb:\t0000000000000000\n"
            )
        };
        // (a) The exact singleton succeeds, with the kernel's trailing space.
        assert_eq!(
            attest_writer(&status("1600 "), OWNER).unwrap(),
            (OWNER, 1600)
        );
        assert_eq!(
            attest_writer(&status("1600"), OWNER).unwrap(),
            (OWNER, 1600)
        );
        for groups in [
            // (b) Leaked primary GID, in either kernel order.
            "1600 1001 ",
            "1001 1600 ",
            // (c) An extra NSS membership.
            "1600 4242 ",
            "4242 1600 ",
            // (d) Empty or missing claim group.
            "",
            " ",
            // The primary GID alone, root, or a malformed list.
            "1001 ",
            "0 ",
            "1600,4242",
            "1600 1600 ",
            "-1600",
        ] {
            assert!(attest_writer(&status(groups), OWNER).is_err(), "{groups:?}");
        }
        let valid = status("1600 ");
        // (e) Any non-zero capability set or a missing NNP bit.
        for cap in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
            for mask in ["0000000000000001", "00000000000001c0", "00000000000000c1"] {
                let bad = valid.replace(
                    &format!("{cap}:\t0000000000000000"),
                    &format!("{cap}:\t{mask}"),
                );
                assert!(attest_writer(&bad, OWNER).is_err(), "{cap} {mask}");
            }
            let missing = valid.replace(&format!("{cap}:\t0000000000000000\n"), "");
            assert!(attest_writer(&missing, OWNER).is_err(), "{cap} missing");
        }
        for (old, new) in [
            ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ("NoNewPrivs:\t1\n", ""),
            // The transition still in progress: root IDs or a split slot.
            ("Uid:\t1000\t1000\t1000\t1000", "Uid:\t0\t0\t0\t0"),
            ("Uid:\t1000\t1000\t1000\t1000", "Uid:\t1000\t1000\t0\t1000"),
            ("Gid:\t1001\t1001\t1001\t1001", "Gid:\t1001\t0\t1001\t1001"),
            (
                "Gid:\t1001\t1001\t1001\t1001",
                "Gid:\t1600\t1600\t1600\t1600",
            ),
        ] {
            assert!(
                attest_writer(&valid.replace(old, new), OWNER).is_err(),
                "{new}"
            );
        }
        // Root or a zero primary GID is never a storage role owner.
        assert!(attest_writer(&valid, (0, 1001)).is_err());
        assert!(attest_writer(&valid, (1000, 0)).is_err());
        assert!(attest_writer(&valid, (1000, 1600)).is_err());
    }
}
