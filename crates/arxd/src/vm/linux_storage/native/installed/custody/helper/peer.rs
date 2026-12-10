//! Kernel observation of a manager-enrolled writer peer.
#![forbid(unsafe_code)]

use super::PeerEnrollment;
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

pub(super) struct LivePeer {
    pub(super) credentials: UCred,
    pidfd: OwnedFd,
}

impl LivePeer {
    pub(super) fn authenticate(
        socket: &OwnedFd,
        pins: &PeerEnrollment,
        owner: (u32, u32),
        scope_gid: u32,
    ) -> Result<Self> {
        let credentials = sockopt::socket_peercred(socket)?;
        ensure!(
            credentials.pid == pins.pid
                && (credentials.uid.as_raw(), credentials.gid.as_raw()) == owner
                && owner.0 != 0
                && owner.1 != 0
                && scope_gid != 0
                && scope_gid != owner.1
                && pins.start_ticks != 0
                && pins.invocation != [0; 16]
                && valid_unit(&pins.cgroup),
            UNCONFIRMED
        );
        let base = format!("/proc/{}", pins.pid.as_raw_nonzero());
        ensure!(start_ticks(&base)? == pins.start_ticks, UNCONFIRMED);
        let pidfd = pidfd_open(pins.pid, PidfdFlags::NONBLOCK)?;
        let live = Self { credentials, pidfd };
        live.check()?;
        ensure!(start_ticks(&base)? == pins.start_ticks, UNCONFIRMED);
        let cgroup = format!("0::{}\n", pins.cgroup);
        ensure!(
            proc_text(&format!("{base}/cgroup"))? == cgroup
                && invocation(&base)? == pins.invocation,
            UNCONFIRMED
        );
        let actual = fs::stat(format!("{base}/exe"))?;
        let enrolled = fstat(&pins.executable)?;
        ensure!(
            FileType::from_raw_mode(enrolled.st_mode) == FileType::RegularFile
                && enrolled.st_uid == 0
                && enrolled.st_mode & 0o6022 == 0
                && (actual.st_dev, actual.st_ino) == (enrolled.st_dev, enrolled.st_ino),
            UNCONFIRMED
        );
        let threads = thread_ids(&base)?;
        for thread in &threads {
            let path = format!("{base}/task/{thread}");
            let status = proc_text(&format!("{path}/status"))?;
            ensure!(
                writer_credentials(&status, owner, scope_gid)
                    && proc_text(&format!("{path}/cgroup"))? == cgroup,
                UNCONFIRMED
            );
        }
        ensure!(
            thread_ids(&base)? == threads && start_ticks(&base)? == pins.start_ticks,
            UNCONFIRMED
        );
        live.check()?;
        Ok(live)
    }

    /// Local liveness observation. This never sends to or waits for the peer.
    pub(super) fn check(&self) -> Result<()> {
        let mut fd = [PollFd::new(&self.pidfd, PollFlags::IN)];
        ensure!(poll(&mut fd, Some(&Timespec::default()))? == 0, UNCONFIRMED);
        Ok(())
    }
}

fn valid_unit(path: &str) -> bool {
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

fn proc_text(path: &str) -> Result<String> {
    kernel_text(path, libc::PROC_SUPER_MAGIC, PROC_MAX).map_err(|_| UNCONFIRMED.into())
}

fn start_ticks(base: &str) -> Result<u64> {
    proc_text(&format!("{base}/stat"))?
        .rsplit_once(')')
        .and_then(|(_, fields)| fields.split_ascii_whitespace().nth(19))
        .and_then(|ticks| ticks.parse().ok())
        .ok_or_else(|| UNCONFIRMED.into())
}

fn invocation(base: &str) -> Result<[u8; 16]> {
    let file = File::open(format!("{base}/environ"))?;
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
    let ids = |field, expected| {
        exactly(text, field).is_some_and(|value| {
            value
                .split_ascii_whitespace()
                .map(|id| id.parse::<u32>().ok())
                .eq([Some(expected); 4])
        })
    };
    ids("Uid:", owner.0)
        && ids("Gid:", owner.1)
        && exactly(text, "Groups:").and_then(|group| group.parse().ok()) == Some(scope_gid)
        && exactly(text, "NoNewPrivs:") == Some("1")
        && ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"]
            .into_iter()
            .all(|cap| exactly(text, cap) == Some("0000000000000000"))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        };
        let owner = (getuid().as_raw(), getgid().as_raw());
        assert!(LivePeer::authenticate(&server, &enrollment, owner, 1600).is_err());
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
        assert!(!matches(&format!("{valid}Groups: 1600\n")));
    }
}
