//! Bound systemd jobs and inspect their original kernel process identities.
#![forbid(unsafe_code)]

use super::super::{
    manager::PeerRecord,
    peer::{self, LivePeer},
    require_cgroup,
};
use crate::{
    service::owner_unix::{WriterManagerJob, writer_manager_systemctl},
    vm::{
        Id,
        linux_storage::native::{installed::UNCONFIRMED, resolve_directory},
    },
};
use anyhow::{Result, ensure};
use rustix::{
    fs::{self, FileType, Mode, OFlags},
    process::Pid,
};
use std::{fs::File, os::fd::OwnedFd, path::Path, time::Instant};

const EXECUTABLE: &str = "/usr/local/libexec/arxcovo/arxd";
pub(super) const SERVICE_UNIT: &str = "arxd.service";

pub(in super::super) fn installed_executable() -> Result<OwnedFd> {
    let parent = resolve_directory(Path::new("/usr/local/libexec/arxcovo"), true)
        .map_err(|_| UNCONFIRMED)?;
    let meta = fs::fstat(&parent)?;
    ensure!(meta.st_uid == 0 && meta.st_mode & 0o022 == 0, UNCONFIRMED);
    let exe = fs::openat(
        &parent,
        c"arxd",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let here = fs::stat("/proc/self/exe")?;
    let pinned = fs::fstat(&exe)?;
    ensure!(
        same_image(&here, &pinned) && std::env::current_exe()? == Path::new(EXECUTABLE),
        UNCONFIRMED
    );
    Ok(exe)
}

fn same_image(a: &fs::Stat, b: &fs::Stat) -> bool {
    (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
        && FileType::from_raw_mode(b.st_mode) == FileType::RegularFile
        && b.st_uid == 0
        && b.st_mode & 0o6022 == 0
}

pub(in super::super) struct Unit {
    active: String,
    pub(in super::super) pid: Option<Pid>,
    pub(in super::super) invocation: Id,
    cgroup: String,
    pub(super) job: Option<u32>,
    supervisor: bool,
}

impl Unit {
    fn process_cgroup(&self) -> Result<String> {
        ensure!(
            peer::valid_unit(&self.cgroup)
                && (self.active == "active" || self.supervisor && self.active == "activating"),
            UNCONFIRMED
        );
        if self.supervisor {
            Ok(format!("{}/supervisor", self.cgroup))
        } else {
            Ok(self.cgroup.clone())
        }
    }

    pub(in super::super) fn inactive(&self) -> bool {
        self.active == "inactive" && self.drained()
    }

    pub(in super::super) fn failed(&self) -> bool {
        self.active == "failed"
    }

    pub(in super::super) fn failed_drained(&self, authenticated: Id) -> bool {
        self.failed()
            && self.drained()
            && authenticated != [0; 16]
            && self.invocation == authenticated
    }

    pub(in super::super) fn drained(&self) -> bool {
        self.pid.is_none() && self.cgroup.is_empty() && self.job.is_none()
    }

    /// Nothing of the unit runs or is queued, whichever way it last ended.
    pub(in super::super) fn settled(&self) -> bool {
        self.inactive() || (self.failed() && self.drained())
    }

    pub(super) fn has_cgroup(&self) -> bool {
        !self.cgroup.is_empty()
    }

    pub(super) fn supported_drain_state(&self) -> bool {
        matches!(self.active.as_str(), "active" | "failed" | "inactive")
    }

    pub(in super::super) fn open_cgroup(&self) -> Result<OwnedFd> {
        ensure!(peer::valid_unit(&self.cgroup), UNCONFIRMED);
        let path = format!("/sys/fs/cgroup{}", self.cgroup);
        let fd = resolve_directory(Path::new(&path), true).map_err(|_| UNCONFIRMED)?;
        require_cgroup(&fd, &self.cgroup)?;
        Ok(fd)
    }

    pub(in super::super) fn process(
        &self,
        peer: &LivePeer,
        exe: &OwnedFd,
        writer: Option<((u32, u32), u32)>,
        eligibility: Option<&crate::service::linux_test_installed::launch::observer::Reader>,
    ) -> Result<(PeerRecord, OwnedFd)> {
        let cgroup = self.process_cgroup()?;
        ensure!(
            self.supervisor == writer.is_none()
                && self.pid == Some(peer.credentials.pid)
                && self.invocation != [0; 16],
            UNCONFIRMED
        );
        let base = format!("/proc/{}", peer.credentials.pid.as_raw_nonzero());
        let before = peer::start_ticks(&base)?;
        let image: OwnedFd = File::open(format!("{base}/exe"))?.into();
        let process = PeerRecord {
            pid: peer.credentials.pid.as_raw_nonzero().get(),
            start_ticks: before,
            invocation: self.invocation,
            observed_invocation: peer::read_invocation(File::open(format!("{base}/environ"))?)?,
            cgroup,
        };
        ensure!(
            process.observed_invocation == self.invocation
                && same_image(&fs::fstat(&image)?, &fs::fstat(exe)?)
                && before == peer::start_ticks(&base)?,
            UNCONFIRMED
        );
        peer.validate_record(&process, writer, eligibility)?;
        Ok((process, image))
    }
}

pub(in super::super) fn unit(name: &str, by: Instant) -> Result<Unit> {
    let output = writer_manager_systemctl(WriterManagerJob::Observe, name, by)?;
    parse_unit(&output, name)
}

fn parse_unit(bytes: &[u8], name: &str) -> Result<Unit> {
    let text = std::str::from_utf8(bytes)?;
    let field = |key: &str| {
        let mut values = text
            .lines()
            .filter_map(|line| line.split_once('='))
            .filter_map(|(found, value)| (found == key).then_some(value));
        let value = values.next()?;
        values.next().is_none().then_some(value)
    };
    let supervisor = name == SERVICE_UNIT;
    ensure!(
        field("Id") == Some(name)
            && field("LoadState") == Some("loaded")
            && if supervisor {
                field("KillMode") == Some("mixed")
                    && field("DelegateSubgroup") == Some("supervisor")
            } else {
                field("KillMode") == Some("control-group") && field("Restart") == Some("no")
            },
        UNCONFIRMED
    );
    let pid: i32 = field("MainPID").ok_or(UNCONFIRMED)?.parse()?;
    let cgroup = field("ControlGroup").ok_or(UNCONFIRMED)?.to_owned();
    let active = field("ActiveState").ok_or(UNCONFIRMED)?.to_owned();
    let job = match field("Job").ok_or(UNCONFIRMED)? {
        "" => None,
        value => {
            let id = value.parse()?;
            ensure!(id > 0, UNCONFIRMED);
            Some(id)
        }
    };
    let mut invocation = [0; 16];
    let inv = field("InvocationID").ok_or(UNCONFIRMED)?;
    if !inv.is_empty() {
        hex::decode_to_slice(inv, &mut invocation)?;
    }
    ensure!(
        pid >= 0
            && (cgroup.is_empty()
                || (peer::valid_unit(&cgroup)
                    && Path::new(&cgroup)
                        .file_name()
                        .is_some_and(|unit| unit == name))),
        UNCONFIRMED
    );
    Ok(Unit {
        active,
        pid: Pid::from_raw(pid),
        invocation,
        cgroup,
        job,
        supervisor,
    })
}

pub(in super::super) fn stop(name: &str, by: Instant) -> Result<()> {
    request_stop(name, by)?;
    let stopped = unit(name, by)?;
    ensure!(
        stopped.active == "inactive" && stopped.pid.is_none(),
        UNCONFIRMED
    );
    Ok(())
}

pub(in super::super) fn request_stop(name: &str, by: Instant) -> Result<()> {
    writer_manager_systemctl(WriterManagerJob::Stop, name, by)?;
    Ok(())
}

/// Leaves `current` alone when it is already `ended`. Otherwise requests one stop, which
/// is a no-op on a failed unit, and requires a fresh readback to be `ended`.
pub(in super::super) fn require_ended(
    current: &Unit,
    ended: impl Fn(&Unit) -> bool,
    stop: impl FnOnce() -> Result<()>,
    observe: impl FnOnce() -> Result<Unit>,
) -> Result<()> {
    if !ended(current) {
        stop()?;
        ensure!(ended(&observe()?), UNCONFIRMED);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "arxcovo-linux-test-writer-28327.service";
    const LIVE: &str = concat!(
        "Id=arxcovo-linux-test-writer-28327.service\n",
        "LoadState=loaded\nActiveState=active\nMainPID=338\n",
        "ControlGroup=/system.slice/arxcovo-linux-test-writer-28327.service\n",
        "InvocationID=76dd95ad62794242a12a8cf3ba65cd11\n",
        "KillMode=control-group\nRestart=no\nJob=\n"
    );

    #[test]
    fn packaged_supervisor_is_eligible_before_and_after_ready() {
        for state in ["activating", "active"] {
            let snapshot = format!(
                "Id=arxd.service\nLoadState=loaded\nActiveState={state}\nMainPID=338\n\
                 ControlGroup=/system.slice/arxd.service\nInvocationID=76dd95ad62794242a12a8cf3ba65cd11\n\
                 KillMode=mixed\nDelegateSubgroup=supervisor\nJob=\n"
            );
            let service = parse_unit(snapshot.as_bytes(), SERVICE_UNIT).unwrap();
            assert_eq!(
                service.process_cgroup().unwrap(),
                "/system.slice/arxd.service/supervisor"
            );
            assert!(
                parse_unit(
                    snapshot.replace("=supervisor", "=other").as_bytes(),
                    SERVICE_UNIT
                )
                .is_err()
            );
        }
    }

    #[test]
    fn systemd_launch_rejects_substituted_unit_and_unfenced_restarts() {
        let unit = parse_unit(LIVE.as_bytes(), NAME).unwrap();
        assert_eq!(unit.pid, Pid::from_raw(338));
        assert_ne!(unit.invocation, [0; 16]);
        assert!(!unit.inactive());
        for (from, to) in [
            ("Id=arxcovo", "Id=forged"),
            ("LoadState=loaded", "LoadState=not-found"),
            ("MainPID=338", "MainPID=-1"),
            ("KillMode=control-group", "KillMode=process"),
            ("Restart=no", "Restart=always"),
            (
                "ControlGroup=/system.slice/arxcovo",
                "ControlGroup=/system.slice/other",
            ),
            ("InvocationID=76", "InvocationID=zz"),
        ] {
            assert!(parse_unit(LIVE.replace(from, to).as_bytes(), NAME).is_err());
        }
        assert!(parse_unit(format!("{LIVE}MainPID=338\n").as_bytes(), NAME).is_err());
    }

    #[test]
    fn failed_writer_needs_the_exact_drained_readback_and_authenticated_invocation() {
        let failed = LIVE
            .replace("ActiveState=active", "ActiveState=failed")
            .replace("MainPID=338", "MainPID=0")
            .replace(
                "ControlGroup=/system.slice/arxcovo-linux-test-writer-28327.service",
                "ControlGroup=",
            );
        let invocation: Id = hex::decode("76dd95ad62794242a12a8cf3ba65cd11")
            .unwrap()
            .try_into()
            .unwrap();
        let readback = parse_unit(failed.as_bytes(), NAME).unwrap();
        assert!(readback.failed_drained(invocation));
        assert!(!readback.failed_drained([8; 16]));
        for (from, to) in [
            ("Job=\n", "Job=91\n"),
            ("Job=\n", ""),
            ("Job=\n", "Job=\nJob=\n"),
            ("MainPID=0", "MainPID=338"),
            (
                "ControlGroup=\n",
                "ControlGroup=/system.slice/arxcovo-linux-test-writer-28327.service\n",
            ),
            ("Restart=no", "Restart=always"),
            ("ActiveState=failed", "ActiveState=activating"),
        ] {
            assert!(
                !parse_unit(failed.replace(from, to).as_bytes(), NAME)
                    .is_ok_and(|unit| unit.failed_drained(invocation))
            );
        }
    }

    const CGROUP: &str = "ControlGroup=/system.slice/arxcovo-linux-test-writer-28327.service\n";

    /// `LIVE` in `state` with no process, cgroup or job, then with `change` applied.
    fn ended(state: &str, change: (&str, &str)) -> Unit {
        let text = LIVE
            .replace("ActiveState=active", &format!("ActiveState={state}"))
            .replace("MainPID=338", "MainPID=0")
            .replace(CGROUP, "ControlGroup=\n");
        let changed = text.replace(change.0, change.1);
        assert!(change.0.is_empty() || changed != text);
        parse_unit(changed.as_bytes(), NAME).unwrap()
    }

    const POPULATED: [(&str, &str); 3] = [
        ("MainPID=0", "MainPID=338"),
        ("ControlGroup=\n", CGROUP),
        ("Job=\n", "Job=91\n"),
    ];

    #[test]
    fn only_a_drained_inactive_or_failed_unit_is_settled() {
        for state in ["inactive", "failed"] {
            assert!(ended(state, ("", "")).settled(), "{state}");
            for change in POPULATED {
                assert!(!ended(state, change).settled(), "{state} {change:?}");
            }
        }
        for state in ["active", "activating", "deactivating"] {
            assert!(!ended(state, ("", "")).settled(), "{state}");
        }
        assert!(!parse_unit(LIVE.as_bytes(), NAME).unwrap().settled());
    }

    #[test]
    fn a_unit_that_did_not_end_is_stopped_once_and_read_back() {
        let run = |current: &Unit, after: Unit| {
            let mut stops = 0;
            let stop = || {
                stops += 1;
                Ok(())
            };
            let result = require_ended(current, Unit::settled, stop, || Ok(after));
            (result.is_ok(), stops)
        };
        let clean = |state| ended(state, ("", ""));
        // Already ended: no stop, whatever a readback would say.
        assert_eq!(run(&clean("inactive"), live_unit()), (true, 0));
        assert_eq!(run(&clean("failed"), live_unit()), (true, 0));
        // Running: one stop, then either drained end is accepted and nothing else.
        assert_eq!(run(&live_unit(), clean("inactive")), (true, 1));
        assert_eq!(run(&live_unit(), clean("failed")), (true, 1));
        assert_eq!(run(&live_unit(), live_unit()), (false, 1));
        for change in POPULATED {
            for state in ["inactive", "failed"] {
                assert_eq!(run(&live_unit(), ended(state, change)), (false, 1));
            }
            assert_eq!(
                run(&ended("failed", change), ended("failed", change)),
                (false, 1)
            );
        }
        // A refused stop is never read back as an end.
        assert!(
            require_ended(
                &live_unit(),
                Unit::settled,
                || Err(UNCONFIRMED.into()),
                || Ok(clean("inactive"))
            )
            .is_err()
        );
    }

    #[test]
    fn a_drained_writer_ends_inactive_or_failed_under_its_own_invocation_only() {
        let live = live_unit();
        let own = live.invocation;
        let drain = |current: &Unit, after: Unit, invocation| {
            require_ended(
                current,
                |unit| unit.inactive() || unit.failed_drained(invocation),
                || Ok(()),
                || Ok(after),
            )
            .is_ok()
        };
        let clean = |state| ended(state, ("", ""));
        assert!(drain(&clean("failed"), live_unit(), own));
        assert!(drain(&live, clean("inactive"), own));
        assert!(drain(&live, clean("failed"), own));
        assert!(!drain(&live, clean("failed"), [8; 16]));
        assert!(!drain(&clean("failed"), clean("failed"), [8; 16]));
        for change in POPULATED {
            assert!(!drain(&live, ended("failed", change), own));
        }
    }

    fn live_unit() -> Unit {
        parse_unit(LIVE.as_bytes(), NAME).unwrap()
    }
}
