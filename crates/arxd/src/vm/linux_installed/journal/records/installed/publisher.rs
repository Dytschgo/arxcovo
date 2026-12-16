//! E1 entry. The public binary has no arguments, store handle or actor interface.
#![forbid(unsafe_code)]
mod probe;
mod publication;
mod renewal;
mod stage;

use super::{
    File, HostSample, Id, Idle, NetworkReceipt, NetworkSubject, PairedClock, StorageSample,
    facts::Facts,
};
use crate::{
    service::{
        guest_bus::{Activity, Peer, Role},
        linux_test_installed::clock::KernelClock,
    },
    vm::linux_test_admission::{
        Counts, Cpus, Rate, ScopeAccounting, Stamp, StorageGrowth, TimePair,
    },
};
use anyhow::{Context, ensure};
use publication::Directory;
#[cfg(test)]
pub(in crate::vm) use renewal::issue as issue_probe_receipt;
use renewal::{Renewal, Step};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{self, Mode, OFlags, ResolveFlags},
    net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType},
};
use stage::Stage;
use std::{
    io::Read,
    path::Path,
    time::{Duration, Instant},
};

const TARGET: &str = "/var/lib/arxcovo/guest";
const ENDPOINT: &str = "/run/arxcovo/installed/guest-export/facts.sock";
const ROOT: (u32, u32) = (0, 0);

fn now(clock: &PairedClock) -> anyhow::Result<TimePair> {
    let reading = clock.sample()?.vm();
    Ok(TimePair {
        monotonic: reading.monotonic,
        utc_ms: reading.utc_ms,
    })
}

fn bounded(path: &str) -> Option<String> {
    let mut text = String::new();
    File::open(path)
        .ok()?
        .take(65537)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() <= 65536).then_some(text)
}

fn memory() -> Option<u64> {
    let text = bounded("/proc/meminfo")?;
    let mut values = text.lines().filter_map(|s| s.strip_prefix("MemAvailable:"));
    let mut parts = values.next()?.split_ascii_whitespace();
    let kib = parts.next()?.parse().ok()?;
    (parts.next() == Some("kB") && parts.next().is_none() && values.next().is_none()).then_some(kib)
}

fn growth(path: &str, device: (u32, u32)) -> Option<StorageGrowth> {
    // Only empty, read-only statvfs anchors on the two enrolled volumes
    // are visible in this namespace. No clone directory is opened.
    let dir = fs::openat2(
        fs::CWD,
        path,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .ok()?;
    let st = fs::fstat(&dir).ok()?;
    if (fs::major(st.st_dev), fs::minor(st.st_dev)) != device
        || st.st_uid != 0
        || st.st_mode & 0o022 != 0
    {
        return None;
    }
    let v = fs::fstatvfs(dir).ok()?;
    Some(StorageGrowth {
        bytes: v.f_bavail.checked_mul(v.f_frsize)?,
        inodes: v.f_favail,
    })
}

fn samples(f: &Facts, stage: &Stage) -> Option<(HostSample, StorageSample)> {
    let cpus = |path| Cpus::parse(bounded(path)?.trim().as_bytes()).ok();
    let pid = u32::from_le_bytes(f.scope.actor.process[..4].try_into().ok()?);
    let status = bounded(&format!("/proc/{pid}/status"))?;
    let affinity = crate::vm::linux_installed::status_field(&status, "Cpus_allowed_list:")?;
    // The installed journal has one active slot. No overlap is subtracted
    // for that reservation. The kernel fence checks all live counters again.
    let accounting = f
        .hierarchy
        .scopes()
        .iter()
        .map(|s| ScopeAccounting {
            directory: s.directory,
            outstanding: Counts::default(),
            bandwidth: Rate {
                quota: 0,
                period: 1,
            },
            materialized: None,
        })
        .collect();
    let host = HostSample {
        possible_cpus: cpus("/sys/devices/system/cpu/possible")?,
        online: cpus("/sys/devices/system/cpu/online")?,
        owner_eligible: Cpus::parse(affinity.as_bytes()).ok()?,
        child_affinity: None,
        mem_available_kib: memory()?,
        page_size: u64::try_from(rustix::param::page_size()).ok()?,
        outstanding_host_bytes: 0,
        materialized_host_bytes: 0,
        accounting,
    };
    let storage = StorageSample {
        workspace: growth("/srv/test/guest-observe", stage.workspace)?,
        outer: growth("/srv/outer/guest-observe", stage.outer)?,
        pending: StorageGrowth {
            bytes: f.peak.disk_bytes,
            inodes: f.peak.inodes,
        },
    };
    storage.check(&f.peak).ok()?;
    Some((host, storage))
}

struct Connection {
    peer: Peer,
    facts: Option<Facts>,
}
impl Connection {
    fn connect(stage: &Stage) -> Option<Self> {
        let fd = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )
        .ok()?;
        net::sockopt::set_socket_passcred(&fd, true).ok()?;
        net::connect(&fd, &SocketAddrUnix::new(ENDPOINT).ok()?).ok()?;
        let peer = Peer::authenticate(
            fd,
            Role::Supervisor(&stage.daemon),
            Instant::now() + Duration::from_secs(1),
        )?;
        Some(Self { peer, facts: None })
    }
    fn pending(&self) -> Option<bool> {
        let mut fds = [PollFd::new(
            &self.peer.socket,
            PollFlags::IN | PollFlags::RDHUP,
        )];
        let count = poll(&mut fds, Some(&Timespec::default())).ok()?;
        if count == 0 {
            return Some(false);
        }
        (fds[0].revents() == PollFlags::IN).then_some(true)
    }
    fn current(&self) -> bool {
        self.peer.live() && self.pending() == Some(false)
    }
    fn update(&mut self, stage: &Stage) -> Option<()> {
        if !self.peer.live() {
            return None;
        }
        if self.pending()? {
            if self.facts.is_some() {
                return None;
            }
            // The connection may have queued before boot selection.
            self.peer.recheck(Role::Supervisor(&stage.daemon))?;
            let bytes = self.peer.receive()?;
            let facts = Facts::decode(
                &bytes,
                self.peer.invocation,
                stage.subject.host_boot,
                stage.digest,
            )
            .ok()?;
            if facts.scope.owner.uid != stage.uid || !self.current() {
                return None;
            }
            self.facts = Some(facts);
        }
        Some(())
    }
    fn refresh(
        &self,
        stage: &Stage,
        dir: &Directory,
        clock: &PairedClock,
        activity: &Activity,
        renewal: &Renewal,
    ) -> Option<()> {
        let f = self.facts.as_ref()?;
        let (start, capture) = activity.reading()?;
        let (host, storage) = samples(f, stage)?;
        let instant = now(clock).ok()?;
        let receipt = renewal.receipt(stage.subject, instant, capture)?;
        let idle = Idle {
            owner: f.scope.owner,
            boot: f.scope.boot,
            source: f.source,
            continuous_from: start,
            source_capture: Stamp {
                monotonic: capture,
                utc_ms: None,
            },
        };
        let bytes = f.record(&host, storage, idle, receipt).ok()?;
        dir.replace(&bytes, ROOT, || {
            self.current()
                && capture.elapsed() < Duration::from_secs(5)
                && Stage::load().is_ok_and(|s| s.digest == stage.digest)
                && now(clock).is_ok_and(|t| {
                    renewal.receipt(stage.subject, t, capture).is_some()
                        && t.monotonic < f.validity.claim.monotonic
                        && t.utc_ms < f.validity.claim.utc_ms
                })
        })
        .ok()
    }
}

pub(crate) fn run_publisher() -> anyhow::Result<()> {
    ensure!(
        std::env::args_os().len() == 1
            && rustix::process::geteuid().as_raw() == 0
            && rustix::process::getegid().as_raw() == 0
    );
    let dir = Directory::lock(Path::new(TARGET), ROOT)?;
    let stage = Stage::load()?;
    stage.verify_unit()?;
    let clock = PairedClock::open(Box::new(KernelClock))?;
    let activity = Activity::watch(stage.uid, stage.pins.agents.clone())?;
    let mut renewal = Renewal::default();
    let mut link: Option<Connection> = None;
    loop {
        let started = Instant::now();
        if !Stage::load().is_ok_and(|s| s.digest == stage.digest) {
            dir.remove()?;
            anyhow::bail!("stage changed");
        }
        if link.is_none() {
            link = Connection::connect(&stage);
        }
        if link
            .as_mut()
            .is_some_and(|conn| conn.update(&stage).is_none())
        {
            link = None;
        }
        let instant = now(&clock)?;
        match renewal.tick(instant, stage.subject, probe::ready()) {
            Step::Withdraw => {
                dir.remove()?;
                renewal.withdrawn(Instant::now());
            }
            Step::Hold => dir.remove()?,
            Step::Probe => {
                dir.remove()?;
                let result = probe::qualify(&stage, &clock).ok();
                renewal.complete(now(&clock)?, stage.subject, result);
            }
            Step::Serve => {
                if link
                    .as_ref()
                    .and_then(|c| c.refresh(&stage, &dir, &clock, &activity, &renewal))
                    .is_none()
                {
                    dir.remove()?;
                }
            }
        }
        std::thread::sleep(Duration::from_secs(1).saturating_sub(started.elapsed()));
    }
}
