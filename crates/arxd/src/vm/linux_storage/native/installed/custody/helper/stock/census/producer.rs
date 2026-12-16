//! Root side of the census. Walk all descendants, including empty groups,
//! and classify only installed images at their enrolled placements.
#![forbid(unsafe_code)]

use super::super::super::{provision, responder};
use super::{
    BENEATH, Census, Id, Inventory, MAX, Process, TrimRole, TrimSubject, UNCONFIRMED,
    complete_paths, join_for, peer,
};
use crate::vm::linux_storage::{clone::writer::ClaimScope, native::installed::ProfilePins};
use anyhow::{Result, ensure};
use rustix::fs::{self, Dir, Mode, OFlags, ResolveFlags};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    os::fd::{AsFd, OwnedFd},
    time::Instant,
};

const SERVICE: &str = "/system.slice/arxd.service";
const WORKERS: &str = "/arxcovo.slice";
const DIR: OFlags = OFlags::DIRECTORY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

pub(in super::super::super) struct Roster {
    pub(in super::super::super) main: u32,
    invocation: Id,
    owner: (u32, u32),
    units: BTreeMap<String, (TrimRole, u32)>,
    qemu: OwnedFd,
}

impl Roster {
    pub(in super::super::super) fn new(
        main: u32,
        profile: &ProfilePins,
        manifest: &responder::Manifest,
        qemu: OwnedFd,
    ) -> Result<Self> {
        let mut units = BTreeMap::new();
        for enrolled in &manifest.scopes {
            let scope = ClaimScope::from(enrolled.claim);
            units.insert(
                format!("{WORKERS}/{}", enrolled.unit),
                (TrimRole::WriterHelper, scope.gid),
            );
            for bound in [false, true] {
                let name = provision::observer_name(scope.id, bound);
                ensure!(
                    units
                        .insert(
                            format!("{WORKERS}/{name}"),
                            (TrimRole::QuotaObserver, scope.gid)
                        )
                        .is_none(),
                    UNCONFIRMED
                );
            }
        }
        Ok(Self {
            main,
            invocation: profile.invocation,
            owner: profile.owner,
            units,
            qemu,
        })
    }

    pub(in super::super::super) fn roots(&self) -> Vec<String> {
        vec![SERVICE.into(), WORKERS.into()]
    }

    pub(in super::super::super) fn snapshot(&self, by: Instant) -> Result<Census> {
        let base = fs::openat2(
            fs::CWD,
            c"/sys/fs/cgroup",
            DIR,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        ensure!(
            fs::fstatfs(&base)?.f_type == libc::CGROUP2_SUPER_MAGIC,
            UNCONFIRMED
        );
        let mut inventory = Inventory::default();
        let mut groups = self.roots();
        let mut index = 0;
        while index < groups.len() {
            ensure!(Instant::now() < by, UNCONFIRMED);
            let path = groups[index].clone();
            let fd = fs::openat2(&base, &path[1..], DIR, Mode::empty(), BENEATH)?;
            inventory.visit(fd.as_fd(), &path)?;
            for entry in Dir::read_from(&fd)? {
                let entry = entry?;
                if entry.file_type() == fs::FileType::Directory
                    && !matches!(entry.file_name().to_bytes(), b"." | b"..")
                {
                    ensure!(groups.len() < MAX * 4, UNCONFIRMED);
                    groups.push(format!("{path}/{}", entry.file_name().to_str()?));
                }
            }
            index += 1;
        }
        complete_paths(&self.roots(), &groups)?;
        ensure!(inventory.pids.contains_key(&self.main), UNCONFIRMED);
        let processes = inventory
            .pids
            .into_iter()
            .map(|(pid, path)| self.process(pid, path, by))
            .collect::<Result<_>>()?;
        Ok(Census { groups, processes })
    }

    fn process(&self, pid: u32, cgroup: String, by: Instant) -> Result<Process> {
        ensure!(Instant::now() < by, UNCONFIRMED);
        let path = format!("/proc/{pid}");
        let start_ticks = peer::start_ticks(&path)?;
        let live = fs::stat(format!("{path}/exe"))?;
        let executable = (live.st_dev, live.st_ino);
        let (role, owner, claim_group) =
            if pid == self.main && cgroup == format!("{SERVICE}/supervisor") {
                (None, (0, 0), None)
            } else if cgroup == format!("{SERVICE}/actor/process") {
                (Some(TrimRole::Actor), self.owner, None)
            } else if cgroup.starts_with(&format!("{SERVICE}/actor/workloads/")) {
                (Some(TrimRole::Guest), self.owner, None)
            } else {
                let &(role, gid) = self.units.get(&cgroup).ok_or(UNCONFIRMED)?;
                (Some(role), self.owner, Some(gid))
            };
        let pin = if role == Some(TrimRole::Guest) {
            fs::fstat(&self.qemu)?
        } else {
            fs::stat("/proc/self/exe")?
        };
        ensure!(
            executable == (pin.st_dev, pin.st_ino) && pin.st_uid == 0 && pin.st_mode & 0o6022 == 0,
            UNCONFIRMED
        );
        let invocation = if matches!(role, Some(TrimRole::Actor | TrimRole::Guest)) {
            // These are supervisor children, not separate systemd units. Bind
            // their process lifetime inside the authenticated invocation.
            let hash = Sha256::new_with_prefix(b"arxcovo/census/child/v1\0")
                .chain_update(self.invocation)
                .chain_update(pid.to_le_bytes())
                .chain_update(start_ticks.to_le_bytes())
                .finalize();
            hash[..16].try_into()?
        } else {
            let invocation = peer::read_invocation(File::open(format!("{path}/environ"))?)?;
            ensure!(
                invocation != [0; 16] && (pid == self.main) == (invocation == self.invocation),
                UNCONFIRMED
            );
            invocation
        };
        ensure!(
            peer::start_ticks(&path)? == start_ticks && Instant::now() < by,
            UNCONFIRMED
        );
        Ok(Process {
            pid,
            start_ticks,
            cgroup,
            invocation,
            executable,
            role,
            owner,
            claim_group,
        })
    }

    pub(in super::super::super) fn subjects(&self) -> Result<Vec<TrimSubject>> {
        let snapshot = self.snapshot(Instant::now() + super::TIMEOUT)?;
        let pids = snapshot
            .processes
            .iter()
            .map(|p| (p.pid, p.cgroup.clone()))
            .collect();
        join_for(
            snapshot.processes,
            pids,
            self.invocation,
            self.owner,
            self.main,
        )
    }
}

impl Census {
    pub(in super::super::super) fn seal(&self) -> Result<OwnedFd> {
        provision::seal_record(self, 64 * 1024)
    }
}
