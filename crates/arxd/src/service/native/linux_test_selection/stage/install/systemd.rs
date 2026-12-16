//! Prove that no old process remains, including delegated subgroups of arxd.
#![forbid(unsafe_code)]

use super::{Error, File, Result};
use crate::service::{linux_test_installed::actor::parse_invocation, owner_unix::StageJob};
use rustix::fs::{self, Mode, OFlags, ResolveFlags};
use std::{collections::BTreeMap, io::Read};

const SERVICES: [&str; 3] = [
    "arxd.service",
    "arxcovo-p0-manager.service",
    "arxcovo-writer-manager.service",
];

pub(super) trait Manager {
    fn show(&self, name: &'static str) -> Result<Vec<u8>>;
    fn empty(&self, name: &str) -> Result<()>;
    fn restart(&self) -> Result<()>;

    fn stopped(&self) -> Result<()> {
        for name in SERVICES {
            stopped(name, &self.show(name)?)?;
            self.empty(name)?;
        }
        Ok(())
    }

    fn invocation(&self) -> Result<[u8; 16]> {
        let bytes = self.show(SERVICES[0])?;
        let fields = properties(SERVICES[0], &bytes)?;
        if fields["ActiveState"] != "active"
            || fields["SubState"] != "running"
            || fields["MainPID"].parse::<u32>().unwrap_or_default() == 0
        {
            return Err(Error::Manager);
        }
        parse_invocation(fields["InvocationID"]).map_err(|_| Error::Manager)
    }
}

fn properties<'a>(name: &str, bytes: &'a [u8]) -> Result<BTreeMap<&'a str, &'a str>> {
    let mut fields = BTreeMap::new();
    for line in std::str::from_utf8(bytes)
        .map_err(|_| Error::Manager)?
        .lines()
    {
        let (key, value) = line.split_once('=').ok_or(Error::Manager)?;
        if fields.insert(key, value).is_some() {
            return Err(Error::Manager);
        }
    }
    let keys = [
        "Id",
        "LoadState",
        "ActiveState",
        "SubState",
        "Result",
        "MainPID",
        "ControlPID",
        "ControlGroup",
        "Slice",
        "Job",
        "InvocationID",
    ];
    if fields.len() != keys.len()
        || !keys.iter().all(|k| fields.contains_key(*k))
        || fields["Id"] != name
        || fields["LoadState"] != "loaded"
        || fields["Result"] != "success"
        || fields["ControlPID"] != "0"
        || fields["Slice"] != "system.slice"
        || !fields["Job"].is_empty()
        || !(fields["ControlGroup"].is_empty()
            || fields["ControlGroup"] == format!("/system.slice/{name}"))
    {
        return Err(Error::Manager);
    }
    Ok(fields)
}

fn stopped(name: &str, bytes: &[u8]) -> Result<()> {
    let fields = properties(name, bytes)?;
    if fields["ActiveState"] != "inactive"
        || fields["SubState"] != "dead"
        || fields["MainPID"] != "0"
    {
        return Err(Error::Manager);
    }
    Ok(())
}

pub(super) struct Systemd;

impl Manager for Systemd {
    fn show(&self, name: &'static str) -> Result<Vec<u8>> {
        StageJob::Observe(name).run()
    }
    fn restart(&self) -> Result<()> {
        StageJob::Reload.run()?;
        StageJob::StartManagers.run()?;
        StageJob::StartDaemon.run()?;
        Ok(())
    }
    fn empty(&self, name: &str) -> Result<()> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir = flags | OFlags::DIRECTORY;
        let below = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV | ResolveFlags::BENEATH;
        let root = fs::openat2(
            fs::CWD,
            "/sys/fs/cgroup",
            dir,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(|_| Error::Manager)?;
        if fs::fstatfs(&root).map_err(|_| Error::Manager)?.f_type != 0x6367_7270 {
            return Err(Error::Manager);
        }
        let slice = fs::openat2(root, "system.slice", dir, Mode::empty(), below)
            .map_err(|_| Error::Manager)?;
        let group = match fs::openat2(slice, name, dir, Mode::empty(), below) {
            Ok(group) => group,
            // systemd removes an empty unit cgroup. Only a missing final component
            // below the verified cgroup2 system.slice is evidence of absence.
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(_) => return Err(Error::Manager),
        };
        let read = |file: &str| -> Result<String> {
            let fd = fs::openat2(&group, file, flags, Mode::empty(), below)
                .map_err(|_| Error::Manager)?;
            let mut text = String::new();
            File::from(fd)
                .take(4097)
                .read_to_string(&mut text)
                .map_err(|_| Error::Manager)?;
            if text.len() > 4096 {
                return Err(Error::Manager);
            }
            Ok(text)
        };
        vacant(&read("cgroup.procs")?, &read("cgroup.events")?)
    }
}

pub(super) fn vacant(procs: &str, events: &str) -> Result<()> {
    let mut populated = events.lines().filter(|s| s.starts_with("populated"));
    if !procs.is_empty() || populated.next() != Some("populated 0") || populated.next().is_some() {
        return Err(Error::Manager);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{SERVICES, stopped};

    #[test]
    fn stop_requires_unambiguous_properties_for_the_fixed_unit() {
        let show = "Id=arxd.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nMainPID=0\nControlPID=0\nControlGroup=\nSlice=system.slice\nJob=\nInvocationID=\n";
        assert!(stopped(SERVICES[0], show.as_bytes()).is_ok());
        for (from, to) in [
            ("Job=\n", ""),
            ("Job=\n", "Job=\nJob=\n"),
            ("Job=", "Job=42"),
            ("Id=arxd.service", "Id=other.service"),
            ("LoadState=loaded", "LoadState=error"),
            ("MainPID=0", "MainPID=123"),
            ("ControlPID=0", "ControlPID=11"),
            ("ControlGroup=", "ControlGroup=/other.slice/arxd.service"),
            ("Slice=system.slice", "Slice=other.slice"),
            ("Result=success", "Result=failed"),
        ] {
            assert!(
                stopped(SERVICES[0], show.replace(from, to).as_bytes()).is_err(),
                "{from}"
            );
        }
    }
}
