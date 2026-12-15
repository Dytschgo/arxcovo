//! Bounded, read-only queries of the local systemd manager.
#![forbid(unsafe_code)]

mod inspection;

pub(super) use inspection::Snapshot;

use crate::vm::{
    linux_storage::{NativeRefusal, UNKNOWN},
    runtime::fresh_observation,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
    process::{Command, Stdio},
    time::Instant,
};

const OUTPUT_LIMIT: u64 = 256 * 1024;
const UNIT_LIMIT: usize = 256;
const SYSTEMD: &str = "org.freedesktop.systemd1";
const TRIM_UNIT_PROPERTIES: &str = "Id,LoadState,UnitFileState,ActiveState";

pub(super) struct Manager {
    started: Instant,
}

impl Manager {
    pub(super) fn new(started: Instant) -> Self {
        Self { started }
    }

    fn query(&self, args: &[&str]) -> Result<String, NativeRefusal> {
        self.run(
            "/usr/bin/systemctl",
            &[
                "--system",
                "--no-pager",
                "--no-ask-password",
                "--full",
                "--plain",
            ],
            args,
        )
    }

    fn run(&self, program: &str, options: &[&str], args: &[&str]) -> Result<String, NativeRefusal> {
        fresh_observation(self.started, Instant::now(), UNKNOWN)?;
        let mut child = Command::new("/usr/bin/timeout")
            .args(["--kill-after=0.25s", "1s", program])
            .args(options)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .env("SYSTEMD_COLORS", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| UNKNOWN)?;
        let mut bytes = Vec::new();
        let result = child
            .stdout
            .take()
            .ok_or(UNKNOWN)?
            .take(OUTPUT_LIMIT + 1)
            .read_to_end(&mut bytes);
        let output_ok =
            result.is_ok_and(|len| u64::try_from(len).is_ok_and(|len| len <= OUTPUT_LIMIT));
        // Always reap the timeout process, including on a failed or oversized read.
        let result = child.wait().map_err(|_| UNKNOWN)?;
        if !result.success() || !output_ok {
            return Err(UNKNOWN);
        }
        fresh_observation(self.started, Instant::now(), UNKNOWN)?;
        String::from_utf8(bytes).map_err(|_| UNKNOWN)
    }

    fn show(&self, properties: &str, units: &[&str]) -> Result<String, NativeRefusal> {
        let property = format!("--property={properties}");
        let mut args = vec!["show", "--all", &property, "--"];
        args.extend_from_slice(units);
        self.query(&args)
    }

    pub(super) fn mount_unit(
        &self,
        unit: &str,
        workspace_path: &[u8],
        check_file: impl FnOnce(&Path) -> Result<(), NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        let properties = "Id,LoadState,NeedDaemonReload,FragmentPath,Options,Where";
        let output = self.show(properties, &[unit])?;
        let fields = fields(output.trim_end_matches('\n'))?;
        let path = mount_unit_path(&fields, unit, workspace_path)?;
        check_file(path)
    }

    pub(super) fn require_disabled(&self, units: &[&str]) -> Result<(), NativeRefusal> {
        let output = self.show(TRIM_UNIT_PROPERTIES, units)?;
        check_units(&output, units, inactive_trim_unit)
    }

    pub(super) fn trim_snapshot(&self, workspace: &[u8]) -> Result<Snapshot, NativeRefusal> {
        inspection::observe(
            &|args| self.query(args),
            &|properties, unit| self.show(properties, &[unit]),
            &|unit, properties| self.require_no_timer_commands(unit, properties),
            workspace,
        )
    }

    fn bus_query(&self, args: &[&str]) -> Result<String, NativeRefusal> {
        self.run(
            "/usr/bin/busctl",
            &["--system", "--no-pager", "--auto-start=no"],
            args,
        )
    }

    fn require_no_timer_commands(
        &self,
        unit: &str,
        properties: &[&str],
    ) -> Result<(), NativeRefusal> {
        let reply = self.bus_query(&[
            "call",
            SYSTEMD,
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "GetUnit",
            "s",
            unit,
        ])?;
        let path = unit_object_path(&reply)?;
        let mut args = vec![
            "get-property",
            SYSTEMD,
            path,
            "org.freedesktop.systemd1.Service",
        ];
        args.extend_from_slice(properties);
        let commands = self.bus_query(&args)?;
        no_timer_commands(&commands, properties.len())
    }
}

fn unit_object_path(reply: &str) -> Result<&str, NativeRefusal> {
    let path = reply
        .trim_end_matches('\n')
        .strip_prefix("o \"")
        .and_then(|value| value.strip_suffix('"'))
        .ok_or(UNKNOWN)?;
    let leaf = path
        .strip_prefix("/org/freedesktop/systemd1/unit/")
        .ok_or(UNKNOWN)?;
    (!leaf.is_empty()
        && leaf
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
    .then_some(path)
    .ok_or(UNKNOWN)
}

fn no_timer_commands(reply: &str, property_count: usize) -> Result<(), NativeRefusal> {
    // Get-property prints each typed array, including empty arrays. A
    // manager command name alone proves nothing about the executable.
    let mut commands = reply.lines();
    if !(0..property_count).all(|_| commands.next() == Some("a(sasbttttuii) 0"))
        || commands.next().is_some()
    {
        return Err(UNKNOWN);
    }
    Ok(())
}

type Fields<'a> = BTreeMap<&'a str, &'a str>;

fn fields(output: &str) -> Result<Fields<'_>, NativeRefusal> {
    let mut fields = BTreeMap::new();
    for line in output.lines() {
        let (name, value) = line.split_once('=').ok_or(UNKNOWN)?;
        if name.is_empty() || fields.insert(name, value).is_some() {
            return Err(UNKNOWN);
        }
    }
    Ok(fields)
}

fn check_units(
    output: &str,
    expected: &[&str],
    accept: impl Fn(&Fields<'_>) -> bool,
) -> Result<(), NativeRefusal> {
    let mut remaining: BTreeSet<_> = expected.iter().copied().collect();
    for block in output.trim_end_matches('\n').split("\n\n") {
        let fields = fields(block)?;
        let unit = fields.get("Id").ok_or(UNKNOWN)?;
        if !remaining.remove(unit) || !accept(&fields) {
            return Err(UNKNOWN);
        }
    }
    remaining.is_empty().then_some(()).ok_or(UNKNOWN)
}

fn mount_unit_path<'a>(
    fields: &Fields<'a>,
    unit: &str,
    workspace_path: &[u8],
) -> Result<&'a Path, NativeRefusal> {
    if fields.len() != 6
        || fields.get("Id") != Some(&unit)
        || fields.get("LoadState") != Some(&"loaded")
        || fields.get("NeedDaemonReload") != Some(&"no")
        || fields.get("Where").map(|where_| where_.as_bytes()) != Some(workspace_path)
        || !fields
            .get("Options")
            .is_some_and(|options| super::nodiscard(options))
    {
        return Err(UNKNOWN);
    }
    let path = Path::new(fields.get("FragmentPath").copied().ok_or(UNKNOWN)?);
    path.is_absolute().then_some(path).ok_or(UNKNOWN)
}

fn inactive_trim_unit(fields: &Fields<'_>) -> bool {
    if fields.len() != 4 || fields.get("ActiveState") != Some(&"inactive") {
        return false;
    }
    matches!(
        (
            fields.get("LoadState").copied(),
            fields.get("UnitFileState").copied()
        ),
        (Some("masked"), Some("masked"))
            | (Some("not-found"), Some(""))
            | (Some("loaded"), Some("disabled"))
    )
}

pub(super) fn unit_name(name: &str, suffix: &str) -> bool {
    if name.len() > 255
        || name.strip_suffix(suffix).is_none_or(str::is_empty)
        || name.starts_with('-')
        || name.contains("@.")
    {
        return false;
    }
    let mut name = name.as_bytes();
    while let Some((&first, rest)) = name.split_first() {
        name = match (first, rest) {
            (b'\\', [b'x', hi, lo, rest @ ..])
                if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit() =>
            {
                rest
            }
            (byte, _) if byte.is_ascii_alphanumeric() || b"-_.:@".contains(&byte) => rest,
            _ => return false,
        };
    }
    true
}

#[cfg(test)]
mod tests;
