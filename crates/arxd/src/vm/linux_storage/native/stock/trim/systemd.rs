//! Bounded, read-only queries of the local systemd manager.
#![forbid(unsafe_code)]

mod inspection;
mod inventory;
mod properties;

pub(super) use inspection::Snapshot;

use crate::{
    service::system_bus::{self, OUTPUT_LIMIT, Query, SystemBus},
    vm::{
        linux_storage::{NativeRefusal, UNKNOWN},
        runtime::{FRESHNESS, fresh_observation},
    },
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Instant,
};

const UNIT_LIMIT: usize = 256;
const TRIM_UNIT_PROPERTIES: &str = "Id,LoadState,UnitFileState,ActiveState";
type Result<T, E = NativeRefusal> = std::result::Result<T, E>;

pub(super) struct Manager {
    started: Instant,
    bus: RefCell<SystemBus>,
}

impl Manager {
    pub(super) fn new(started: Instant) -> Result<Self> {
        fresh_observation(started, Instant::now(), UNKNOWN)?;
        let bus = SystemBus::open(started + FRESHNESS).ok_or(UNKNOWN)?;
        Ok(Self {
            started,
            bus: RefCell::new(bus),
        })
    }

    fn check_time(&self) -> Result<()> {
        fresh_observation(self.started, Instant::now(), UNKNOWN)
    }

    fn query(&self, query: Query<'_>) -> Result<Vec<u8>> {
        self.check_time()?;
        let bytes = self
            .bus
            .borrow_mut()
            .query(query, self.started + FRESHNESS)
            .ok_or(UNKNOWN)?;
        self.check_time()?;
        Ok(bytes)
    }

    fn finish(&self) -> Result<()> {
        self.bus
            .borrow_mut()
            .unchanged(self.started + FRESHNESS)
            .ok_or(UNKNOWN)?;
        self.check_time()
    }

    pub(super) fn mount_unit(
        &self,
        unit: &str,
        workspace_path: &[u8],
        check_file: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<()> {
        let properties = "Id,LoadState,ActiveState,NeedDaemonReload,FragmentPath,Options,Where";
        let output = self.show(properties, unit)?;
        let path = mount_unit_path(&fields(&output)?, unit, workspace_path)?;
        check_file(path)?;
        self.finish()
    }

    pub(super) fn require_disabled(&self, units: &[&str]) -> Result<()> {
        let mut blocks = Vec::new();
        for unit in units {
            blocks.push(self.show(TRIM_UNIT_PROPERTIES, unit)?);
        }
        check_units(&blocks.join("\n\n"), units, inactive_trim_unit)?;
        self.finish()
    }

    pub(super) fn trim_snapshot(&self, workspace: &[u8]) -> Result<Snapshot> {
        let inventory = inventory::Inventory::new(self);
        let snapshot = inspection::observe(
            &|request| inventory.read(request),
            &|properties, unit| self.show(properties, unit),
            &|unit, properties| self.require_no_timer_commands(unit, properties),
            workspace,
        )?;
        self.finish()?;
        Ok(snapshot)
    }
}

// systemd bus_label_escape escapes punctuation, underscores and leading digits.
fn unit_object_path(name: &str) -> String {
    let mut path = String::from("/org/freedesktop/systemd1/unit/");
    for (i, b) in name.bytes().enumerate() {
        if b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()) {
            path.push(char::from(b));
        } else {
            path.push_str(&format!("_{b:02x}"));
        }
    }
    path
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
    if fields.len() != 7
        || fields.get("Id") != Some(&unit)
        || fields.get("LoadState") != Some(&"loaded")
        || fields.get("ActiveState") != Some(&"active")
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
