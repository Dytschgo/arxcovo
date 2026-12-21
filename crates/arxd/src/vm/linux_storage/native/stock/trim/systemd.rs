//! Bounded, read-only queries of the local systemd manager.
#![forbid(unsafe_code)]

mod get_all;
mod inspection;
mod inventory;
mod properties;
mod stability;

use inspection::Snapshot;
pub(in crate::vm::linux_storage::native) use stability::TrimCache;

use crate::{
    service::system_bus::{self, OUTPUT_LIMIT, Query, SystemBus},
    vm::{
        linux_storage::{NativeRefusal, UNKNOWN},
        runtime::{FRESHNESS, fresh_observation},
    },
};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Instant,
};

const UNIT_LIMIT: usize = 256;
const TRIM_UNIT_PROPERTIES: &str = "Id,LoadState,UnitFileState,ActiveState";
type Result<T, E = NativeRefusal> = std::result::Result<T, E>;

pub(super) struct Manager {
    started: Instant,
    /// Set while a cached snapshot is proved current: it must not outlive its limit.
    expires: Cell<Option<Instant>>,
    bus: RefCell<SystemBus>,
    check_file: fn(&Path) -> Result<()>,
}

impl Manager {
    pub(super) fn new(started: Instant) -> Result<Self> {
        fresh_observation(started, Instant::now(), UNKNOWN)?;
        let bus = SystemBus::open(started + FRESHNESS).ok_or(UNKNOWN)?;
        Ok(Self {
            started,
            expires: Cell::new(None),
            bus: RefCell::new(bus),
            check_file: |path| {
                let leaf = path.file_name().and_then(|s| s.to_str()).ok_or(UNKNOWN)?;
                super::read_unit_file(path, leaf, super::MOUNT_UNIT_LIMIT).map(|_| ())
            },
        })
    }

    /// The end of this observation, or an earlier end of the cached snapshot in use.
    fn deadline(&self) -> Instant {
        let by = self.started + FRESHNESS;
        self.expires.get().map_or(by, |expires| by.min(expires))
    }

    fn check_time(&self) -> Result<()> {
        let now = Instant::now();
        if self.expires.get().is_some_and(|expires| now > expires) {
            return Err(UNKNOWN);
        }
        fresh_observation(self.started, now, UNKNOWN)
    }

    fn query(&self, query: Query<'_>) -> Result<Vec<u8>> {
        self.check_time()?;
        let bytes = self
            .bus
            .borrow_mut()
            .query(query, self.deadline())
            .ok_or(UNKNOWN)?;
        self.check_time()?;
        Ok(bytes)
    }

    fn finish(&self) -> Result<()> {
        self.bus
            .borrow_mut()
            .unchanged(self.deadline())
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
            &|properties, unit| {
                let raw = self.show(properties, unit)?;
                let fields = fields(&raw)?;
                if let Some(fragment) = fields.get("FragmentPath").filter(|s| !s.is_empty()) {
                    (self.check_file)(Path::new(fragment))?;
                }
                if let Some(paths) = fields.get("DropInPaths") {
                    for path in paths.split_ascii_whitespace() {
                        self.check_time()?;
                        (self.check_file)(Path::new(path))?;
                    }
                }
                Ok(raw)
            },
            &|unit, commands| self.verify_timer_commands(unit, commands),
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
            .is_some_and(|options| super::no_discard(options))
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
            fields.get("UnitFileState").copied(),
            fields.get("Id").copied()
        ),
        (Some("masked"), Some("masked"), _)
            | (Some("not-found"), Some(""), _)
            | (Some("loaded"), Some("disabled"), _)
            | (Some("loaded"), Some("static"), Some("fstrim.service"))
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
