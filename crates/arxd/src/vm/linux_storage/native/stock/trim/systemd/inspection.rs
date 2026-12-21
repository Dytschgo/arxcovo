//! Join the system manager's configured units, loaded timers and pending jobs.
#![forbid(unsafe_code)]

use super::{
    super::TRIM_UNITS, Fields, NativeRefusal, TRIM_UNIT_PROPERTIES, UNIT_LIMIT, UNKNOWN, fields,
    inactive_trim_unit, unit_name,
};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

const PROPERTIES: &str = concat!(
    "Id,Names,LoadState,ActiveState,DefaultDependencies,NeedDaemonReload,FragmentPath,",
    "DropInPaths,Unit,Triggers,TriggeredBy,Wants,Requires,BindsTo,Upholds,OnSuccess,OnFailure,",
    "Conflicts,ConflictedBy,RequiredBy,RequisiteOf,BoundBy,ConsistsOf,PropagatesStopTo,",
    "ExecStart,ExecCondition,ExecStartPre,ExecStartPost,ExecReload,ExecReloadPost,",
    "ExecStop,ExecStopPost",
);
const ACTIVATION_COMMANDS: &[&str] = &[
    "ExecStart",
    "ExecCondition",
    "ExecStartPre",
    "ExecStartPost",
    "ExecReload",
    "ExecReloadPost",
    "ExecStop",
    "ExecStopPost",
];
const STOP_COMMANDS: &[&str] = &["ExecStop", "ExecStopPost"];
const ACTIVATION_DEPENDENCIES: &[&str] = &["Triggers", "Wants", "Requires", "BindsTo", "Upholds"];
const COMPLETION_DEPENDENCIES: &[&str] = &["OnSuccess", "OnFailure"];
const CONFLICT_DEPENDENCIES: &[&str] = &["Conflicts", "ConflictedBy"];
const STOP_DEPENDENCIES: &[&str] = &[
    "RequiredBy",
    "RequisiteOf",
    "BoundBy",
    "ConsistsOf",
    "PropagatesStopTo",
];

// Everything a loaded unit's live state can add to the walk without a unit file
// change: PID 1 adds the reverse edges when it loads the unit that declares
// them. All belong to one D-Bus interface, so one read per unit returns them.
const LIVE_PROPERTIES: &str = concat!(
    "Id,LoadState,NeedDaemonReload,Triggers,TriggeredBy,Wants,Requires,BindsTo,Upholds,",
    "OnSuccess,OnFailure,Conflicts,ConflictedBy,RequiredBy,RequisiteOf,BoundBy,",
    "ConsistsOf,PropagatesStopTo",
);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Job {
    // A timer's target anchors a start transaction even if an earlier
    // dependency walk already saw the same service running.
    TimerTarget,
    Start,
    Stop,
}

type InventoryRows = BTreeMap<String, String>;
type Jobs = BTreeMap<u32, (String, String, String)>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Request<'a> {
    Enabled,
    Timers,
    Jobs,
    Template(&'a str),
    Instances(&'a str),
}

#[derive(PartialEq, Eq)]
pub(in crate::vm::linux_storage::native::stock::trim) struct Snapshot {
    enabled: InventoryRows,
    active_timers: InventoryRows,
    jobs: Jobs,
    templates: InventoryRows,
    configured: BTreeSet<String>,
    walk: Walk,
    units: InventoryRows,
}

/// How the activation walk used each unit's live state.
#[derive(Default, PartialEq, Eq)]
struct Walk {
    /// Already active, so their own dependencies were skipped.
    pruned: BTreeSet<String>,
    /// Their dependency edges were followed.
    followed: BTreeSet<String>,
}

/// What a second read of a snapshot's live state showed. A read that failed, or
/// that answered with anything missing or malformed, is an error instead: it
/// proves neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Recheck {
    Valid,
    Changed,
}

impl Recheck {
    fn of(unchanged: bool) -> Self {
        if unchanged {
            Self::Valid
        } else {
            Self::Changed
        }
    }
}

impl Snapshot {
    /// Read the active timers, pending jobs and loaded template instances
    /// again. `Valid` means all equal the snapshot's own, so no timer
    /// activation or job ran while it was read.
    pub(super) fn same_schedule(
        &self,
        query: &impl Fn(Request<'_>) -> Result<String, NativeRefusal>,
    ) -> Result<Recheck, NativeRefusal> {
        let timers = loaded_timers(&query(Request::Timers)?)?;
        let jobs = pending_jobs(&query(Request::Jobs)?)?;
        // The template text is unit configuration. Only its instances are live.
        let configured = configured_units(&self.enabled, &self.templates, query)?;
        Ok(Recheck::of(
            timers == self.active_timers && jobs == self.jobs && configured == self.configured,
        ))
    }

    /// The snapshot's own properties of the unit that answered `live`. An answer
    /// that does not carry exactly that unit's canonical ID is not about it.
    fn held(&self, unit: &str, live: &Fields<'_>) -> Result<Fields<'_>, NativeRefusal> {
        let held = fields(self.units.get(unit).ok_or(UNKNOWN)?)?;
        let id = held.get("Id").filter(|id| valid_unit(id)).ok_or(UNKNOWN)?;
        (live.get("Id") == Some(id)).then_some(held).ok_or(UNKNOWN)
    }

    /// Read again the live state that shaped the walk. `Valid` means that
    /// repeating the walk now would visit the same units, given that the unit
    /// configuration is unchanged.
    pub(super) fn same_walk(
        &self,
        show: &impl Fn(&str, &str) -> Result<String, NativeRefusal>,
    ) -> Result<Recheck, NativeRefusal> {
        for unit in &self.walk.pruned {
            // Once stopped, a start would pull in the skipped dependencies.
            let raw = show("Id,ActiveState", unit)?;
            let live = fields(&raw)?;
            self.held(unit, &live)?;
            match live.get("ActiveState") {
                Some(&"active") => {}
                Some(state) if known_state(state) => return Ok(Recheck::Changed),
                _ => return Err(UNKNOWN),
            }
        }
        for unit in &self.walk.followed {
            let raw = show(LIVE_PROPERTIES, unit)?;
            let live = fields(&raw)?;
            let held = self.held(unit, &live)?;
            // Check the whole answer first: one bad value voids any change in it.
            let mut unchanged = true;
            for key in LIVE_PROPERTIES.split(',') {
                let live = live_value(key, live.get(key).ok_or(UNKNOWN)?)?;
                // A stock trim unit was read for its stop edges only.
                if let Some(held) = held.get(key) {
                    unchanged &= live_value(key, held)? == live;
                }
            }
            if !unchanged {
                return Ok(Recheck::Changed);
            }
        }
        Ok(Recheck::Valid)
    }

    /// Prove a snapshot from an earlier observation current. The walk takes one
    /// read per unit, so the schedule is read both before and after it.
    pub(super) fn still_holds(
        &self,
        query: &impl Fn(Request<'_>) -> Result<String, NativeRefusal>,
        show: &impl Fn(&str, &str) -> Result<String, NativeRefusal>,
    ) -> Result<Recheck, NativeRefusal> {
        if self.same_schedule(query)? == Recheck::Changed
            || self.same_walk(show)? == Recheck::Changed
        {
            return Ok(Recheck::Changed);
        }
        self.same_schedule(query)
    }
}

/// The comparable value of one of [`LIVE_PROPERTIES`]. A scalar is itself, taken
/// exactly. Only a dependency list is unordered, and each entry must be a unit.
fn live_value<'a>(key: &str, value: &'a str) -> Result<BTreeSet<&'a str>, NativeRefusal> {
    let known = match key {
        "Id" => valid_unit(value),
        "LoadState" => matches!(
            value,
            "loaded" | "stub" | "not-found" | "bad-setting" | "error" | "merged" | "masked"
        ),
        "NeedDaemonReload" => matches!(value, "yes" | "no"),
        _ if value.is_empty() => return Ok(BTreeSet::new()),
        // `valid_unit` leaves out the root slice, which the walk never follows.
        _ => {
            return value
                .split(' ')
                .map(|name| (name == "-.slice" || valid_unit(name)).then_some(name))
                .collect::<Option<_>>()
                .ok_or(UNKNOWN);
        }
    };
    known.then(|| BTreeSet::from([value])).ok_or(UNKNOWN)
}

pub(super) fn observe(
    query: &impl Fn(Request<'_>) -> Result<String, NativeRefusal>,
    show: &impl Fn(&str, &str) -> Result<String, NativeRefusal>,
    verify_commands: &impl Fn(&str, &[(&str, &str)]) -> Result<(), NativeRefusal>,
    workspace: &[u8],
) -> Result<Snapshot, NativeRefusal> {
    let workspace = std::str::from_utf8(workspace).map_err(|_| UNKNOWN)?;
    if !workspace.starts_with('/') || workspace.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(UNKNOWN);
    }
    let enabled = enabled_units(&query(Request::Enabled)?)?;
    let active_timers = loaded_timers(&query(Request::Timers)?)?;
    let jobs = pending_jobs(&query(Request::Jobs)?)?;

    let templates = read_templates(&enabled, query)?;
    let configured = configured_units(&enabled, &templates, query)?;
    let mut walk = Walk::default();
    let mut units = BTreeMap::new();
    let mut timers: BTreeSet<_> = configured
        .iter()
        .filter(|unit| unit_name(unit, ".timer"))
        .chain(active_timers.keys())
        .cloned()
        .collect();
    for (unit, _, _) in jobs.values() {
        if unit_name(unit, ".timer") {
            timers.insert(unit.clone());
        } else if unit_name(unit, ".service") {
            let service = read_unit(&mut units, show, unit, workspace)?;
            walk.followed.insert(unit.clone());
            for name in service.required("TriggeredBy")?.split_ascii_whitespace() {
                if unit_name(name, ".timer") {
                    // The service job can outlive the timer's active state.
                    timers.insert(name.to_owned());
                } else if !valid_unit(name) {
                    return Err(UNKNOWN);
                }
            }
        }
    }
    inspect_activations(
        &mut units,
        &mut walk,
        show,
        verify_commands,
        timers,
        workspace,
    )?;
    for unit in &configured {
        read_unit(&mut units, show, unit, workspace)?;
    }

    Ok(Snapshot {
        enabled,
        active_timers,
        jobs,
        templates,
        configured,
        walk,
        units,
    })
}

fn inspect_activations(
    units: &mut InventoryRows,
    walk: &mut Walk,
    show: &impl Fn(&str, &str) -> Result<String, NativeRefusal>,
    verify_commands: &impl Fn(&str, &[(&str, &str)]) -> Result<(), NativeRefusal>,
    timers: BTreeSet<String>,
    workspace: &str,
) -> Result<(), NativeRefusal> {
    let mut pending: BTreeSet<_> = timers.into_iter().map(|name| (Job::Start, name)).collect();
    let mut inspected = BTreeSet::new();
    while let Some((job, name)) = pending.pop_first() {
        inspected.insert((job, name.clone()));
        let unit = if job == Job::Stop && TRIM_UNITS.contains(&name.as_str()) {
            let Some(unit) = read_stock_stop(units, show, &name)? else {
                continue;
            };
            unit
        } else {
            read_unit(units, show, &name, workspace)?
        };
        let timer = (job == Job::Start && unit_name(&name, ".timer"))
            .then(|| timer_target(&unit))
            .transpose()?;
        let redundant_start = job == Job::Start && unit.required("ActiveState")? == "active";
        let defaults = job != Job::Stop
            && (timer.is_some() || name.ends_with(".service"))
            && unit.required("DefaultDependencies")? == "yes";
        // Already active timers can still fire. Only ordinary active
        // dependencies can be pruned from the target's transaction.
        if redundant_start && timer.is_none() {
            walk.pruned.insert(name);
            continue;
        }
        walk.followed.insert(name.clone());
        // Starting one side of a conflict stops the other. Stopping that unit
        // can propagate the stop or activate its completion units.
        let (start, stop) = match job {
            Job::TimerTarget | Job::Start => (ACTIVATION_DEPENDENCIES, CONFLICT_DEPENDENCIES),
            Job::Stop => (&[][..], STOP_DEPENDENCIES),
        };
        for (effect, properties) in [
            (Job::Start, COMPLETION_DEPENDENCIES),
            (Job::Start, start),
            (Job::Stop, stop),
        ] {
            for &property in properties {
                if redundant_start && property != "Triggers" {
                    continue;
                }
                let (effect, value) = match (&timer, property) {
                    (Some((target, _)), "Triggers") => (Job::TimerTarget, target.as_str()),
                    _ => (effect, unit.required(property)?),
                };
                for dependency in value.split_ascii_whitespace() {
                    // PID 1 merges these default edges into the ordinary
                    // dependency arrays. Never skip other Requires or Wants.
                    if defaults
                        && matches!(
                            (property, dependency),
                            ("Requires", "sysinit.target") | ("Conflicts", "shutdown.target")
                        )
                    {
                        continue;
                    }
                    let next = (effect, dependency.to_owned());
                    if !inspected.contains(&next) {
                        pending.insert(next);
                        if pending.len() + inspected.len() > UNIT_LIMIT {
                            return Err(UNKNOWN);
                        }
                    }
                }
            }
        }

        if let Some((target, trigger)) = timer {
            let service = read_unit(units, show, &target, workspace)?;
            if !service
                .required("Names")?
                .split_ascii_whitespace()
                .any(|alias| alias == trigger)
            {
                return Err(UNKNOWN);
            }
        } else if unit_name(&name, ".service") {
            unit.verify(job, verify_commands)?;
        } else if !(unit_name(&name, ".target")
            || (job == Job::Start && unit_name(&name, ".slice"))
            || (job == Job::Stop && unit_name(&name, ".timer")))
        {
            // Other unit types can perform work outside the service command arrays.
            return Err(UNKNOWN);
        }
    }
    Ok(())
}

fn timer_target(timer: &Unit<'_>) -> Result<(String, String), NativeRefusal> {
    // PID 1 normally materializes the implicit trigger. If Unit is
    // empty, require the default service and still verify Triggers and Names.
    let target_name = match timer.required("Unit")? {
        "" => format!(
            "{}.service",
            timer
                .required("Id")?
                .strip_suffix(".timer")
                .ok_or(UNKNOWN)?
        ),
        name => name.to_owned(),
    };
    let trigger_name = timer.required("Triggers")?.to_owned();
    if !unit_name(&target_name, ".service") || !unit_name(&trigger_name, ".service") {
        return Err(UNKNOWN);
    }
    Ok((target_name, trigger_name))
}

fn read_stock_stop<'a>(
    units: &'a mut InventoryRows,
    show: &impl Fn(&str, &str) -> Result<String, NativeRefusal>,
    name: &str,
) -> Result<Option<Unit<'a>>, NativeRefusal> {
    if units.len() >= UNIT_LIMIT {
        return Err(UNKNOWN);
    }
    // An inactive stock unit cannot run its start commands. A stop job can
    // still propagate to other units, so inspect the loaded stop metadata.
    let properties = format!(
        "{TRIM_UNIT_PROPERTIES},NeedDaemonReload,{},{},{}",
        COMPLETION_DEPENDENCIES.join(","),
        STOP_DEPENDENCIES.join(","),
        STOP_COMMANDS.join(","),
    );
    let Entry::Vacant(entry) = units.entry(name.to_owned()) else {
        return Err(UNKNOWN);
    };
    let raw = entry.insert(show(&properties, name)?);
    let properties = fields(raw)?;
    let state = TRIM_UNIT_PROPERTIES
        .split(',')
        .map(|key| properties.get(key).map(|value| (key, *value)))
        .collect::<Option<BTreeMap<_, _>>>()
        .ok_or(UNKNOWN)?;
    if state.get("Id") != Some(&name) || !inactive_trim_unit(&state) {
        return Err(UNKNOWN);
    }
    if state.get("LoadState") != Some(&"loaded") {
        return Ok(None);
    }
    if properties.get("NeedDaemonReload") != Some(&"no")
        || STOP_COMMANDS
            .iter()
            .any(|key| properties.get(key).is_some_and(|value| !value.is_empty()))
    {
        return Err(UNKNOWN);
    }
    Ok(Some(Unit {
        properties: properties.into_iter().collect(),
    }))
}

fn read_unit<'a>(
    units: &'a mut InventoryRows,
    show: &impl Fn(&str, &str) -> Result<String, NativeRefusal>,
    unit: &str,
    workspace: &str,
) -> Result<Unit<'a>, NativeRefusal> {
    if !valid_unit(unit) || explicit_trim(unit) {
        return Err(UNKNOWN);
    }
    let at_limit = units.len() >= UNIT_LIMIT;
    let raw = match units.entry(unit.to_owned()) {
        Entry::Occupied(entry) => entry.into_mut(),
        Entry::Vacant(_) if at_limit => return Err(UNKNOWN),
        Entry::Vacant(entry) => entry.insert(show(PROPERTIES, unit)?),
    };
    Unit::check(raw, unit, workspace)
}

struct Unit<'a> {
    properties: Vec<(&'a str, &'a str)>,
}

impl<'a> Unit<'a> {
    fn check(raw: &'a str, requested: &str, workspace: &str) -> Result<Self, NativeRefusal> {
        let mut properties = Vec::new();
        for line in raw.lines() {
            let (key, value) = line.split_once('=').ok_or(UNKNOWN)?;
            if !PROPERTIES.split(',').any(|name| name == key) {
                return Err(UNKNOWN);
            }
            if ACTIVATION_COMMANDS.contains(&key) {
                // The manager resolves executable paths and applies drop-ins
                // before reporting these effective command arrays.
                check_commands(value, workspace)?;
            } else if CONFLICT_DEPENDENCIES.contains(&key) || STOP_DEPENDENCIES.contains(&key) {
                // An active system.slice can list the inactive fstrim.service
                // in RequiredBy. A reverse stop edge never starts that service.
                // If actually traversed, read_stock_stop checks its state.
                if value
                    .split_ascii_whitespace()
                    .any(|name| explicit_trim(name) && !TRIM_UNITS.contains(&name))
                {
                    return Err(UNKNOWN);
                }
            } else if !matches!(key, "DropInPaths" | "FragmentPath") && explicit_trim(value) {
                return Err(UNKNOWN);
            }
            properties.push((key, value));
        }
        let unit = Self { properties };
        let names: BTreeSet<_> = unit.required("Names")?.split_ascii_whitespace().collect();
        let id = unit.required("Id")?;
        let suffix = requested.rsplit_once('.').ok_or(UNKNOWN)?.1;
        if !names.contains(requested)
            || !names.contains(id)
            || names.iter().any(|name| !same_unit_type(name, suffix))
            || unit.required("LoadState")? != "loaded"
            || unit.required("NeedDaemonReload")? != "no"
            || !matches!(unit.required("DefaultDependencies")?, "yes" | "no")
            || !known_state(unit.required("ActiveState")?)
        {
            return Err(UNKNOWN);
        }
        // The manager can synthesize slices and mount units without a fragment.
        if (requested.ends_with(".timer")
            || requested.ends_with(".service")
            || requested.ends_with(".target"))
            && !unit.required("FragmentPath")?.starts_with('/')
        {
            return Err(UNKNOWN);
        }
        unit.required("DropInPaths")?;
        unit.required("TriggeredBy")?;
        for name in ACTIVATION_DEPENDENCIES
            .iter()
            .chain(COMPLETION_DEPENDENCIES)
            .chain(CONFLICT_DEPENDENCIES)
            .chain(STOP_DEPENDENCIES)
        {
            unit.required(name)?;
        }
        Ok(unit)
    }

    fn verify(
        &self,
        job: Job,
        verify_commands: &impl Fn(&str, &[(&str, &str)]) -> Result<(), NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        let keys = match job {
            Job::TimerTarget | Job::Start => ACTIVATION_COMMANDS,
            Job::Stop => STOP_COMMANDS,
        };
        let commands = keys
            .iter()
            .map(|&key| Ok((key, self.required(key)?)))
            .collect::<Result<Vec<_>, NativeRefusal>>()?;
        verify_commands(self.required("Id")?, &commands)
    }

    fn required(&self, key: &str) -> Result<&'a str, NativeRefusal> {
        let mut values = self
            .properties
            .iter()
            .filter_map(|(field, value)| (*field == key).then_some(*value));
        let value = values.next().ok_or(UNKNOWN)?;
        values.next().is_none().then_some(value).ok_or(UNKNOWN)
    }
}

fn known_state(state: &str) -> bool {
    matches!(
        state,
        "active" | "inactive" | "activating" | "deactivating" | "reloading" | "failed"
    )
}

fn explicit_trim(value: &str) -> bool {
    value.contains("fstrim") || value.contains("blkdiscard")
}

fn check_commands(value: &str, workspace: &str) -> Result<(), NativeRefusal> {
    if value.is_empty() {
        return Ok(());
    }
    if !value.ends_with(" }") {
        return Err(UNKNOWN);
    }
    for entry in value
        .strip_prefix("{ path=")
        .ok_or(UNKNOWN)?
        .split("{ path=")
    {
        let entry = entry.trim_ascii_end();
        let command = entry
            .strip_suffix(';')
            .map_or(entry, str::trim_ascii_end)
            .strip_suffix(" }")
            .ok_or(UNKNOWN)?;
        let (path, argv) = command.split_once(" ; argv[]=").ok_or(UNKNOWN)?;
        if path.is_empty()
            || explicit_trim(command)
            || ((command.contains(workspace)
                || argv.split_ascii_whitespace().any(|arg| arg == "--all"))
                && trim_command(path, argv))
        {
            return Err(UNKNOWN);
        }
    }
    Ok(())
}

fn trim_command(path: &str, argv: &str) -> bool {
    let name = path.rsplit('/').next();
    if matches!(name, Some("trim" | "discard")) {
        return true;
    }
    let words = argv
        .split(|c: char| c.is_ascii_whitespace() || ";'\"|&".contains(c))
        .filter(|word| !word.is_empty());
    if matches!(path, "/usr/bin/mount" | "/bin/mount") {
        return mount_discards(words.skip(1), true);
    }
    words.clone().any(|word| {
        word.split('=')
            .any(|part| matches!(part, "trim" | "discard" | "--trim" | "--discard" | "FITRIM"))
    }) || mount_discards(words, false)
}

fn mount_discards<'a>(mut words: impl Iterator<Item = &'a str>, mount: bool) -> bool {
    while let Some(word) = words.next() {
        let options = match word {
            "--" if mount => break,
            "--options" => words.next(),
            "--types" | "--test-opts" | "--uuid" | "--label" | "--fstab" | "--namespace"
            | "--source" | "--target" | "--target-prefix" | "--options-mode"
            | "--options-source" | "--map-users" | "--map-groups"
                if mount =>
            {
                words.next();
                None
            }
            _ if word.starts_with("--") => word.strip_prefix("--options="),
            _ => {
                // In a short cluster the first argument-taking flag owns the
                // remainder, or the next word for flags with a required argument.
                word.strip_prefix('-').and_then(|cluster| {
                    let index = cluster.find(['o', 'L', 'O', 'T', 'U', 'N', 't', 'm'])?;
                    let (flag, attached) = cluster.split_at(index + 1);
                    if flag.ends_with('o') {
                        if attached.is_empty() {
                            words.next()
                        } else {
                            Some(attached)
                        }
                    } else {
                        if mount && attached.is_empty() && !flag.ends_with('m') {
                            words.next();
                        }
                        None
                    }
                })
            }
        };
        if options.is_some_and(|list| {
            list.split(',')
                .any(|option| option.split('=').next() == Some("discard"))
        }) {
            return true;
        }
    }
    false
}

fn same_unit_type(unit: &str, suffix: &str) -> bool {
    valid_unit(unit) && unit.rsplit_once('.').is_some_and(|(_, ty)| ty == suffix)
}

pub(super) fn valid_unit(unit: &str) -> bool {
    const SUFFIXES: [&str; 11] = [
        ".service",
        ".timer",
        ".target",
        ".mount",
        ".automount",
        ".path",
        ".socket",
        ".slice",
        ".scope",
        ".swap",
        ".device",
    ];
    unit == "-.mount" || SUFFIXES.into_iter().any(|suffix| unit_name(unit, suffix))
}

fn enabled_units(output: &str) -> Result<InventoryRows, NativeRefusal> {
    let mut units = BTreeMap::new();
    for line in nonempty_lines(output) {
        let mut columns = line.split_ascii_whitespace();
        let unit = columns.next().ok_or(UNKNOWN)?;
        let state = columns.next().ok_or(UNKNOWN)?;
        if !(valid_unit(unit) || template_parts(unit).is_some())
            || !matches!(state, "enabled" | "enabled-runtime")
            || columns.nth(1).is_some()
            || units.len() >= UNIT_LIMIT
            || units.insert(unit.to_owned(), state.to_owned()).is_some()
        {
            return Err(UNKNOWN);
        }
    }
    Ok(units)
}

pub(super) fn template_parts(unit: &str) -> Option<(&str, &str)> {
    let (prefix, suffix) = unit.split_once("@.")?;
    valid_unit(&format!("{prefix}@instance.{suffix}")).then_some((prefix, suffix))
}

fn read_templates(
    enabled: &InventoryRows,
    query: &impl Fn(Request<'_>) -> Result<String, NativeRefusal>,
) -> Result<InventoryRows, NativeRefusal> {
    enabled
        .keys()
        .filter(|name| template_parts(name).is_some())
        .map(|name| Ok((name.clone(), query(Request::Template(name))?)))
        .collect()
}

/// The enabled units, with each template replaced by its default instance
/// and every instance loaded now.
fn configured_units(
    enabled: &InventoryRows,
    templates: &InventoryRows,
    query: &impl Fn(Request<'_>) -> Result<String, NativeRefusal>,
) -> Result<BTreeSet<String>, NativeRefusal> {
    let mut configured = BTreeSet::new();
    for name in enabled.keys() {
        let Some((prefix, suffix)) = template_parts(name) else {
            configured.insert(name.clone());
            continue;
        };
        let raw = templates.get(name).ok_or(UNKNOWN)?;
        let Some(instance) = default_instance(raw)? else {
            return Err(UNKNOWN);
        };
        let default = format!("{prefix}@{instance}.{suffix}");
        if !valid_unit(&default) {
            return Err(UNKNOWN);
        }
        configured.insert(default);
        let pattern = format!("{prefix}@*.{suffix}");
        let loaded = query(Request::Instances(&pattern))?;
        let prefix = format!("{prefix}@");
        for row in nonempty_lines(&loaded) {
            let name = row.split_ascii_whitespace().next().ok_or(UNKNOWN)?;
            if !name.starts_with(&prefix) || !same_unit_type(name, suffix) {
                return Err(UNKNOWN);
            }
            configured.insert(name.to_owned());
        }
    }
    if configured.len() > UNIT_LIMIT {
        return Err(UNKNOWN);
    }
    Ok(configured)
}

fn default_instance(raw: &str) -> Result<Option<&str>, NativeRefusal> {
    let mut install = false;
    let mut default = None;
    for line in raw.lines().map(str::trim_ascii) {
        if line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') {
            install = line == "[Install]";
        } else if install
            && let Some((key, value)) = line.split_once('=')
            && key.trim_ascii() == "DefaultInstance"
        {
            let value = value.trim_ascii();
            if value.contains(['@', '\\', '/', '"', '\'']) {
                return Err(UNKNOWN);
            }
            default = (!value.is_empty()).then_some(value);
        }
    }
    Ok(default)
}

fn loaded_timers(output: &str) -> Result<InventoryRows, NativeRefusal> {
    let mut timers = BTreeMap::new();
    for line in nonempty_lines(output) {
        let mut columns = line.split_ascii_whitespace();
        let unit = columns.next().ok_or(UNKNOWN)?;
        let load = columns.next().ok_or(UNKNOWN)?;
        let active = columns.next().ok_or(UNKNOWN)?;
        let sub = columns.next().ok_or(UNKNOWN)?;
        if !unit_name(unit, ".timer")
            || load != "loaded"
            || !matches!(active, "active" | "activating")
            || timers.len() >= UNIT_LIMIT
            || timers
                .insert(unit.to_owned(), format!("{active} {sub}"))
                .is_some()
        {
            return Err(UNKNOWN);
        }
    }
    Ok(timers)
}

fn pending_jobs(output: &str) -> Result<Jobs, NativeRefusal> {
    let mut jobs = BTreeMap::new();
    for line in nonempty_lines(output) {
        let mut columns = line.split_ascii_whitespace();
        let id: u32 = columns
            .next()
            .ok_or(UNKNOWN)?
            .parse()
            .map_err(|_| UNKNOWN)?;
        let unit = columns.next().ok_or(UNKNOWN)?;
        let kind = columns.next().ok_or(UNKNOWN)?;
        let state = columns.next().ok_or(UNKNOWN)?;
        if id == 0
            || !valid_unit(unit)
            || explicit_trim(unit)
            || !matches!(state, "waiting" | "running")
            || columns.next().is_some()
            || jobs.len() >= UNIT_LIMIT
            || jobs
                .insert(id, (unit.to_owned(), kind.to_owned(), state.to_owned()))
                .is_some()
        {
            return Err(UNKNOWN);
        }
    }
    Ok(jobs)
}

fn nonempty_lines(output: &str) -> impl Iterator<Item = &str> {
    output.lines().filter(|line| !line.trim_ascii().is_empty())
}

#[cfg(test)]
mod tests;
