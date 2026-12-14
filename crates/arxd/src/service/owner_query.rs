//! Bounded, output-free manager observations for ADR 0014.
//! The launchd absence tuple is pinned from hosted native evidence; the loaded
//! profile is synthetic until an installed capture exists (ADR 0014 addendum).
use super::layout::{Error, Platform};
pub const DROPIN_PATH: &str = "/etc/systemd/system/arxd.service.d/50-arxcovo-standard-rights.conf";
pub const SYSTEMD_QUERY: &[&str] = &[
    "show",
    "--property=LoadState,ActiveState,Result,InvocationID,FragmentPath,DropInPaths",
    "arxd.service",
];
pub const UNIT_PATH: &str = "/etc/systemd/system/arxd.service";
/// ADR 0101 D2-2: the `arx-lookup.service` PID 1 loaded, which owner
/// operations check like `arxd.service`: exact fragment and no drop-in.
pub const LOOKUP_QUERY: &[&str] = &[
    "show",
    "--property=LoadState,ActiveState,Result,InvocationID,FragmentPath,DropInPaths",
    "arx-lookup.service",
];
pub const LOOKUP_UNIT_PATH: &str = "/etc/systemd/system/arx-lookup.service";
pub const PLIST_PATH: &str = "/Library/LaunchDaemons/com.arxcovo.arxd.plist";
pub const LAUNCHD_TARGET: &str = "system/com.arxcovo.arxd";
pub const LAUNCHD_QUERY: &[&str] = &["print", LAUNCHD_TARGET];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Running,
    Reloading,
    Starting,
    Stopping,
    Stopped,
    Failed,
    Loaded,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query {
    Absent,
    Ours(State),
    Foreign,
    Unknown,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    Installable,
    NotForeign,
    Installed,
    Unloaded,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Artifact {
    Absent,
    Identical,
    Foreign,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    Always,
    Loaded,
    NotLoaded,
    ArtifactPresent,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    NotInstalled,
    Running,
    Starting,
    Stopping,
    Stopped,
    Failed,
}
impl Status {
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::NotInstalled => "not-installed",
            Self::Running => "running",
            Self::Starting => "starting",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }
}
impl Query {
    fn safe(self, artifact: Artifact) -> Result<(), Error> {
        if artifact == Artifact::Foreign || self == Self::Foreign {
            return Err(Error::Foreign);
        }
        if self == Self::Unknown {
            return Err(Error::Manager);
        }
        Ok(())
    }
    fn active(self, platform: Platform) -> bool {
        if platform == Platform::Macos {
            return matches!(self, Self::Ours(_));
        }
        matches!(
            self,
            Self::Ours(
                State::Running
                    | State::Reloading
                    | State::Starting
                    | State::Stopping
                    | State::Loaded
            )
        )
    }
    /// A Linux unit whose last activation did not settle cleanly: systemd
    /// reports `ActiveState=failed`, or `inactive` with `Result` other than
    /// `success` (folded into [`State::Failed`] by [`systemd`]).
    fn unsettled(self, platform: Platform) -> bool {
        platform == Platform::Linux && self == Self::Ours(State::Failed)
    }
    /// # Errors
    ///
    /// Returns [`Error::Foreign`] when a foreign unit or artifact is present, [`Error::Layout`] on Windows, [`Error::Active`] or [`Error::NotInstalled`] when the expectation fails, or [`Error::Manager`] when the state is unknown, a Linux unit failed or did not settle with `Result=success`, or unload is refused.
    pub fn expect(
        self,
        expectation: Expect,
        primary: Artifact,
        platform: Platform,
    ) -> Result<(), Error> {
        self.safe(primary)?;
        if platform == Platform::Windows {
            return Err(Error::Layout);
        }
        match expectation {
            Expect::Installable if self.active(platform) => Err(Error::Active),
            Expect::Installable | Expect::Unloaded if self.unsettled(platform) => {
                Err(Error::Manager)
            }
            Expect::Installed
                if primary != Artifact::Identical
                    || (platform == Platform::Linux && self == Self::Absent) =>
            {
                Err(Error::NotInstalled)
            }
            Expect::Unloaded if self.active(platform) => Err(Error::Manager),
            _ => Ok(()),
        }
    }
    /// # Errors
    ///
    /// Returns [`Error::Foreign`] or [`Error::Manager`] when `primary` or the manager state is not safe for this gate.
    pub fn gate(self, gate: Gate, primary: Artifact) -> Result<bool, Error> {
        self.safe(primary)?;
        Ok(match gate {
            Gate::Always => true,
            Gate::Loaded => matches!(self, Self::Ours(_)),
            Gate::NotLoaded => self == Self::Absent,
            Gate::ArtifactPresent => primary == Artifact::Identical,
        })
    }
    /// # Errors
    ///
    /// Returns [`Error::Manager`] when the artifact and launchd state are not a known status.
    pub fn macos_status(self, primary: Artifact) -> Result<Status, Error> {
        match (primary, self) {
            (Artifact::Absent, Self::Absent) => Ok(Status::NotInstalled),
            // Loaded but idle after a clean exit. `start` skips bootstrap for a
            // loaded job, so recovery is `stop` (bootout) followed by `start`.
            (Artifact::Identical, Self::Absent | Self::Ours(State::Stopped)) => Ok(Status::Stopped),
            (Artifact::Identical, Self::Ours(State::Running)) => Ok(Status::Running),
            (Artifact::Identical, Self::Ours(State::Starting)) => Ok(Status::Starting),
            _ => Err(Error::Manager),
        }
    }
    /// # Errors
    ///
    /// Returns [`Error::Foreign`] when a foreign unit or artifact is present, or [`Error::Manager`] when the unit state is not a known status.
    pub fn linux_status(self, primary: Artifact) -> Result<Status, Error> {
        self.safe(primary)?;
        match (primary, self) {
            (Artifact::Absent, Self::Absent) => Ok(Status::NotInstalled),
            (Artifact::Identical, Self::Ours(state)) => match state {
                State::Running | State::Reloading => Ok(Status::Running),
                State::Starting => Ok(Status::Starting),
                State::Stopping => Ok(Status::Stopping),
                State::Stopped => Ok(Status::Stopped),
                State::Failed => Ok(Status::Failed),
                State::Loaded => Err(Error::Manager),
            },
            _ => Err(Error::Manager),
        }
    }
}
/// One bounded `systemctl show` observation of `arxd.service`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unit {
    /// The unit state. `ActiveState=inactive` with any `Result` other than
    /// `success` is [`State::Failed`]: the stop did not settle cleanly.
    pub query: Query,
    /// `Result=success`.
    pub succeeded: bool,
    /// A non-empty `InvocationID`. systemd discards it, and resets `Result`,
    /// when it unloads the unit or on `reset-failed`, so neither field is
    /// evidence of a completed post-stop on its own (ADR 0101).
    pub invocation: Option<[u8; 16]>,
}
impl Unit {
    const UNKNOWN: Self = Self {
        query: Query::Unknown,
        succeeded: false,
        invocation: None,
    };
    /// `ActiveState=inactive` and `Result=success`, for our unit or for a
    /// unit that is not found.
    #[must_use]
    pub fn settled(self) -> bool {
        self.succeeded && matches!(self.query, Query::Absent | Query::Ours(State::Stopped))
    }
}
/// A `Result` token as systemd prints it: lowercase words joined by `-`.
fn result_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .split('-')
            .all(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase()))
}
/// A non-empty `InvocationID`: 32 lowercase hex digits, not all zero.
fn invocation_id(value: &str) -> Option<[u8; 16]> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut id = [0; 16];
    hex::decode_to_slice(value, &mut id).ok()?;
    (id != [0; 16]).then_some(id)
}
/// Every property occurs exactly once. Raw bytes never escape this parser.
#[must_use]
pub fn systemd(success: bool, stdout: &[u8]) -> Query {
    systemd_unit(success, stdout).query
}
/// [`systemd`] with the post-stop fields. Anything outside the reviewed
/// vocabulary is [`Query::Unknown`].
#[must_use]
pub fn systemd_unit(success: bool, stdout: &[u8]) -> Unit {
    systemd_unit_at(success, stdout, UNIT_PATH, Some(DROPIN_PATH))
}
/// One [`LOOKUP_QUERY`] observation of `arx-lookup.service`. Ours only at
/// [`LOOKUP_UNIT_PATH`] with no drop-in at all: any loaded drop-in, other
/// fragment or mask is [`Query::Foreign`], anything unreviewed
/// [`Query::Unknown`].
#[must_use]
pub fn systemd_lookup_unit(success: bool, stdout: &[u8]) -> Unit {
    systemd_unit_at(success, stdout, LOOKUP_UNIT_PATH, None)
}
/// The shared parser: our unit loads exactly from `unit`, and the only
/// drop-in it may carry is `dropin`.
fn systemd_unit_at(success: bool, stdout: &[u8], unit: &str, dropin_path: Option<&str>) -> Unit {
    if !success || stdout.len() > 4096 {
        return Unit::UNKNOWN;
    }
    let Ok(text) = std::str::from_utf8(stdout) else {
        return Unit::UNKNOWN;
    };
    let mut fields = [None; 6];
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return Unit::UNKNOWN;
        };
        let index = match key {
            "LoadState" => 0,
            "ActiveState" => 1,
            "Result" => 2,
            "InvocationID" => 3,
            "FragmentPath" => 4,
            "DropInPaths" => 5,
            _ => return Unit::UNKNOWN,
        };
        if fields[index].replace(value).is_some() {
            return Unit::UNKNOWN;
        }
    }
    let [
        Some(load),
        Some(active),
        Some(result),
        Some(invocation),
        Some(fragment),
        Some(dropin),
    ] = fields
    else {
        return Unit::UNKNOWN;
    };
    if !result_token(result) {
        return Unit::UNKNOWN;
    }
    let succeeded = result == "success";
    let invocation = if invocation.is_empty() {
        None
    } else {
        match invocation_id(invocation) {
            Some(id) => Some(id),
            None => return Unit::UNKNOWN,
        }
    };
    let state = match active {
        "active" => State::Running,
        "reloading" => State::Reloading,
        "activating" => State::Starting,
        "deactivating" => State::Stopping,
        "inactive" if succeeded => State::Stopped,
        "inactive" | "failed" => State::Failed,
        _ => return Unit::UNKNOWN,
    };
    let query = if load == "masked" {
        Query::Foreign
    } else if !matches!(load, "loaded" | "not-found") {
        Query::Unknown
    } else if (!fragment.is_empty() && fragment != unit)
        || (!dropin.is_empty() && Some(dropin) != dropin_path)
    {
        Query::Foreign
    } else {
        match load {
            "not-found" if fragment.is_empty() && dropin.is_empty() && state == State::Stopped => {
                Query::Absent
            }
            "loaded" if fragment == unit => Query::Ours(state),
            _ => Query::Unknown,
        }
    };
    Unit {
        query,
        succeeded,
        invocation,
    }
}
/// Fixed launchd label of the arxd system daemon.
pub const LAUNCHD_LABEL: &str = "com.arxcovo.arxd";
/// `launchctl print` exit status for a label missing from the system domain.
/// Pinned together with the complete stream tuple, never on its own (ADR 0014
/// launchd profile addendum, 2026-11-27).
pub const LAUNCHD_ABSENT_EXIT: i32 = 113;
const LAUNCHD_PROGRAM: &str = "/Library/Application Support/Arxcovo/libexec/arxd";
const LAUNCHD_ARGUMENTS: &[&str] = &[LAUNCHD_PROGRAM, "service", "run"];
const LAUNCHD_STDOUT_CAP: usize = 65_536;
const LAUNCHD_STDERR_CAP: usize = 4_096;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LaunchdTermination {
    Exited(i32),
    Signalled,
    Incomplete,
}
/// Borrowed capture boundary. Deliberately no Debug/Display of private streams.
#[derive(Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Callers supply independent completeness and truncation flags for both streams"
)]
pub struct LaunchdObservation<'a> {
    pub termination: LaunchdTermination,
    pub stdout: &'a [u8],
    pub stderr: &'a [u8],
    pub stdout_complete: bool,
    pub stderr_complete: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}
/// Identity a loaded registration must show to count as ours: system domain
/// and label (header), plist path, program and the complete argument vector.
struct LaunchdProfile<'a> {
    label: &'a str,
    plist: &'a str,
    program: &'a str,
    arguments: &'a [&'a str],
}
const ARXD_PROFILE: LaunchdProfile<'static> = LaunchdProfile {
    label: LAUNCHD_LABEL,
    plist: PLIST_PATH,
    program: LAUNCHD_PROGRAM,
    arguments: LAUNCHD_ARGUMENTS,
};
/// Bounded, fail-closed reading of `launchctl print system/com.arxcovo.arxd`.
/// Raw bytes never escape this parser. launchctl(1) calls `print` output
/// unstable, so anything outside the reviewed tuples is Unknown.
#[must_use]
pub fn launchd(observation: LaunchdObservation<'_>) -> Query {
    launchd_with(&observation, &ARXD_PROFILE)
}
/// Test-only absence check of a deliberately unregistered probe label.
#[cfg(test)]
pub(super) fn launchd_probe(observation: &LaunchdObservation<'_>, label: &str) -> Query {
    launchd_with(
        observation,
        &LaunchdProfile {
            label,
            ..ARXD_PROFILE
        },
    )
}
fn launchd_with(o: &LaunchdObservation<'_>, profile: &LaunchdProfile<'_>) -> Query {
    if !(o.stdout_complete && o.stderr_complete)
        || o.stdout_truncated
        || o.stderr_truncated
        || o.stdout.len() > LAUNCHD_STDOUT_CAP
        || o.stderr.len() > LAUNCHD_STDERR_CAP
    {
        return Query::Unknown;
    }
    let (Ok(stdout), Ok(stderr)) = (std::str::from_utf8(o.stdout), std::str::from_utf8(o.stderr))
    else {
        return Query::Unknown;
    };
    match o.termination {
        LaunchdTermination::Exited(LAUNCHD_ABSENT_EXIT)
            if stdout.is_empty() && stderr == absent_stderr(profile.label) =>
        {
            Query::Absent
        }
        LaunchdTermination::Exited(0) if stderr.is_empty() => loaded(stdout, profile),
        _ => Query::Unknown,
    }
}
/// The complete native stderr for a label missing from the system domain.
fn absent_stderr(label: &str) -> String {
    format!("Bad request.\nCould not find service \"{label}\" in domain for system\n")
}
/// Top-level fields of exactly one `system/<label> = { ... }` block. Nested
/// blocks must balance by tab depth and are ignored, except the top-level
/// argument vector, whose entries are compared in order.
///
/// Grammar: the only permitted blank lines are completely empty lines between
/// top-level entries. A whitespace-only line, a blank line inside any nested
/// block (including the argument vector) and anything after the closing `}`
/// other than one final newline are Unknown. `path`, `state` and `program`
/// must be scalars and `arguments` a block. Every top-level key is
/// syntactically valid (see [`top_level_key`]) and appears at most once.
fn loaded(text: &str, profile: &LaunchdProfile<'_>) -> Query {
    if text.contains(['\r', '\0']) {
        return Query::Unknown;
    }
    let mut lines = text.strip_suffix('\n').unwrap_or(text).split('\n');
    if lines.next() != Some(format!("system/{} = {{", profile.label).as_str()) {
        return Query::Unknown;
    }
    let (mut path, mut state, mut program) = (None, None, None);
    let mut arguments: Option<Vec<&str>> = None;
    let mut keys = std::collections::HashSet::new();
    let mut collecting = false;
    let mut depth = 1usize;
    for line in lines {
        if depth == 0 {
            return Query::Unknown;
        }
        if line.is_empty() {
            if depth == 1 {
                continue;
            }
            return Query::Unknown;
        }
        if line.trim().is_empty() {
            return Query::Unknown;
        }
        let tabs = line.bytes().take_while(|b| *b == b'\t').count();
        let body = &line[tabs..];
        if body.starts_with(' ') {
            return Query::Unknown;
        }
        if body == "}" {
            if tabs + 1 != depth {
                return Query::Unknown;
            }
            depth -= 1;
            if depth == 1 {
                collecting = false;
            }
            continue;
        }
        if tabs != depth {
            return Query::Unknown;
        }
        if depth > 1 {
            if collecting {
                // The argument vector is flat; a nested block there is ambiguous.
                if body.ends_with('{') {
                    return Query::Unknown;
                }
                if let Some(list) = arguments.as_mut() {
                    list.push(body);
                }
            } else if body.ends_with('{') {
                depth += 1;
            }
            continue;
        }
        let Some((key, value)) = body.split_once(" = ") else {
            return Query::Unknown;
        };
        let block = value == "{";
        // Every top-level key is well formed and unique, across scalar and
        // block entries, before any dispatch.
        if !top_level_key(key) || !keys.insert(key) {
            return Query::Unknown;
        }
        // Required keys also have a fixed shape.
        if matches!(key, "path" | "state" | "program" | "arguments")
            && block != (key == "arguments")
        {
            return Query::Unknown;
        }
        match key {
            "path" => path = Some(value),
            "state" => state = Some(value),
            "program" => program = Some(value),
            "arguments" => {
                arguments = Some(Vec::new());
                collecting = true;
                depth += 1;
            }
            _ if block => depth += 1,
            _ => {}
        }
    }
    if depth != 0 {
        return Query::Unknown;
    }
    let (Some(path), Some(state), Some(program), Some(arguments)) =
        (path, state, program, arguments)
    else {
        return Query::Unknown;
    };
    // An unrecognized state is ambiguous output, never proof of a foreign job.
    let state = match state {
        "running" => State::Running,
        "spawn scheduled" | "starting" => State::Starting,
        "not running" | "waiting" => State::Stopped,
        _ => return Query::Unknown,
    };
    if path != profile.plist || program != profile.program || arguments != profile.arguments {
        return Query::Foreign;
    }
    Query::Ours(state)
}
/// A launchd field name: printable ASCII words (`active count`, `path`)
/// separated by single spaces. No tab, control byte, brace, `=`, or leading,
/// trailing or repeated space.
fn top_level_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key.split(' ').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|b| matches!(b, 0x21..=0x7e) && !matches!(b, b'{' | b'}' | b'='))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    const INVOCATION: &str = "0123456789abcdef0123456789abcdef";
    fn show(
        load: &str,
        state: &str,
        result: &str,
        invocation: &str,
        path: &str,
        dropin: &str,
    ) -> Vec<u8> {
        format!(
            "LoadState={load}\nActiveState={state}\nResult={result}\nInvocationID={invocation}\nFragmentPath={path}\nDropInPaths={dropin}\n"
        )
        .into_bytes()
    }
    fn output(load: &str, state: &str, path: &str, dropin: &str) -> Vec<u8> {
        show(load, state, "success", "", path, dropin)
    }
    #[test]
    fn lookup_queries_accept_only_the_pinned_fragment_without_any_drop_in() {
        assert_eq!(LOOKUP_QUERY[2], "arx-lookup.service");
        assert_eq!(LOOKUP_QUERY[..2], SYSTEMD_QUERY[..2]);
        let lookup = |load, state, path, dropin| {
            systemd_lookup_unit(true, &output(load, state, path, dropin)).query
        };
        let unit = LOOKUP_UNIT_PATH;
        assert_eq!(
            lookup("loaded", "inactive", unit, ""),
            Query::Ours(State::Stopped)
        );
        assert_eq!(
            lookup("loaded", "active", unit, ""),
            Query::Ours(State::Running)
        );
        assert_eq!(lookup("not-found", "inactive", "", ""), Query::Absent);
        for foreign in [
            lookup("loaded", "inactive", unit, DROPIN_PATH),
            lookup(
                "loaded",
                "inactive",
                unit,
                "/run/systemd/system/arx-lookup.service.d/x.conf",
            ),
            lookup("loaded", "inactive", UNIT_PATH, ""),
            lookup(
                "loaded",
                "inactive",
                "/usr/lib/systemd/system/arx-lookup.service",
                "",
            ),
            lookup("masked", "inactive", "", ""),
        ] {
            assert_eq!(foreign, Query::Foreign);
        }
        // Deleted on disk but still active after a reload: not found yet
        // running is no known state.
        assert_eq!(lookup("not-found", "active", "", ""), Query::Unknown);
        assert_eq!(lookup("error", "inactive", unit, ""), Query::Unknown);
        assert_eq!(
            systemd_lookup_unit(false, &output("loaded", "inactive", unit, "")),
            Unit::UNKNOWN
        );
        // `arxd.service` keeps its single pinned drop-in.
        assert_eq!(
            systemd(true, &output("loaded", "inactive", UNIT_PATH, DROPIN_PATH)),
            Query::Ours(State::Stopped)
        );
    }
    #[test]
    fn bounded_queries_reject_ambiguous_or_foreign_output() {
        let unit = UNIT_PATH;
        let good = output("loaded", "inactive", unit, DROPIN_PATH);
        assert_eq!(systemd(true, &good), Query::Ours(State::Stopped));
        assert_eq!(systemd(false, &good), Query::Unknown);
        assert_eq!(systemd_unit(false, &good), Unit::UNKNOWN);
        for field in [
            "LoadState=loaded\n",
            "ActiveState=inactive\n",
            "Result=success\n",
            "InvocationID=\n",
            "FragmentPath=\n",
            "DropInPaths=\n",
        ] {
            let mut duplicate = good.clone();
            duplicate.extend_from_slice(field.as_bytes());
            assert_eq!(systemd(true, &duplicate), Query::Unknown);
        }
        for bytes in [vec![b'x'; 4097], vec![255], b"LoadState=loaded\n".to_vec()] {
            assert_eq!(systemd(true, &bytes), Query::Unknown);
        }
        // The previous four-field shape now lacks Result and InvocationID.
        assert_eq!(
            systemd(
                true,
                format!(
                    "LoadState=loaded\nActiveState=inactive\nFragmentPath={unit}\nDropInPaths=\n"
                )
                .as_bytes()
            ),
            Query::Unknown
        );
        for missing in ["Result=success\n", "InvocationID=\n"] {
            let text = String::from_utf8(good.clone()).unwrap();
            assert_eq!(
                systemd(true, text.replacen(missing, "", 1).as_bytes()),
                Query::Unknown,
                "{missing:?}"
            );
        }
        for (load, state, path, dropin, want) in [
            ("not-found", "inactive", "", "", Query::Absent),
            ("loaded", "active", unit, "", Query::Ours(State::Running)),
            (
                "loaded",
                "reloading",
                unit,
                "",
                Query::Ours(State::Reloading),
            ),
            (
                "loaded",
                "activating",
                unit,
                "",
                Query::Ours(State::Starting),
            ),
            (
                "loaded",
                "deactivating",
                unit,
                "",
                Query::Ours(State::Stopping),
            ),
            ("loaded", "failed", unit, "", Query::Ours(State::Failed)),
            ("masked", "inactive", "", "", Query::Foreign),
            ("loaded", "inactive", "/foreign", "", Query::Foreign),
            ("loaded", "inactive", unit, "/foreign", Query::Foreign),
            ("loaded", "other", unit, "", Query::Unknown),
            ("other", "inactive", unit, "", Query::Unknown),
        ] {
            assert_eq!(systemd(true, &output(load, state, path, dropin)), want);
        }
    }

    #[test]
    fn failed_or_unsuccessful_result_never_proves_a_clean_stop() {
        let unit = UNIT_PATH;
        for (state, result) in [
            ("failed", "exit-code"),
            ("failed", "signal"),
            ("failed", "timeout"),
            ("failed", "core-dump"),
            ("failed", "success"),
            ("inactive", "exit-code"),
            ("inactive", "signal"),
            ("inactive", "timeout"),
            ("inactive", "start-limit-hit"),
            ("inactive", "oom-kill"),
        ] {
            let observed = systemd_unit(true, &show("loaded", state, result, "", unit, ""));
            assert_eq!(
                observed.query,
                Query::Ours(State::Failed),
                "{state} {result}"
            );
            assert!(!observed.settled(), "{state} {result}");
            assert_eq!(observed.succeeded, result == "success");
            for expectation in [Expect::Unloaded, Expect::Installable] {
                assert_eq!(
                    observed
                        .query
                        .expect(expectation, Artifact::Identical, Platform::Linux),
                    Err(Error::Manager),
                    "{state} {result}"
                );
            }
            assert_eq!(
                observed.query.linux_status(Artifact::Identical),
                Ok(Status::Failed)
            );
            // A not-found unit that did not settle is never absence.
            assert_eq!(
                systemd(true, &show("not-found", state, result, "", "", "")),
                Query::Unknown
            );
        }
        let clean = systemd_unit(true, &show("loaded", "inactive", "success", "", unit, ""));
        assert_eq!(clean.query, Query::Ours(State::Stopped));
        assert!(clean.settled() && clean.invocation.is_none());
        assert_eq!(
            clean
                .query
                .expect(Expect::Unloaded, Artifact::Identical, Platform::Linux),
            Ok(())
        );
        let absent = systemd_unit(true, &show("not-found", "inactive", "success", "", "", ""));
        assert_eq!(absent.query, Query::Absent);
        assert!(absent.settled());
        // Running units keep their state regardless of the previous Result.
        assert_eq!(
            systemd(
                true,
                &show("loaded", "active", "exit-code", INVOCATION, unit, "")
            ),
            Query::Ours(State::Running)
        );
        assert!(
            !systemd_unit(
                true,
                &show("loaded", "active", "success", INVOCATION, unit, "")
            )
            .settled()
        );
    }

    #[test]
    fn result_and_invocation_fields_are_strict() {
        let unit = UNIT_PATH;
        let with = |result: &str, invocation: &str| {
            systemd_unit(
                true,
                &show("loaded", "inactive", result, invocation, unit, ""),
            )
        };
        let current = with("success", INVOCATION);
        assert_eq!(current.query, Query::Ours(State::Stopped));
        assert_eq!(
            current.invocation.map(hex::encode).as_deref(),
            Some(INVOCATION)
        );
        for result in [
            "",
            "Success",
            "success ",
            " success",
            "exit_code",
            "-",
            "a--b",
            "x1",
        ] {
            assert_eq!(with(result, ""), Unit::UNKNOWN, "{result:?}");
        }
        assert_eq!(with(&"a".repeat(33), ""), Unit::UNKNOWN);
        for invocation in [
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "00000000000000000000000000000000",
            "01234567-89ab-cdef-0123-456789abcdef",
            " 0123456789abcdef0123456789abcdef",
        ] {
            assert_eq!(with("success", invocation), Unit::UNKNOWN, "{invocation:?}");
        }
        assert_eq!(
            SYSTEMD_QUERY,
            [
                "show",
                "--property=LoadState,ActiveState,Result,InvocationID,FragmentPath,DropInPaths",
                "arxd.service"
            ]
        );
    }

    #[test]
    fn not_found_cannot_hide_an_active_or_transitioning_unit() {
        for active in [
            "active",
            "reloading",
            "activating",
            "deactivating",
            "failed",
        ] {
            assert_eq!(
                systemd(true, &output("not-found", active, "", "")),
                Query::Unknown
            );
        }
        assert_eq!(
            systemd(true, &output("not-found", "inactive", "", "")),
            Query::Absent
        );
    }

    #[test]
    fn active_unknown_and_foreign_cannot_pass_installable_or_stop_proof() {
        for state in [
            State::Running,
            State::Reloading,
            State::Starting,
            State::Stopping,
            State::Loaded,
        ] {
            let query = Query::Ours(state);
            assert_eq!(
                query.expect(Expect::Installable, Artifact::Absent, Platform::Linux),
                Err(Error::Active)
            );
            assert_eq!(
                query.expect(Expect::Unloaded, Artifact::Identical, Platform::Linux),
                Err(Error::Manager)
            );
        }
        for query in [Query::Absent, Query::Ours(State::Stopped)] {
            assert_eq!(
                query.expect(Expect::Installable, Artifact::Identical, Platform::Linux),
                Ok(())
            );
        }
        // A failed or unsuccessfully settled Linux unit is neither installable
        // over nor proof of a clean stop.
        for expectation in [Expect::Installable, Expect::Unloaded] {
            assert_eq!(
                Query::Ours(State::Failed).expect(
                    expectation,
                    Artifact::Identical,
                    Platform::Linux
                ),
                Err(Error::Manager)
            );
        }
        for expectation in [
            Expect::Installable,
            Expect::Installed,
            Expect::NotForeign,
            Expect::Unloaded,
        ] {
            assert_eq!(
                Query::Unknown.expect(expectation, Artifact::Absent, Platform::Linux),
                Err(Error::Manager)
            );
            assert_eq!(
                Query::Foreign.expect(expectation, Artifact::Absent, Platform::Linux),
                Err(Error::Foreign)
            );
            assert_eq!(
                Query::Absent.expect(expectation, Artifact::Foreign, Platform::Linux),
                Err(Error::Foreign)
            );
        }
        assert_eq!(
            Query::Absent.expect(Expect::Installed, Artifact::Absent, Platform::Linux),
            Err(Error::NotInstalled)
        );
    }
    #[test]
    fn installed_absence_differs_between_platforms() {
        assert_eq!(
            Query::Absent.expect(Expect::Installed, Artifact::Identical, Platform::Macos),
            Ok(())
        );
        assert_eq!(
            Query::Absent.expect(Expect::Installed, Artifact::Identical, Platform::Linux),
            Err(Error::NotInstalled)
        );
        for (state, status) in [
            (State::Running, Status::Running),
            (State::Reloading, Status::Running),
            (State::Starting, Status::Starting),
            (State::Stopping, Status::Stopping),
            (State::Stopped, Status::Stopped),
            (State::Failed, Status::Failed),
        ] {
            assert_eq!(
                Query::Ours(state).linux_status(Artifact::Identical),
                Ok(status)
            );
        }
    }
    #[test]
    fn gates_and_status_keep_unknown_errors_fixed() {
        for gate in [
            Gate::Always,
            Gate::Loaded,
            Gate::NotLoaded,
            Gate::ArtifactPresent,
        ] {
            assert_eq!(
                Query::Unknown.gate(gate, Artifact::Identical),
                Err(Error::Manager)
            );
            assert_eq!(
                Query::Foreign.gate(gate, Artifact::Identical),
                Err(Error::Foreign)
            );
        }
        assert_eq!(
            Query::Absent.gate(Gate::Loaded, Artifact::Absent),
            Ok(false)
        );
        assert_eq!(
            Query::Absent.gate(Gate::NotLoaded, Artifact::Absent),
            Ok(true)
        );
        assert_eq!(
            Query::Ours(State::Stopped).linux_status(Artifact::Identical),
            Ok(Status::Stopped)
        );
        assert_eq!(
            Query::Ours(State::Running).linux_status(Artifact::Absent),
            Err(Error::Manager)
        );
        assert_eq!(
            Query::Absent
                .linux_status(Artifact::Absent)
                .unwrap()
                .token(),
            "not-installed"
        );
    }
}

#[cfg(test)]
mod launchd_profile_tests {
    use super::*;
    const STATES: [State; 7] = [
        State::Running,
        State::Reloading,
        State::Starting,
        State::Stopping,
        State::Stopped,
        State::Failed,
        State::Loaded,
    ];
    const ABSENT_STDERR: &[u8] =
        b"Bad request.\nCould not find service \"com.arxcovo.arxd\" in domain for system\n";
    fn observe(termination: LaunchdTermination, stdout: &[u8], stderr: &[u8]) -> Query {
        launchd(LaunchdObservation {
            termination,
            stdout,
            stderr,
            stdout_complete: true,
            stderr_complete: true,
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }
    /// Synthetic loaded shape (tab-indented, nested blocks); not a native capture.
    fn print(path: &str, state: &str, program: &str, args: &[&str], extra: &str) -> Vec<u8> {
        let mut formatted_args = String::new();
        for arg in args {
            let _ = std::fmt::Write::write_fmt(&mut formatted_args, format_args!("\t\t{arg}\n"));
        }
        let args = formatted_args;
        format!(
            "system/com.arxcovo.arxd = {{\n\tactive count = 1\n\tpath = {path}\n\ttype = LaunchDaemon\n\tstate = {state}\n\n\tprogram = {program}\n\targuments = {{\n{args}\t}}\n\n\tdefault environment = {{\n\t\tPATH => /usr/bin:/bin:/usr/sbin:/sbin\n\t}}\n\n\tevent triggers = {{\n\t\tsynthetic => {{\n\t\t\tstate = 1\n\t\t\tpath = /nested\n\t\t}}\n\t}}\n\n\tdomain = system\n\tlast exit code = (never exited)\n{extra}}}\n"
        )
        .into_bytes()
    }
    fn ours(state: &str, extra: &str) -> Vec<u8> {
        print(PLIST_PATH, state, LAUNCHD_PROGRAM, LAUNCHD_ARGUMENTS, extra)
    }
    #[test]
    fn pinned_absence_requires_the_whole_native_tuple() {
        let exited = LaunchdTermination::Exited;
        assert_eq!(observe(exited(113), b"", ABSENT_STDERR), Query::Absent);
        for (code, stdout, stderr) in [
            (1, b"".as_slice(), ABSENT_STDERR),
            (0, b"", ABSENT_STDERR),
            (3, b"", ABSENT_STDERR),
            (113, b"x", ABSENT_STDERR),
            (113, b"", b""),
            (113, b"", b"Bad request.\n"),
            (
                113,
                b"",
                b"Bad request.\nCould not find service \"com.arxcovo.arxd\" in domain for system",
            ),
            (
                113,
                b"",
                b"Bad request.\nCould not find service \"com.arxcovo.other\" in domain for system\n",
            ),
            (
                113,
                b"",
                b"Bad request.\nCould not find service \"com.arxcovo.arxd\" in domain for user gui: 501\n",
            ),
            (
                113,
                b"",
                b"Bad request.\r\nCould not find service \"com.arxcovo.arxd\" in domain for system\r\n",
            ),
            (113, ABSENT_STDERR, b""),
        ] {
            assert_eq!(observe(exited(code), stdout, stderr), Query::Unknown);
        }
        for termination in [
            LaunchdTermination::Signalled,
            LaunchdTermination::Incomplete,
        ] {
            assert_eq!(observe(termination, b"", ABSENT_STDERR), Query::Unknown);
        }
    }
    #[test]
    fn incomplete_truncated_or_invalid_streams_fail_closed() {
        let loaded = ours("running", "");
        for (stdout, stderr, exit) in [
            (b"".as_slice(), ABSENT_STDERR, 113),
            (loaded.as_slice(), b"".as_slice(), 0),
        ] {
            let full = observe(LaunchdTermination::Exited(exit), stdout, stderr);
            assert_ne!(full, Query::Unknown);
            for flags in 0..16u8 {
                if flags == 0b0011 {
                    continue;
                }
                let q = launchd(LaunchdObservation {
                    termination: LaunchdTermination::Exited(exit),
                    stdout,
                    stderr,
                    stdout_complete: flags & 1 != 0,
                    stderr_complete: flags & 2 != 0,
                    stdout_truncated: flags & 4 != 0,
                    stderr_truncated: flags & 8 != 0,
                });
                assert_eq!(q, Query::Unknown, "flags {flags:04b}");
            }
        }
        let mut bad = loaded.clone();
        bad[3] = 0xff;
        assert_eq!(
            observe(LaunchdTermination::Exited(0), &bad, b""),
            Query::Unknown
        );
        let mut stderr = ABSENT_STDERR.to_vec();
        stderr[0] = 0xff;
        assert_eq!(
            observe(LaunchdTermination::Exited(113), b"", &stderr),
            Query::Unknown
        );
        let flood = vec![b'x'; LAUNCHD_STDOUT_CAP + 1];
        assert_eq!(
            observe(LaunchdTermination::Exited(0), &flood, b""),
            Query::Unknown
        );
        let flood = vec![b'x'; LAUNCHD_STDERR_CAP + 1];
        assert_eq!(
            observe(LaunchdTermination::Exited(113), b"", &flood),
            Query::Unknown
        );
    }
    #[test]
    fn loaded_states_map_and_unknown_vocabulary_refuses() {
        let exit0 = LaunchdTermination::Exited(0);
        for (state, want) in [
            ("running", Query::Ours(State::Running)),
            ("spawn scheduled", Query::Ours(State::Starting)),
            ("starting", Query::Ours(State::Starting)),
            ("not running", Query::Ours(State::Stopped)),
            ("waiting", Query::Ours(State::Stopped)),
            ("exited", Query::Unknown),
            ("Running", Query::Unknown),
            ("running ", Query::Unknown),
            ("", Query::Unknown),
        ] {
            assert_eq!(observe(exit0, &ours(state, ""), b""), want, "{state:?}");
        }
        // Loaded output with any stderr, or under another exit status, is Unknown.
        assert_eq!(
            observe(exit0, &ours("running", ""), b"warning\n"),
            Query::Unknown
        );
        for code in [1, 113] {
            assert_eq!(
                observe(LaunchdTermination::Exited(code), &ours("running", ""), b""),
                Query::Unknown
            );
        }
        // Nested `state =`/`path =` lines never stand in for top-level fields.
        assert_eq!(
            observe(exit0, &ours("running", ""), b""),
            Query::Ours(State::Running)
        );
    }
    #[test]
    fn foreign_identity_and_ambiguous_structure() {
        let exit0 = LaunchdTermination::Exited(0);
        let q = |bytes: Vec<u8>| observe(exit0, &bytes, b"");
        let args = LAUNCHD_ARGUMENTS;
        let program = LAUNCHD_PROGRAM;
        for foreign in [
            print(
                "/Library/LaunchDaemons/other.plist",
                "running",
                program,
                args,
                "",
            ),
            print(
                "/System/Library/LaunchDaemons/com.arxcovo.arxd.plist",
                "not running",
                program,
                args,
                "",
            ),
            print(PLIST_PATH, "running", "/usr/local/bin/arxd", args, ""),
            print(PLIST_PATH, "running", program, &[program, "service"], ""),
            print(
                PLIST_PATH,
                "running",
                program,
                &[program, "service", "run", "--x"],
                "",
            ),
            print(
                PLIST_PATH,
                "running",
                program,
                &["/tmp/arxd", "service", "run"],
                "",
            ),
        ] {
            assert_eq!(q(foreign), Query::Foreign);
        }
        for extra in [
            format!("\tpath = {PLIST_PATH}\n"),
            "\tstate = running\n".into(),
            format!("\tprogram = {program}\n"),
            "\targuments = {\n\t}\n".into(),
            "\tno separator\n".into(),
            "\t\tbad depth = 1\n".into(),
            "  spaced = 1\n".into(),
            "\tunclosed = {\n".into(),
            "}\n".into(),
        ] {
            assert_eq!(q(ours("running", &extra)), Query::Unknown, "{extra:?}");
        }
        let good = ours("running", "");
        let text = String::from_utf8(good.clone()).unwrap();
        for broken in [
            text.replacen(
                "system/com.arxcovo.arxd = {",
                "system/com.arxcovo.other = {",
                1,
            ),
            text.replacen(
                "system/com.arxcovo.arxd = {",
                "gui/501/com.arxcovo.arxd = {",
                1,
            ),
            text.replacen(&format!("\tpath = {PLIST_PATH}\n"), "", 1),
            text.replacen("\tstate = running\n", "", 1),
            text.replacen(&format!("\tprogram = {program}\n"), "", 1),
            text.replacen("\targuments = {\n", "\targs = {\n", 1),
            text.replacen("\t\tservice\n", "\t\tservice = {\n\t\t}\n", 1),
            text.replace('\n', "\r\n"),
            format!("{text}trailing\n"),
            format!("{text}system/com.arxcovo.arxd = {{\n}}\n"),
            text.trim_end_matches("}\n").to_owned(),
        ] {
            assert_eq!(q(broken.into_bytes()), Query::Unknown);
        }
        // A trailing newline is optional; blank lines between blocks are ignored.
        assert_eq!(
            q(good[..good.len() - 1].to_vec()),
            Query::Ours(State::Running)
        );
    }
    #[test]
    fn review_malformed_loaded_variants_are_unknown() {
        let exit0 = LaunchdTermination::Exited(0);
        let good = String::from_utf8(ours("running", "")).unwrap();
        assert_eq!(
            observe(exit0, good.as_bytes(), b""),
            Query::Ours(State::Running)
        );
        let program = LAUNCHD_PROGRAM;
        let argv_open = "\targuments = {\n";
        let mut variants = vec![
            // Whitespace-only or empty lines inside the argument vector.
            good.replacen(argv_open, &format!("{argv_open}\t\t\n"), 1),
            good.replacen(argv_open, &format!("{argv_open}\t\t \n"), 1),
            good.replacen(argv_open, &format!("{argv_open}\n"), 1),
            good.replacen("\t\trun\n", "\t\trun\n\t\t\n", 1),
            // Blank lines inside another nested block.
            good.replacen(
                "\tdefault environment = {\n",
                "\tdefault environment = {\n\n",
                1,
            ),
            // Whitespace-only line at top level.
            good.replacen("\ttype = LaunchDaemon\n", "\ttype = LaunchDaemon\n\t\n", 1),
            good.replacen("\ttype = LaunchDaemon\n", "\ttype = LaunchDaemon\n \n", 1),
            // Trailing blank or whitespace lines after the closing brace.
            format!("{good}\n"),
            format!("{good}\t\n"),
            format!("{good} \n"),
            format!("{good}\n\n"),
        ];
        // Block-valued required scalars, alone or duplicating the scalar.
        for (key, line) in [
            ("path", format!("\tpath = {PLIST_PATH}\n")),
            ("state", "\tstate = running\n".to_owned()),
            ("program", format!("\tprogram = {program}\n")),
        ] {
            let block = format!("\t{key} = {{\n\t\tx\n\t}}\n");
            variants.push(good.replacen(&line, &format!("{line}{block}"), 1));
            variants.push(good.replacen(&line, &format!("{block}{line}"), 1));
            variants.push(good.replacen(&line, &block, 1));
        }
        // Scalar-valued arguments, alone or duplicating the block.
        let argv_block = format!("{argv_open}\t\t{program}\n\t\tservice\n\t\trun\n\t}}\n");
        assert!(good.contains(&argv_block));
        for replacement in [
            format!("{argv_block}\targuments = {program}\n"),
            format!("\targuments = {program}\n{argv_block}"),
            format!("\targuments = {program}\n"),
        ] {
            variants.push(good.replacen(&argv_block, &replacement, 1));
        }
        for variant in variants {
            assert_ne!(variant, good);
            assert_eq!(
                observe(exit0, variant.as_bytes(), b""),
                Query::Unknown,
                "{variant:?}"
            );
        }
    }
    #[test]
    fn review2_top_level_keys_are_strict_and_unique() {
        let exit0 = LaunchdTermination::Exited(0);
        // Realistic multi-word launchd keys and values still parse.
        let realistic = "\tworking directory = /\n\tspawn type = daemon (3)\n\tjetsam memory limit (active) = 0\n\tproperties = keepalive | runatload | inferred program\n\tendpoints = {\n\t}\n";
        assert_eq!(
            observe(exit0, &ours("running", realistic), b""),
            Query::Ours(State::Running)
        );
        for extra in [
            // Second state key hidden by an embedded tab, or a tab inside a key.
            "\tstate\t = running\n",
            "\tsta\tte = running\n",
            // Conflicting duplicates of non-required keys, scalar or block.
            "\ttype = LaunchAgent\n",
            "\tactive count = 2\n",
            "\tdomain = {\n\t}\n",
            "\tdefault environment = {\n\t}\n",
            // Braces, '=' and control bytes used as keys.
            "\t{ = x\n",
            "\t} = x\n",
            "\t{ = {\n\t}\n",
            "\ta=b = x\n",
            "\t\u{1} = x\n",
            "\tst\u{7f}ate = x\n",
            "\tst\u{1b}ate = running\n",
            // Spacing that launchd does not print.
            "\tfoo  = x\n",
            "\tfoo  bar = x\n",
            "\tnon\u{a0}ascii = x\n",
        ] {
            assert_eq!(
                observe(exit0, &ours("running", extra), b""),
                Query::Unknown,
                "{extra:?}"
            );
        }
        let long = format!("\t{} = x\n", "k".repeat(65));
        assert_eq!(observe(exit0, &ours("running", &long), b""), Query::Unknown);
    }
    #[test]
    fn unknown_state_is_never_reported_as_foreign() {
        let exit0 = LaunchdTermination::Exited(0);
        for state in ["exited", "", "Running"] {
            for bytes in [
                print(
                    "/Library/LaunchDaemons/other.plist",
                    state,
                    LAUNCHD_PROGRAM,
                    LAUNCHD_ARGUMENTS,
                    "",
                ),
                print(
                    PLIST_PATH,
                    state,
                    "/usr/local/bin/arxd",
                    LAUNCHD_ARGUMENTS,
                    "",
                ),
                print(
                    PLIST_PATH,
                    state,
                    LAUNCHD_PROGRAM,
                    &["/tmp/arxd", "service", "run"],
                    "",
                ),
                print(
                    "/Library/LaunchDaemons/other.plist",
                    state,
                    "/x",
                    &["/x"],
                    "",
                ),
            ] {
                assert_eq!(observe(exit0, &bytes, b""), Query::Unknown, "{state:?}");
            }
        }
        // A recognized state with a mismatched identity is still Foreign.
        let foreign = print(
            "/Library/LaunchDaemons/other.plist",
            "waiting",
            "/x",
            &["/x"],
            "",
        );
        assert_eq!(observe(exit0, &foreign, b""), Query::Foreign);
    }
    #[test]
    fn probe_label_only_changes_the_expected_absence_label() {
        let stderr =
            b"Bad request.\nCould not find service \"com.arxcovo.nonexistent-probe\" in domain for system\n";
        let o = LaunchdObservation {
            termination: LaunchdTermination::Exited(113),
            stdout: b"",
            stderr,
            stdout_complete: true,
            stderr_complete: true,
            stdout_truncated: false,
            stderr_truncated: false,
        };
        assert_eq!(
            launchd_probe(&o, "com.arxcovo.nonexistent-probe"),
            Query::Absent
        );
        assert_eq!(launchd(o), Query::Unknown);
    }
    #[test]
    fn arbitrary_observations_stay_unknown() {
        for termination in [
            LaunchdTermination::Exited(0),
            LaunchdTermination::Exited(1),
            LaunchdTermination::Exited(113),
            LaunchdTermination::Signalled,
            LaunchdTermination::Incomplete,
        ] {
            let large_stdout = vec![b'x'; 65537];
            for stdout in [
                b"".as_slice(),
                b"synthetic absence",
                b"state = running",
                &[255, 0],
                large_stdout.as_slice(),
            ] {
                for stderr in [b"".as_slice(), b"synthetic absence", &[b'x'; 4097]] {
                    for flags in 0..16 {
                        let q = launchd(LaunchdObservation {
                            termination,
                            stdout,
                            stderr,
                            stdout_complete: flags & 1 != 0,
                            stderr_complete: flags & 2 != 0,
                            stdout_truncated: flags & 4 != 0,
                            stderr_truncated: flags & 8 != 0,
                        });
                        assert!(q == Query::Unknown, "arbitrary-observation-refused");
                    }
                }
            }
        }
    }
    #[test]
    fn pure_macos_state_and_status_matrix() {
        let mut queries = vec![Query::Absent, Query::Unknown, Query::Foreign];
        queries.extend(STATES.map(Query::Ours));
        for q in queries {
            for a in [Artifact::Absent, Artifact::Identical, Artifact::Foreign] {
                let expected = match (a, q) {
                    (Artifact::Absent, Query::Absent) => Ok(Status::NotInstalled),
                    (Artifact::Identical, Query::Absent | Query::Ours(State::Stopped)) => {
                        Ok(Status::Stopped)
                    }
                    (Artifact::Identical, Query::Ours(State::Running)) => Ok(Status::Running),
                    (Artifact::Identical, Query::Ours(State::Starting)) => Ok(Status::Starting),
                    _ => Err(Error::Manager),
                };
                assert_eq!(q.macos_status(a), expected, "exhaustive-macos-status");
            }
        }
        for state in STATES {
            let q = Query::Ours(state);
            for a in [Artifact::Absent, Artifact::Identical] {
                assert_eq!(
                    q.expect(Expect::Installable, a, Platform::Macos),
                    Err(Error::Active),
                    "mac-all-ours-block-install"
                );
                assert_eq!(
                    q.expect(Expect::Unloaded, a, Platform::Macos),
                    Err(Error::Manager),
                    "mac-all-ours-block-unloaded"
                );
                assert_eq!(q.gate(Gate::Loaded, a), Ok(true));
                assert_eq!(q.gate(Gate::NotLoaded, a), Ok(false));
                let stopped = state == State::Stopped;
                assert_eq!(
                    q.expect(Expect::Installable, a, Platform::Linux),
                    match state {
                        State::Stopped => Ok(()),
                        State::Failed => Err(Error::Manager),
                        _ => Err(Error::Active),
                    }
                );
                assert_eq!(
                    q.expect(Expect::Unloaded, a, Platform::Linux),
                    if stopped { Ok(()) } else { Err(Error::Manager) }
                );
            }
        }
        for q in [Query::Unknown, Query::Foreign] {
            for platform in [Platform::Linux, Platform::Macos] {
                for expectation in [
                    Expect::Installable,
                    Expect::Installed,
                    Expect::NotForeign,
                    Expect::Unloaded,
                ] {
                    assert!(
                        q.expect(expectation, Artifact::Identical, platform)
                            .is_err(),
                        "uncertain-expect-refuses"
                    );
                }
            }
            for gate in [
                Gate::Always,
                Gate::Loaded,
                Gate::NotLoaded,
                Gate::ArtifactPresent,
            ] {
                assert!(
                    q.gate(gate, Artifact::Identical).is_err(),
                    "uncertain-gate-refuses"
                );
            }
        }
        for a in [Artifact::Absent, Artifact::Identical] {
            for e in [Expect::Installable, Expect::Unloaded] {
                assert_eq!(Query::Absent.expect(e, a, Platform::Macos), Ok(()));
            }
        }
    }
}
