//! Decode only the property types consumed by the trim proof.
#![forbid(unsafe_code)]

use super::{
    Manager, OUTPUT_LIMIT, Query, Result, UNKNOWN, get_all, inspection, system_bus,
    unit_object_path,
};
use arxcovo_b1::manager::{SERVICE_INTERFACE, UNIT, Value, variant};
use sha2::{Digest, Sha256};
use std::fmt::Write;

const MOUNT: &str = "org.freedesktop.systemd1.Mount";
const TIMER: &str = "org.freedesktop.systemd1.Timer";
const PATH: &str = "org.freedesktop.systemd1.Path";
const SOCKET: &str = "org.freedesktop.systemd1.Socket";
const ARCH_KEYRING: &str = "archlinux-keyring-wkd-sync.service";
const ARCH_KEYRING_SYNC: &str = "/usr/bin/archlinux-keyring-wkd-sync";
const PLOCATE: &str = "plocate-updatedb.service";
const CAP_SYS_ADMIN: u64 = 1 << 21;
// A variant containing zero a(ssbt) records. Its 7-byte signature ends at
// byte 9, the array length starts at byte 12, and structs align to byte 16.
const EMPTY_BIND_PATHS: &[u8] = b"\x07a(ssbt)\0\0\0\0\0\0\0\0";

fn interface(unit: &str, key: &str) -> Option<&'static str> {
    match key {
        "Options" | "Where" => Some(MOUNT),
        "Unit" if unit.ends_with(".timer") => Some(TIMER),
        "Unit" if unit.ends_with(".path") => Some(PATH),
        "Unit" => None,
        "ExecStartPre" | "ExecStartPost" | "ExecStopPost" if unit.ends_with(".socket") => {
            Some(SOCKET)
        }
        _ if key.starts_with("Exec") => unit.ends_with(".service").then_some(SERVICE_INTERFACE),
        _ => Some(UNIT),
    }
}

// The confinement properties checked for each Arch maintenance service.
const CONFINEMENT: &[&str] = &[
    "PrivateDevices",
    "CapabilityBoundingSet",
    "DevicePolicy",
    "DeviceAllow",
    "BindPaths",
    "BindReadOnlyPaths",
    "RootDirectory",
    "RootImage",
    "InaccessiblePaths",
    "MountAPIVFS",
];
const KEYRING_CONFINEMENT: &[&str] = &["NoNewPrivileges", "ProtectSystem", "ReadWritePaths"];

impl Manager {
    // Address the escaped name directly, including unloaded, masked and
    // not-found units. GetUnit alone only resolves already loaded units.
    // One GetAll per interface replaces a round trip per property. Each
    // returned body is byte-identical to that property's Get reply.
    pub(super) fn properties(
        &self,
        path: &str,
        interface: &str,
        keys: &[&str],
    ) -> Result<Vec<Vec<u8>>> {
        let body = self.query(Query::Properties { path, interface })?;
        get_all::properties(&body, keys)
    }

    pub(super) fn show(&self, properties: &str, unit: &str) -> Result<String> {
        if !inspection::valid_unit(unit) {
            return Err(UNKNOWN);
        }
        let path = unit_object_path(unit);
        let keys: Vec<_> = properties
            .split(',')
            .filter_map(|key| Some((key, interface(unit, key)?)))
            .collect();
        let mut bodies = vec![Vec::new(); keys.len()];
        let mut interfaces: Vec<&str> = Vec::new();
        for &(_, interface) in &keys {
            if !interfaces.contains(&interface) {
                interfaces.push(interface);
            }
        }
        for interface in interfaces {
            let (slots, names): (Vec<_>, Vec<_>) = keys
                .iter()
                .enumerate()
                .filter(|(_, (_, owner))| *owner == interface)
                .map(|(slot, &(key, _))| (slot, key))
                .unzip();
            let values = self.properties(&path, interface, &names)?;
            for (slot, value) in slots.into_iter().zip(values) {
                bodies[slot] = value;
            }
        }
        let mut output = String::new();
        let mut remaining = OUTPUT_LIMIT;
        for (&(key, _), body) in keys.iter().zip(&bodies) {
            remaining = remaining.checked_sub(body.len()).ok_or(UNKNOWN)?;
            let value = value(key, body)?;
            // Keep the existing policy's one-property-per-line representation.
            // A D-Bus string must never introduce another field.
            if value.contains(['\r', '\n']) {
                return Err(UNKNOWN);
            }
            writeln!(output, "{key}={value}").map_err(|_| UNKNOWN)?;
            if output.len() > OUTPUT_LIMIT {
                return Err(UNKNOWN);
            }
        }
        output.pop();
        Ok(output)
    }

    pub(super) fn verify_timer_commands(
        &self,
        unit: &str,
        expected: &[(&str, &str)],
    ) -> Result<()> {
        let reply = self.query(Query::GetUnit(unit))?;
        let path = unit_object_path(unit);
        let mut object = u32::try_from(path.len())
            .map_err(|_| UNKNOWN)?
            .to_le_bytes()
            .to_vec();
        object.extend(path.as_bytes());
        object.push(0);
        if reply != object {
            return Err(UNKNOWN);
        }
        // Read every command and confinement property of the canonical
        // service from one Service GetAll reply.
        let arch = matches!(unit, ARCH_KEYRING | PLOCATE);
        let mut keys: Vec<_> = expected.iter().map(|&(property, _)| property).collect();
        if arch && keys.contains(&"ExecStart") {
            keys.push("ExecStartEx");
        }
        if arch {
            keys.extend(CONFINEMENT);
        }
        if unit == ARCH_KEYRING {
            keys.extend(KEYRING_CONFINEMENT);
        }
        let values = self.properties(&path, SERVICE_INTERFACE, &keys)?;
        let property = |key: &str| lookup(&keys, &values, key);
        for &(name, previous) in expected {
            let body = property(name)?;
            // Unit::check screened the effective commands for explicit trim.
            // Bind that observation (including argv boundaries) to the canonical
            // service before accepting any timer-triggered executable.
            if commands(body, Some((unit, name)))? != previous {
                return Err(UNKNOWN);
            }
            if arch && name == "ExecStart" {
                unprefixed_exec_start(body, property("ExecStartEx")?)?;
            }
        }
        verify_timer_confinement(unit, property)
    }
}

fn lookup<'a>(keys: &[&str], values: &'a [Vec<u8>], key: &str) -> Result<&'a [u8]> {
    let at = keys.iter().position(|&name| name == key).ok_or(UNKNOWN)?;
    values.get(at).map(Vec::as_slice).ok_or(UNKNOWN)
}

fn verify_timer_confinement<'a>(
    unit: &str,
    property: impl Fn(&str) -> Result<&'a [u8]>,
) -> Result<()> {
    let forbidden_caps = match unit {
        ARCH_KEYRING => u64::MAX,
        PLOCATE => CAP_SYS_ADMIN,
        _ => return Ok(()),
    };
    // FITRIM requires CAP_SYS_ADMIN. BLKDISCARD requires a writable block
    // device fd, so check the effective device policy as well as /dev.
    if variant(property("PrivateDevices")?) != Some(Value::Bool(true))
        || capability_mask(property("CapabilityBoundingSet")?)? & forbidden_caps != 0
        || !matches!(
            string_variant(property("DevicePolicy")?).as_deref(),
            Some("closed" | "strict")
        )
        || !only_rtc_device_allow(property("DeviceAllow")?)
    {
        return Err(UNKNOWN);
    }
    // A bind can expose a device or replace the stock program, even if
    // the bind is read-only. Require the host root and no bind overrides.
    for key in ["BindPaths", "BindReadOnlyPaths"] {
        if property(key)? != EMPTY_BIND_PATHS {
            return Err(UNKNOWN);
        }
    }
    for key in ["RootDirectory", "RootImage"] {
        if string_variant(property(key)?).as_deref() != Some("") {
            return Err(UNKNOWN);
        }
    }
    // InaccessiblePaths only hides paths. MountAPIVFS manages API mounts
    // independently of PrivateDevices' private /dev setup.
    if !matches!(
        variant(property("InaccessiblePaths")?),
        Some(Value::Strs(_))
    ) || !matches!(variant(property("MountAPIVFS")?), Some(Value::Bool(_)))
    {
        return Err(UNKNOWN);
    }
    if unit == ARCH_KEYRING {
        if variant(property("NoNewPrivileges")?) != Some(Value::Bool(true))
            || string_variant(property("ProtectSystem")?).as_deref() != Some("strict")
        {
            return Err(UNKNOWN);
        }
        match variant(property("ReadWritePaths")?) {
            Some(Value::Strs(paths)) if paths.is_empty() || paths == ["/etc/pacman.d/gnupg"] => {}
            _ => return Err(UNKNOWN),
        }
    }
    Ok(())
}

fn string_variant(body: &[u8]) -> Option<String> {
    // The shared decoder represents both D-Bus strings and object paths
    // with Value::Str. These properties specifically require strings.
    match variant(body)? {
        Value::Str(value) if body.starts_with(b"\x01s\0") => Some(value),
        _ => None,
    }
}

fn only_rtc_device_allow(body: &[u8]) -> bool {
    // a(ss) has an aligned u32 length at byte 8 and structs at byte 16.
    // Match the only permitted row in canonical wire form. Two zero bytes
    // are required before each subsequent row, with no trailing padding.
    const RTC_ROW: &[u8] = b"\x08\0\0\0char-rtc\0\0\0\0\x01\0\0\0r\0";
    let Some((length, rows)) = body
        .strip_prefix(b"\x05a(ss)\0\0")
        .and_then(<[u8]>::split_first_chunk::<4>)
    else {
        return false;
    };
    let Some(rows) = rows.strip_prefix(b"\0\0\0\0") else {
        return false;
    };
    if usize::try_from(u32::from_le_bytes(*length)) != Ok(rows.len()) {
        return false;
    }
    if rows.is_empty() {
        return true;
    }
    let Some(preceding) = rows.strip_suffix(RTC_ROW) else {
        return false;
    };
    let mut rows = preceding.chunks_exact(RTC_ROW.len().next_multiple_of(8));
    rows.remainder().is_empty() && rows.all(|row| row.strip_suffix(b"\0\0") == Some(RTC_ROW))
}

fn capability_mask(body: &[u8]) -> Result<u64> {
    let bytes = body.strip_prefix(b"\x01t\0\0\0\0\0\0").ok_or(UNKNOWN)?;
    Ok(u64::from_le_bytes(bytes.try_into().map_err(|_| UNKNOWN)?))
}

fn unprefixed_exec_start(legacy: &[u8], extended: &[u8]) -> Result<()> {
    // ExecStart exposes only IgnoreFailure. ExecStartEx replaces that bool
    // with an array of flags, including prefixes that bypass the sandbox.
    // An empty flags array has the same wire layout as a false bool. Both
    // variants start their command records at byte 24.
    let (header, records) = legacy.split_at_checked(24).ok_or(UNKNOWN)?;
    let extended_records = extended
        .strip_prefix(b"\x0fa(sasasttttuii)\0\0\0\0")
        .and_then(|body| body.strip_prefix(&header[16..20]))
        .ok_or(UNKNOWN)?;
    if extended_records != records {
        return Err(UNKNOWN);
    }

    // Only one start record is permitted. Use its decoded string lengths to
    // locate the flags slot after the path and argv array.
    let mut commands = system_bus::commands(legacy).ok_or(UNKNOWN)?;
    let (path, argv) = commands.next().ok_or(UNKNOWN)?;
    if commands.next().is_some() {
        return Err(UNKNOWN);
    }
    let mut offset = (4 + path.len() + 1).next_multiple_of(4) + 4;
    for arg in argv {
        offset = offset.next_multiple_of(4) + 4 + arg.len() + 1;
    }
    let flags = offset.next_multiple_of(4);
    (records.get(flags..flags + 4) == Some(&[0; 4]))
        .then_some(())
        .ok_or(UNKNOWN)
}

// Admit understood invocations only. The Arch rules also need the live
// confinement proof above before the timer transaction can pass.
pub(super) fn timer_command(unit: &str, key: &str, path: &str, argv: &[&str]) -> Result<()> {
    let Some((&program, args)) = argv.split_first() else {
        return Err(UNKNOWN);
    };
    if program != path {
        return Err(UNKNOWN);
    }
    // These units use a fixed service profile. Any populated ancillary
    // array (including stop hooks) or substitute start fails the proof.
    if matches!(unit, ARCH_KEYRING | PLOCATE) {
        return match (unit, key, path, args) {
            (ARCH_KEYRING, "ExecStart", ARCH_KEYRING_SYNC, []) => Ok(()),
            (PLOCATE, "ExecStart", "/usr/bin/updatedb", args) if updatedb_args(args) => Ok(()),
            _ => Err(UNKNOWN),
        };
    }
    match (path, args) {
        ("/usr/bin/true" | "/bin/true", []) => Ok(()),
        ("systemd-tmpfiles" | "/usr/bin/systemd-tmpfiles", ["--clean"]) => Ok(()),
        ("/usr/bin/mandb", ["--quiet" | "-q"] | []) => Ok(()),
        (
            "/usr/bin/install",
            [
                "-d",
                "-o",
                "root",
                "-g",
                "root",
                "-m",
                "0755",
                "/var/cache/man",
            ],
        ) => Ok(()),
        ("/usr/bin/pwck", ["-qr" | "-r"]) | ("/usr/bin/grpck", ["-r"]) => Ok(()),
        // Arch shadow 4.20.5 runs both integrity checks in one literal
        // argument. No shell parsing, expansions or caller-supplied suffixes.
        (
            "/bin/sh",
            [
                "-c",
                "/usr/bin/pwck -qr || r=1; /usr/bin/grpck -r && exit $r",
            ],
        ) if unit == "shadow.service" && key == "ExecStart" => Ok(()),
        _ => Err(UNKNOWN),
    }
}

fn updatedb_args(mut args: &[&str]) -> bool {
    while let Some((&arg, rest)) = args.split_first() {
        args = rest;
        if arg == "--prune-bind-mounts" {
            let Some((&("yes" | "no"), remaining)) = args.split_first() else {
                return false;
            };
            args = remaining;
            continue;
        }
        let Some((flag, value)) = arg.split_once('=') else {
            return false;
        };
        let allowed = match flag {
            "--prune-bind-mounts" => matches!(value, "yes" | "no"),
            "--require-visibility" => matches!(value, "0" | "1" | "yes" | "no"),
            "--add-prunepaths" | "--prunepaths" | "--prunefs" | "--prunenames" => {
                !value.trim().is_empty()
                    && !value
                        .chars()
                        .any(|c| c.is_control() || "\\\"'`$;&|<>*?()[]{}~!#".contains(c))
            }
            _ => false,
        };
        if !allowed {
            return false;
        }
    }
    true
}

fn value(key: &str, body: &[u8]) -> Result<String> {
    if key.starts_with("Exec") {
        return commands(body, None);
    }
    match (key, variant(body).ok_or(UNKNOWN)?) {
        ("NeedDaemonReload" | "DefaultDependencies", Value::Bool(b)) => {
            Ok(if b { "yes" } else { "no" }.to_owned())
        }
        (
            "Id" | "LoadState" | "UnitFileState" | "ActiveState" | "FragmentPath" | "Options"
            | "Where" | "Unit",
            Value::Str(s),
        ) if body.starts_with(b"\x01s\0") => Ok(s),
        (
            "Names" | "DropInPaths" | "Triggers" | "TriggeredBy" | "Wants" | "Requires" | "BindsTo"
            | "Upholds" | "OnSuccess" | "OnFailure" | "Conflicts" | "ConflictedBy" | "RequiredBy"
            | "RequisiteOf" | "BoundBy" | "ConsistsOf" | "PropagatesStopTo",
            Value::Strs(names),
        ) => {
            if names
                .iter()
                .any(|s| s.is_empty() || s.bytes().any(|b| b.is_ascii_whitespace()))
            {
                return Err(UNKNOWN);
            }
            Ok(names.join(" "))
        }
        _ => Err(UNKNOWN),
    }
}

fn commands(body: &[u8], timer: Option<(&str, &str)>) -> Result<String> {
    let mut output = String::new();
    let mut records = system_bus::commands(body).ok_or(UNKNOWN)?.peekable();
    while let Some((path, args)) = records.next() {
        if let Some((unit, key)) = timer {
            let argv: Vec<_> = args.iter().map(String::as_str).collect();
            timer_command(unit, key, &path, &argv)?;
        }
        let argv = args.join(" ");
        if path.is_empty()
            || path.contains(" ; argv[]=")
            || path.contains("{ path=")
            || argv.contains("{ path=")
        {
            return Err(UNKNOWN);
        }
        write!(output, "{{ path={path} ; argv[]={argv} ; ").map_err(|_| UNKNOWN)?;
        // Include exact argv boundaries, flags, timestamps and exit fields
        // in snapshot equality even when their display strings coincide.
        if records.peek().is_none() {
            write!(output, "raw={:x} ", Sha256::digest(body)).map_err(|_| UNKNOWN)?;
        }
        output.push('}');
        if records.peek().is_some() {
            output.push_str(" ; ");
        }
    }
    Ok(output)
}
