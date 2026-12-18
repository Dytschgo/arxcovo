//! Decode only the property types consumed by the trim proof.
#![forbid(unsafe_code)]

use super::{
    Manager, OUTPUT_LIMIT, Query, Result, UNKNOWN, inspection, system_bus, unit_object_path,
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

impl Manager {
    // Address the escaped name directly, including unloaded, masked and
    // not-found units. GetUnit alone only resolves already loaded units.
    fn property(&self, path: &str, interface: &str, name: &str) -> Result<Vec<u8>> {
        self.query(Query::Property {
            path,
            interface,
            name,
        })
    }

    pub(super) fn show(&self, properties: &str, unit: &str) -> Result<String> {
        if !inspection::valid_unit(unit) {
            return Err(UNKNOWN);
        }
        let path = unit_object_path(unit);
        let mut output = String::new();
        let mut remaining = OUTPUT_LIMIT;
        for key in properties.split(',') {
            let Some(interface) = interface(unit, key) else {
                continue;
            };
            let body = self.property(&path, interface, key)?;
            remaining = remaining.checked_sub(body.len()).ok_or(UNKNOWN)?;
            let value = value(key, &body)?;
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
        for &(property, previous) in expected {
            let body = self.property(&path, SERVICE_INTERFACE, property)?;
            // Unit::check screened the effective commands for explicit trim.
            // Bind that observation (including argv boundaries) to the canonical
            // service before accepting any timer-triggered executable.
            if commands(&body, Some((unit, property)))? != previous {
                return Err(UNKNOWN);
            }
            if matches!(unit, ARCH_KEYRING | PLOCATE) && property == "ExecStart" {
                let extended = self.property(&path, SERVICE_INTERFACE, "ExecStartEx")?;
                unprefixed_exec_start(&body, &extended)?;
            }
        }
        self.verify_timer_confinement(unit, &path)
    }

    fn verify_timer_confinement(&self, unit: &str, path: &str) -> Result<()> {
        let forbidden_caps = match unit {
            ARCH_KEYRING => u64::MAX,
            PLOCATE => CAP_SYS_ADMIN,
            _ => return Ok(()),
        };
        let property = |key| self.property(path, SERVICE_INTERFACE, key);
        // FITRIM requires CAP_SYS_ADMIN. PrivateDevices restricts access to
        // the block device itself, where BLKDISCARD requires a writable fd.
        if variant(&property("PrivateDevices")?) != Some(Value::Bool(true))
            || capability_mask(&property("CapabilityBoundingSet")?)? & forbidden_caps != 0
        {
            return Err(UNKNOWN);
        }
        if unit == ARCH_KEYRING {
            let protect_system = property("ProtectSystem")?;
            if variant(&property("NoNewPrivileges")?) != Some(Value::Bool(true))
                || !protect_system.starts_with(b"\x01s\0")
                || !matches!(variant(&protect_system), Some(Value::Str(mode)) if mode == "strict")
            {
                return Err(UNKNOWN);
            }
        }
        Ok(())
    }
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

    // Use the decoded string lengths to locate each flags slot. The legacy
    // decoder already validated the records, including their alignment.
    let mut offset = 0_usize;
    for (path, argv) in system_bus::commands(legacy).ok_or(UNKNOWN)? {
        offset = (offset.next_multiple_of(8) + 4 + path.len() + 1).next_multiple_of(4) + 4;
        for arg in argv {
            offset = offset.next_multiple_of(4) + 4 + arg.len() + 1;
        }
        let flags = offset.next_multiple_of(4);
        if records.get(flags..flags + 4) != Some(&[0; 4]) {
            return Err(UNKNOWN);
        }
        offset = (flags + 4).next_multiple_of(8) + 44;
    }
    Ok(())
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
        (ARCH_KEYRING_SYNC, []) if unit == ARCH_KEYRING && key == "ExecStart" => Ok(()),
        ("/usr/bin/updatedb", args)
            if unit == PLOCATE && key == "ExecStart" && updatedb_args(args) =>
        {
            Ok(())
        }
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
