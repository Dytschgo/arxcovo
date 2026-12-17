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
        }
        Ok(())
    }
}

// Only direct, understood maintenance invocations are transparent. In
// particular a familiar basename, a script, or a general shell is not proof.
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
        _ => Err(UNKNOWN),
    }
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
