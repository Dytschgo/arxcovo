#![forbid(unsafe_code)]

use super::*;

fn trim_unit(id: &str, load: &str, file: &str, active: &str) -> String {
    format!("Id={id}\nLoadState={load}\nUnitFileState={file}\nActiveState={active}")
}

#[test]
fn both_trim_units_are_required_and_active_or_ambiguous_states_refuse() {
    let units = ["fstrim.timer", "fstrim.service"];
    let timer = trim_unit(units[0], "masked", "masked", "inactive");
    for (load, file, active) in [
        ("masked", "masked", "inactive"),
        ("not-found", "", "inactive"),
        ("loaded", "disabled", "inactive"),
        ("loaded", "static", "inactive"),
    ] {
        let other = trim_unit(units[1], load, file, active);
        assert!(check_units(&format!("{timer}\n\n{other}\n"), &units, inactive_trim_unit).is_ok());
    }
    for (load, file, active) in [
        ("loaded", "enabled", "inactive"),
        ("loaded", "disabled", "active"),
        ("loaded", "static", "active"),
        ("loaded", "static", "activating"),
        ("loaded", "static", "failed"),
        ("masked", "static", "inactive"),
        ("masked", "masked", "active"),
        ("masked", "masked", "activating"),
        ("masked", "enabled", "inactive"),
        ("error", "", "inactive"),
        ("loaded", "", "inactive"),
    ] {
        let other = trim_unit(units[1], load, file, active);
        assert!(check_units(&format!("{timer}\n\n{other}"), &units, inactive_trim_unit).is_err());
        assert!(
            check_units(
                &format!("{timer}\n\n{}", trim_unit(units[0], load, file, active)),
                &units,
                inactive_trim_unit
            )
            .is_err()
        );
    }
    for name in ["fstrim.timer", "other.service", "other.timer"] {
        let state = trim_unit(name, "loaded", "static", "inactive");
        assert!(check_units(&state, &[name], inactive_trim_unit).is_err());
    }
    assert!(check_units(&timer, &units, inactive_trim_unit).is_err());
    assert!(check_units("", &units, inactive_trim_unit).is_err());
    assert!(
        check_units(
            &format!("{timer}\nActiveState=inactive"),
            &units,
            inactive_trim_unit
        )
        .is_err()
    );
}

#[test]
fn validates_unit_names_and_object_paths() {
    assert!(unit_name(r"var-lib-arxcovo-linux\x2dtest.mount", ".mount"));
    assert!(!unit_name(r"var-lib-arxcovo-linux\q2dtest.mount", ".mount"));
    assert_eq!(
        unit_object_path(r"1-example_a\x2d.mount"),
        "/org/freedesktop/systemd1/unit/_31_2dexample_5fa_5cx2d_2emount"
    );
}

#[test]
fn checks_the_loaded_mount_where_options_and_fragment() {
    let text = concat!(
        "Id=test.mount\nLoadState=loaded\nActiveState=active\nNeedDaemonReload=no\n",
        "FragmentPath=/etc/systemd/system/test.mount\nOptions=ro,nodiscard\nWhere=/test"
    );
    let parse = |text: &str| {
        mount_unit_path(&fields(text).unwrap(), "test.mount", b"/test").map(Path::to_path_buf)
    };
    assert_eq!(
        parse(text).unwrap(),
        Path::new("/etc/systemd/system/test.mount")
    );
    for live in [
        "rw,relatime,grpquota",
        "rw,nodiscard",
        "rw,errors=remount-ro",
    ] {
        assert!(parse(&text.replace("ro,nodiscard", live)).is_ok(), "{live}");
    }
    for live in [
        "",
        "discard",
        "rw,discard=async",
        "nodiscard,discard",
        "discard,nodiscard",
        "rw,,nodev",
        "rw,",
        ",rw",
        "rw, discard",
        "rw,\tdiscard",
        "rw,\"discard\"",
        "rw,dis\\card",
        "rw,=async",
        "rw,foo=",
        "rw,nodiscard=1",
        "rw,\0",
    ] {
        assert!(
            parse(&text.replace("ro,nodiscard", live)).is_err(),
            "{live}"
        );
    }
    for invalid in [
        text.replace("Options=ro,nodiscard", "Options=ro,discard"),
        text.replace("Where=/test", "Where=/elsewhere"),
        text.replace("Reload=no", "Reload=yes"),
        text.replace("LoadState=loaded", "LoadState=not-found"),
        text.replace("ActiveState=active", "ActiveState=inactive"),
        text.replace("Id=test.mount", "Id=elsewhere.mount"),
        text.replace("FragmentPath=/etc", "FragmentPath=etc"),
    ] {
        assert!(parse(&invalid).is_err());
    }
}

use super::super::TRIM_UNITS;
use std::{os::unix::net::UnixStream, thread, time::Duration};
use system_bus::{Call, Style, error, reply, serve_scripted};

const OWNER: &str = ":1.1";
const CLIENT: &str = ":1.42";
const MOUNT: &str = "test.mount";
const TIMER: &str = "sweep.timer";
const SERVICE: &str = "sweep.service";
const KEYRING_SERVICE: &str = "archlinux-keyring-wkd-sync.service";
const KEYRING_PROGRAM: &str = "/usr/bin/archlinux-keyring-wkd-sync";
const PLOCATE_SERVICE: &str = "plocate-updatedb.service";
const UPDATEDB_PROGRAM: &str = "/usr/bin/updatedb";
const ACTIVATION_KEYS: &[&str] = &[
    "ExecStart",
    "ExecCondition",
    "ExecStartPre",
    "ExecStartPost",
    "ExecReload",
    "ExecReloadPost",
    "ExecStop",
    "ExecStopPost",
];
const STOP_KEYS: &[&str] = &["ExecStop", "ExecStopPost"];

fn over_bus<T>(
    style: Style,
    answer: impl FnMut(&Call) -> Option<Vec<u8>> + Send,
    check: impl FnOnce(&mut Manager) -> T,
) -> T {
    thread::scope(|scope| {
        let (client, server) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(6)))
            .unwrap();
        scope.spawn(move || serve_scripted(style, server, (1, 0), None, answer));
        let started = Instant::now();
        let bus = SystemBus::over_socket(client.into(), started + FRESHNESS).unwrap();
        let mut manager = Manager {
            started,
            expires: Cell::new(None),
            bus: RefCell::new(bus),
            check_file: |path| path.is_absolute().then_some(()).ok_or(UNKNOWN),
        };
        check(&mut manager)
    })
}

fn pad(out: &mut Vec<u8>, alignment: usize) {
    out.resize(out.len().next_multiple_of(alignment), 0);
}

fn number(out: &mut Vec<u8>, n: usize) {
    pad(out, 4);
    out.extend(u32::try_from(n).unwrap().to_le_bytes());
}

fn text(out: &mut Vec<u8>, s: &str) {
    number(out, s.len());
    out.extend(s.as_bytes());
    out.push(0);
}

fn strings(out: &mut Vec<u8>, items: &[&str]) {
    let mut data = Vec::new();
    for item in items {
        text(&mut data, item);
    }
    number(out, data.len());
    out.extend(data);
}

fn string(s: &str) -> Vec<u8> {
    let mut out = b"\x01s\0".to_vec();
    text(&mut out, s);
    out
}

fn names(items: &[&str]) -> Vec<u8> {
    let mut out = b"\x02as\0".to_vec();
    strings(&mut out, items);
    out
}

fn exec(path: Option<&str>) -> Vec<u8> {
    exec_argv(path, &["--discard", "/test"])
}

fn exec_argv(path: Option<&str>, args: &[&str]) -> Vec<u8> {
    exec_variant(path, args, None)
}

fn exec_variant(path: Option<&str>, args: &[&str], flags: Option<&[&str]>) -> Vec<u8> {
    exec_records(path.map(|path| (path, args)).as_slice(), flags)
}

fn exec_records(records: &[(&str, &[&str])], flags: Option<&[&str]>) -> Vec<u8> {
    let mut out = match flags {
        None => b"\x0ea(sasbttttuii)\0".to_vec(),
        Some(_) => b"\x0fa(sasasttttuii)\0".to_vec(),
    };
    let mut data = Vec::new();
    for &(path, args) in records {
        pad(&mut data, 8);
        text(&mut data, path);
        strings(&mut data, &[&[path][..], args].concat());
        if let Some(flags) = flags {
            strings(&mut data, flags);
        } else {
            number(&mut data, 0);
        }
        pad(&mut data, 8);
        data.extend([0; 44]);
    }
    number(&mut out, data.len());
    pad(&mut out, 8);
    out.extend(data);
    out
}

fn array(data: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    number(&mut out, data.len());
    pad(&mut out, 8);
    out.extend(data);
    out
}

fn files(count: usize) -> Vec<u8> {
    let mut data = Vec::new();
    for i in 0..count {
        pad(&mut data, 8);
        text(
            &mut data,
            &format!("/usr/lib/systemd/system/task{i}.target"),
        );
        text(&mut data, "enabled");
    }
    array(data)
}

fn unit_rows(timers: &[&str]) -> Vec<u8> {
    let mut data = Vec::new();
    for timer in timers {
        pad(&mut data, 8);
        for s in [
            timer,
            "Sweep",
            "loaded",
            "active",
            "waiting",
            "",
            &unit_object_path(timer),
        ] {
            text(&mut data, s);
        }
        number(&mut data, 0);
        text(&mut data, "");
        text(&mut data, "/");
    }
    array(data)
}

fn job(name: &str) -> Vec<u8> {
    let mut data = Vec::new();
    number(&mut data, 7);
    for s in [
        name,
        "start",
        "waiting",
        "/org/freedesktop/systemd1/job/7",
        &unit_object_path(name),
    ] {
        text(&mut data, s);
    }
    array(data)
}

const UNIT_INTERFACE: &str = "org.freedesktop.systemd1.Unit";
const MOUNT_INTERFACE: &str = "org.freedesktop.systemd1.Mount";
const TIMER_INTERFACE: &str = "org.freedesktop.systemd1.Timer";
const SERVICE_INTERFACE: &str = "org.freedesktop.systemd1.Service";
const CONFINEMENT_KEYS: &[&str] = &[
    "PrivateDevices",
    "CapabilityBoundingSet",
    "NoNewPrivileges",
    "ProtectSystem",
    "DevicePolicy",
    "DeviceAllow",
    "BindPaths",
    "BindReadOnlyPaths",
    "RootDirectory",
    "RootImage",
    "InaccessiblePaths",
    "MountAPIVFS",
    "ReadWritePaths",
];

/// The unit and interface one `Properties.GetAll` call addresses.
fn addressed(call: &Call) -> (&'static str, &'static str) {
    assert_eq!(call.member, "GetAll");
    let unit = [
        MOUNT,
        TRIM_UNITS[0],
        TRIM_UNITS[1],
        TIMER,
        SERVICE,
        KEYRING_SERVICE,
        PLOCATE_SERVICE,
        "task0.target",
    ]
    .into_iter()
    .find(|name| call.path == unit_object_path(name))
    .unwrap();
    let interface = [
        UNIT_INTERFACE,
        MOUNT_INTERFACE,
        TIMER_INTERFACE,
        SERVICE_INTERFACE,
    ]
    .into_iter()
    .find(|interface| {
        let mut expected = Vec::new();
        text(&mut expected, interface);
        call.body == expected
    })
    .unwrap();
    let specific = match unit.rsplit_once('.').unwrap().1 {
        "mount" => MOUNT_INTERFACE,
        "timer" => TIMER_INTERFACE,
        "service" => SERVICE_INTERFACE,
        _ => UNIT_INTERFACE,
    };
    assert!(interface == UNIT_INTERFACE || interface == specific);
    (unit, interface)
}

/// Every property the interface answers with, including properties the
/// trim proof never reads (`Description`, `SystemCallFilter`, `CPUWeight`).
fn interface_keys(interface: &str) -> Vec<&'static str> {
    match interface {
        UNIT_INTERFACE => vec![
            "Id",
            "Description",
            "Names",
            "LoadState",
            "ActiveState",
            "UnitFileState",
            "DefaultDependencies",
            "NeedDaemonReload",
            "FragmentPath",
            "DropInPaths",
            "Triggers",
            "TriggeredBy",
            "Wants",
            "Requires",
            "BindsTo",
            "Upholds",
            "OnSuccess",
            "OnFailure",
            "Conflicts",
            "ConflictedBy",
            "RequiredBy",
            "RequisiteOf",
            "BoundBy",
            "ConsistsOf",
            "PropagatesStopTo",
        ],
        MOUNT_INTERFACE => vec!["Where", "Options"],
        TIMER_INTERFACE => vec!["Unit"],
        SERVICE_INTERFACE => [
            ACTIVATION_KEYS,
            &[
                "ExecStartEx",
                "ExecStartPreEx",
                "SystemCallFilter",
                "CPUWeight",
            ],
            CONFINEMENT_KEYS,
        ]
        .concat(),
        other => panic!("unexpected interface {other}"),
    }
}

/// Answer a `GetAll` call with `value` for each of the interface's
/// properties, as `Properties.Get` bodies. `None` omits the property.
fn all(style: Style, call: &Call, mut value: impl FnMut(&str, &str) -> Option<Vec<u8>>) -> Vec<u8> {
    let (unit, interface) = addressed(call);
    let entries: Vec<_> = interface_keys(interface)
        .into_iter()
        .filter_map(|key| Some((key, value(unit, key)?)))
        .collect();
    let entries: Vec<_> = entries
        .iter()
        .map(|(key, value)| (*key, value.as_slice()))
        .collect();
    let body = get_all::dictionary(&entries);
    reply(style, call, OWNER, CLIENT, "a{sv}", &body)
}

fn stock(unit: &str, key: &str) -> Vec<u8> {
    match key {
        "Id" => string(unit),
        "Description" => string("Stock unit"),
        "LoadState" => string("loaded"),
        "ActiveState" if matches!(unit, MOUNT | TIMER) => string("active"),
        "ActiveState" => string("inactive"),
        "UnitFileState" if unit == "fstrim.service" => string("static"),
        "UnitFileState" => string("disabled"),
        "NeedDaemonReload" => vec![1, b'b', 0, 0, 0, 0, 0, 0],
        "DefaultDependencies" => vec![1, b'b', 0, 0, 1, 0, 0, 0],
        "Where" => string("/test"),
        "Options" => string("rw,relatime,grpquota"),
        "FragmentPath" => string(&format!("/etc/systemd/system/{unit}")),
        "Names" => names(&[unit]),
        "Unit" => string(SERVICE),
        "Triggers" if unit == TIMER => names(&[SERVICE]),
        "TriggeredBy" if unit == SERVICE => names(&[TIMER]),
        "SystemCallFilter" => {
            let mut value = b"\x05(bas)\0\0\0\0\0\0".to_vec();
            strings(&mut value, &["@system-service"]);
            value
        }
        "CPUWeight" => bus_u64(100),
        name if name.ends_with("Ex") => exec_variant(None, &[], Some(&[])),
        name if name.starts_with("Exec") => exec(None),
        _ => names(&[]),
    }
}

/// `normal`, except that one GetAll property of one unit is replaced.
fn replaced(style: Style, call: &Call, target: (&str, &str), value: &[u8]) -> Vec<u8> {
    if call.member != "GetAll" || call.path == MANAGER_PATH {
        return normal(style, call);
    }
    all(style, call, |unit, key| {
        Some(if (unit, key) == target {
            value.to_vec()
        } else {
            stock(unit, key)
        })
    })
}

const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
// /proc never gains this entry, so the stock search path is one absent root.
const ABSENT_UNIT_PATH: &str = "/proc/arx-absent-unit-path";

/// Answer the Manager `GetAll`, including properties the bracket never
/// reads. `None` omits the property.
fn manager_all(style: Style, call: &Call, value: impl Fn(&str) -> Option<Vec<u8>>) -> Vec<u8> {
    assert_eq!(call.path, MANAGER_PATH);
    let mut expected = Vec::new();
    text(&mut expected, "org.freedesktop.systemd1.Manager");
    assert_eq!(call.body, expected);
    let keys = [
        "Version",
        "Progress",
        "UnitPath",
        "GeneratorsStartTimestampMonotonic",
        "GeneratorsFinishTimestampMonotonic",
        "UnitsLoadStartTimestampMonotonic",
        "UnitsLoadFinishTimestampMonotonic",
        "UnitsLoadTimestampMonotonic",
        "Environment",
    ];
    let entries: Vec<_> = keys
        .into_iter()
        .filter_map(|key| Some((key, value(key)?)))
        .collect();
    let entries: Vec<_> = entries
        .iter()
        .map(|(key, value)| (*key, value.as_slice()))
        .collect();
    reply(
        style,
        call,
        OWNER,
        CLIENT,
        "a{sv}",
        &get_all::dictionary(&entries),
    )
}

fn stock_manager(key: &str) -> Vec<u8> {
    match key {
        "Version" => string("262.1"),
        "Progress" => [&b"\x01d\0\0\0\0\0\0"[..], &1.0_f64.to_le_bytes()].concat(),
        "UnitPath" => names(&[ABSENT_UNIT_PATH]),
        "GeneratorsStartTimestampMonotonic" => bus_u64(1_000),
        "GeneratorsFinishTimestampMonotonic" => bus_u64(2_000),
        "UnitsLoadStartTimestampMonotonic" => bus_u64(3_000),
        "UnitsLoadFinishTimestampMonotonic" => bus_u64(4_000),
        "UnitsLoadTimestampMonotonic" => bus_u64(4_000),
        "Environment" => names(&["LANG=C.UTF-8"]),
        other => panic!("unexpected manager property {other}"),
    }
}

fn normal(style: Style, call: &Call) -> Vec<u8> {
    if call.member != "GetAll" {
        assert_eq!(call.path, MANAGER_PATH);
    }
    let (signature, body) = match call.member.as_str() {
        "GetAll" if call.path == MANAGER_PATH => {
            return manager_all(style, call, |key| Some(stock_manager(key)));
        }
        "GetAll" => return all(style, call, |unit, key| Some(stock(unit, key))),
        "ListUnitFilesByPatterns" => {
            let mut args = Vec::new();
            strings(&mut args, &["enabled", "enabled-runtime"]);
            strings(&mut args, &[]);
            assert_eq!(call.body, args);
            ("a(ss)", files(1))
        }
        "ListUnitsByPatterns" => {
            let mut args = Vec::new();
            strings(&mut args, &["active", "activating"]);
            strings(&mut args, &["*.timer"]);
            assert_eq!(call.body, args);
            ("a(ssssssouso)", unit_rows(&[TIMER]))
        }
        "ListJobs" => {
            assert!(call.body.is_empty());
            ("a(usssoo)", job(SERVICE))
        }
        "GetUnit" => {
            let mut args = Vec::new();
            text(&mut args, SERVICE);
            assert_eq!(call.body, args);
            let mut path = Vec::new();
            text(&mut path, "/org/freedesktop/systemd1/unit/sweep_2eservice");
            ("o", path)
        }
        other => panic!("unexpected method {other}"),
    };
    reply(style, call, OWNER, CLIENT, signature, &body)
}

fn mount(manager: &Manager) -> Result<()> {
    manager.mount_unit(MOUNT, b"/test", |path| {
        assert_eq!(path, Path::new("/etc/systemd/system/test.mount"));
        Ok(())
    })
}

#[test]
fn both_daemons_verify_mount_stock_units_and_stable_scheduled_work() {
    for style in [Style::Daemon, Style::Broker] {
        let mut proofs = 0;
        over_bus(
            style,
            |call| {
                if call.member == "GetUnit" {
                    proofs += 1;
                }
                Some(normal(style, call))
            },
            |manager| {
                mount(manager).unwrap();
                manager.require_disabled(&TRIM_UNITS).unwrap();
                let first = manager.trim_snapshot(b"/test").unwrap();
                assert!(first == manager.trim_snapshot(b"/test").unwrap());
            },
        );
        assert_eq!(proofs, 2);
    }
}

#[derive(Default)]
struct Counts {
    manager: usize,
    enabled: usize,
    timers: usize,
    jobs: usize,
    /// The object of every unit property read.
    units: Vec<String>,
}

/// Run one uncached observation, letting `vary` replace an answer. It sees
/// the call and how many manager, timer and job reads came before it.
fn bracketed(vary: impl FnMut(&Call, &Counts) -> Option<Vec<u8>> + Send) -> (Result<()>, Counts) {
    cached(&TrimCache::default(), b"/test", vary)
}

/// Like `bracketed`, as one observation of an observer that owns `cache`.
fn cached(
    cache: &TrimCache,
    workspace: &[u8],
    mut vary: impl FnMut(&Call, &Counts) -> Option<Vec<u8>> + Send,
) -> (Result<()>, Counts) {
    let mut counts = Counts::default();
    let result = over_bus(
        Style::Broker,
        |call| {
            let answer = vary(call, &counts).unwrap_or_else(|| normal(Style::Broker, call));
            match call.member.as_str() {
                "GetAll" if call.path == MANAGER_PATH => counts.manager += 1,
                "ListUnitFilesByPatterns" => counts.enabled += 1,
                "ListUnitsByPatterns" => counts.timers += 1,
                "ListJobs" => counts.jobs += 1,
                "GetAll" => counts.units.push(call.path.clone()),
                _ => {}
            }
            Some(answer)
        },
        |manager| manager.stable_trim_snapshot_cached(workspace, cache),
    );
    (result, counts)
}

#[test]
fn one_bracketed_snapshot_replaces_the_second_unit_file_scan() {
    let (result, counts) = bracketed(|_, _| None);
    assert_eq!(result, Ok(()));
    assert_eq!(
        (counts.manager, counts.enabled, counts.timers, counts.jobs),
        (2, 1, 2, 2)
    );
}

const DEPENDENCY: &str = "task0.target";

/// The service wants an active target, whose own dependencies the walk skips.
/// `changes` replaces further unit properties.
fn units_with(call: &Call, changes: &[(&str, &str, Vec<u8>)]) -> Option<Vec<u8>> {
    if call.member == "GetUnit" {
        // Any other service resolves to the wrong object, so it refuses.
        let mut path = Vec::new();
        text(&mut path, &unit_object_path(SERVICE));
        return Some(reply(Style::Broker, call, OWNER, CLIENT, "o", &path));
    }
    (call.member == "GetAll" && call.path != MANAGER_PATH).then(|| {
        all(Style::Broker, call, |unit, key| {
            Some(
                match changes.iter().find(|(u, k, _)| (*u, *k) == (unit, key)) {
                    Some((_, _, value)) => value.clone(),
                    None if (unit, key) == (SERVICE, "Wants") => names(&[DEPENDENCY]),
                    None if (unit, key) == (DEPENDENCY, "ActiveState") => string("active"),
                    None => stock(unit, key),
                },
            )
        })
    })
}

fn row(call: &Call, member: &str, signature: &str, body: &[u8]) -> Option<Vec<u8>> {
    (call.member == member).then(|| reply(Style::Broker, call, OWNER, CLIENT, signature, body))
}

/// The manager after a daemon reload, which moves only this timestamp.
fn moved_manager(call: &Call) -> Option<Vec<u8>> {
    (call.member == "GetAll" && call.path == MANAGER_PATH).then(|| {
        manager_all(Style::Broker, call, |key| {
            Some(if key == "UnitsLoadTimestampMonotonic" {
                bus_u64(9_999)
            } else {
                stock_manager(key)
            })
        })
    })
}

/// A cache holding the verified snapshot of the `units_with` host.
fn verified() -> TrimCache {
    let cache = TrimCache::default();
    let (result, counts) = cached(&cache, b"/test", |call, _| units_with(call, &[]));
    assert_eq!((result, counts.enabled), (Ok(()), 1));
    cache
}

#[test]
fn an_unchanged_host_reuses_the_snapshot_but_rereads_its_live_state() {
    let cache = verified();
    // A second policy of the same observer shares the snapshot.
    for cache in [cache.clone(), cache] {
        let (result, counts) = cached(&cache, b"/test", |call, _| units_with(call, &[]));
        assert_eq!(result, Ok(()));
        assert_eq!(
            (counts.manager, counts.enabled, counts.timers, counts.jobs),
            (2, 0, 2, 2)
        );
        // One read each: the skipped active target, then the followed units.
        assert_eq!(
            counts.units,
            [DEPENDENCY, SERVICE, TIMER].map(unit_object_path)
        );
    }
}

type Vary = Box<dyn Fn(&Call) -> Option<Vec<u8>> + Send + Sync>;

#[test]
fn any_change_between_observations_repeats_the_full_snapshot() {
    let units = |changes: Vec<(&'static str, &'static str, Vec<u8>)>| -> Vary {
        Box::new(move |call| units_with(call, &changes))
    };
    let stopped = || (DEPENDENCY, "ActiveState", string("inactive"));
    let cases: Vec<(&str, Vary, Result<()>)> = vec![
        ("daemon reload", Box::new(moved_manager), Ok(())),
        (
            "timer stopped",
            Box::new(|call| {
                row(
                    call,
                    "ListUnitsByPatterns",
                    "a(ssssssouso)",
                    &array(Vec::new()),
                )
            }),
            Ok(()),
        ),
        (
            "benign job",
            Box::new(|call| row(call, "ListJobs", "a(usssoo)", &job(DEPENDENCY))),
            Ok(()),
        ),
        (
            "trim job",
            Box::new(|call| row(call, "ListJobs", "a(usssoo)", &job("fstrim.service"))),
            Err(UNKNOWN),
        ),
        ("skipped unit stopped", units(vec![stopped()]), Ok(())),
        (
            "skipped unit stopped with an opaque dependency",
            units(vec![
                stopped(),
                (DEPENDENCY, "Wants", names(&[PLOCATE_SERVICE])),
            ]),
            Err(UNKNOWN),
        ),
        (
            "benign unit loaded with a reverse edge",
            units(vec![(SERVICE, "ConflictedBy", names(&[DEPENDENCY]))]),
            Ok(()),
        ),
        (
            "opaque unit loaded with a reverse edge",
            units(vec![(SERVICE, "ConflictedBy", names(&[PLOCATE_SERVICE]))]),
            Err(UNKNOWN),
        ),
    ];
    for (label, change, expected) in cases {
        let cache = verified();
        let observe = || {
            cached(&cache, b"/test", |call, _| {
                change(call).or_else(|| units_with(call, &[]))
            })
        };
        let (result, counts) = observe();
        // A pending trim job is refused as soon as it is read.
        let scans = usize::from(label != "trim job");
        assert_eq!((result, counts.enabled), (expected, scans), "{label}");
        // A verified change is reused in turn. A refused one is never kept.
        let (result, counts) = observe();
        assert_eq!(result, expected, "{label}: repeated");
        assert_eq!(
            counts.enabled,
            usize::from(expected.is_err()),
            "{label}: repeated"
        );
    }
}

#[test]
fn another_workspace_or_an_old_snapshot_repeats_the_full_snapshot() {
    let cache = verified();
    let observe = |workspace: &[u8]| {
        let (result, counts) = cached(&cache, workspace, |call, _| units_with(call, &[]));
        assert_eq!(result, Ok(()));
        counts.enabled
    };
    assert_eq!(observe(b"/other"), 1);
    assert_eq!(observe(b"/other"), 0);
    cache.age(Duration::from_secs(30));
    assert_eq!(observe(b"/other"), 0);
    // A reuse does not extend the first observation.
    cache.age(Duration::from_secs(30));
    assert_eq!(observe(b"/other"), 1);
    assert_eq!(observe(b"/other"), 0);
}

#[test]
fn a_configuration_change_during_reuse_refuses_and_drops_the_snapshot() {
    let cache = verified();
    let (result, counts) = cached(&cache, b"/test", |call, counts| {
        (counts.manager == 1)
            .then(|| moved_manager(call))
            .flatten()
            .or_else(|| units_with(call, &[]))
    });
    assert_eq!((result, counts.manager), (Err(UNKNOWN), 2));
    assert_eq!(counts.enabled, 0);
    let (result, counts) = cached(&cache, b"/test", |call, _| units_with(call, &[]));
    assert_eq!((result, counts.enabled), (Ok(()), 1));
}

#[test]
fn a_unit_file_change_between_observations_repeats_the_full_snapshot() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    std::fs::create_dir(base.join("a.service.d")).unwrap();
    std::fs::write(base.join("a.service"), b"").unwrap();
    let root = base.to_str().unwrap();
    let cache = TrimCache::default();
    let observe = || {
        let (result, counts) = cached(&cache, b"/test", |call, _| {
            (call.member == "GetAll" && call.path == MANAGER_PATH).then(|| {
                manager_all(Style::Broker, call, |key| {
                    Some(if key == "UnitPath" {
                        names(&[root])
                    } else {
                        stock_manager(key)
                    })
                })
            })
        });
        assert_eq!(result, Ok(()));
        counts.enabled
    };
    assert_eq!((observe(), observe()), (1, 0));
    for (path, contents) in [
        ("a.service", "[Unit]\n"),
        ("b.service", ""),
        ("a.service.d/x.conf", ""),
    ] {
        std::fs::write(base.join(path), contents).unwrap();
        assert_eq!((observe(), observe()), (1, 0), "{path}");
    }
}

#[test]
fn a_manager_reload_or_search_path_change_refuses_the_snapshot() {
    for key in [
        "UnitPath",
        "GeneratorsStartTimestampMonotonic",
        "GeneratorsFinishTimestampMonotonic",
        "UnitsLoadStartTimestampMonotonic",
        "UnitsLoadFinishTimestampMonotonic",
        "UnitsLoadTimestampMonotonic",
    ] {
        for missing in [false, true] {
            let (result, _) = bracketed(|call, counts| {
                (call.member == "GetAll" && call.path == MANAGER_PATH && counts.manager == 1).then(
                    || {
                        manager_all(Style::Broker, call, |name| {
                            if name != key {
                                Some(stock_manager(name))
                            } else if missing {
                                None
                            } else if name == "UnitPath" {
                                Some(names(&[ABSENT_UNIT_PATH, "/proc/arx-absent-2"]))
                            } else {
                                Some(bus_u64(9_999))
                            }
                        })
                    },
                )
            });
            assert_eq!(result, Err(UNKNOWN), "{key} missing={missing}");
        }
    }
    // A wrongly typed timestamp or search path refuses before the snapshot.
    for (key, value) in [
        (
            "UnitsLoadFinishTimestampMonotonic",
            b"\x01u\0\0\x01\0\0\0".to_vec(),
        ),
        ("UnitPath", string(ABSENT_UNIT_PATH)),
        ("UnitPath", names(&[])),
        ("UnitPath", names(&["relative"])),
    ] {
        let (result, counts) = bracketed(|call, _| {
            (call.member == "GetAll" && call.path == MANAGER_PATH).then(|| {
                manager_all(Style::Broker, call, |name| {
                    Some(if name == key {
                        value.clone()
                    } else {
                        stock_manager(name)
                    })
                })
            })
        });
        assert_eq!(result, Err(UNKNOWN), "{key}");
        assert_eq!(counts.enabled, 0, "{key}");
    }
}

#[test]
fn a_timer_or_job_change_after_the_snapshot_refuses() {
    let empty = array(Vec::new());
    let (result, _) = bracketed(|call, counts| {
        (call.member == "ListUnitsByPatterns" && counts.timers == 1)
            .then(|| reply(Style::Broker, call, OWNER, CLIENT, "a(ssssssouso)", &empty))
    });
    assert_eq!(result, Err(UNKNOWN), "timer stopped");
    for jobs in [array(Vec::new()), job("other.service")] {
        let (result, _) = bracketed(|call, counts| {
            (call.member == "ListJobs" && counts.jobs == 1)
                .then(|| reply(Style::Broker, call, OWNER, CLIENT, "a(usssoo)", &jobs))
        });
        assert_eq!(result, Err(UNKNOWN), "job changed");
    }
}

fn was_read(counts: &Counts, unit: &str) -> bool {
    counts.units.contains(&unit_object_path(unit))
}

#[test]
fn a_walked_unit_that_changes_during_the_full_snapshot_refuses() {
    // Each unit answers its first read, inside the snapshot, as before.
    for (label, unit, key, value) in [
        ("unchanged", DEPENDENCY, "ActiveState", string("active")),
        ("stopped", DEPENDENCY, "ActiveState", string("inactive")),
        ("new edge", SERVICE, "ConflictedBy", names(&[DEPENDENCY])),
    ] {
        let cache = TrimCache::default();
        let (result, counts) = cached(&cache, b"/test", |call, counts| {
            let change = was_read(counts, unit).then(|| (unit, key, value.clone()));
            units_with(call, change.as_slice())
        });
        assert_eq!(counts.enabled, 1, "{label}");
        if label == "unchanged" {
            assert_eq!((result, counts.manager), (Ok(()), 2));
            assert_eq!((counts.timers, counts.jobs), (2, 2));
            continue;
        }
        assert_eq!((result, counts.manager), (Err(UNKNOWN), 1), "{label}");
        // The refused snapshot was not kept.
        let (result, counts) = cached(&cache, b"/test", |call, _| units_with(call, &[]));
        assert_eq!((result, counts.enabled), (Ok(()), 1), "{label}");
    }
}

#[test]
fn a_schedule_change_during_the_reuse_walk_never_accepts_the_old_snapshot() {
    // The first timer and job reads still equal the snapshot, and both
    // configuration brackets stay equal throughout.
    let late = unit_rows(&[TIMER, "fstrim.timer"]);
    for (label, member, signature, rows, expected) in [
        (
            "disabled timer started",
            "ListUnitsByPatterns",
            "a(ssssssouso)",
            late,
            Err(UNKNOWN),
        ),
        (
            "timer stopped",
            "ListUnitsByPatterns",
            "a(ssssssouso)",
            unit_rows(&[]),
            Ok(()),
        ),
        (
            "job started",
            "ListJobs",
            "a(usssoo)",
            job(DEPENDENCY),
            Ok(()),
        ),
    ] {
        let cache = verified();
        let (result, counts) = cached(&cache, b"/test", |call, counts| {
            was_read(counts, DEPENDENCY)
                .then(|| row(call, member, signature, &rows))
                .flatten()
                .or_else(|| units_with(call, &[]))
        });
        // The change is inspected by a full snapshot, whatever that decides.
        assert_eq!((result, counts.enabled), (expected, 1), "{label}");
    }
}

#[test]
fn one_failed_read_during_reuse_refuses_without_a_full_snapshot() {
    let omitted = |call: &Call, target: (&str, &str)| {
        (call.member == "GetAll"
            && call.path == unit_object_path(target.0)
            && addressed(call).1 == UNIT_INTERFACE)
            .then(|| {
                all(Style::Broker, call, |unit, key| {
                    ((unit, key) != target).then(|| stock(unit, key))
                })
            })
    };
    let answered = |unit: &'static str, key: &'static str, value: Vec<u8>| -> Vary {
        Box::new(move |call| {
            (call.path == unit_object_path(unit))
                .then(|| units_with(call, &[(unit, key, value.clone())]))
                .flatten()
        })
    };
    let cases: Vec<(&str, Vary)> = vec![
        (
            "a followed unit with a padded load state",
            answered(SERVICE, "LoadState", string(" loaded ")),
        ),
        (
            "a followed unit with an empty load state",
            answered(SERVICE, "LoadState", string("")),
        ),
        (
            "a followed unit with an unknown load state",
            answered(SERVICE, "LoadState", string("other")),
        ),
        (
            "a followed unit without a name",
            answered(SERVICE, "Id", string("")),
        ),
        (
            "a followed unit with an edge to no unit",
            answered(SERVICE, "ConflictedBy", names(&["late"])),
        ),
        (
            "an active skipped unit without a name",
            answered(DEPENDENCY, "Id", string("")),
        ),
        (
            "an active skipped unit with another name",
            answered(DEPENDENCY, "Id", string("other.target")),
        ),
        (
            "an active skipped unit with a padded state",
            answered(DEPENDENCY, "ActiveState", string(" active")),
        ),
        (
            "a skipped unit without its state",
            Box::new(move |call| omitted(call, (DEPENDENCY, "ActiveState"))),
        ),
        (
            "a followed unit without an edge list",
            Box::new(move |call| omitted(call, (SERVICE, "ConflictedBy"))),
        ),
        (
            "an unknown unit state",
            answered(DEPENDENCY, "ActiveState", string("unknown")),
        ),
        (
            "a malformed timer list",
            Box::new(|call| row(call, "ListUnitsByPatterns", "a(ssssssouso)", &[1, 0, 0, 0])),
        ),
        (
            "a D-Bus error for the jobs",
            Box::new(|call| (call.member == "ListJobs").then(|| error(call, OWNER, CLIENT))),
        ),
        (
            "a manager without its reload time",
            Box::new(|call| {
                (call.member == "GetAll" && call.path == MANAGER_PATH).then(|| {
                    manager_all(Style::Broker, call, |key| {
                        (key != "UnitsLoadTimestampMonotonic").then(|| stock_manager(key))
                    })
                })
            }),
        ),
    ];
    for (label, bad) in cases {
        let cache = verified();
        // Every answer but the first bad one is healthy.
        let mut failed = false;
        let (result, counts) = cached(&cache, b"/test", |call, _| {
            if !failed && let Some(answer) = bad(call) {
                failed = true;
                return Some(answer);
            }
            units_with(call, &[])
        });
        assert!(failed, "{label}");
        assert_eq!((result, counts.enabled), (Err(UNKNOWN), 0), "{label}");
        // The old snapshot is gone, so the next observation reads it all.
        let (result, counts) = cached(&cache, b"/test", |call, _| units_with(call, &[]));
        assert_eq!((result, counts.enabled), (Ok(()), 1), "{label}");
    }
}

#[test]
fn a_reuse_that_outlasts_the_snapshots_limit_refuses_it() {
    let cache = verified();
    // About 2.4 s of the minute are left, enough to start a reuse.
    cache.age(Duration::from_millis(57_600));
    let (result, counts) = cached(&cache, b"/test", |call, counts| {
        if call.path == MANAGER_PATH && call.member == "GetAll" && counts.manager == 1 {
            thread::sleep(Duration::from_secs(3));
        }
        units_with(call, &[])
    });
    // The second bracket was answered, late but inside the 5 s observation.
    assert_eq!((result, counts.manager), (Err(UNKNOWN), 2));
    assert_eq!(counts.enabled, 0);
    let (result, counts) = cached(&cache, b"/test", |call, _| units_with(call, &[]));
    assert_eq!((result, counts.enabled), (Ok(()), 1));
    // With too little of the minute left, a reuse does not start at all.
    cache.age(Duration::from_secs(59));
    let (result, counts) = cached(&cache, b"/test", |call, _| units_with(call, &[]));
    assert_eq!((result, counts.enabled), (Ok(()), 1));
}

#[test]
fn a_search_path_change_during_the_snapshot_refuses() {
    type Change = fn(&Path);
    let changes: &[(&str, Option<Change>)] = &[
        ("unchanged", None),
        (
            "add a unit",
            Some(|base| std::fs::write(base.join("system/new.service"), b"").unwrap()),
        ),
        (
            "remove a unit",
            Some(|base| std::fs::remove_file(base.join("system/a.service")).unwrap()),
        ),
        (
            "modify a unit",
            Some(|base| std::fs::write(base.join("system/a.service"), b"[Unit]\n").unwrap()),
        ),
        (
            "add a wants link",
            Some(|base| {
                let link = base.join("system/timers.target.wants/a.timer");
                std::os::unix::fs::symlink("../a.service", link).unwrap();
            }),
        ),
        (
            "add a drop-in",
            Some(|base| std::fs::write(base.join("system/a.service.d/x.conf"), b"").unwrap()),
        ),
        (
            "create a transient directory",
            Some(|base| std::fs::create_dir(base.join("transient")).unwrap()),
        ),
    ];
    for &(label, change) in changes {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        for dir in ["system/timers.target.wants", "system/a.service.d"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        std::fs::write(base.join("system/a.service"), b"").unwrap();
        let roots = [
            base.join("system").to_str().unwrap().to_owned(),
            base.join("transient").to_str().unwrap().to_owned(),
        ];
        let roots: Vec<_> = roots.iter().map(String::as_str).collect();
        let mut changed = false;
        let (result, _) = bracketed(|call, _| {
            // The first job read is inside the snapshot.
            if call.member == "ListJobs" && !changed {
                changed = true;
                if let Some(change) = change {
                    change(&base);
                }
            }
            (call.member == "GetAll" && call.path == MANAGER_PATH).then(|| {
                manager_all(Style::Broker, call, |key| {
                    Some(if key == "UnitPath" {
                        names(&roots)
                    } else {
                        stock_manager(key)
                    })
                })
            })
        });
        let expected = if change.is_none() {
            Ok(())
        } else {
            Err(UNKNOWN)
        };
        assert_eq!(result, expected, "{label}");
    }
}

#[test]
fn typed_timer_commands_require_stable_transparent_argv_and_readable_files() {
    for (path, args, allowed) in [
        ("systemd-tmpfiles", &["--clean"][..], true),
        ("/usr/bin/systemd-tmpfiles", &["--clean"], true),
        ("/usr/bin/systemd-tmpfiles", &["--clean", ""], false),
        ("/usr/bin/systemd-tmpfiles", &["--clean --all"], false),
        ("/usr/bin/sh", &["-c", "true"], false),
        ("/usr/bin/env", &["systemd-tmpfiles", "--clean"], false),
        ("/usr/bin/unknown", &[], false),
    ] {
        let result = over_bus(
            Style::Broker,
            |call| {
                let data = exec_argv(Some(path), args);
                Some(replaced(Style::Broker, call, (SERVICE, "ExecStart"), &data))
            },
            |manager| manager.trim_snapshot(b"/test"),
        );
        assert_eq!(result.is_ok(), allowed, "{path} {args:?}");
    }
    for missing in ["FragmentPath", "DropInPaths"] {
        let result = over_bus(
            Style::Daemon,
            |call| {
                let data = if missing == "FragmentPath" {
                    string("/missing")
                } else {
                    names(&["/missing"])
                };
                Some(replaced(Style::Daemon, call, (SERVICE, missing), &data))
            },
            |manager| {
                manager.check_file =
                    |path| (path != Path::new("/missing")).then_some(()).ok_or(UNKNOWN);
                manager.trim_snapshot(b"/test")
            },
        );
        assert!(matches!(result, Err(UNKNOWN)), "{missing}");
    }
}

#[test]
fn shadow_integrity_check_is_one_literal_argument_on_the_canonical_start_only() {
    let script = "/usr/bin/pwck -qr || r=1; /usr/bin/grpck -r && exit $r";
    let check = |unit, key, args: &[&str]| properties::timer_command(unit, key, "/bin/sh", args);
    let argv = ["/bin/sh", "-c", script];
    assert!(check("shadow.service", "ExecStart", &argv).is_ok());
    assert!(check("other.service", "ExecStart", &argv).is_err());
    assert!(check("shadow.service", "ExecStop", &argv).is_err());
    for args in [
        &["/bin/sh", "-c", script, "extra"][..],
        &[
            "/bin/sh",
            "-c",
            "/usr/bin/pwck",
            "-qr || r=1; /usr/bin/grpck -r && exit $r",
        ],
        &["/bin/sh", "-c", "true"],
        &["other", "-c", script],
    ] {
        assert!(check("shadow.service", "ExecStart", args).is_err());
    }
}

#[test]
fn arch_maintenance_commands_are_scoped_to_the_exact_service_and_start() {
    for (unit, program) in [
        (KEYRING_SERVICE, KEYRING_PROGRAM),
        (PLOCATE_SERVICE, UPDATEDB_PROGRAM),
    ] {
        let check = |unit, key, argv: &[&str]| properties::timer_command(unit, key, program, argv);
        assert_eq!(check(unit, "ExecStart", &[program]), Ok(()));
        for (unit, key) in [
            (SERVICE, "ExecStart"),
            ("snapper-cleanup.service", "ExecStart"),
            (unit, "ExecStop"),
            (unit, "ExecStartPre"),
        ] {
            assert_eq!(check(unit, key, &[program]), Err(UNKNOWN));
        }
        assert_eq!(check(unit, "ExecStart", &["different-argv0"]), Err(UNKNOWN));
        assert_eq!(check(unit, "ExecStart", &[program, ""]), Err(UNKNOWN));
    }
    assert_eq!(
        properties::timer_command(
            KEYRING_SERVICE,
            "ExecStart",
            KEYRING_PROGRAM,
            &[KEYRING_PROGRAM, "--extra"],
        ),
        Err(UNKNOWN)
    );
}

#[test]
fn updatedb_accepts_only_the_scoped_prune_and_visibility_options() {
    let check = |args: &[&str]| {
        let argv = [&[UPDATEDB_PROGRAM][..], args].concat();
        properties::timer_command(PLOCATE_SERVICE, "ExecStart", UPDATEDB_PROGRAM, &argv)
    };
    for args in [
        &["--prune-bind-mounts=yes"][..],
        &["--prune-bind-mounts", "no"],
        &["--prune-bind-mounts", "yes", "--prunepaths=/tmp /var/tmp"],
        &[
            "--prunefs=nfs nfs4",
            "--prunenames=.git",
            "--require-visibility=0",
        ],
        &[
            "--require-visibility=1",
            "--require-visibility=yes",
            "--require-visibility=no",
        ],
    ] {
        assert_eq!(check(args), Ok(()), "{args:?}");
    }
    for args in [
        &["--output=/tmp/x"][..],
        &["-o", "/tmp/x"],
        &["-U", "/tmp"],
        &["--database-root=/tmp"],
        &["-f", "nfs"],
        &["--unknown"],
        &["--"],
        &["--prune-bind-mounts"],
        &["--prune-bind-mounts", "--require-visibility=1"],
        &["--prune-bind-mounts=1"],
        &["--require-visibility", "yes"],
        &["--require-visibility=2"],
        &["--prunefs="],
        &["--prunefs= "],
        &["--prunenames=a\0b"],
        &["--prunenames=a\u{85}b"],
        &["--prunepaths=/tmp;true"],
        &["--prunepaths=$HOME"],
        &["--prune-bind-mounts=no --add-prunepaths=/.snapshots"],
    ] {
        assert_eq!(check(args), Err(UNKNOWN), "{args:?}");
    }
}

fn bus_u64(value: u64) -> Vec<u8> {
    let mut body = b"\x01t\0\0\0\0\0\0".to_vec();
    body.extend(value.to_le_bytes());
    body
}

fn struct_array(signature: &[u8], data: &[u8]) -> Vec<u8> {
    let mut body = vec![u8::try_from(signature.len()).unwrap()];
    body.extend(signature);
    body.push(0);
    number(&mut body, data.len());
    pad(&mut body, 8);
    body.extend(data);
    body
}

fn device_allow(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut data = Vec::new();
    for &(path, permissions) in entries {
        pad(&mut data, 8);
        text(&mut data, path);
        text(&mut data, permissions);
    }
    struct_array(b"a(ss)", &data)
}

fn bind_path(source: &str, destination: &str) -> Vec<u8> {
    let mut data = Vec::new();
    text(&mut data, source);
    text(&mut data, destination);
    number(&mut data, 0);
    pad(&mut data, 8);
    data.extend(0_u64.to_le_bytes());
    struct_array(b"a(ssbt)", &data)
}

fn stock_isolation_property(key: &str) -> Option<Vec<u8>> {
    Some(match key {
        "DevicePolicy" => string("closed"),
        "DeviceAllow" => device_allow(&[("char-rtc", "r")]),
        "BindPaths" | "BindReadOnlyPaths" => struct_array(b"a(ssbt)", &[]),
        "RootDirectory" | "RootImage" => string(""),
        "InaccessiblePaths" => names(&[]),
        "MountAPIVFS" => b"\x01b\0\0\0\0\0\0".to_vec(),
        "ReadWritePaths" => names(&["/etc/pacman.d/gnupg"]),
        _ => return None,
    })
}

fn arch_confinement_over_bus(
    unit: &str,
    program: &str,
    args: &[&str],
    override_property: Option<(&str, Option<&[u8]>)>,
) -> Result<()> {
    arch_commands_over_bus(
        unit,
        program,
        args,
        ACTIVATION_KEYS,
        override_property.as_slice(),
    )
}

fn arch_commands_over_bus(
    unit: &str,
    program: &str,
    args: &[&str],
    keys: &[&str],
    overrides: &[(&str, Option<&[u8]>)],
) -> Result<()> {
    let mut canonical = false;
    let mut reads = [0; 2];
    let result = over_bus(
        Style::Broker,
        |call| {
            if call.member == "GetUnit" {
                let mut request = Vec::new();
                text(&mut request, unit);
                assert_eq!(call.body, request);
                assert_eq!(call.path, "/org/freedesktop/systemd1");
                let mut object = Vec::new();
                text(&mut object, &unit_object_path(unit));
                canonical = true;
                return Some(reply(Style::Broker, call, OWNER, CLIENT, "o", &object));
            }
            // One Service GetAll for the observed commands, and one more
            // for the canonical proof after GetUnit.
            let (addressed_unit, interface) = addressed(call);
            assert_eq!((addressed_unit, interface), (unit, SERVICE_INTERFACE));
            reads[usize::from(canonical)] += 1;
            Some(all(Style::Broker, call, |_, key| {
                // The keyring-only properties are absent for plocate, so the
                // proof must not depend on them there.
                if unit != KEYRING_SERVICE
                    && matches!(key, "NoNewPrivileges" | "ProtectSystem" | "ReadWritePaths")
                {
                    return None;
                }
                Some(match overrides.iter().find(|(name, _)| *name == key) {
                    Some((_, body)) => return body.map(<[u8]>::to_vec),
                    None => match key {
                        "ExecStart" => exec_argv(Some(program), args),
                        "ExecStartEx" => exec_variant(Some(program), args, Some(&[])),
                        "PrivateDevices" | "NoNewPrivileges" => b"\x01b\0\0\x01\0\0\0".to_vec(),
                        "ProtectSystem" => string("strict"),
                        "CapabilityBoundingSet" => {
                            bus_u64(if unit == KEYRING_SERVICE { 0 } else { 5 })
                        }
                        key if key.starts_with("Exec") => exec_argv(None, &[]),
                        _ => stock_isolation_property(key).unwrap_or_else(|| stock(unit, key)),
                    },
                })
            }))
        },
        |manager| {
            let observed = manager.show(&keys.join(","), unit)?;
            let props = fields(&observed)?;
            let expected: Vec<_> = keys.iter().map(|&key| (key, props[key])).collect();
            manager.verify_timer_commands(unit, &expected)
        },
    );
    if result.is_ok() {
        assert_eq!(reads, [1, 1]);
    }
    result
}

#[test]
fn arch_maintenance_requires_typed_confinement_on_the_canonical_object() {
    for (unit, program, args) in [
        (KEYRING_SERVICE, KEYRING_PROGRAM, &[][..]),
        (PLOCATE_SERVICE, UPDATEDB_PROGRAM, &[][..]),
        (
            PLOCATE_SERVICE,
            UPDATEDB_PROGRAM,
            &["--prune-bind-mounts=no", "--add-prunepaths=/.snapshots"][..],
        ),
    ] {
        assert_eq!(arch_confinement_over_bus(unit, program, args, None), Ok(()));
    }
    let false_bool = b"\x01b\0\0\0\0\0\0";
    let refuse = |unit, program, key, invalid: &[u8], wrong_type: &[u8]| {
        // A trailing non-zero byte cannot pass as GetAll entry padding.
        let mut malformed = invalid.to_vec();
        malformed.push(1);
        for value in [None, Some(invalid), Some(wrong_type), Some(&malformed)] {
            assert_eq!(
                arch_confinement_over_bus(unit, program, &[], Some((key, value))),
                Err(UNKNOWN),
                "{unit} {key}"
            );
        }
    };
    for (unit, program, caps) in [
        (KEYRING_SERVICE, KEYRING_PROGRAM, 1 << 40),
        (PLOCATE_SERVICE, UPDATEDB_PROGRAM, 5 | (1 << 21)),
    ] {
        refuse(unit, program, "PrivateDevices", false_bool, &string("yes"));
        refuse(
            unit,
            program,
            "CapabilityBoundingSet",
            &bus_u64(caps),
            b"\x01u\0\0\0\0\0\0",
        );
    }
    refuse(
        KEYRING_SERVICE,
        KEYRING_PROGRAM,
        "NoNewPrivileges",
        false_bool,
        &string("yes"),
    );
    let mut object_path = string("strict");
    object_path[1] = b'o';
    refuse(
        KEYRING_SERVICE,
        KEYRING_PROGRAM,
        "ProtectSystem",
        &string("full"),
        &object_path,
    );
}

#[test]
fn arch_maintenance_refuses_missing_prefixed_or_mismatched_extended_start() {
    for (unit, program) in [
        (KEYRING_SERVICE, KEYRING_PROGRAM),
        (PLOCATE_SERVICE, UPDATEDB_PROGRAM),
    ] {
        for value in [
            None,
            Some(exec_variant(Some(program), &[], Some(&["privileged"]))),
            Some(exec_variant(Some(program), &[], Some(&["no-setuid"]))),
            Some(exec_variant(Some("/usr/bin/true"), &[], Some(&[]))),
            Some(exec_argv(Some(program), &[])),
        ] {
            assert_eq!(
                arch_confinement_over_bus(
                    unit,
                    program,
                    &[],
                    Some(("ExecStartEx", value.as_deref()))
                ),
                Err(UNKNOWN),
                "{unit}"
            );
        }
    }
}

#[test]
fn arch_maintenance_requires_one_stock_start_and_no_hooks() {
    let harmless = exec_argv(Some("/usr/bin/true"), &[]);
    let privileged = exec_variant(Some("/usr/bin/true"), &[], Some(&["privileged"]));
    for (unit, program) in [
        (KEYRING_SERVICE, KEYRING_PROGRAM),
        (PLOCATE_SERVICE, UPDATEDB_PROGRAM),
    ] {
        assert_eq!(
            arch_commands_over_bus(unit, program, &[], STOP_KEYS, &[]),
            Ok(())
        );
        assert_eq!(
            arch_commands_over_bus(
                unit,
                program,
                &[],
                ACTIVATION_KEYS,
                &[
                    ("ExecStartPre", Some(&harmless)),
                    ("ExecStartPreEx", Some(&privileged))
                ],
            ),
            Err(UNKNOWN)
        );
        for keys in [ACTIVATION_KEYS, STOP_KEYS] {
            for &key in keys {
                assert_eq!(
                    arch_commands_over_bus(unit, program, &[], keys, &[(key, Some(&harmless))]),
                    Err(UNKNOWN),
                    "{unit} {key}"
                );
            }
        }
        // Both arrays agree in each case. Only the required count rejects
        // the empty array and two otherwise valid, unprefixed stock starts.
        let duplicate = [(program, &[][..]); 2];
        for records in [&[][..], &duplicate[..]] {
            let legacy = exec_records(records, None);
            let extended = exec_records(records, Some(&[]));
            assert_eq!(
                arch_commands_over_bus(
                    unit,
                    program,
                    &[],
                    ACTIVATION_KEYS,
                    &[
                        ("ExecStart", Some(&legacy)),
                        ("ExecStartEx", Some(&extended))
                    ],
                ),
                Err(UNKNOWN),
                "{unit} with {} start records",
                records.len()
            );
        }
    }
}

#[test]
fn arch_maintenance_requires_stock_device_and_mount_isolation() {
    for (unit, program) in [
        (KEYRING_SERVICE, KEYRING_PROGRAM),
        (PLOCATE_SERVICE, UPDATEDB_PROGRAM),
    ] {
        for (key, allowed) in [
            ("DevicePolicy", string("strict")),
            ("DeviceAllow", device_allow(&[])),
            ("DeviceAllow", device_allow(&[("char-rtc", "r"); 2])),
            ("InaccessiblePaths", names(&["/media"])),
            ("MountAPIVFS", b"\x01b\0\0\x01\0\0\0".to_vec()),
        ] {
            assert_eq!(
                arch_confinement_over_bus(unit, program, &[], Some((key, Some(&allowed)))),
                Ok(()),
                "{unit} {key}"
            );
        }
        for (key, denied) in [
            ("DevicePolicy", string("auto")),
            (
                "DeviceAllow",
                device_allow(&[("block-example", "rw"), ("char-rtc", "r")]),
            ),
            ("DeviceAllow", device_allow(&[("char-rtc", "rw")])),
            ("DeviceAllow", device_allow(&[("char-*", "r")])),
            ("BindPaths", bind_path("/example", "/mnt")),
            ("BindReadOnlyPaths", bind_path("/example", "/mnt")),
            ("RootDirectory", string("/example")),
            ("RootImage", string("/example.raw")),
        ] {
            assert_eq!(
                arch_confinement_over_bus(unit, program, &[], Some((key, Some(&denied)))),
                Err(UNKNOWN),
                "{unit} {key}"
            );
        }
    }
    let key = "ReadWritePaths";
    for extra in ["/", "/example"] {
        let denied = names(&["/etc/pacman.d/gnupg", extra]);
        assert_eq!(
            arch_confinement_over_bus(
                KEYRING_SERVICE,
                KEYRING_PROGRAM,
                &[],
                Some((key, Some(&denied)))
            ),
            Err(UNKNOWN)
        );
    }
    assert_eq!(
        arch_confinement_over_bus(
            KEYRING_SERVICE,
            KEYRING_PROGRAM,
            &[],
            Some((key, Some(&names(&[]))))
        ),
        Ok(())
    );
}

#[test]
fn arch_maintenance_refuses_missing_malformed_or_wrongly_typed_isolation_properties() {
    for (unit, program) in [
        (KEYRING_SERVICE, KEYRING_PROGRAM),
        (PLOCATE_SERVICE, UPDATEDB_PROGRAM),
    ] {
        for key in [
            "DevicePolicy",
            "DeviceAllow",
            "BindPaths",
            "BindReadOnlyPaths",
            "RootDirectory",
            "RootImage",
            "InaccessiblePaths",
            "MountAPIVFS",
            "ReadWritePaths",
        ] {
            if unit == PLOCATE_SERVICE && key == "ReadWritePaths" {
                continue;
            }
            let mut malformed = stock_isolation_property(key).unwrap();
            malformed.push(1);
            let wrong_type = bus_u64(0);
            for value in [None, Some(&malformed[..]), Some(&wrong_type[..])] {
                assert_eq!(
                    arch_confinement_over_bus(unit, program, &[], Some((key, value))),
                    Err(UNKNOWN),
                    "{unit} {key}"
                );
            }
        }
    }
}

#[test]
fn stock_state_and_mount_mismatches_refuse_on_the_wire() {
    for (name, key, bad) in [
        (MOUNT, "Where", "/other"),
        (MOUNT, "ActiveState", "inactive"),
        (MOUNT, "Options", "rw,discard"),
        (MOUNT, "Id", "other.mount"),
        (MOUNT, "FragmentPath", "relative"),
        (TRIM_UNITS[0], "ActiveState", "active"),
        (TRIM_UNITS[0], "ActiveState", "failed"),
        (TRIM_UNITS[0], "UnitFileState", "enabled"),
        (TRIM_UNITS[0], "UnitFileState", "static"),
        (TRIM_UNITS[1], "LoadState", "unknown"),
        (TRIM_UNITS[1], "ActiveState", "activating"),
        (TRIM_UNITS[1], "Id", "fstrim.timer"),
    ] {
        let result = over_bus(
            Style::Daemon,
            |call| Some(replaced(Style::Daemon, call, (name, key), &string(bad))),
            |manager| {
                if name == MOUNT {
                    mount(manager)
                } else {
                    manager.require_disabled(&TRIM_UNITS)
                }
            },
        );
        assert_eq!(result, Err(UNKNOWN), "{name} {key}");
    }
}

#[test]
fn rejects_wrong_object_queued_trim_and_malformed_or_changing_timer_commands() {
    for defect in ["path", "trim", "command", "malformed", "changed"] {
        let mut proving = false;
        let result = over_bus(
            Style::Broker,
            |call| {
                let replacement = match (call.member.as_str(), defect) {
                    ("GetUnit", "path") => {
                        let mut path = Vec::new();
                        text(&mut path, "/org/freedesktop/systemd1/unit/other_2eservice");
                        Some(("o", path))
                    }
                    ("GetUnit", _) => {
                        proving = true;
                        None
                    }
                    ("ListJobs", "trim") => Some(("a(usssoo)", job("fstrim.service"))),
                    ("GetAll", _) => {
                        let start = match defect {
                            "command" => Some(exec(Some("/opt/helper"))),
                            "malformed" if proving => {
                                let mut data = exec(None);
                                data.push(1);
                                Some(data)
                            }
                            "changed" if proving => Some(exec_argv(Some("/usr/bin/true"), &[])),
                            _ => None,
                        };
                        if let Some(start) = start {
                            let target = (SERVICE, "ExecStart");
                            return Some(replaced(Style::Broker, call, target, &start));
                        }
                        None
                    }
                    _ => None,
                };
                Some(match replacement {
                    Some((sig, data)) => reply(Style::Broker, call, OWNER, CLIENT, sig, &data),
                    None => normal(Style::Broker, call),
                })
            },
            |manager| manager.trim_snapshot(b"/test"),
        );
        assert!(matches!(result, Err(UNKNOWN)), "{defect}");
    }
}

#[test]
fn inventories_allow_large_bounded_frames_and_refuse_bad_counts_or_padding() {
    for count in [UNIT_LIMIT, UNIT_LIMIT + 1] {
        let rows = over_bus(
            Style::Daemon,
            |call| {
                Some(reply(
                    Style::Daemon,
                    call,
                    OWNER,
                    CLIENT,
                    "a(ss)",
                    &files(count),
                ))
            },
            |manager| inventory::Inventory::new(manager).read(inspection::Request::Enabled),
        );
        if count == UNIT_LIMIT {
            assert_eq!(rows.unwrap().lines().count(), UNIT_LIMIT);
        } else {
            assert_eq!(rows, Err(UNKNOWN));
        }
    }
    for index in [0, 4, 8] {
        let mut data = files(1);
        data[index] ^= 1;
        let result = over_bus(
            Style::Broker,
            |call| Some(reply(Style::Broker, call, OWNER, CLIENT, "a(ss)", &data)),
            |manager| manager.trim_snapshot(b"/test"),
        );
        assert!(matches!(result, Err(UNKNOWN)));
    }
}

#[test]
fn transport_refuses_oversize_wrong_serial_malformed_error_eof_and_silence() {
    for defect in ["oversize", "serial", "framing", "error", "eof", "timeout"] {
        let mut sent = false;
        let result = over_bus(
            Style::Daemon,
            |call| {
                assert!(!sent);
                sent = true;
                let mut frame = normal(Style::Daemon, call);
                match defect {
                    "oversize" => {
                        frame[4..8].copy_from_slice(
                            &u32::try_from(OUTPUT_LIMIT + 1).unwrap().to_le_bytes(),
                        );
                        frame.truncate(16);
                    }
                    "serial" => {
                        let at = frame.windows(4).position(|s| s == [5, 1, b'u', 0]).unwrap() + 4;
                        frame[at..at + 4].copy_from_slice(&(call.serial + 1).to_le_bytes());
                    }
                    "framing" => frame[3] = 2,
                    "error" => frame = error(call, OWNER, CLIENT),
                    "eof" => return None,
                    "timeout" => return Some(Vec::new()),
                    _ => unreachable!(),
                }
                Some(frame)
            },
            |manager| {
                let start = Instant::now();
                if defect == "timeout" {
                    // The caller's deadline, not a fixed clamp, bounds silence.
                    manager.started = start - FRESHNESS + Duration::from_millis(1500);
                }
                let result = mount(manager);
                if defect == "timeout" {
                    let waited = start.elapsed();
                    assert!(waited >= Duration::from_millis(1400), "{waited:?}");
                    assert!(waited < Duration::from_secs(3), "{waited:?}");
                }
                result
            },
        );
        assert!(sent);
        assert_eq!(result, Err(UNKNOWN), "{defect}");
    }
}

#[test]
fn a_reply_slower_than_one_second_is_accepted_within_the_callers_deadline() {
    let mut delayed = false;
    let result = over_bus(
        Style::Daemon,
        |call| {
            if !delayed {
                delayed = true;
                thread::sleep(Duration::from_millis(1500));
            }
            Some(normal(Style::Daemon, call))
        },
        |manager| {
            let start = Instant::now();
            let result = mount(manager);
            assert!(start.elapsed() >= Duration::from_millis(1500));
            result
        },
    );
    assert_eq!(result, Ok(()));
}

#[test]
fn expired_observation_sends_nothing() {
    let expired = Instant::now() - FRESHNESS - Duration::from_secs(1);
    assert!(matches!(Manager::new(expired), Err(UNKNOWN)));
    over_bus(
        Style::Broker,
        |_| panic!("expired call reached the bus"),
        |manager| {
            manager.started = expired;
            assert_eq!(mount(manager), Err(UNKNOWN));
        },
    );
}

#[test]
fn templates_follow_lookup_precedence_and_refuse_unsafe_roots() {
    let dirs =
        inventory::drop_in_dirs("host-job@.service", &["/etc".into(), "/run".into()]).unwrap();
    assert_eq!(
        dirs,
        [
            "/etc/host-job@.service.d",
            "/etc/host-.service.d",
            "/run/host-job@.service.d",
            "/run/host-.service.d",
            "/etc/service.d",
            "/run/service.d",
        ]
        .map(std::path::PathBuf::from)
    );
    for root in ["relative", "/run/../etc"] {
        assert_eq!(
            inventory::drop_in_dirs("host-job@.service", &[root.into()]),
            Err(UNKNOWN)
        );
    }
}

#[test]
fn every_activation_or_stop_command_must_match_its_typed_array() {
    for keys in [STOP_KEYS, ACTIVATION_KEYS] {
        let mut seen = Vec::new();
        let expected: Vec<_> = keys.iter().map(|&key| (key, "")).collect();
        over_bus(
            Style::Daemon,
            |call| {
                if call.member == "GetAll" {
                    seen.push(addressed(call));
                }
                Some(normal(Style::Daemon, call))
            },
            |manager| manager.verify_timer_commands(SERVICE, &expected),
        )
        .unwrap();
        // Every command comes from one Service GetAll reply.
        assert_eq!(seen, [(SERVICE, SERVICE_INTERFACE)]);
        for bad in [
            names(&[]),
            exec(Some("/opt/helper")),
            [exec(None), exec(None)].concat(),
        ] {
            let result = over_bus(
                Style::Daemon,
                |call| {
                    let target = (SERVICE, keys[keys.len() - 1]);
                    Some(replaced(Style::Daemon, call, target, &bad))
                },
                |manager| manager.verify_timer_commands(SERVICE, &expected),
            );
            assert_eq!(result, Err(UNKNOWN));
        }
    }
}

#[test]
fn production_trim_sources_do_not_launch_programs() {
    for source in [
        include_str!("../../trim.rs"),
        include_str!("../subjects.rs"),
        include_str!("../systemd.rs"),
        include_str!("inspection.rs"),
        include_str!("get_all.rs"),
        include_str!("inventory.rs"),
        include_str!("properties.rs"),
        include_str!("stability.rs"),
    ] {
        assert!(!source.contains("Command::new"));
        assert!(!source.contains("process::Command"));
        for program in ["/usr/bin/timeout", "/usr/bin/systemctl", "/usr/bin/busctl"] {
            assert!(!source.contains(program));
        }
    }
}
