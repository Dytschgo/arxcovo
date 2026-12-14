use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};
fn fixture() -> (tempfile::TempDir, Fs) {
    assert_ne!(
        crate::unix_ffi::effective_uid(),
        0,
        "ordinary-user fixtures only"
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let fs = Fs {
        root: File::open(dir.path()).unwrap(),
        uid: crate::unix_ffi::effective_uid(),
        gid: crate::unix_ffi::effective_gid(),
    };
    (dir, fs)
}
#[test]
fn owner_gate_requires_all_real_and_effective_ids() {
    let _gate: fn() -> Result<(), Error> = require_owner;
    let _read: fn() -> Result<Option<Vec<u8>>, Error> = super::super::read_config;
    assert_eq!(owner_identity([0; 4]), Ok(()));
    for i in 0..4 {
        let mut ids = [0; 4];
        ids[i] = 1;
        assert_eq!(owner_identity(ids), Err(Error::OwnerRequired));
    }
}
#[test]
fn previous_read_is_bounded_private_no_follow_and_optional() {
    for platform in [Platform::Linux, Platform::Macos] {
        let (dir, m) = manager(platform, vec![], vec![]);
        assert_eq!(m.read_config(), Ok(None));
        for path in m.layout.private_dirs() {
            let mut current = std::path::PathBuf::from("/");
            for part in parts(path).unwrap() {
                current.push(part);
                m.fs.directory(&current, if &current == path { 0o700 } else { 0o755 })
                    .unwrap();
            }
        }
        assert_eq!(m.read_config(), Ok(None));
        let target = dir
            .path()
            .join(m.layout.config().strip_prefix("/").unwrap());
        std::fs::write(&target, b"previous bytes").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(m.read_config(), Ok(Some(b"previous bytes".to_vec())));
        let config_directory = target.parent().unwrap();
        std::fs::set_permissions(config_directory, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(m.read_config(), Err(Error::Permissions));
        std::fs::set_permissions(config_directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(m.read_config(), Err(Error::Permissions));
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(
            &target,
            vec![b'x'; super::super::super::config::MAX_CONFIG_BYTES + 1],
        )
        .unwrap();
        assert_eq!(m.read_config(), Err(Error::Config));
        std::fs::remove_file(&target).unwrap();
        symlink("missing", &target).unwrap();
        assert_eq!(m.read_config(), Err(Error::Permissions));
        assert!(calls(&m).is_empty());
    }
}
fn another_member_group() -> u32 {
    let mut groups = [0 as libc::gid_t; 1024];
    // SAFETY: groups is writable and the count is its capacity in elements.
    let n = unsafe { libc::getgroups(groups.len() as i32, groups.as_mut_ptr()) };
    assert!(n >= 0, "fixture groups available");
    groups[..n as usize]
        .iter()
        .copied()
        .find(|g| *g != crate::unix_ffi::effective_gid())
        .expect("fixture requires another own member group")
}
#[test]
fn ancestor_group_role_and_new_object_ownership() {
    let (dir, fs) = fixture();
    let other = another_member_group();
    let traversal = dir.path().join("traversal");
    std::fs::create_dir(&traversal).unwrap();
    std::fs::set_permissions(&traversal, std::fs::Permissions::from_mode(0o755)).unwrap();
    let parent = File::open(&traversal).unwrap();
    assert!(crate::unix_ffi::fchown(parent.as_fd(), fs.uid, other).is_ok());
    assert!(fs.check(&parent, true, None).is_err()); // binary leaf stays strict
    assert!(fs.check(&parent, true, Some(0o700)).is_err());
    assert!(fs.check(&parent, true, Some(0o755)).is_err());
    let accepted = fs.parent(Path::new("/traversal/child")).is_ok();
    assert_eq!(accepted, native::os::PLATFORM == Platform::Macos);
    for bits in [0o775, 0o757, 0o1755, 0o2755, 0o4755] {
        std::fs::set_permissions(&traversal, std::fs::Permissions::from_mode(bits)).unwrap();
        assert!(fs.parent(Path::new("/traversal/child")).is_err());
    }
    std::fs::set_permissions(&traversal, std::fs::Permissions::from_mode(0o755)).unwrap();
    #[cfg(target_os = "macos")]
    {
        fs.directory(Path::new("/traversal/child"), 0o755).unwrap();
        let child = traversal.join("child");
        let before = std::fs::metadata(&child).unwrap();
        assert!(
            before.uid() == fs.uid && before.gid() == fs.gid && before.mode() & 0o7777 == 0o755
        );
        fs.directory(Path::new("/traversal/child"), 0o755).unwrap();
        assert!(std::fs::metadata(&child).unwrap().ino() == before.ino());
        fs.create(&parent, &name("new-file").unwrap(), b"fixed", 0o600)
            .unwrap();
        let m = std::fs::metadata(traversal.join("new-file")).unwrap();
        assert!(m.uid() == fs.uid && m.gid() == fs.gid && m.mode() & 0o7777 == 0o600);
        assert!(
            Command::new("/bin/chmod")
                .args(["+a", "everyone allow read"])
                .arg(&traversal)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        );
        assert!(fs.parent(Path::new("/traversal/child")).is_err());
        assert!(
            Command::new("/bin/chmod")
                .arg("-N")
                .arg(&traversal)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        );
    }
    // Existing mismatched child is refused without changing ownership or mode.
    fs.directory(Path::new("/existing"), 0o755).unwrap();
    let child = File::open(dir.path().join("existing")).unwrap();
    assert!(crate::unix_ffi::fchown(child.as_fd(), fs.uid, other).is_ok());
    let before = child.metadata().unwrap();
    assert!(fs.directory(Path::new("/existing"), 0o755).is_err());
    let after = child.metadata().unwrap();
    assert!(
        before.ino() == after.ino() && before.gid() == after.gid() && before.mode() == after.mode()
    );
    symlink("traversal", dir.path().join("alias")).unwrap();
    assert!(fs.parent(Path::new("/alias/child")).is_err());
    std::fs::write(dir.path().join("regular"), b"fixed").unwrap();
    assert!(fs.parent(Path::new("/regular/child")).is_err());
}
fn manager(
    platform: Platform,
    queries: Vec<Query>,
    results: Vec<Result<(), Error>>,
) -> (tempfile::TempDir, Manager) {
    manager_units(
        platform,
        queries.into_iter().map(settled_unit).collect(),
        results,
    )
}
/// The outgoing generation every scripted owner runs as.
const OUTGOING: [u8; 32] = [0x3d; 32];
fn manager_units(
    platform: Platform,
    queries: Vec<Unit>,
    results: Vec<Result<(), Error>>,
) -> (tempfile::TempDir, Manager) {
    let (dir, fs) = fixture();
    let layout = Layout::for_test(platform);
    let mut paths = vec![layout.artifact().parent().unwrap().to_path_buf()];
    if platform == Platform::Linux {
        paths.push(Path::new(DROPIN_PATH).parent().unwrap().to_path_buf());
    }
    for path in paths {
        let mut current = std::path::PathBuf::from("/");
        for part in parts(&path).unwrap() {
            current.push(part);
            fs.directory(&current, 0o755).unwrap();
        }
    }
    (
        dir,
        Manager {
            layout,
            fs,
            skipped: 0,
            runner: Runner::Script {
                queries: queries.into(),
                results: results.into(),
                calls: vec![],
                generation: OUTGOING,
                flush_fails: false,
                release: Ok(()),
                lookups: std::collections::VecDeque::new(),
            },
            evidence: Evidence::default(),
        },
    )
}
fn cmd(platform: Platform, verb: &'static str, when: Gate) -> Operation {
    Operation::Command {
        program: if platform == Platform::Linux {
            "/usr/bin/systemctl"
        } else {
            "/bin/launchctl"
        },
        args: if verb == "bootstrap" {
            vec![verb, "system", owner_query::PLIST_PATH]
        } else if platform == Platform::Linux {
            vec![verb, "arxd.service"]
        } else {
            vec![verb, owner_query::LAUNCHD_TARGET]
        },
        when,
    }
}
fn calls(m: &Manager) -> Vec<Vec<String>> {
    match &m.runner {
        Runner::Script { calls, .. } => calls.clone(),
        _ => panic!("script only"),
    }
}
#[test]
fn scripted_whole_uninstall_orders_commands_and_removes_only_after_proof() {
    use super::super::super::owner_plan::{Action, OwnerContext, owner_plan};
    for platform in [Platform::Linux, Platform::Macos] {
        let q = Query::Ours(if platform == Platform::Linux {
            owner_query::State::Stopped
        } else {
            owner_query::State::Loaded
        });
        // Linux reads the manager once more for the post-stop proof.
        let queries = if platform == Platform::Linux {
            vec![q, q, q, Query::Absent, Query::Absent]
        } else {
            vec![q, q, Query::Absent]
        };
        let (_dir, mut m) = manager(platform, queries, vec![Ok(()), Ok(()), Ok(())]);
        let mut current = std::path::PathBuf::from("/");
        for part in parts(m.layout.binary().parent().unwrap()).unwrap() {
            current.push(part);
            m.fs.directory(&current, 0o755).unwrap();
        }
        m.fs.constant(m.layout.binary(), b"fixture binary", false)
            .unwrap();
        for path in m.layout.private_dirs() {
            let local = _dir.path().join(path.strip_prefix("/").unwrap());
            if local.exists() {
                std::fs::set_permissions(local, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }

        let bytes = if platform == Platform::Linux {
            UNIT
        } else {
            PLIST
        };
        m.fs.constant(m.layout.artifact(), bytes, false).unwrap();
        let plan = owner_plan(
            &m.layout,
            &OwnerContext {
                admin: true,
                running_binary: m.layout.binary(),
            },
            Action::Uninstall,
        )
        .unwrap();
        m.execute(plan.operations()).unwrap();
        assert_eq!(
            m.fs.artifact(m.layout.artifact(), bytes).unwrap(),
            Artifact::Absent
        );
        let observed = calls(&m);
        let verbs: Vec<_> = observed.iter().map(|v| v[0].as_str()).collect();
        assert_eq!(
            verbs,
            if platform == Platform::Linux {
                vec![
                    "query",
                    // PID 1's lookup is checked before any mutation and
                    // settled before any removal.
                    "lookup-query",
                    "query",
                    "disable",
                    "query",
                    "stop",
                    "query",
                    "query",
                    "lookup-query",
                    "daemon-reload",
                ]
            } else {
                vec!["query", "disable", "query", "bootout", "query"]
            }
        );
    }
}
/// The scripted Linux Start plan without its filesystem guards and the
/// config preflight, which need a real installed host.
fn linux_start(m: &Manager) -> Vec<Operation> {
    use super::super::super::owner_plan::{Action, OwnerContext, owner_plan};
    owner_plan(
        &m.layout,
        &OwnerContext {
            admin: true,
            running_binary: m.layout.binary(),
        },
        Action::Start,
    )
    .unwrap()
    .operations()
    .iter()
    .filter(|op| !matches!(op, Operation::Verify { .. } | Operation::StartPreflight))
    .cloned()
    .collect()
}
#[test]
fn scripted_linux_start_verifies_the_release_and_enables_only_after_a_start() {
    use owner_query::State::{Failed, Running, Stopped};
    let stopped = settled_unit(Query::Ours(owner_query::State::Stopped));
    // A refused release stops the plan before any manager vector.
    let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
    m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
    let Runner::Script { release, .. } = &mut m.runner else {
        panic!("script only")
    };
    *release = Err(Error::Layout);
    assert_eq!(m.execute(&linux_start(&m)), Err(Error::Layout));
    assert_eq!(calls(&m), vec![vec!["verify-release"]]);
    // A failed start (the live agreement never reached READY=1) skips
    // `enable`; it never disables an earlier enablement either.
    let (_dir, mut m) = manager_units(Platform::Linux, vec![stopped], vec![Err(Error::Manager)]);
    m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
    pinned_lookup(&mut m, stopped);
    assert_eq!(m.execute(&linux_start(&m)), Err(Error::Manager));
    assert_eq!(
        calls(&m),
        vec![
            vec!["verify-release"],
            vec!["query"],
            vec!["lookup-query"],
            vec!["start", "arxd.service"]
        ]
    );
    // Only a started service is enabled, and only after PID 1 reported
    // our pinned lookup: stopped, still running after an earlier `stop`,
    // or failed, which `Wants=` starts again from the same definition.
    for state in [Stopped, Running, Failed] {
        let (_dir, mut m) = manager_units(Platform::Linux, vec![stopped], vec![Ok(()), Ok(())]);
        m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
        pinned_lookup(&mut m, lookup_state(state));
        m.execute(&linux_start(&m)).unwrap();
        assert_eq!(
            calls(&m),
            vec![
                vec!["verify-release"],
                vec!["query"],
                vec!["lookup-query"],
                vec!["start", "arxd.service"],
                vec!["enable", "arxd.service"]
            ],
            "{state:?}"
        );
    }
}
/// The pinned lookup unit file on disk, and what PID 1 reports for it.
fn pinned_lookup(m: &mut Manager, unit: Unit) {
    m.fs.constant(Path::new(LOOKUP_UNIT_PATH), LOOKUP_UNIT, false)
        .unwrap();
    lookups(m, vec![unit]);
}
/// One parsed [`owner_query::LOOKUP_QUERY`] observation.
fn lookup_show(load: &str, active: &str, result: &str, fragment: &str, dropin: &str) -> Unit {
    owner_query::systemd_lookup_unit(
        true,
        format!(
            "LoadState={load}\nActiveState={active}\nResult={result}\nInvocationID=\nFragmentPath={fragment}\nDropInPaths={dropin}\n"
        )
        .as_bytes(),
    )
}
/// `start arxd.service` pulls `arx-lookup.service` in through `Wants=`, so
/// Start checks the lookup PID 1 loaded before it: a foreign fragment, any
/// loaded drop-in, a mask, an unknown state, a lookup still loaded without
/// its pinned file, or one not installed at all refuses with no `start`
/// and no `enable` (ADR 0014, ADR 0101 D2-2).
#[test]
fn scripted_linux_start_refuses_a_foreign_unknown_or_missing_lookup_before_any_start() {
    use owner_query::State::{Failed, Running, Starting, Stopped, Stopping};
    let stopped = settled_unit(Query::Ours(Stopped));
    let loaded = |fragment: &str, dropin: &str| {
        lookup_show("loaded", "inactive", "success", fragment, dropin)
    };
    // (label, pinned file on disk, PID 1's lookup, refusal)
    let cases = [
        (
            "foreign fragment",
            true,
            loaded("/usr/lib/systemd/system/arx-lookup.service", ""),
            Error::Foreign,
        ),
        (
            "extra loaded drop-in",
            true,
            loaded(
                LOOKUP_UNIT_PATH,
                "/etc/systemd/system/arx-lookup.service.d/override.conf",
            ),
            Error::Foreign,
        ),
        (
            "runtime drop-in",
            true,
            loaded(
                LOOKUP_UNIT_PATH,
                "/run/systemd/system/arx-lookup.service.d/50-x.conf",
            ),
            Error::Foreign,
        ),
        (
            "arxd's own drop-in path",
            true,
            loaded(LOOKUP_UNIT_PATH, DROPIN_PATH),
            Error::Foreign,
        ),
        (
            "masked",
            true,
            lookup_show("masked", "inactive", "success", "", ""),
            Error::Foreign,
        ),
        (
            "unknown load state",
            true,
            lookup_show("error", "inactive", "success", LOOKUP_UNIT_PATH, ""),
            Error::Manager,
        ),
        (
            "unknown active state",
            true,
            lookup_show("loaded", "maintenance", "success", LOOKUP_UNIT_PATH, ""),
            Error::Manager,
        ),
        (
            "failed manager query",
            true,
            Unit {
                query: Query::Unknown,
                succeeded: false,
                invocation: None,
            },
            Error::Manager,
        ),
        (
            "pinned file but not loaded",
            true,
            lookup_show("not-found", "inactive", "success", "", ""),
            Error::NotInstalled,
        ),
        (
            "file deleted, still running",
            false,
            lookup_state(Running),
            Error::Manager,
        ),
        (
            "file deleted, still starting",
            false,
            lookup_state(Starting),
            Error::Manager,
        ),
        (
            "file deleted, still stopping",
            false,
            lookup_state(Stopping),
            Error::Manager,
        ),
        (
            "file deleted, failed",
            false,
            lookup_state(Failed),
            Error::Manager,
        ),
        (
            "file deleted, still loaded",
            false,
            lookup_state(Stopped),
            Error::NotInstalled,
        ),
        (
            "never installed",
            false,
            settled_unit(Query::Absent),
            Error::NotInstalled,
        ),
    ];
    for (label, pinned, unit, error) in cases {
        let (_dir, mut m) = manager_units(Platform::Linux, vec![stopped], vec![Ok(()), Ok(())]);
        m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
        if pinned {
            pinned_lookup(&mut m, unit);
        } else {
            lookups(&mut m, vec![unit]);
        }
        assert_eq!(m.execute(&linux_start(&m)), Err(error), "{label}");
        assert_eq!(
            calls(&m),
            vec![vec!["verify-release"], vec!["query"], vec!["lookup-query"]],
            "{label}"
        );
        assert!(
            !calls(&m)
                .iter()
                .any(|v| v[0] == "start" || v[0] == "enable"),
            "{label}"
        );
    }
    // Foreign lookup bytes on disk refuse at the first manager expectation,
    // before PID 1 is asked anything.
    let (_dir, mut m) = manager_units(Platform::Linux, vec![stopped], vec![Ok(()), Ok(())]);
    m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
    m.fs.constant(Path::new(LOOKUP_UNIT_PATH), b"foreign\n", false)
        .unwrap();
    assert_eq!(m.execute(&linux_start(&m)), Err(Error::Foreign));
    assert_eq!(calls(&m), vec![vec!["verify-release"]]);
}
/// Script what PID 1 reports for `arx-lookup.service`, in turn.
fn lookups(m: &mut Manager, units: Vec<Unit>) {
    let Runner::Script { lookups, .. } = &mut m.runner else {
        panic!("script only")
    };
    *lookups = units.into();
}
fn lookup_state(state: owner_query::State) -> Unit {
    settled_unit(Query::Ours(state))
}
#[test]
fn scripted_lookup_stop_follows_pid1_and_foreign_lookup_files_refuse() {
    use owner_query::State::{Failed, Running, Stopped};
    let stopped = settled_unit(Query::Ours(Stopped));
    // Not found in PID 1 and absent on disk: skipped without a stop.
    let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
    m.execute(&[Operation::StopLookup]).unwrap();
    assert_eq!(m.skipped, 1);
    assert_eq!(calls(&m), vec![vec!["lookup-query"]]);
    // Loaded and inactive with `Result=success`: nothing left to stop.
    let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
    m.fs.constant(Path::new(LOOKUP_UNIT_PATH), LOOKUP_UNIT, false)
        .unwrap();
    lookups(&mut m, vec![lookup_state(Stopped)]);
    m.execute(&[Operation::StopLookup]).unwrap();
    assert_eq!(m.skipped, 1);
    assert_eq!(calls(&m), vec![vec!["lookup-query"]]);
    // Failed is no proof of shutdown: refused without a stop, before and
    // after a stop that ends in it.
    let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![]);
    m.fs.constant(Path::new(LOOKUP_UNIT_PATH), LOOKUP_UNIT, false)
        .unwrap();
    lookups(&mut m, vec![lookup_state(Failed)]);
    assert_eq!(m.execute(&[Operation::StopLookup]), Err(Error::Manager));
    assert_eq!(calls(&m), vec![vec!["lookup-query"]]);
    let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![Ok(())]);
    m.fs.constant(Path::new(LOOKUP_UNIT_PATH), LOOKUP_UNIT, false)
        .unwrap();
    lookups(&mut m, vec![lookup_state(Running), lookup_state(Failed)]);
    assert_eq!(m.execute(&[Operation::StopLookup]), Err(Error::Manager));
    assert_eq!(
        calls(&m),
        vec![
            vec!["lookup-query"],
            vec!["stop", "arx-lookup.service"],
            vec!["lookup-query"]
        ]
    );
    // Running from the pinned unit: one fixed stop, then PID 1 must report
    // it settled.
    let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![Ok(())]);
    m.fs.constant(Path::new(LOOKUP_UNIT_PATH), LOOKUP_UNIT, false)
        .unwrap();
    lookups(&mut m, vec![lookup_state(Running), lookup_state(Stopped)]);
    m.execute(&[Operation::StopLookup]).unwrap();
    assert_eq!(
        calls(&m),
        vec![
            vec!["lookup-query"],
            vec!["stop", "arx-lookup.service"],
            vec!["lookup-query"]
        ]
    );
    // A stop PID 1 does not settle refuses.
    let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![Ok(())]);
    m.fs.constant(Path::new(LOOKUP_UNIT_PATH), LOOKUP_UNIT, false)
        .unwrap();
    lookups(&mut m, vec![lookup_state(Running), lookup_state(Running)]);
    assert_eq!(m.execute(&[Operation::StopLookup]), Err(Error::Manager));
    // A foreign unit or account policy on disk refuses, and so does every
    // manager observation while one is present.
    for path in [LOOKUP_UNIT_PATH, LOOKUP_SYSUSERS_PATH] {
        let (_dir, mut m) = manager_units(Platform::Linux, vec![stopped], vec![]);
        m.fs.directory(Path::new(path).parent().unwrap(), 0o755)
            .unwrap();
        m.fs.constant(Path::new(path), b"foreign\n", false).unwrap();
        m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
        if path == LOOKUP_UNIT_PATH {
            for op in [Operation::StopLookup, Operation::ExpectLookup] {
                assert_eq!(m.execute(&[op]), Err(Error::Foreign));
            }
        }
        assert_eq!(
            m.execute(&[Operation::Expect(owner_query::Expect::Installed)]),
            Err(Error::Foreign),
            "{path}"
        );
        assert!(calls(&m).is_empty(), "{path}");
    }
    // Neither operation exists off Linux.
    let macos = Layout::for_test(Platform::Macos);
    for op in [
        Operation::StopLookup,
        Operation::ExpectLookup,
        Operation::VerifyRelease,
    ] {
        assert_eq!(allowed(&macos, &op), Err(Error::Layout));
    }
}
/// The lookup PID 1 loaded, not only its file on disk: a foreign fragment,
/// any loaded drop-in, a mask or an unknown manager state refuses install
/// and uninstall before any mutation or removal (ADR 0014, ADR 0101 D2-2).
#[test]
fn scripted_foreign_or_unknown_loaded_lookup_refuses_install_and_uninstall_before_mutation() {
    use super::super::super::owner_plan::{Action, OwnerContext, owner_plan};
    let show = |fragment: &str, dropin: &str, load: &str| {
        owner_query::systemd_lookup_unit(
            true,
            format!(
                "LoadState={load}\nActiveState=inactive\nResult=success\nInvocationID=\nFragmentPath={fragment}\nDropInPaths={dropin}\n"
            )
            .as_bytes(),
        )
    };
    let foreign = [
        // Another fragment PID 1 loaded under the fixed name.
        show("/usr/lib/systemd/system/arx-lookup.service", "", "loaded"),
        // The pinned fragment with an extra loaded drop-in.
        show(
            LOOKUP_UNIT_PATH,
            "/etc/systemd/system/arx-lookup.service.d/override.conf",
            "loaded",
        ),
        // Even `arxd.service`'s own drop-in path is foreign here.
        show(LOOKUP_UNIT_PATH, DROPIN_PATH, "loaded"),
        show("", "", "masked"),
    ];
    for unit in foreign {
        assert_eq!(unit.query, Query::Foreign);
    }
    let unknown = [
        show(LOOKUP_UNIT_PATH, "", "error"),
        Unit {
            query: Query::Unknown,
            succeeded: false,
            invocation: None,
        },
    ];
    let absent = settled_unit(Query::Absent);
    let stopped = settled_unit(Query::Ours(owner_query::State::Stopped));
    let layout = Layout::for_test(Platform::Linux);
    let context = OwnerContext {
        admin: true,
        running_binary: layout.binary(),
    };
    for (unit, error) in foreign
        .into_iter()
        .map(|unit| (unit, Error::Foreign))
        .chain(unknown.into_iter().map(|unit| (unit, Error::Manager)))
    {
        // Install: refused right after the first manager expectation.
        let (_dir, mut m) = manager_units(Platform::Linux, vec![absent], vec![]);
        lookups(&mut m, vec![unit]);
        let install = owner_plan(&layout, &context, Action::Install).unwrap();
        let ops: Vec<_> = install
            .operations()
            .iter()
            .filter(|op| !matches!(op, Operation::Verify { .. }))
            .cloned()
            .collect();
        assert_eq!(m.execute(&ops), Err(error), "{unit:?}");
        assert_eq!(calls(&m), vec![vec!["query"], vec!["lookup-query"]]);
        for path in [LOOKUP_UNIT_PATH, LOOKUP_SYSUSERS_PATH, DROPIN_PATH] {
            assert_eq!(
                m.fs.artifact(Path::new(path), b"").unwrap(),
                Artifact::Absent,
                "{path}"
            );
        }
        assert_eq!(
            m.fs.artifact(m.layout.artifact(), UNIT).unwrap(),
            Artifact::Absent
        );
        // Uninstall: refused before disable, stop, removal or reload.
        let (_dir, mut m) = manager_units(Platform::Linux, vec![stopped], vec![]);
        m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
        m.fs.constant(Path::new(LOOKUP_UNIT_PATH), LOOKUP_UNIT, false)
            .unwrap();
        lookups(&mut m, vec![unit]);
        let uninstall = owner_plan(&layout, &context, Action::Uninstall).unwrap();
        let ops: Vec<_> = uninstall
            .operations()
            .iter()
            .filter(|op| !matches!(op, Operation::Verify { .. }))
            .cloned()
            .collect();
        assert_eq!(m.execute(&ops), Err(error), "{unit:?}");
        assert_eq!(calls(&m), vec![vec!["query"], vec!["lookup-query"]]);
        for (path, bytes) in [
            (m.layout.artifact(), UNIT),
            (Path::new(LOOKUP_UNIT_PATH), LOOKUP_UNIT),
        ] {
            assert_eq!(m.fs.artifact(path, bytes).unwrap(), Artifact::Identical);
        }
    }
}
/// A lookup PID 1 still runs after its pinned unit file was deleted: no
/// owner operation may act on it by name. Uninstall refuses before any
/// removal, reload or receipt retirement, both at its first check and
/// when the file vanishes after it.
#[test]
fn scripted_absent_on_disk_but_active_lookup_refuses_before_removal_or_retirement() {
    use owner_query::State::{Running, Stopping};
    let stopped = settled_unit(Query::Ours(owner_query::State::Stopped));
    for active in [Running, Stopping] {
        // ExpectLookup: refused right after the first expectation.
        let (_dir, mut m) = manager_units(Platform::Linux, vec![stopped], vec![]);
        m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
        lookups(&mut m, vec![lookup_state(active)]);
        assert_eq!(
            m.execute(&[
                Operation::Expect(owner_query::Expect::NotForeign),
                Operation::ExpectLookup,
                cmd(Platform::Linux, "disable", Gate::Always),
            ]),
            Err(Error::Manager),
            "{active:?}"
        );
        assert_eq!(calls(&m), vec![vec!["query"], vec!["lookup-query"]]);
        // StopLookup, with the file gone after the first check: no stop by
        // name, no removal, no reload and no retirement.
        let (_dir, mut m) = manager_units(Platform::Linux, vec![], vec![Ok(()); 4]);
        m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
        lookups(&mut m, vec![lookup_state(active)]);
        let ops = [
            Operation::StopLookup,
            Operation::RemoveConstant {
                path: m.layout.artifact().into(),
                expected: UNIT,
            },
            Operation::Command {
                program: "/usr/bin/systemctl",
                args: vec!["daemon-reload"],
                when: Gate::Always,
            },
            Operation::RetirePostStop,
        ];
        assert_eq!(m.execute(&ops), Err(Error::Manager), "{active:?}");
        assert_eq!(calls(&m), vec![vec!["lookup-query"]]);
        assert_eq!(
            m.fs.artifact(m.layout.artifact(), UNIT).unwrap(),
            Artifact::Identical
        );
    }
}
#[test]
fn scripted_fresh_gates_skip_and_bootstrap_once() {
    let (_dir, mut m) = manager(
        Platform::Macos,
        vec![Query::Absent, Query::Ours(owner_query::State::Loaded)],
        vec![Ok(())],
    );
    let op = cmd(Platform::Macos, "bootstrap", Gate::NotLoaded);
    m.execute(&[op.clone(), op]).unwrap();
    assert_eq!(m.skipped, 1);
    assert_eq!(
        calls(&m),
        vec![
            vec!["query"],
            vec!["bootstrap", "system", owner_query::PLIST_PATH],
            vec!["query"]
        ]
    );
}
#[test]
fn scripted_halts_on_unknown_foreign_active_and_stop_proof() {
    for (q, error) in [
        (Query::Unknown, Error::Manager),
        (Query::Foreign, Error::Foreign),
        (Query::Ours(owner_query::State::Running), Error::Active),
    ] {
        let (_dir, mut m) = manager(Platform::Linux, vec![q], vec![]);
        assert_eq!(
            m.execute(&[
                Operation::Expect(owner_query::Expect::Installable),
                cmd(Platform::Linux, "disable", Gate::Always)
            ]),
            Err(error)
        );
        assert_eq!(calls(&m), vec![vec!["query"]]);
    }
    for q in [Query::Unknown, Query::Ours(owner_query::State::Running)] {
        let (_dir, mut m) = manager(Platform::Linux, vec![q], vec![Ok(())]);
        m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
        let ops = [
            cmd(Platform::Linux, "stop", Gate::Always),
            Operation::Expect(owner_query::Expect::Unloaded),
            Operation::RemoveConstant {
                path: m.layout.artifact().into(),
                expected: UNIT,
            },
        ];
        assert_eq!(m.execute(&ops), Err(Error::Manager));
        assert_eq!(
            m.fs.artifact(m.layout.artifact(), UNIT).unwrap(),
            Artifact::Identical
        );
        assert_eq!(calls(&m), vec![vec!["stop", "arxd.service"], vec!["query"]]);
    }
}
#[test]
fn scripted_command_failure_halts_suffix_and_allowlist_scanned_first() {
    let (_dir, mut m) = manager(Platform::Linux, vec![], vec![Err(Error::Manager)]);
    let stop = cmd(Platform::Linux, "stop", Gate::Always);
    assert_eq!(
        m.execute(&[stop.clone(), stop.clone()]),
        Err(Error::Manager)
    );
    assert_eq!(calls(&m).len(), 1);
    let (_dir, mut m) = manager(Platform::Linux, vec![], vec![]);
    let forbidden = Operation::EnsureDirectory {
        path: "/outside".into(),
        policy: Policy::PrivateDirectory,
    };
    assert_eq!(m.execute(&[stop, forbidden]), Err(Error::Layout));
    assert!(calls(&m).is_empty());
}
#[test]
fn scripted_constants_check_all_artifacts_and_preserve_installed_choice() {
    let (_dir, mut m) = manager(
        Platform::Linux,
        vec![Query::Ours(owner_query::State::Stopped)],
        vec![],
    );
    m.fs.constant(m.layout.artifact(), UNIT, false).unwrap();
    m.execute(&[Operation::Constant {
        path: DROPIN_PATH.into(),
        bytes: DROPIN,
        when: ConstantGate::UnitAbsent,
    }])
    .unwrap();
    assert_eq!(
        m.fs.artifact(Path::new(DROPIN_PATH), DROPIN).unwrap(),
        Artifact::Absent
    );
    m.fs.constant(Path::new(DROPIN_PATH), b"foreign", false)
        .unwrap();
    assert_eq!(m.status(), Err(Error::Foreign));
}
#[test]
fn ordinary_process_timeout_and_output_bounds() {
    assert_ne!(crate::unix_ffi::effective_uid(), 0);
    let start = Instant::now();
    assert_eq!(
        bounded("/bin/sleep", &["5"], None, Duration::from_millis(100)),
        Err(Error::Manager)
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(
        bounded("/bin/echo", &["1234"], Some(4), Duration::from_secs(1)),
        Err(Error::Manager)
    );
    assert_eq!(
        bounded("/bin/echo", &["1234"], Some(5), Duration::from_secs(1)).unwrap(),
        b"1234\n"
    );
    assert_eq!(
        bounded("/bin/false", &[], None, Duration::from_secs(1)),
        Err(Error::Manager)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn start_submitter_keeps_the_manifest_lock_across_exec() {
    use rustix::fs::{FlockOperation::NonBlockingLockExclusive, flock};
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("manifest");
    let ready = dir.path().join("ready");
    let finish = dir.path().join("finish");
    let holder = std::fs::File::create_new(&manifest).unwrap();
    flock(&holder, NonBlockingLockExclusive).unwrap();
    let stdin = Stdio::from(holder.try_clone().unwrap());
    let second = std::fs::File::open(&manifest).unwrap();
    std::thread::scope(|threads| {
        let child = threads.spawn(|| {
            bounded_with_stdin(
                "/bin/sh",
                &[
                    "-c",
                    "touch \"$1\"; while ! test -e \"$2\"; do sleep 0.01; done",
                    "submitter",
                    ready.to_str().unwrap(),
                    finish.to_str().unwrap(),
                ],
                None,
                Duration::from_secs(5),
                stdin,
            )
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while !ready.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ready.exists());
        drop(holder);
        assert!(flock(&second, NonBlockingLockExclusive).is_err());
        std::fs::File::create_new(&finish).unwrap();
        child.join().unwrap().unwrap();
        flock(&second, NonBlockingLockExclusive).unwrap();
    });
}
#[test]
fn cas_refuses_stale_missing_and_unsafe_existing_objects() {
    let (dir, fs) = fixture();
    fs.directory(Path::new("/config"), 0o700).unwrap();
    let path = Path::new("/config/arxd.json");
    fs.config(path, b"first", &None).unwrap();
    assert!(fs.config(path, b"takeover", &None).is_err());
    assert!(
        fs.config(path, b"takeover", &Some(b"stale".to_vec()))
            .is_err()
    );
    assert_eq!(
        std::fs::read(dir.path().join("config/arxd.json")).unwrap(),
        b"first"
    );
    fs.config(path, b"second", &Some(b"first".to_vec()))
        .unwrap();
    assert_eq!(
        std::fs::read(dir.path().join("config/arxd.json")).unwrap(),
        b"second"
    );
    std::fs::hard_link(
        dir.path().join("config/arxd.json"),
        dir.path().join("alias"),
    )
    .unwrap();
    assert!(
        fs.config(path, b"third", &Some(b"second".to_vec()))
            .is_err()
    );
    assert_eq!(std::fs::read(dir.path().join("alias")).unwrap(), b"second");
}
#[test]
fn no_takeover_of_modes_symlinks_ancestors_or_wrong_identity() {
    let (dir, fs) = fixture();
    fs.directory(Path::new("/private"), 0o700).unwrap();
    fs.constant(Path::new("/unit"), b"fixed", false).unwrap();
    fs.constant(Path::new("/unit"), b"fixed", false).unwrap();
    assert!(fs.constant(Path::new("/unit"), b"other", false).is_err());
    assert!(fs.constant(Path::new("/unit"), b"other", true).is_err());
    std::fs::set_permissions(
        dir.path().join("unit"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert!(fs.constant(Path::new("/unit"), b"fixed", false).is_err());
    assert_eq!(
        std::fs::metadata(dir.path().join("unit")).unwrap().mode() & 0o777,
        0o666
    );
    symlink("private", dir.path().join("link")).unwrap();
    assert!(fs.directory(Path::new("/link/new"), 0o700).is_err());
    std::fs::set_permissions(
        dir.path().join("private"),
        std::fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    assert!(
        fs.config(Path::new("/private/config"), b"x", &None)
            .is_err()
    );
    let wrong = Fs {
        root: fs.root.try_clone().unwrap(),
        uid: fs.uid + 1,
        gid: fs.gid,
    };
    assert!(
        wrong
            .verify(Path::new("/unit"), Policy::BinaryIntegrity, true)
            .is_err()
    );
    assert!(!dir.path().join("private/config").exists());
}
#[test]
fn empty_store_prerequisites_are_private_and_never_replace_state() {
    let (dir, fs) = fixture();
    fs.directory(Path::new("/state"), 0o700).unwrap();
    fs.provision(Path::new("/state")).unwrap();
    fs.provision(Path::new("/state")).unwrap();
    for n in [
        "activity.lock",
        "activity.sqlite3",
        "activity.sqlite3-journal",
    ] {
        let m = std::fs::metadata(dir.path().join("state").join(n)).unwrap();
        assert_eq!(m.mode() & 0o777, 0o600);
        assert_eq!(m.len(), 0);
    }
    std::fs::write(dir.path().join("state/activity.sqlite3"), b"existing state").unwrap();
    assert!(fs.provision(Path::new("/state")).is_err());
    assert_eq!(
        std::fs::read(dir.path().join("state/activity.sqlite3")).unwrap(),
        b"existing state"
    );
}
fn header() -> Vec<u8> {
    let mut h = b"SQLite format 3\0".to_vec();
    h.extend_from_slice(&[0, 0, 1, 1]);
    h
}
#[test]
fn retained_and_partial_state_preserve_existing_objects() {
    for retained in [false, true] {
        for missing in [
            "activity.lock",
            "activity.sqlite3",
            "activity.sqlite3-journal",
        ] {
            let (dir, fs) = fixture();
            fs.directory(Path::new("/state"), 0o700).unwrap();
            let mut before = Vec::new();
            for n in [
                "activity.lock",
                "activity.sqlite3",
                "activity.sqlite3-journal",
            ] {
                if n == missing {
                    continue;
                }
                let bytes = if retained && n == "activity.sqlite3" {
                    header()
                } else if retained && n.ends_with("journal") {
                    b"retained recovery journal".to_vec()
                } else {
                    vec![]
                };
                let (p, leaf) = fs.parent(&Path::new("/state").join(n)).unwrap().unwrap();
                fs.create(&p, &leaf, &bytes, 0o600).unwrap();
                let path = dir.path().join("state").join(n);
                before.push((path.clone(), bytes, std::fs::metadata(path).unwrap()));
            }
            fs.provision(Path::new("/state")).unwrap();
            for (path, bytes, old) in before {
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
                let new = std::fs::metadata(path).unwrap();
                assert_eq!(
                    (new.ino(), new.mode(), new.uid(), new.gid()),
                    (old.ino(), old.mode(), old.uid(), old.gid())
                );
            }
            assert!(dir.path().join("state").join(missing).exists());
        }
    }
}
#[test]
fn unsafe_state_refuses_before_creating_missing_members() {
    for bad in [
        "wal", "shm", "header", "mode", "symlink", "hardlink", "lock", "held",
    ] {
        let (dir, fs) = fixture();
        fs.directory(Path::new("/state"), 0o700).unwrap();
        let base = dir.path().join("state");
        let n = match bad {
            "wal" => "activity.sqlite3-wal",
            "shm" => "activity.sqlite3-shm",
            "lock" | "held" => "activity.lock",
            _ => "activity.sqlite3",
        };
        let (p, leaf) = fs.parent(&Path::new("/state").join(n)).unwrap().unwrap();
        let f = fs
            .create(
                &p,
                &leaf,
                if matches!(bad, "header" | "lock") {
                    b"bad"
                } else {
                    b""
                },
                0o600,
            )
            .unwrap();
        if bad == "mode" {
            std::fs::set_permissions(base.join(n), std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        if bad == "hardlink" {
            std::fs::hard_link(base.join(n), base.join("alias")).unwrap();
        }
        if bad == "symlink" {
            std::fs::remove_file(base.join(n)).unwrap();
            symlink("absent", base.join(n)).unwrap();
        }
        if bad == "held" {
            assert!(crate::unix_ffi::flock(f.as_fd(), libc::LOCK_EX | libc::LOCK_NB).is_ok());
        }
        assert!(fs.provision(Path::new("/state")).is_err(), "{bad}");
        assert!(!base.join("activity.sqlite3-journal").exists());
        if n != "activity.lock" {
            assert!(!base.join("activity.lock").exists());
        }
    }
}
struct FakeResolver;
impl crate::service::config::Resolver for FakeResolver {
    fn account(&self, value: &str) -> Result<crate::service::config::Account, Error> {
        if value != "1001" {
            return Err(Error::AccountMissing);
        }
        Ok(crate::service::config::Account {
            identity: value.into(),
            gid: Some(1001),
            kind: crate::service::config::AccountKind::User,
            administrative: false,
        })
    }
    fn workspace_safe(&self, _: &str) -> Result<bool, Error> {
        panic!("preflight must not observe workspace")
    }
}
#[test]
fn preflight_optional_endpoint_and_static_inventory() {
    let (dir, fs) = fixture();
    let layout = Layout::for_test(Platform::Linux);
    for path in [
        layout.binary().parent().unwrap(),
        layout.config().parent().unwrap(),
        layout.state(),
        layout.endpoint().parent().unwrap().parent().unwrap(),
    ] {
        let mut current = std::path::PathBuf::from("/");
        for part in parts(path).unwrap() {
            current.push(part);
            let mode = if layout.private_dirs().contains(&current) {
                0o700
            } else {
                0o755
            };
            fs.directory(&current, mode).unwrap();
        }
    }
    let config = serde_json::json!({"schema":"arxd-service/1","client":{"identity":"1001"},"build_account":{"name":"missing-builder","identity":"1002","gid":1002},"rights":"standard","workspace":"/work","environment":{"PATH":"/usr/bin"},"limits":{"max_concurrent_runs":1,"memory_bytes":1024,"pids":32},"agents":[{"principal":"test","token_sha256":"a".repeat(64)}],"granted_batch_right":false});
    for (path, bytes, mode) in [
        (layout.config(), serde_json::to_vec(&config).unwrap(), 0o600),
        (layout.binary(), b"binary".to_vec(), 0o755),
    ] {
        let (p, n) = fs.parent(path).unwrap().unwrap();
        fs.create(&p, &n, &bytes, mode).unwrap();
    }
    fs.provision(layout.state()).unwrap();
    assert_eq!(fs.preflight(&layout, &FakeResolver), Ok(()));
    // Each protected prerequisite is required, independently of endpoint absence.
    for path in [
        layout.binary(),
        layout.config(),
        &layout.state().join("activity.lock"),
    ] {
        let actual = dir.path().join(path.strip_prefix("/").unwrap());
        let held = actual.with_extension("fixture-held");
        std::fs::rename(&actual, &held).unwrap();
        assert!(fs.preflight(&layout, &FakeResolver).is_err());
        std::fs::rename(held, actual).unwrap();
    }
    let endpoint = layout.endpoint().parent().unwrap();
    fs.directory(endpoint, 0o755).unwrap();
    assert_eq!(fs.preflight(&layout, &FakeResolver), Ok(()));
    let actual = dir.path().join(endpoint.strip_prefix("/").unwrap());
    std::fs::set_permissions(&actual, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(fs.preflight(&layout, &FakeResolver).is_err());
    assert_eq!(std::fs::metadata(&actual).unwrap().mode() & 0o777, 0o777);
    std::fs::remove_dir(&actual).unwrap();
    symlink("missing", &actual).unwrap();
    assert!(fs.preflight(&layout, &FakeResolver).is_err());
    std::fs::remove_file(&actual).unwrap();
    std::fs::write(&actual, b"file").unwrap();
    assert!(fs.preflight(&layout, &FakeResolver).is_err());
    std::fs::remove_file(&actual).unwrap();
    std::fs::write(
        dir.path()
            .join(layout.state().strip_prefix("/").unwrap())
            .join("activity.sqlite3"),
        b"invalid",
    )
    .unwrap();
    assert!(fs.preflight(&layout, &FakeResolver).is_err());
}
#[test]
fn publisher_and_state_locks_refuse_concurrent_writers() {
    let (dir, fs) = fixture();
    fs.directory(Path::new("/config"), 0o700).unwrap();
    let parent = File::open(dir.path().join("config")).unwrap();
    assert!(crate::unix_ffi::flock(parent.as_fd(), libc::LOCK_EX | libc::LOCK_NB).is_ok());
    assert!(
        fs.config(Path::new("/config/arxd.json"), b"x", &None)
            .is_err()
    );
    assert!(!dir.path().join("config/arxd.json").exists());
    fs.directory(Path::new("/state"), 0o700).unwrap();
    fs.provision(Path::new("/state")).unwrap();
    let lock = File::open(dir.path().join("state/activity.lock")).unwrap();
    lock.try_lock().unwrap();
    assert!(fs.provision(Path::new("/state")).is_err());
    assert_eq!(
        std::fs::metadata(dir.path().join("state/activity.sqlite3"))
            .unwrap()
            .len(),
        0
    );
}
#[test]
fn caller_admin_claim_does_not_grant_native_authority() {
    assert_ne!(
        crate::unix_ffi::effective_uid(),
        0,
        "ordinary-user refusal only"
    );
    let l = Layout::system().unwrap();
    let p = super::super::super::owner_plan::owner_plan(
        &l,
        &super::super::super::owner_plan::OwnerContext {
            admin: true,
            running_binary: l.binary(),
        },
        super::super::super::owner_plan::Action::Start,
    )
    .unwrap();
    assert_eq!(super::super::execute(&p), Err(Error::OwnerRequired));
    assert_eq!(super::super::status(), Err(Error::OwnerRequired));
}
#[test]
fn unsafe_lexical_paths_and_optional_symlinks_refuse() {
    let (dir, fs) = fixture();
    for p in ["relative", "//etc", "/a/../b", "/a/./b", "/a//b", "/a\\b"] {
        assert!(parts(Path::new(p)).is_err());
    }
    assert!(
        fs.verify(Path::new("/missing/child"), Policy::PrivateFile, false)
            .is_ok()
    );
    symlink("missing", dir.path().join("link")).unwrap();
    assert!(
        fs.verify(Path::new("/link/child"), Policy::PrivateFile, false)
            .is_err()
    );
}

mod post_stop;
