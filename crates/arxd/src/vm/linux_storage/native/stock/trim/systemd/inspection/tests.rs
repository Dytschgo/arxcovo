#![forbid(unsafe_code)]

use super::*;

const WORKSPACE: &[u8] = b"/var/lib/arxcovo/test-volume";
const SERVICES: &str = "sshd.service enabled enabled\nsystemd-networkd.service enabled enabled\n";

#[derive(Default)]
struct Fixture<'a> {
    enabled: &'a str,
    active: &'a str,
    jobs: &'a str,
    instances: &'a str,
    units: BTreeMap<&'a str, String>,
}

impl Fixture<'_> {
    fn query(&self, request: Request<'_>) -> String {
        match request {
            Request::Enabled => self.enabled.to_owned(),
            Request::Instances("getty@*.service") => format!(
                "getty@tty1.service loaded active running Getty on tty1\n{}",
                self.instances
            ),
            Request::Timers => self.active.to_owned(),
            Request::Jobs => self.jobs.to_owned(),
            Request::Template("getty@.service") => {
                "[Service]\nExecStart=/usr/bin/agetty\n[Install]\nDefaultInstance=tty1\n".to_owned()
            }
            _ => panic!("unexpected inventory query"),
        }
    }

    fn show(&self, properties: &str, unit: &str) -> Result<String, NativeRefusal> {
        let raw = self.units.get(unit).ok_or(UNKNOWN)?;
        let mut values = raw
            .lines()
            .filter(|line| {
                line.split_once('=')
                    .is_some_and(|(key, _)| properties.split(',').any(|p| p == key))
            })
            .collect::<Vec<_>>();
        let empty: Vec<_> = properties
            .split(',')
            .filter(|key| key.starts_with("Exec") && unit.ends_with(".service"))
            .filter(|key| !values.iter().any(|v| v.starts_with(&format!("{key}="))))
            .map(|key| format!("{key}="))
            .collect();
        values.extend(empty.iter().map(String::as_str));
        Ok(values.join("\n"))
    }

    /// Reuse `snapshot`, which must never list unit files or read a template.
    fn recheck(&self, snapshot: &Snapshot) -> Result<Recheck, NativeRefusal> {
        snapshot.still_holds(
            &|request| {
                assert!(!matches!(request, Request::Enabled | Request::Template(_)));
                Ok(self.query(request))
            },
            &|properties, unit| self.show(properties, unit),
        )
    }

    fn edit(&mut self, unit: &str, from: &str, to: &str) {
        let raw = self.units.get_mut(unit).unwrap();
        assert!(raw.contains(from), "{unit}: {from}");
        *raw = raw.replacen(from, to, 1);
    }

    fn run(
        &self,
        prove: impl Fn(&str, &[&str]) -> Result<(), NativeRefusal>,
    ) -> Result<Snapshot, NativeRefusal> {
        observe(
            &|request| Ok(self.query(request)),
            &|properties, unit| self.show(properties, unit),
            &|id, commands| {
                // Fixtures use the short display form. Production verifies
                // the original typed argv, covered by the bus tests.
                for &(key, value) in commands {
                    for entry in value.split(" } ; ").filter(|s| !s.is_empty()) {
                        let (path, argv) = entry
                            .strip_prefix("{ path=")
                            .and_then(|s| s.split_once(" ; argv[]="))
                            .ok_or(UNKNOWN)?;
                        let argv = argv
                            .trim_end_matches(" }")
                            .strip_suffix(" ;")
                            .ok_or(UNKNOWN)?;
                        let args: Vec<_> = if path == "/bin/sh" {
                            argv.splitn(3, ' ').collect()
                        } else {
                            argv.split_ascii_whitespace().collect()
                        };
                        super::super::properties::timer_command(id, key, path, &args)?;
                    }
                }
                prove(id, &commands.iter().map(|p| p.0).collect::<Vec<_>>())
            },
            WORKSPACE,
        )
    }
}

fn unit(id: &str, aliases: &str, extra: &str) -> String {
    format!(
        "Id={id}\nNames={aliases}\nLoadState=loaded\nNeedDaemonReload=no\n\
        FragmentPath=/usr/lib/systemd/system/{id}\nActiveState=inactive\nDefaultDependencies=yes\n\
        DropInPaths=\nWants=\nRequires=\nBindsTo=\nUpholds=\nOnFailure=\nOnSuccess=\n\
        Conflicts=\nConflictedBy=\nRequiredBy=\nRequisiteOf=\nBoundBy=\nConsistsOf=\nPropagatesStopTo=\n{extra}"
    )
}

fn stock_services() -> Fixture<'static> {
    Fixture {
        enabled: SERVICES,
        units: [
            (
                "sshd.service",
                unit("sshd.service", "sshd.service ssh.service", "Triggers=\nTriggeredBy=\n\
                    ExecStart={ path=/usr/bin/sshd ; argv[]=/usr/bin/sshd -D $SSHD_OPTS ; }\n"),
            ),
            (
                "systemd-networkd.service",
                unit("systemd-networkd.service", "systemd-networkd.service", "Triggers=\nTriggeredBy=\n\
                    ExecStart={ path=/usr/lib/systemd/systemd-networkd ; argv[]=/usr/lib/systemd/systemd-networkd ; }\n"),
            ),
        ].into(),
        ..Fixture::default()
    }
}

#[test]
fn ordinary_enabled_services_pass_without_timer_executable_proof() {
    assert!(
        stock_services()
            .run(|_, _| panic!("ordinary services are outside the timer proof"))
            .is_ok()
    );
    for command in [
        "{ path=/usr/bin/fstrim ; argv[]=/usr/bin/fstrim -a ; }",
        "{ path=/usr/bin/sh ; argv[]=/usr/bin/sh -c fstrim ; }",
        "{ path=/opt/storage ; argv[]=/opt/storage --discard /var/lib/arxcovo/test-volume ; }",
        "{ path=/opt/storage ; argv[]=/opt/storage --discard --all ; }",
        "{ path=/usr/bin/trim ; argv[]=/usr/bin/trim --all ; }",
    ] {
        let mut fixture = stock_services();
        let service = unit(
            "sshd.service",
            "sshd.service",
            &format!("Triggers=\nTriggeredBy=\nExecStart={command}\n"),
        );
        fixture.units.insert("sshd.service", service);
        assert!(fixture.run(|_, _| Ok(())).is_err(), "{command}");
    }
}

#[test]
fn resolves_an_ordinary_enabled_template_to_its_default_instance() {
    let mut fixture = stock_services();
    fixture.enabled = "getty@.service enabled enabled\nsshd.service enabled enabled\n";
    fixture.units.insert(
        "getty@tty1.service", unit("getty@tty1.service", "getty@tty1.service",
            "Triggers=\nTriggeredBy=\nExecStart={ path=/usr/bin/agetty ; argv[]=/usr/bin/agetty tty1 ; }\n"),
    );
    assert!(
        fixture
            .run(|_, _| panic!("getty is an ordinary service"))
            .is_ok()
    );
    fixture.units.remove("getty@tty1.service");
    assert!(fixture.run(|_, _| Ok(())).is_err());
}

#[test]
fn a_new_or_vanished_template_instance_ends_the_snapshot_reuse() {
    let mut fixture = stock_services();
    fixture.enabled = "getty@.service enabled enabled\n";
    for (name, command) in [
        ("getty@tty1.service", "/usr/bin/agetty"),
        ("getty@tty2.service", "/usr/bin/fstrim"),
    ] {
        fixture.units.insert(
            name,
            unit(
                name,
                name,
                &format!("Triggers=\nTriggeredBy=\nExecStart={{ path={command} ; argv[]={command} tty ; }}\n"),
            ),
        );
    }
    let snapshot = fixture.run(|_, _| Ok(())).unwrap();
    assert_eq!(fixture.recheck(&snapshot), Ok(Recheck::Valid));
    fixture.instances = "getty@tty2.service loaded active running Getty on tty2\n";
    assert_eq!(fixture.recheck(&snapshot), Ok(Recheck::Changed));
    assert!(fixture.run(|_, _| Ok(())).is_err());
    fixture.edit(
        "getty@tty2.service",
        "path=/usr/bin/fstrim",
        "path=/usr/bin/agetty",
    );
    fixture.edit(
        "getty@tty2.service",
        "argv[]=/usr/bin/fstrim",
        "argv[]=/usr/bin/agetty",
    );
    let snapshot = fixture.run(|_, _| Ok(())).unwrap();
    assert_eq!(fixture.recheck(&snapshot), Ok(Recheck::Valid));
    fixture.instances = "";
    assert_eq!(fixture.recheck(&snapshot), Ok(Recheck::Changed));
}

#[test]
fn ordinary_service_can_read_the_workspace_but_cannot_trim_it() {
    let mut fixture = stock_services();
    for (argument, allowed) in [("--read-only", true), ("--discard", false), ("trim", false)] {
        fixture.units.insert(
            "sshd.service",
            unit(
                "sshd.service",
                "sshd.service",
                &format!("Triggers=\nTriggeredBy=\nExecStart={{ path=/opt/inventory ; argv[]=/opt/inventory {argument} /var/lib/arxcovo/test-volume ; }}\n"),
            ),
        );
        assert_eq!(fixture.run(|_, _| Ok(())).is_ok(), allowed, "{argument}");
    }
}

#[test]
fn ordinary_service_keeps_operands_and_actions_in_their_own_command() {
    let mut fixture = stock_services();
    let service = unit(
        "sshd.service",
        "sshd.service",
        "Triggers=\nTriggeredBy=\n\
        ExecStart={ path=/usr/bin/stat ; argv[]=/usr/bin/stat /var/lib/arxcovo/test-volume ; } ; \
        { path=/usr/bin/printf ; argv[]=/usr/bin/printf discard ; }\n",
    );
    fixture.units.insert("sshd.service", service.clone());
    assert!(fixture.run(|_, _| Ok(())).is_ok());
    fixture.units.insert(
        "sshd.service",
        service.replace(
            "argv[]=/usr/bin/printf discard",
            "argv[]=/usr/bin/printf discard /var/lib/arxcovo/test-volume",
        ),
    );
    assert!(fixture.run(|_, _| Ok(())).is_err());
}

#[test]
fn ordinary_service_rejects_discard_in_mount_option_lists() {
    let mut fixture = stock_services();
    for (options, allowed) in [
        ("-o remount,discard", false),
        ("-oremount,discard", false),
        ("-o remount,discard=sync", false),
        ("-o remount,nodiscard", true),
        ("-oremount,nodiscard", true),
    ] {
        fixture.units.insert(
            "sshd.service",
            unit(
                "sshd.service",
                "sshd.service",
                &format!("Triggers=\nTriggeredBy=\nExecStart={{ path=/usr/bin/mount ; argv[]=/usr/bin/mount {options} /var/lib/arxcovo/test-volume ; }}\n"),
            ),
        );
        assert_eq!(fixture.run(|_, _| Ok(())).is_ok(), allowed, "{options}");
    }
}

#[test]
fn ordinary_service_handles_grouped_mount_options_and_the_end_of_options() {
    let mut fixture = stock_services();
    let cases = [
        ("-vo remount,discard", false),
        ("-voremount,discard", false),
        ("-vo remount,nodiscard", true),
        ("-voremount,nodiscard", true),
        ("--options remount,discard", false),
        ("--options=remount,discard", false),
        ("--options remount,nodiscard", true),
        ("--options=remount,nodiscard", true),
        ("-vr -t auto", true),
        ("-vLvol,discard", true),
        ("-vt auto -vo remount,discard", false),
        ("-- -vo remount,discard", true),
        ("-- --options=discard", true),
    ];
    let results = cases.map(|(options, _)| {
        fixture.units.insert(
            "sshd.service",
            unit(
                "sshd.service",
                "sshd.service",
                &format!("Triggers=\nTriggeredBy=\nExecStart={{ path=/usr/bin/mount ; argv[]=/usr/bin/mount {options} /var/lib/arxcovo/test-volume ; }}\n"),
            ),
        );
        (options, fixture.run(|_, _| Ok(())).is_ok())
    });
    assert_eq!(results, cases);
}

#[test]
fn rejects_explicit_trim_across_reload_commands() {
    for property in ["ExecReload", "ExecReloadPost"] {
        let mut fixture = stock_services();
        fixture.units.insert(
            "sshd.service",
            unit(
                "sshd.service",
                "sshd.service",
                &format!("Triggers=\nTriggeredBy=\n{property}={{ path=/usr/bin/fstrim ; argv[]=/usr/bin/fstrim -a ; }}\n"),
            ),
        );
        assert!(fixture.run(|_, _| Ok(())).is_err(), "{property}");
    }
}

fn arch_timers() -> Fixture<'static> {
    let mut fixture = stock_services();
    fixture.enabled = "man-db.timer enabled enabled\n";
    fixture.active = "systemd-tmpfiles-clean.timer loaded active waiting\n\
        shadow.timer loaded active waiting\nman-db.timer loaded active waiting\n";
    for (timer, service, commands) in [
        (
            "systemd-tmpfiles-clean.timer",
            "systemd-tmpfiles-clean.service",
            "{ path=systemd-tmpfiles ; argv[]=systemd-tmpfiles --clean ; }",
        ),
        (
            "shadow.timer",
            "shadow.service",
            "{ path=/bin/sh ; argv[]=/bin/sh -c /usr/bin/pwck -qr || r=1; /usr/bin/grpck -r && exit $r ; }",
        ),
        (
            "man-db.timer",
            "man-db.service",
            "{ path=/usr/bin/install ; argv[]=/usr/bin/install -d -o root -g root -m 0755 /var/cache/man ; } ; \
             { path=/usr/bin/mandb ; argv[]=/usr/bin/mandb --quiet ; }",
        ),
    ] {
        let timer_data = unit(
            timer,
            timer,
            &format!("Unit=\nTriggers={service}\nTriggeredBy=\n"),
        )
        .replace("ActiveState=inactive", "ActiveState=active")
        .replace("Requires=\n", "Requires=sysinit.target\n")
        .replace("Conflicts=\n", "Conflicts=shutdown.target\n");
        fixture.units.insert(timer, timer_data);
        let service_data = unit(
            service,
            service,
            &format!("Triggers=\nTriggeredBy={timer}\nExecStart={commands}\n"),
        );
        let service_data = if service == "systemd-tmpfiles-clean.service" {
            service_data
                .replace("DefaultDependencies=yes", "DefaultDependencies=no")
                .replace(
                    "Conflicts=\n",
                    "Conflicts=shutdown.target initrd-switch-root.target\n",
                )
        } else {
            service_data
                .replace(
                    "Requires=\n",
                    "Requires=sysinit.target system.slice -.mount\n",
                )
                .replace("Wants=\n", "Wants=tmp.mount\n")
                .replace("Conflicts=\n", "Conflicts=shutdown.target\n")
        };
        fixture.units.insert(service, service_data);
    }
    for name in ["shutdown.target", "initrd-switch-root.target"] {
        fixture
            .units
            .insert(name, unit(name, name, "Triggers=\nTriggeredBy=\n"));
    }
    for name in ["system.slice", "-.mount", "tmp.mount"] {
        fixture.units.insert(
            name,
            unit(name, name, "Triggers=\nTriggeredBy=\n")
                .replace("ActiveState=inactive", "ActiveState=active")
                .replace("Requires=\n", "Requires=unrelated.target\n"),
        );
    }
    let slice = fixture.units.get_mut("system.slice").unwrap();
    *slice = slice.replace(
        "RequiredBy=\n",
        "RequiredBy=fstrim.service man-db.service\n",
    );
    fixture
}

#[test]
fn arch_timers_check_effective_commands_without_restarting_base_units() {
    let fixture = arch_timers();
    let snapshot = fixture.run(|_, _| Ok(())).unwrap();
    for name in [
        "systemd-tmpfiles-clean.service",
        "shadow.service",
        "man-db.service",
    ] {
        assert!(snapshot.units.contains_key(name));
    }
    assert!(!snapshot.units.contains_key("sysinit.target"));
    assert!(!snapshot.units.contains_key("unrelated.target"));

    for (name, from, to) in [
        (
            "man-db.service",
            "DefaultDependencies=yes",
            "DefaultDependencies=no",
        ),
        (
            "man-db.service",
            "Wants=tmp.mount",
            "Wants=tmp.mount missing.service",
        ),
        (
            "man-db.service",
            "ActiveState=inactive",
            "ActiveState=unknown",
        ),
        ("tmp.mount", "ActiveState=active", "ActiveState=inactive"),
        (
            "shadow.service",
            "FragmentPath=/usr/lib/systemd/system/shadow.service",
            "FragmentPath=",
        ),
        (
            "shadow.service",
            "NeedDaemonReload=no",
            "NeedDaemonReload=yes",
        ),
        ("shadow.service", "exit $r", "exit $r; /opt/extra"),
        ("man-db.service", "--quiet", "--quiet --all"),
    ] {
        let mut fixture = arch_timers();
        let raw = fixture.units.get_mut(name).unwrap();
        *raw = raw.replace(from, to);
        assert!(fixture.run(|_, _| Ok(())).is_err(), "{name} {to}");
    }
}

#[test]
fn snapshot_reuse_depends_on_every_live_state_that_shaped_the_walk() {
    let snapshot = arch_timers().run(|_, _| Ok(())).unwrap();
    assert_eq!(arch_timers().recheck(&snapshot), Ok(Recheck::Valid));
    for (unit, from, to) in [
        // Skipped because they were active.
        ("system.slice", "ActiveState=active", "ActiveState=inactive"),
        ("tmp.mount", "ActiveState=active", "ActiveState=failed"),
        ("-.mount", "ActiveState=active", "ActiveState=deactivating"),
        // Reverse edges PID 1 adds when it loads the unit declaring them.
        (
            "man-db.service",
            "ConflictedBy=",
            "ConflictedBy=late.service",
        ),
        ("shadow.service", "TriggeredBy=", "TriggeredBy=late.timer "),
        (
            "initrd-switch-root.target",
            "BoundBy=",
            "BoundBy=late.service",
        ),
        (
            "shadow.timer",
            "NeedDaemonReload=no",
            "NeedDaemonReload=yes",
        ),
    ] {
        let mut fixture = arch_timers();
        fixture.edit(unit, from, to);
        assert_eq!(
            fixture.recheck(&snapshot),
            Ok(Recheck::Changed),
            "{unit}: {to}"
        );
        // An answer that fails, misses the property or is malformed is no change.
        let mut fixture = arch_timers();
        fixture.units.remove(unit);
        assert_eq!(fixture.recheck(&snapshot), Err(UNKNOWN), "{unit}: failed");
        let mut fixture = arch_timers();
        let key = from.split_once('=').unwrap().0;
        fixture.edit(unit, &format!("\n{key}="), &format!("\nX{key}="));
        assert_eq!(fixture.recheck(&snapshot), Err(UNKNOWN), "{unit}: no {key}");
        if key == "ActiveState" {
            let mut fixture = arch_timers();
            fixture.edit(unit, from, "ActiveState=unknown");
            assert_eq!(fixture.recheck(&snapshot), Err(UNKNOWN), "{unit}: unknown");
        }
    }
    // A bad identity, scalar or list entry is neither valid nor a change, even
    // next to a real one. Each list below is empty in the snapshot.
    for (unit, from, to) in [
        ("system.slice", "Id=system.slice", "Id="),
        ("system.slice", "Id=system.slice", "Id=user.slice"),
        ("system.slice", "Id=system.slice", "Id= system.slice "),
        ("man-db.service", "Id=man-db.service", "Id="),
        ("man-db.service", "Id=man-db.service", "Id=shadow.service"),
        ("man-db.service", "Id=man-db.service", "Id=man-db.service "),
        ("system.slice", "ActiveState=active", "ActiveState= active"),
        ("system.slice", "ActiveState=active", "ActiveState="),
        ("man-db.service", "LoadState=loaded", "LoadState= loaded "),
        ("man-db.service", "LoadState=loaded", "LoadState="),
        ("man-db.service", "LoadState=loaded", "LoadState=other"),
        ("man-db.service", "NeedDaemonReload=no", "NeedDaemonReload="),
        ("man-db.service", "BoundBy=", "BoundBy= late.service"),
        ("man-db.service", "BoundBy=", "BoundBy=a.service  b.service"),
        ("man-db.service", "BoundBy=", "BoundBy=late"),
    ] {
        for changed in [false, true] {
            let mut fixture = arch_timers();
            fixture.edit(unit, from, to);
            if changed && unit == "man-db.service" {
                fixture.edit(unit, "ConflictedBy=", "ConflictedBy=late.service");
            }
            assert_eq!(fixture.recheck(&snapshot), Err(UNKNOWN), "{unit}: {to:?}");
        }
    }
    let mut fixture = arch_timers();
    fixture.edit("man-db.service", "LoadState=loaded", "LoadState=masked");
    assert_eq!(fixture.recheck(&snapshot), Ok(Recheck::Changed));
    // The root slice is a unit too, so a new edge to it is a real change.
    let mut fixture = arch_timers();
    fixture.edit("man-db.service", "BoundBy=", "BoundBy=-.slice");
    assert_eq!(fixture.recheck(&snapshot), Ok(Recheck::Changed));
    // The order of a dependency list, and a followed service that starts
    // running, do not add anything to the walk.
    let mut fixture = arch_timers();
    fixture.edit(
        "man-db.service",
        "Requires=sysinit.target system.slice",
        "Requires=system.slice sysinit.target",
    );
    fixture.edit(
        "shadow.service",
        "ActiveState=inactive",
        "ActiveState=active",
    );
    assert_eq!(fixture.recheck(&snapshot), Ok(Recheck::Valid));
}

#[test]
fn active_arch_maintenance_timers_require_proof_for_both_canonical_services() {
    let mut fixture = stock_services();
    fixture.enabled = "archlinux-keyring-wkd-sync.timer enabled enabled\nplocate-updatedb.timer enabled enabled\n";
    fixture.active = "archlinux-keyring-wkd-sync.timer loaded active waiting\nplocate-updatedb.timer loaded active waiting\n";
    let cases = [
        (
            "archlinux-keyring-wkd-sync.timer",
            "archlinux-keyring-wkd-sync.service",
            "/usr/bin/archlinux-keyring-wkd-sync",
            "",
        ),
        (
            "plocate-updatedb.timer",
            "plocate-updatedb.service",
            "/usr/bin/updatedb",
            " --prune-bind-mounts=no --add-prunepaths=/.snapshots",
        ),
    ];
    for (timer, service, program, args) in cases {
        fixture.units.insert(
            timer,
            unit(
                timer,
                timer,
                &format!("Unit=\nTriggers={service}\nTriggeredBy=\n"),
            )
            .replace("ActiveState=inactive", "ActiveState=active"),
        );
        fixture.units.insert(
            service,
            unit(
                service,
                service,
                &format!(
                    "Triggers=\nTriggeredBy={timer}\nExecStart={{ path={program} ; argv[]={program}{args} ; }}\n"
                ),
            )
            // An active timer target must still be verified.
            .replace("ActiveState=inactive", "ActiveState=active"),
        );
    }
    let verified = std::cell::RefCell::new(Vec::new());
    assert!(
        fixture
            .run(|name, keys| {
                assert_eq!(keys, ACTIVATION_COMMANDS);
                verified.borrow_mut().push(name.to_owned());
                Ok(())
            })
            .is_ok()
    );
    let expected = cases.map(|(_, service, _, _)| service.to_owned());
    assert_eq!(verified.into_inner(), expected);

    for (_, service, _, _) in cases {
        assert!(matches!(
            fixture.run(|name, _| if name == service {
                Err(UNKNOWN)
            } else {
                Ok(())
            }),
            Err(UNKNOWN)
        ));
        let original = fixture.units[service].clone();
        fixture
            .units
            .insert(service, original.replace("ExecStart=", "ExecStartPre="));
        assert!(matches!(fixture.run(|_, _| Ok(())), Err(UNKNOWN)));
        fixture.units.insert(service, original);
    }
}

#[test]
fn active_timers_still_resolve_the_trigger_and_reject_wrappers_and_trim() {
    for (path, arguments) in [
        ("/usr/bin/fstrim", "--all"),
        ("/usr/bin/sh", "-c /opt/maintenance"),
        ("/opt/maintenance", ""),
        ("/usr/bin/env", "systemd-tmpfiles --clean"),
        ("/usr/bin/discard", "--all"),
        ("/opt/storage", "--trim /var/lib/arxcovo/test-volume"),
    ] {
        let mut fixture = arch_timers();
        let raw = fixture
            .units
            .get_mut("systemd-tmpfiles-clean.service")
            .unwrap();
        *raw = raw.replace(
            "path=systemd-tmpfiles ; argv[]=systemd-tmpfiles --clean",
            &format!("path={path} ; argv[]={path} {arguments}"),
        );
        assert!(fixture.run(|_, _| Ok(())).is_err(), "{path}");
    }
    let mut fixture = arch_timers();
    fixture.units.remove("man-db.service");
    assert!(fixture.run(|_, _| Ok(())).is_err());
    let mut fixture = arch_timers();
    let timer = fixture.units.get_mut("man-db.timer").unwrap();
    *timer = timer.replace(
        "Unit=\nTriggers=man-db.service",
        "Unit=fstrim.service\nTriggers=fstrim.service",
    );
    assert!(fixture.run(|_, _| Ok(())).is_err());
}

#[test]
fn active_timer_target_still_pulls_in_inactive_dependencies() {
    let mut fixture = arch_timers();
    let service = fixture.units.get_mut("man-db.service").unwrap();
    *service = service
        .replace("ActiveState=inactive", "ActiveState=active")
        .replace("Wants=tmp.mount", "Wants=extra.service");
    fixture.units.insert(
        "extra.service",
        unit(
            "extra.service",
            "extra.service",
            "Triggers=\nTriggeredBy=\nExecStart={ path=/usr/bin/true ; argv[]=/usr/bin/true ; }\n",
        ),
    );
    let snapshot = fixture.run(|_, _| Ok(())).unwrap();
    assert!(snapshot.units.contains_key("extra.service"));
    assert!(!snapshot.units.contains_key("sysinit.target"));

    let extra = fixture.units.get_mut("extra.service").unwrap();
    *extra = extra.replace("/usr/bin/true", "/opt/task");
    assert!(fixture.run(|_, _| Ok(())).is_err());
}

#[test]
fn newly_started_dependencies_must_have_transparent_commands() {
    let mut fixture = arch_timers();
    let service = fixture.units.get_mut("man-db.service").unwrap();
    *service = service.replace("Wants=tmp.mount", "Wants=extra.service");
    let extra = unit(
        "extra.service",
        "extra.service",
        "Triggers=\nTriggeredBy=\nExecStart={ path=/usr/bin/systemd-tmpfiles ; argv[]=/usr/bin/systemd-tmpfiles --clean ; }\n",
    );
    fixture.units.insert("extra.service", extra.clone());
    assert!(fixture.run(|_, _| Ok(())).is_ok());
    let opaque = extra.replace("/usr/bin/systemd-tmpfiles", "/opt/task");
    fixture.units.insert("extra.service", opaque.clone());
    assert!(fixture.run(|_, _| Ok(())).is_err());
    fixture.units.insert(
        "extra.service",
        opaque.replace("ActiveState=inactive", "ActiveState=active"),
    );
    assert!(fixture.run(|_, _| Ok(())).is_ok());
    fixture.units.insert(
        "extra.service",
        extra
            .replace("/usr/bin/systemd-tmpfiles", "/opt/storage")
            .replace("--clean", "--discard --all"),
    );
    assert!(fixture.run(|_, _| Ok(())).is_err());
}

fn scheduled_fixture(active: &'static str, jobs: &'static str, service: &str) -> Fixture<'static> {
    let mut fixture = stock_services();
    fixture.active = active;
    fixture.jobs = jobs;
    fixture.units.insert(
        "sweep.timer",
        unit(
            "sweep.timer",
            "sweep.timer",
            "Unit=timer-alias.service\nTriggers=sweep.service\nTriggeredBy=\n",
        ),
    );
    for name in ["timer-alias.service", "sweep.service"] {
        fixture.units.insert(
            name,
            unit(
                "sweep.service",
                "sweep.service timer-alias.service",
                &format!(
                    "Triggers=\nTriggeredBy=sweep.timer\n\
                    ExecStop={{ path=/usr/bin/true ; argv[]=/usr/bin/true ; }}\n{service}"
                ),
            ),
        );
    }
    fixture
}

#[test]
fn checks_disabled_but_active_activating_and_pending_transient_timers() {
    for (active, jobs) in [
        ("sweep.timer loaded active waiting A disabled timer\n", ""),
        (
            "sweep.timer loaded activating waiting A starting timer\n",
            "",
        ),
        ("", "42 sweep.timer start waiting\n"),
        ("", "43 sweep.service start running\n"),
    ] {
        let clean = scheduled_fixture(active, jobs, "");
        assert!(
            clean
                .run(|resolved, properties| {
                    assert_eq!(resolved, "sweep.service");
                    assert_eq!(properties, ACTIVATION_COMMANDS);
                    Ok(())
                })
                .is_ok()
        );
        assert!(clean.run(|_, _| Err(UNKNOWN)).is_err());
        for command in [
            "ExecStart={ path=/usr/bin/fstrim ; argv[]=/usr/bin/fstrim -a ; }\n",
            "ExecStart={ path=/usr/bin/sh ; argv[]=/usr/bin/sh -c /opt/trim ; }\n",
            "ExecStart={ path=/opt/process ; argv[]=/opt/process ; }\n",
            "ExecStartPre={ path=/opt/process ; argv[]=/opt/process ; }\n",
            "ExecReload={ path=/opt/process ; argv[]=/opt/process ; }\n",
            "ExecReloadPost={ path=/opt/process ; argv[]=/opt/process ; }\n",
        ] {
            let fixture = scheduled_fixture(active, jobs, command);
            assert!(fixture.run(|_, _| Ok(())).is_err(), "{command}");
        }
    }
}

#[test]
fn proves_the_timer_dependency_closure_even_for_disabled_units() {
    for dependency in [
        "Wants",
        "Requires",
        "BindsTo",
        "Upholds",
        "OnSuccess",
        "OnFailure",
        "Triggers",
    ] {
        let mut fixture = scheduled_fixture("sweep.timer loaded active waiting Sweep\n", "", "");
        for name in ["timer-alias.service", "sweep.service"] {
            let target = fixture.units.get_mut(name).unwrap();
            *target = target.replacen(
                &format!("{dependency}=\n"),
                &format!("{dependency}=collect.target\n"),
                1,
            );
        }
        fixture.units.insert(
            "collect.target",
            unit(
                "collect.target",
                "collect.target",
                "Triggers=\nTriggeredBy=\n",
            )
            .replace("Requires=\n", "Requires=sweep.service collect.service\n"),
        );
        let collector = unit(
            "collect.service",
            "collect.service",
            "Triggers=\nTriggeredBy=\n",
        );
        assert!(
            fixture.run(|_, _| Ok(())).is_err(),
            "missing unit via {dependency}"
        );
        fixture.units.insert("collect.service", collector.clone());
        assert!(
            fixture.run(|_, _| Ok(())).is_ok(),
            "safe cycle via {dependency}"
        );
        for action in ["/usr/bin/fstrim", "/opt/opaque-collector"] {
            fixture.units.insert(
                "collect.service",
                format!("{collector}ExecStart={{ path={action} ; argv[]={action} ; }}\n"),
            );
            assert!(
                fixture.run(|_, _| Ok(())).is_err(),
                "{dependency} with {action}"
            );
        }
    }
}

#[test]
fn timer_conflicts_include_stop_hooks_and_their_completion_units() {
    for (forward, reverse) in [("Conflicts", "ConflictedBy"), ("ConflictedBy", "Conflicts")] {
        let mut fixture = scheduled_fixture("sweep.timer loaded active waiting Sweep\n", "", "");
        for name in ["timer-alias.service", "sweep.service"] {
            let target = fixture.units.get_mut(name).unwrap();
            *target = target.replace(
                &format!("{forward}=\n"),
                &format!("{forward}=cleanup.service\n"),
            );
        }
        let cleanup = unit(
            "cleanup.service",
            "cleanup.service",
            "Triggers=\nTriggeredBy=\nExecStart={ path=/opt/opaque-start ; argv[]=/opt/opaque-start ; }\n",
        )
        .replace(&format!("{reverse}=\n"), &format!("{reverse}=sweep.service\n"));
        fixture.units.insert("cleanup.service", cleanup.clone());
        assert!(
            fixture
                .run(|name, properties| {
                    if name == "cleanup.service" {
                        assert_eq!(properties, ["ExecStop", "ExecStopPost"]);
                    } else {
                        assert_eq!(properties, ACTIVATION_COMMANDS);
                    }
                    Ok(())
                })
                .is_ok(),
            "safe stop via {forward}"
        );
        assert!(
            fixture
                .run(|name, _| if name == "cleanup.service" {
                    Err(UNKNOWN)
                } else {
                    Ok(())
                })
                .is_err()
        );
        for (hook, command) in [
            ("ExecStop", "/usr/bin/fstrim"),
            ("ExecStop", "/opt/opaque-stop"),
            ("ExecStopPost", "/opt/opaque-post"),
        ] {
            fixture.units.insert(
                "cleanup.service",
                format!("{cleanup}{hook}={{ path={command} ; argv[]={command} ; }}\n"),
            );
            assert!(
                fixture.run(|_, _| Ok(())).is_err(),
                "{forward} {hook} {command}"
            );
        }
        for property in [
            "OnSuccess",
            "OnFailure",
            "PropagatesStopTo",
            "ConsistsOf",
            "RequiredBy",
            "RequisiteOf",
            "BoundBy",
        ] {
            fixture.units.insert(
                "cleanup.service",
                cleanup.replace(
                    &format!("{property}=\n"),
                    &format!("{property}=unresolved.service\n"),
                ),
            );
            assert!(fixture.run(|_, _| Ok(())).is_err(), "{forward} {property}");
        }
        fixture.units.remove("cleanup.service");
        assert!(fixture.run(|_, _| Ok(())).is_err(), "unresolved {forward}");
    }
}

#[test]
fn shutdown_conflicts_allow_only_verified_inactive_stock_trim_units() {
    let mut fixture = scheduled_fixture("sweep.timer loaded active waiting Sweep\n", "", "");
    for name in ["sweep.service", "timer-alias.service"] {
        let service = fixture.units.get_mut(name).unwrap();
        *service = service.replace("Wants=\n", "Wants=shutdown.target\n");
    }
    fixture.units.insert(
        "shutdown.target",
        unit(
            "shutdown.target",
            "shutdown.target",
            "Triggers=\nTriggeredBy=\n",
        )
        .replace(
            "ConflictedBy=\n",
            "ConflictedBy=fstrim.timer cleanup.service\n",
        )
        .replace("Conflicts=\n", "Conflicts=fstrim.service\n"),
    );
    let cleanup = unit(
        "cleanup.service",
        "cleanup.service",
        "Triggers=\nTriggeredBy=\n",
    );
    let stock_units = ["fstrim.timer", "fstrim.service"];
    let state = |id, file, active| {
        unit(id, id, &format!("UnitFileState={file}\n"))
            .replace("ActiveState=inactive", &format!("ActiveState={active}"))
    };
    for id in stock_units {
        fixture.units.insert(id, state(id, "disabled", "inactive"));
    }
    fixture.units.insert("cleanup.service", cleanup.clone());
    for id in stock_units {
        for (file, active) in [
            ("disabled", "active"),
            ("disabled", "activating"),
            ("enabled", "inactive"),
        ] {
            fixture.units.insert(id, state(id, file, active));
            assert!(fixture.run(|_, _| Ok(())).is_err(), "{id} {file} {active}");
        }
        fixture.units.insert(id, state(id, "disabled", "inactive"));
    }
    for command in ["/usr/bin/fstrim", "/opt/opaque-stop"] {
        fixture.units.insert(
            "cleanup.service",
            format!("{cleanup}ExecStop={{ path={command} ; argv[]={command} ; }}\n"),
        );
        assert!(fixture.run(|_, _| Ok(())).is_err(), "{command}");
    }
    fixture.units.insert("cleanup.service", cleanup);
    let stock_service = fixture.units.get_mut("fstrim.service").unwrap();
    stock_service.push_str("ExecStart={ path=/usr/bin/fstrim ; argv[]=/usr/bin/fstrim -a ; }\n");
    let stock_timer = state("fstrim.timer", "disabled", "inactive");
    fixture.units.insert(
        "fstrim.timer",
        stock_timer.replace("PropagatesStopTo=\n", "PropagatesStopTo=opaque.service\n"),
    );
    fixture.units.insert(
        "opaque.service",
        unit(
            "opaque.service",
            "opaque.service",
            "Triggers=\nTriggeredBy=\n\
            ExecStopPost={ path=/opt/opaque-stop ; argv[]=/opt/opaque-stop ; }\n",
        ),
    );
    assert!(fixture.run(|_, _| Ok(())).is_err());
    fixture.units.insert("fstrim.timer", stock_timer);
    assert!(fixture.run(|_, _| Ok(())).is_ok());
}

#[test]
fn enabled_timer_files_and_changed_or_incomplete_job_state_are_observable() {
    let mut fixture = scheduled_fixture("", "", "");
    fixture.enabled = "sweep.timer enabled-runtime -\nsshd.service enabled enabled\n";
    assert!(fixture.run(|_, _| Ok(())).is_ok());
    fixture.jobs = "42 sweep.timer start waiting\n";
    let before = fixture.run(|_, _| Ok(())).unwrap();
    fixture.jobs = "42 sweep.timer start running\n";
    assert!(before != fixture.run(|_, _| Ok(())).unwrap());
    fixture.jobs = "42 fstrim.service start waiting\n";
    assert!(fixture.run(|_, _| Ok(())).is_err());
    fixture.jobs = "42 sweep.timer start\n";
    assert!(fixture.run(|_, _| Ok(())).is_err());
    fixture.jobs = "";
    fixture.units.remove("timer-alias.service");
    assert!(fixture.run(|_, _| Ok(())).is_err());
}

#[test]
fn local_mount_wrapper_cannot_use_stock_mount_grammar() {
    let mut fixture = stock_services();
    fixture.units.insert(
        "sshd.service",
        unit(
            "sshd.service",
            "sshd.service",
            "Triggers=\nTriggeredBy=\nExecStart={ path=/usr/local/bin/mount ; argv[]=/usr/local/bin/mount --discard /var/lib/arxcovo/test-volume ; }\n",
        ),
    );
    assert!(fixture.run(|_, _| Ok(())).is_err());
}

#[test]
fn enabled_timer_checks_default_service_and_rejects_missing_or_opaque_commands() {
    let mut fixture = scheduled_fixture("", "", "");
    fixture.enabled = "sweep.timer enabled enabled\n";
    let timer = fixture.units.get_mut("sweep.timer").unwrap();
    *timer = timer.replace("Unit=timer-alias.service", "Unit=");
    assert!(fixture.run(|_, _| Ok(())).is_ok());
    let mut target = fixture.units.remove("sweep.service").unwrap();
    assert!(fixture.run(|_, _| Ok(())).is_err());
    target.push_str("ExecStart={ path=/opt/wrapper ; argv[]=/opt/wrapper ; }\n");
    fixture.units.insert("sweep.service", target);
    assert!(fixture.run(|_, _| Ok(())).is_err());
}

#[test]
fn any_failed_inventory_query_refuses() {
    for failing in [Request::Enabled, Request::Timers, Request::Jobs] {
        assert!(
            observe(
                &|request| if request == failing {
                    Err(UNKNOWN)
                } else {
                    Ok(String::new())
                },
                &|_, _| panic!(),
                &|_, _| panic!(),
                WORKSPACE
            )
            .is_err()
        );
    }
}
