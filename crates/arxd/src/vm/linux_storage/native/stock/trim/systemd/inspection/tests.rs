#![forbid(unsafe_code)]

use super::*;

const WORKSPACE: &[u8] = b"/var/lib/arxcovo/test-volume";
const SERVICES: &str = "sshd.service enabled enabled\nsystemd-networkd.service enabled enabled\n";

#[derive(Default)]
struct Fixture<'a> {
    enabled: &'a str,
    active: &'a str,
    jobs: &'a str,
    units: BTreeMap<&'a str, String>,
}

impl Fixture<'_> {
    fn run(
        &self,
        prove: impl Fn(&str, &[&str]) -> Result<(), NativeRefusal>,
    ) -> Result<Snapshot, NativeRefusal> {
        observe(
            &|args| match args.first().copied() {
                Some("list-unit-files") => Ok(self.enabled.to_owned()),
                Some("list-units") if args.contains(&"getty@*.service") => {
                    Ok("getty@tty1.service loaded active running Getty on tty1\n".to_owned())
                }
                Some("list-units") => Ok(self.active.to_owned()),
                Some("list-jobs") => Ok(self.jobs.to_owned()),
                Some("cat") if args.last() == Some(&"getty@.service") => Ok(
                    "[Service]\nExecStart=/usr/bin/agetty\n[Install]\nDefaultInstance=tty1\n"
                        .to_owned(),
                ),
                _ => panic!("unexpected inventory query"),
            },
            &|properties, unit| {
                let raw = self.units.get(unit).ok_or(UNKNOWN)?;
                Ok(raw
                    .lines()
                    .filter(|line| {
                        line.split_once('=')
                            .is_some_and(|(key, _)| properties.split(',').any(|p| p == key))
                    })
                    .collect::<Vec<_>>()
                    .join("\n"))
            },
            &prove,
            WORKSPACE,
        )
    }
}

fn unit(id: &str, aliases: &str, extra: &str) -> String {
    format!(
        "Id={id}\nNames={aliases}\nLoadState=loaded\nNeedDaemonReload=no\n\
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
                    "Triggers=\nTriggeredBy=sweep.timer\nRemainAfterExit=yes\nStopWhenUnneeded=no\n\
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
            "Triggers=\nTriggeredBy=\nRemainAfterExit=yes\nStopWhenUnneeded=no\n",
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
        unit(
            id,
            id,
            &format!("UnitFileState={file}\nActiveState={active}\n"),
        )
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
    for failing in ["list-unit-files", "list-units", "list-jobs"] {
        assert!(
            observe(
                &|args| if args[0] == failing {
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
