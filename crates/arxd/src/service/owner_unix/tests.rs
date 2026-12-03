use super::*;
#[test]
fn command_gates_and_foreign_targets_are_exact() {
    let gates = [
        Gate::Always,
        Gate::Loaded,
        Gate::NotLoaded,
        Gate::ArtifactPresent,
    ];
    for (os, program, args, permitted) in [
        (
            Platform::Linux,
            "/usr/bin/systemctl",
            vec!["stop", "arxd.service"],
            vec![Gate::Always, Gate::Loaded],
        ),
        (
            Platform::Linux,
            "/usr/bin/systemctl",
            vec!["disable", "arxd.service"],
            vec![Gate::Always, Gate::ArtifactPresent],
        ),
        (
            Platform::Macos,
            "/bin/launchctl",
            vec!["bootout", super::super::owner_query::LAUNCHD_TARGET],
            vec![Gate::Loaded],
        ),
    ] {
        let layout = Layout::for_test(os);
        for when in gates {
            assert_eq!(command(os, program, &args, when), permitted.contains(&when));
            assert_eq!(
                allowed(
                    &layout,
                    &Operation::Command {
                        program,
                        args: args.clone(),
                        when
                    }
                )
                .is_ok(),
                permitted.contains(&when)
            );
        }
    }
    for when in gates {
        assert!(!command(
            Platform::Linux,
            "/usr/bin/systemctl",
            &["enable", "other.service"],
            when
        ));
        assert!(!command(
            Platform::Macos,
            "/bin/launchctl",
            &["disable", "system/other"],
            when
        ));
    }
}
#[test]
fn only_linux_dropin_accepts_a_conditional_constant() {
    let linux = Layout::for_test(Platform::Linux);
    let macos = Layout::for_test(Platform::Macos);
    for (layout, path, bytes, expected) in [
        (&linux, Path::new(DROPIN_PATH), DROPIN, true),
        (&linux, linux.artifact(), UNIT, false),
        (&macos, macos.artifact(), PLIST, false),
    ] {
        assert_eq!(
            allowed(
                layout,
                &Operation::Constant {
                    path: path.into(),
                    bytes,
                    when: ConstantGate::UnitAbsent
                }
            )
            .is_ok(),
            expected
        );
        assert!(
            allowed(
                layout,
                &Operation::Constant {
                    path: path.into(),
                    bytes,
                    when: ConstantGate::Always
                }
            )
            .is_ok()
        );
    }
}
#[test]
fn typed_lifecycle_is_fail_closed_and_gates_are_allowlisted() {
    for os in [Platform::Linux, Platform::Macos] {
        let l = Layout::for_test(os);
        let c = super::super::owner_plan::OwnerContext {
            admin: true,
            running_binary: l.binary(),
        };
        for action in [
            super::super::owner_plan::Action::Install,
            super::super::owner_plan::Action::Start,
            super::super::owner_plan::Action::Stop,
            super::super::owner_plan::Action::Uninstall,
        ] {
            let plan = super::super::owner_plan::owner_plan(&l, &c, action).unwrap();
            assert!(plan.operations().iter().all(|op| allowed(&l, op).is_ok()));
        }
        assert_eq!(
            allowed(
                &l,
                &Operation::EnsureDirectory {
                    path: l.endpoint().parent().unwrap().into(),
                    policy: Policy::EndpointDirectory
                }
            ),
            Err(Error::Layout)
        );
    }
    assert!(!command(
        Platform::Macos,
        "/bin/launchctl",
        &["bootstrap", "system", super::super::owner_query::PLIST_PATH],
        Gate::Always
    ));
    assert!(!command(
        Platform::Linux,
        "/usr/bin/systemctl",
        super::super::owner_query::SYSTEMD_QUERY,
        Gate::Always
    ));
}
#[test]
fn fixed_vectors_and_artifacts_reject_injection() {
    let l = Layout::for_test(Platform::Linux);
    assert!(command(
        Platform::Linux,
        "/usr/bin/systemctl",
        &["daemon-reload"],
        Gate::Always
    ));
    assert!(!command(
        Platform::Linux,
        "systemctl",
        &["start", "arxd.service"],
        Gate::Always
    ));
    for args in [
        vec!["start", "other.service"],
        vec!["enable", "--now", "arxd.service"],
        vec!["start", "arxd.service", "--root=/tmp"],
    ] {
        assert!(!command(
            Platform::Linux,
            "/usr/bin/systemctl",
            &args,
            Gate::Always
        ));
    }
    assert!(artifact(&l, l.artifact(), UNIT));
    assert!(!artifact(&l, l.artifact(), b"injected"));
    assert!(!artifact(&l, Path::new("/tmp/arxd.service"), UNIT));
    assert!(!command(
        Platform::Macos,
        "/bin/launchctl",
        &["bootstrap", "user/501", "/tmp/job.plist"],
        Gate::Always
    ));
    assert_eq!(
        allowed(
            &l,
            &Operation::AtomicConfig {
                path: "/tmp/config".into(),
                bytes: vec![],
                expected: None
            }
        ),
        Err(Error::Layout)
    );
}
#[test]
fn all_unix_plans_are_allowlisted_and_failure_preserves_the_suffix() {
    use super::super::owner_plan::{Action, OsManager, OwnerContext, owner_plan};
    struct Failure {
        calls: usize,
        fail_at: usize,
    }
    impl OsManager for Failure {
        fn apply(&mut self, _: &Operation) -> Result<(), Error> {
            if self.calls == self.fail_at {
                return Err(Error::Manager);
            }
            self.calls += 1;
            Ok(())
        }
    }
    for os in [Platform::Linux, Platform::Macos] {
        let l = Layout::for_test(os);
        let c = OwnerContext {
            admin: true,
            running_binary: l.binary(),
        };
        for action in [
            Action::Install,
            Action::Start,
            Action::Stop,
            Action::Uninstall,
        ] {
            let p = owner_plan(&l, &c, action).unwrap();
            for op in p.operations() {
                allowed(&l, op).unwrap();
                if matches!(
                    op,
                    Operation::Constant {
                        when: ConstantGate::UnitAbsent,
                        ..
                    }
                ) {
                    assert!(action == Action::Install);
                }
            }
            for fail_at in 0..p.operations().len() {
                let mut m = Failure { calls: 0, fail_at };
                assert_eq!(p.execute(&mut m), Err(Error::Manager));
                assert_eq!(m.calls, fail_at);
            }
            if action == Action::Install {
                assert!(p.operations().iter().all(|o| !matches!(o,Operation::Command {args,..} if args.iter().any(|a| matches!(*a,"start" | "enable" | "bootstrap")))));
            }
        }
    }
}
#[cfg(not(unix))]
#[test]
fn non_unix_is_unavailable_without_operations() {
    let l = Layout::for_test(Platform::Linux);
    let plan = super::super::owner_plan::owner_plan(
        &l,
        &super::super::owner_plan::OwnerContext {
            admin: true,
            running_binary: l.binary(),
        },
        super::super::owner_plan::Action::Install,
    )
    .unwrap();
    assert_eq!(execute(&plan), Err(Error::NativeAdapterMissing));
    assert_eq!(provision_state(), Err(Error::NativeAdapterMissing));
}
