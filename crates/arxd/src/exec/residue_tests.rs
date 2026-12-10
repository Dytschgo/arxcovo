use super::*;

#[test]
fn independent_owned_domains_keep_distinct_monotone_runner_flags() {
    // These runners represent distinct test domains, never replacements
    // for one service subtree. No execution or account lookup occurs.
    let domains = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let runners = domains.each_ref().map(|domain| {
        let mut config = super::tests::config();
        config.workspace = domain.path().join("workspace");
        config.protected_directories = vec![domain.path().join("private")];
        config.cgroup_parent = Some(domain.path().join("runs"));
        for path in [
            &config.workspace,
            &config.protected_directories[0],
            config.cgroup_parent.as_ref().unwrap(),
        ] {
            std::fs::create_dir(path).unwrap();
        }
        Runner::new(config).unwrap()
    });
    assert_ne!(
        runners[0].config.cgroup_parent,
        runners[1].config.cgroup_parent
    );
    assert!(!Arc::ptr_eq(&runners[0].residue, &runners[1].residue));
    assert!(runners.iter().all(|r| !r.cleanup_residue()));
    let group_flag = runners[0].residue.clone();
    std::thread::spawn(move || group_flag.store(true, Ordering::Release))
        .join()
        .unwrap();
    assert!(runners[0].cleanup_residue());
    assert!(!runners[1].cleanup_residue());
    runners[0].shutdown_handle().cancel();
    assert!(runners[0].cleanup_residue());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_owner_group_validates_held_parent_after_path_substitution() {
    use std::{
        fs::{self, File, Permissions},
        os::{
            fd::AsFd,
            unix::fs::{MetadataExt, PermissionsExt, symlink},
        },
    };

    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let configured = dir.path().join("runs");
    let moved = dir.path().join("original");
    fs::create_dir(&configured).unwrap();
    fs::set_permissions(&configured, Permissions::from_mode(0o700)).unwrap();
    let held = File::open(&configured).unwrap();
    let original = held.metadata().unwrap();

    fs::rename(&configured, &moved).unwrap();
    symlink("missing", &configured).unwrap();
    assert_eq!(
        fs::read_link(&configured).unwrap(),
        PathBuf::from("missing")
    );
    assert!(!configured.try_exists().unwrap());
    let renamed = fs::metadata(&moved).unwrap();
    assert_eq!(
        (renamed.dev(), renamed.ino()),
        (original.dev(), original.ino())
    );

    let mut config = super::tests::config();
    config.cgroup_parent = Some(configured);
    let residue = Arc::new(AtomicBool::new(false));
    let create = |held| {
        cgroup::Group::create(
            cgroup::Parent {
                config: &config,
                held,
            },
            residue.clone(),
        )
        .err()
    };
    assert_eq!(
        create(Some(held.as_fd())),
        Some(ExecError::Unavailable(
            "cgroup parent must be protected root-owned cgroup2"
        ))
    );
    assert!(matches!(create(None), Some(ExecError::OperatingSystem(_))));
    assert!(fs::read_dir(&moved).unwrap().next().is_none());
    assert!(!residue.load(Ordering::Acquire));
}

#[test]
fn cleanup_source_pins_release_sites_and_error_precedence() {
    // A portable source guard, not evidence of Linux syscall behavior.
    let source = include_str!("cgroup.rs")
        .split("#[cfg(test)]")
        .next()
        .unwrap();
    let helper = source
        .split("fn release_leaf(")
        .nth(1)
        .unwrap()
        .split("fn text(")
        .next()
        .unwrap();
    let create = source
        .split("pub fn create(")
        .nth(1)
        .unwrap()
        .split("pub fn kill_and_confirm(")
        .next()
        .unwrap();
    let kill = source
        .split("pub fn kill_and_confirm(")
        .nth(1)
        .unwrap()
        .split("impl Drop for Group")
        .next()
        .unwrap();
    let create_compact: String = create.split_whitespace().collect();
    assert_eq!(
        create_compact
            .matches("removed:std::cell::Cell::new(false),residue,}")
            .count(),
        1
    );
    assert_eq!(source.matches("fs::unlinkat(").count(), 2);
    assert_eq!(helper.matches("fs::unlinkat(").count(), 1);
    assert_eq!(kill.matches("fs::unlinkat(").count(), 1);
    assert_eq!(source.matches("AtFlags::REMOVEDIR").count(), 2);
    assert!(!create.contains("fs::unlinkat("));
    assert_eq!(
        create_compact
            .matches("release_leaf(&parent,&name,&residue)")
            .count(),
        2
    );
    assert!(create_compact.contains(concat!(
        "leterror=release_leaf(&parent,&name,&residue).err().unwrap_or(error);",
        "returnErr(io::Error::from(error).into());"
    )));
    assert!(
        create_compact.contains("Err(e)=>{let_=release_leaf(&parent,&name,&residue);Err(e.into())")
    );
    assert!(helper.contains("residue.store(true, Ordering::Release)"));
    assert!(source.contains(
        "if !self.kill_and_confirm() {\n            self.residue.store(true, Ordering::Release);"
    ));
    let unix = include_str!("unix.rs")
        .split("#[cfg(test)]")
        .next()
        .unwrap();
    assert_unix_residue_forwarding(unix);
    let runner = include_str!("mod.rs").split("#[cfg(test)]").next().unwrap();
    assert_eq!(runner.matches("self.residue.clone()").count(), 1);
    assert_eq!(
        runner.matches("Arc::new(AtomicBool::new(false))").count(),
        1
    );
    for production in [runner, unix, source] {
        let compact: String = production.split_whitespace().collect();
        assert!(!compact.contains(".store(false,"));
    }
}

fn assert_unix_residue_forwarding(unix: &str) {
    let unix_compact: String = unix.split_whitespace().collect();
    let (_, legacy) = unix_compact.split_once("pub(super)fnrun(").unwrap();
    let (legacy, owner) = legacy.split_once("fnrun_linux_owner_observed(").unwrap();
    let (owner, shared) = owner.split_once("fnrun_with_workspace(").unwrap();
    let (shared, _) = shared.split_once("fnnonblocking(").unwrap();
    for (function, signature) in [("run", legacy), ("run_with_workspace", shared)] {
        let (parameters, _) = signature
            .split_once(")->Result<RunResult,RunFailure>{")
            .unwrap();
        assert_eq!(
            parameters
                .matches("#[cfg(target_os=\"linux\")]residue:Arc<AtomicBool>,")
                .count(),
            1,
            "{function} must take the Linux residue flag"
        );
    }
    assert_eq!(
        legacy
            .matches(concat!(
                "run_with_workspace(c,s,cancel,shutdown,caller_shutdown,",
                "#[cfg(target_os=\"linux\")]residue,#[cfg(target_os=\"linux\")]None,)"
            ))
            .count(),
        1,
        "legacy execution must forward the incoming flag without owner context"
    );
    assert_eq!(
        owner
            .matches(concat!(
                "run_with_workspace(&self.config,spec,cancel,&self.shutdown,Some(shutdown),",
                "self.residue.clone(),Some(OwnerRun{workspace:target.0,runs:target.1,",
                "observed,environment:invocation.environment,}),)"
            ))
            .count(),
        1,
        "owner execution must forward the runner flag with owner context"
    );
    assert_eq!(unix_compact.matches("Group::create(").count(), 1);
    assert_eq!(
        shared
            .matches("letgroup=super::cgroup::Group::create(c,residue)")
            .count(),
        1,
        "shared group creation must take the forwarded flag"
    );
    assert_eq!(unix.matches("residue").count(), 5);
}
