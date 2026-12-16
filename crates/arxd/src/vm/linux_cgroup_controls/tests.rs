use std::os::unix::fs::symlink;

use super::*;

struct Writer(bool);
impl ControlFence for Writer {
    type Permit<'a> = ();

    fn permit(&self) -> Result<()> {
        self.0.then_some(()).ok_or(Refusal::Hierarchy)
    }
}

#[test]
fn cgroup_needs_cgroup2_and_never_follows_links() {
    let temporary = tempfile::tempdir().unwrap();
    let root = File::open(temporary.path()).unwrap();
    std::fs::create_dir(temporary.path().join("member")).unwrap();
    symlink("member", temporary.path().join("replacement")).unwrap();
    let held = open_component(&root, "member", OFlags::DIRECTORY).unwrap();
    assert_ne!(directory_key(&root).unwrap(), directory_key(&held).unwrap());
    assert!(matches!(
        open_component(&root, "replacement", OFlags::DIRECTORY),
        Err(Errno::LOOP | Errno::NOTDIR)
    ));
    assert_eq!(
        open_component(&root, "replacement", OFlags::empty()).unwrap_err(),
        Errno::LOOP
    );
    assert!(open_component(&root, "member/..", OFlags::DIRECTORY).is_err());
    let path = [
        ("unit", ScopeRole::InstalledUnit, Sharing::Owner),
        ("leaf", ScopeRole::Leaf, Sharing::VmOnly),
    ];
    assert!(matches!(
        HeldCgroup::open(root, [1; 16], [2; 16], &path, Writer(false)),
        Err(Refusal::Hierarchy)
    ));
}

#[test]
fn rebound_leaf_and_unproved_writer_refuse_before_write() {
    let temporary = tempfile::tempdir().unwrap();
    let root = File::open(temporary.path()).unwrap();
    let directory = temporary.path().join("unit").join("leaf");
    std::fs::create_dir_all(&directory).unwrap();
    let control = directory.join("pids.max");
    std::fs::write(&control, b"7").unwrap();
    let unit = open_component(&root, "unit", OFlags::DIRECTORY).unwrap();
    let leaf = open_component(&unit, "leaf", OFlags::DIRECTORY).unwrap();
    let (root_key, mount) = directory_key(&root).unwrap();
    let (leaf_key, _) = directory_key(&leaf).unwrap();
    let (unit_key, _) = directory_key(&unit).unwrap();
    let scopes = [
        Scope {
            directory: root_key,
            parent: None,
            role: ScopeRole::HostRoot,
            sharing: Sharing::Owner,
        },
        Scope {
            directory: unit_key,
            parent: Some(root_key),
            role: ScopeRole::InstalledUnit,
            sharing: Sharing::Owner,
        },
        Scope {
            directory: leaf_key,
            parent: Some(unit_key),
            role: ScopeRole::Leaf,
            sharing: Sharing::VmOnly,
        },
    ];
    let hierarchy =
        Hierarchy::from_held_path([1; 16], [2; 16], u128::from(mount).to_le_bytes(), scopes)
            .unwrap();
    let mut held = HeldCgroup {
        ancestors: vec![
            Directory {
                held: root,
                name: String::new(),
                identity: root_key,
            },
            Directory {
                held: unit,
                name: "unit".into(),
                identity: unit_key,
            },
            Directory {
                held: leaf,
                name: "leaf".into(),
                identity: leaf_key,
            },
        ],
        hierarchy,
        fence: Writer(false),
    };
    assert_eq!(
        held.hierarchy().scopes().last().unwrap().directory,
        leaf_key
    );
    let mut limits = String::new();
    held.read(leaf_key, Control::PidsMax)
        .unwrap()
        .read_to_string(&mut limits)
        .unwrap();
    assert_eq!(limits, "7");
    assert_eq!(
        held.write_leaf(leaf_key, Control::PidsMax, "9"),
        Err(Refusal::Hierarchy)
    );
    assert_eq!(
        held.write_leaf(leaf_key, Control::PidsMax, "max"),
        Err(Refusal::Control)
    );
    assert_eq!(std::fs::read(&control).unwrap(), b"7");

    std::fs::rename(&directory, temporary.path().join("old")).unwrap();
    std::fs::create_dir(&directory).unwrap();
    held.fence = Writer(true);
    assert_eq!(
        held.write_leaf(leaf_key, Control::PidsMax, "9"),
        Err(Refusal::Hierarchy)
    );
    assert!(!control.exists());
    assert_eq!(
        std::fs::read(temporary.path().join("old/pids.max")).unwrap(),
        b"7"
    );
}

/// Restores owner access on drop (outer first) so the temporary tree can be removed.
struct Restore(Vec<std::path::PathBuf>);

impl Drop for Restore {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        for path in &self.0 {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
        }
    }
}

#[test]
fn path_only_walks_cross_search_only_and_inaccessible_ancestors() {
    use std::os::unix::fs::PermissionsExt;
    let temporary = tempfile::tempdir().unwrap();
    let base = temporary.path();
    let actor = base.join("unit/actor");
    let leaf_path = actor.join("workloads/leaf");
    std::fs::create_dir_all(&leaf_path).unwrap();
    std::fs::create_dir(actor.join("process")).unwrap();
    std::fs::write(actor.join("pids.max"), b"8").unwrap();
    std::fs::write(leaf_path.join("pids.max"), b"7").unwrap();
    symlink("workloads", actor.join("link")).unwrap();
    let modes = [(actor.clone(), 0o111), (actor.join("process"), 0o000)];
    let _restore = Restore(modes.iter().map(|(path, _)| path.clone()).collect());
    for (path, mode) in &modes {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode)).unwrap();
    }
    let root = File::open(base).unwrap();
    let unit = open_component(&root, "unit", TRAVERSE).unwrap();
    // `openat2` refuses `O_PATH` with `O_NONBLOCK`, so the traversal flags must omit it.
    assert_eq!(
        fs::openat2(
            &unit,
            "actor",
            TRAVERSE | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::BENEATH,
        )
        .unwrap_err(),
        Errno::INVAL
    );
    let held_actor = open_component(&unit, "actor", TRAVERSE).unwrap();
    let process = open_component(&held_actor, "process", TRAVERSE).unwrap();
    assert_ne!(
        directory_key(&process).unwrap(),
        directory_key(&held_actor).unwrap()
    );
    if !rustix::process::geteuid().is_root() {
        assert_eq!(
            open_component(&unit, "actor", OFlags::RDONLY | OFlags::DIRECTORY).unwrap_err(),
            Errno::ACCESS
        );
    }
    assert!(matches!(
        open_component(&held_actor, "link", TRAVERSE),
        Err(Errno::LOOP | Errno::NOTDIR)
    ));
    assert_eq!(
        open_component(&held_actor, "pids.max", TRAVERSE).unwrap_err(),
        Errno::NOTDIR
    );

    let path = [
        ("unit", ScopeRole::InstalledUnit, Sharing::VmOnly),
        ("actor", ScopeRole::Delegation, Sharing::VmOnly),
        ("workloads", ScopeRole::Delegation, Sharing::VmOnly),
        ("leaf", ScopeRole::Leaf, Sharing::VmOnly),
    ];
    let mut held = HeldCgroup::walk(
        root.try_clone().unwrap(),
        [1; 16],
        [2; 16],
        &path,
        Writer(true),
    )
    .unwrap();
    held.verify_path().unwrap();
    let scopes = held.hierarchy().scopes().to_vec();
    let (actor_key, leaf_key) = (scopes[2].directory, scopes[4].directory);
    assert_eq!(
        leaf_key,
        directory_key(&File::open(&leaf_path).unwrap()).unwrap().0
    );
    let mut text = String::new();
    held.read(actor_key, Control::PidsMax)
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(
        text, "8",
        "controls open relative to a search-only ancestor"
    );
    held.write_leaf(leaf_key, Control::PidsMax, "9").unwrap();
    assert_eq!(std::fs::read(leaf_path.join("pids.max")).unwrap(), b"9");

    let linked = [
        ("unit", ScopeRole::InstalledUnit, Sharing::VmOnly),
        ("actor", ScopeRole::Delegation, Sharing::VmOnly),
        ("link", ScopeRole::Delegation, Sharing::VmOnly),
        ("leaf", ScopeRole::Leaf, Sharing::VmOnly),
    ];
    assert!(matches!(
        HeldCgroup::walk(root, [1; 16], [2; 16], &linked, Writer(true)),
        Err(Refusal::Hierarchy)
    ));
}
