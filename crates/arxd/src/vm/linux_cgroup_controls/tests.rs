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
