#![forbid(unsafe_code)]

use super::super::{Denied, InstalledWriterIssuer, StorageFactory, UNCONFIRMED};
use super::*;
use crate::vm::linux_storage::native::effects::owner_authority::{
    InstalledWriterLease, contract::Assignment,
};
use std::{cell::Cell, fs, os::unix::fs::PermissionsExt, path::Path};

/// `(case, pins, outer path, (anchor, runtime), expected refusal)`.
type Case<'a> = (
    &'a str,
    ProfilePins,
    &'a str,
    (&'a str, Option<&'a str>),
    Closed,
);

#[derive(Default)]
struct Issuer {
    holds: Cell<usize>,
}

impl InstalledWriterIssuer for Issuer {
    fn hold(&self, _: &Assignment) -> Result<Box<dyn InstalledWriterLease + '_>, Denied> {
        self.holds.set(self.holds.get() + 1);
        Err(UNCONFIRMED)
    }
}

struct Tree {
    root: tempfile::TempDir,
    workspace: fs::File,
    outer: fs::File,
}

impl Tree {
    fn path(&self, name: &str) -> std::path::PathBuf {
        self.root.path().join(name)
    }

    fn pins(&self) -> ProfilePins {
        live_pins(self.workspace.as_fd(), self.outer.as_fd()).unwrap()
    }

    fn hold(
        &self,
        pins: &ProfilePins,
        outer: &str,
        roles: (&str, Option<&str>),
    ) -> Result<HeldRoles, Closed> {
        HeldRoles::hold(self.workspace.as_fd(), pins, Path::new(outer), roles)
    }
}

/// `work/{claim,run}` and `outer` under a world-writable root, so no path below it is a
/// protected outer path for any test uid (a non-root owner, or root on a 0777 parent).
fn tree() -> Tree {
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o777)).unwrap();
    for name in ["work", "work/claim", "work/run", "outer"] {
        fs::create_dir(root.path().join(name)).unwrap();
    }
    Tree {
        workspace: fs::File::open(root.path().join("work")).unwrap(),
        outer: fs::File::open("/").unwrap(),
        root,
    }
}

#[test]
fn manager_descriptor_check_never_resolves_workspace_roles() {
    let tree = tree();
    fs::set_permissions(tree.path("work"), fs::Permissions::from_mode(0o700)).unwrap();
    let pins = tree.pins();
    let anchor = fs::File::open(tree.path("work/claim")).unwrap();
    fs::rename(tree.path("work/claim"), tree.path("work/moved")).unwrap();
    let import = |pins| {
        HeldRoles::from_manager(
            tree.workspace.as_fd(),
            pins,
            tree.outer.as_fd().try_clone_to_owned().unwrap(),
            ("claim", anchor.as_fd().try_clone_to_owned().unwrap()),
            None,
        )
    };
    let roles = import(&pins).unwrap();
    assert_eq!(roles.check_descriptors(tree.workspace.as_fd()), Ok(()));
    assert_eq!(roles.recheck(tree.workspace.as_fd()), Err(Closed::Roles));
    assert!(matches!(
        import(&ProfilePins {
            workspace: (pins.workspace.0, pins.workspace.1, pins.workspace.2 + 1),
            ..pins
        }),
        Err(Closed::Roles)
    ));
}

#[test]
fn held_roles_match_the_live_profile_and_still_need_the_allocator_producer() {
    let tree = tree();
    let held = tree
        .hold(&tree.pins(), "/", ("claim", Some("run")))
        .unwrap();
    assert!(held.recheck(tree.workspace.as_fd()).is_ok());
    assert_eq!(
        held.profile(),
        &StorageProfile::from_pins(&tree.pins()).unwrap()
    );
    let issuer = Issuer::default();
    let roles = held.pinned(tree.workspace.as_fd());
    assert_eq!(roles.anchor_name, c"claim");
    assert_eq!(roles.runtime.map(|(name, _)| name), Some(c"run"));
    assert_eq!(
        StorageFactory::open(held.profile(), roles, &issuer, None).err(),
        Some(Closed::AllocatorUnavailable)
    );
    assert_eq!(issuer.holds.get(), 0);
    // A runtime directory is optional.
    let anchored = tree.hold(&tree.pins(), "/", ("claim", None)).unwrap();
    assert!(anchored.pinned(tree.workspace.as_fd()).runtime.is_none());
}

#[test]
fn held_roles_refuse_drifted_identities_and_unsafe_selections() {
    let tree = tree();
    let pins = tree.pins();
    let mut workspace = pins;
    workspace.workspace.2 += 1;
    let mut outer = pins;
    outer.outer.0 += 1;
    let floorless = ProfilePins {
        metadata_floor: 0,
        ..pins
    };
    let ownerless = ProfilePins {
        owner: (0, 1001),
        ..pins
    };
    std::os::unix::fs::symlink("claim", tree.path("work/link")).unwrap();
    let cases: [Case<'_>; 12] = [
        (
            "workspace drift",
            workspace,
            "/",
            ("claim", None),
            Closed::Roles,
        ),
        ("outer drift", outer, "/", ("claim", None), Closed::Roles),
        ("no floor", floorless, "/", ("claim", None), Closed::Profile),
        ("no owner", ownerless, "/", ("claim", None), Closed::Profile),
        ("absent anchor", pins, "/", ("absent", None), Closed::Roles),
        ("parent anchor", pins, "/", ("..", None), Closed::Roles),
        ("nested anchor", pins, "/", ("claim/x", None), Closed::Roles),
        ("linked anchor", pins, "/", ("link", None), Closed::Roles),
        (
            "absent runtime",
            pins,
            "/",
            ("claim", Some("absent")),
            Closed::Roles,
        ),
        (
            "aliased runtime",
            pins,
            "/",
            ("claim", Some("claim")),
            Closed::Roles,
        ),
        (
            "relative outer",
            pins,
            "outer",
            ("claim", None),
            Closed::Roles,
        ),
        ("empty anchor", pins, "/", ("", None), Closed::Roles),
    ];
    for (case, pins, outer, roles, closed) in cases {
        assert_eq!(tree.hold(&pins, outer, roles).err(), Some(closed), "{case}");
    }
    // An outer directory under an unprotected parent is never held, even when its live
    // identity is the pinned one.
    let unprotected = fs::File::open(tree.path("outer")).unwrap();
    let pinned = live_pins(tree.workspace.as_fd(), unprotected.as_fd()).unwrap();
    let path = tree.path("outer");
    let path = path.to_str().unwrap();
    assert_eq!(
        tree.hold(&pinned, path, ("claim", None)).err(),
        Some(Closed::Roles)
    );
}

#[test]
fn a_swapped_or_removed_role_name_fails_the_recheck() {
    let tree = tree();
    let held = tree
        .hold(&tree.pins(), "/", ("claim", Some("run")))
        .unwrap();
    fs::rename(tree.path("work/claim"), tree.path("work/held")).unwrap();
    fs::create_dir(tree.path("work/claim")).unwrap();
    assert_eq!(held.recheck(tree.workspace.as_fd()), Err(Closed::Roles));
    fs::remove_dir(tree.path("work/claim")).unwrap();
    fs::rename(tree.path("work/held"), tree.path("work/claim")).unwrap();
    assert_eq!(held.recheck(tree.workspace.as_fd()), Ok(()));
    fs::remove_dir(tree.path("work/run")).unwrap();
    assert_eq!(held.recheck(tree.workspace.as_fd()), Err(Closed::Roles));
}
