//! The service leaf registry: one reserved leaf (exact identity, leaf filesystem) and one birth
//! pidfd per attempt, re-checked against the record's leaf identity before any seal.
#![forbid(unsafe_code)]

use super::*;
use crate::service::application::tests::private_temp;
use std::fs;

#[test]
fn the_registry_holds_one_leaf_and_one_birth_pidfd_per_attempt() {
    let leaf_dir = private_temp();
    let filesystem = rustix::fs::statfs(leaf_dir.path()).unwrap().f_type;
    let registry = LeafRegistry::with_filesystem(std::process::id(), filesystem);
    let st = rustix::fs::stat(leaf_dir.path()).unwrap();
    let identity = FileIdentity {
        volume: st.st_dev,
        file: u128::from(st.st_ino).to_le_bytes(),
    };
    let open = || OwnedFd::from(fs::File::open(leaf_dir.path()).unwrap());
    let wrong = FileIdentity {
        file: [0xff; 16],
        ..identity
    };
    assert!(!registry.register_leaf(([1; 16], [2; 16]), wrong, open()));
    assert!(registry.register_leaf(([1; 16], [2; 16]), identity, open()));
    assert!(
        !registry.register_leaf(([1; 16], [2; 16]), identity, open()),
        "one leaf"
    );
    assert!(
        !registry.register_pidfd(([9; 16], [2; 16]), open()),
        "unknown attempt"
    );
    assert!(registry.register_pidfd(([1; 16], [2; 16]), open()));
    assert!(
        !registry.register_pidfd(([1; 16], [2; 16]), open()),
        "one pidfd"
    );
    let cgroup2 = LeafRegistry::new(std::process::id());
    assert!(
        !cgroup2.leaf_matches(&open(), identity),
        "a non-cgroup2 directory"
    );
    registry.forget(([1; 16], [2; 16]));
    assert!(registry.register_leaf(([1; 16], [2; 16]), identity, open()));
}
