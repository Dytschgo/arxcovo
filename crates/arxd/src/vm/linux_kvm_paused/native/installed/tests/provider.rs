//! The actor qualifier provider's own kernel reads: the peak comes from the reviewed argv, the
//! page size from the actor's own mapping, and the watchdog kills its held leaf at the deadline.
#![forbid(unsafe_code)]

use super::*;
use crate::service::application::tests::private_temp;
use std::{fs, time::Duration};

#[test]
fn the_peak_is_exactly_what_the_reviewed_argv_requests() {
    assert_eq!(paused_peak().unwrap(), (256 * 1024 * 1024, 1));
    assert_eq!(paused_arg("-accel"), Some("kvm"));
    assert_eq!(paused_arg("-no-such-flag"), None);
}

#[test]
fn the_page_size_is_the_kernel_page_size_of_a_live_mapping() {
    let page = page_size().unwrap();
    assert!(page.is_power_of_two() && page >= 4096, "{page}");
}

#[test]
fn the_qualifier_watchdog_kills_its_held_leaf_at_the_deadline() {
    let leaf = private_temp();
    fs::write(leaf.path().join("cgroup.kill"), b"").unwrap();
    let held = File::open(leaf.path()).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_millis(50);
    watch_leaf(&held, deadline);
    assert!(std::time::Instant::now() >= deadline);
    assert_eq!(fs::read(leaf.path().join("cgroup.kill")).unwrap(), b"1");
    // A removed (settled) leaf has nothing to kill and is left alone.
    let gone = private_temp();
    let held = File::open(gone.path()).unwrap();
    watch_leaf(&held, std::time::Instant::now());
    assert!(!gone.path().join("cgroup.kill").exists());
}
