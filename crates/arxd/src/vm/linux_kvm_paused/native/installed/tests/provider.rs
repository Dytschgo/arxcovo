//! The actor qualifier provider's own kernel reads: the peak comes from the reviewed argv, the
//! page size from the actor's own mapping, cgroup v2 limits parse `max` afresh, and a settled
//! attempt's watchdog never samples or signals its leaf.
#![forbid(unsafe_code)]

use super::*;
use crate::{service::application::tests::private_temp, vm::linux_kvm_worker::AttemptId};
use std::{
    fs,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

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

/// Contract 7: QEMU's fd 3 witness is the identity of the regular file actually installed there,
/// which the supervisor compares with the held SeaBIOS; anything else refuses or, for a
/// non-QEMU child, yields no BIOS observation. A fake proc directory stands in for
/// `/proc/<pid>`; the real `fd/3` magic link is **unverified on real hardware**.
#[test]
fn the_bios_witness_is_the_identity_of_qemus_fd_3_and_refuses_anything_else() {
    let proc_dir = private_temp();
    let bios_dir = private_temp();
    let bios = bios_dir.path().join("bios.bin");
    let other = bios_dir.path().join("other.bin");
    fs::write(&bios, b"seabios").unwrap();
    fs::write(&other, b"not seabios").unwrap();
    fs::create_dir(proc_dir.path().join("fd")).unwrap();
    std::os::unix::fs::symlink(&bios, proc_dir.path().join("fd/3")).unwrap();
    fs::write(
        proc_dir.path().join("cmdline"),
        b"qemu-system-x86_64\0-bios\0/proc/self/fd/3\0",
    )
    .unwrap();
    let held = File::open(proc_dir.path()).unwrap();
    let identity = |path: &std::path::Path| {
        let file = File::open(path).unwrap();
        object_id(rustix::fd::AsFd::as_fd(&file)).unwrap()
    };

    let witnessed = bios_witness(&held).unwrap();
    assert_eq!(witnessed, Some(identity(&bios)));
    assert_ne!(witnessed, Some(identity(&other)));

    fs::write(proc_dir.path().join("cmdline"), b"arxcovo-bootstrap\0").unwrap();
    assert_eq!(bios_witness(&held).unwrap(), None);
    fs::write(proc_dir.path().join("cmdline"), b"qemu-system-x86_64\0").unwrap();

    fs::write(&bios, b"").unwrap();
    assert!(matches!(bios_witness(&held), Err(Error::Stale)));
    fs::remove_file(proc_dir.path().join("fd/3")).unwrap();
    std::os::unix::fs::symlink(bios_dir.path(), proc_dir.path().join("fd/3")).unwrap();
    assert!(matches!(bios_witness(&held), Err(Error::Stale)));
    fs::remove_file(proc_dir.path().join("fd/3")).unwrap();
    assert!(matches!(bios_witness(&held), Err(Error::Stale)));
    fs::remove_file(proc_dir.path().join("cmdline")).unwrap();
    assert!(matches!(bios_witness(&held), Err(Error::Stale)));
}

#[test]
fn cgroup_v2_max_limits_parse_freshly_as_unbounded() {
    assert_eq!(parse_limit("max\n").unwrap(), None);
    assert_eq!(parse_limit("268435456\n").unwrap(), Some(268_435_456));
    assert_eq!(parse_limit("64").unwrap(), Some(64));
    for bad in ["", "-1", "MAX", "max max", "12k"] {
        assert!(parse_limit(bad).is_err(), "{bad:?}");
    }
    let leaf = private_temp();
    fs::write(leaf.path().join("memory.max"), b"max\n").unwrap();
    fs::write(leaf.path().join("pids.max"), b"64\n").unwrap();
    let held = File::open(leaf.path()).unwrap();
    assert_eq!(limit(&held, "memory.max").unwrap(), None);
    assert_eq!(limit(&held, "pids.max").unwrap(), Some(64));
    // The next read is fresh: a limit written later is seen.
    fs::write(leaf.path().join("memory.max"), b"1048576\n").unwrap();
    assert_eq!(limit(&held, "memory.max").unwrap(), Some(1_048_576));
}

#[test]
fn a_retired_attempts_watchdog_never_samples_or_signals_its_leaf() {
    let leaf = private_temp();
    fs::write(leaf.path().join("cgroup.kill"), b"").unwrap();
    fs::write(leaf.path().join("cgroup.stat"), b"nr_descendants 0\n").unwrap();
    fs::write(leaf.path().join("cgroup.procs"), b"4242\n").unwrap();
    let held = File::open(leaf.path()).unwrap();
    let foreign = Arc::new(AtomicBool::new(false));
    let slot = WatchSlot::new(
        AttemptId([7; 16]),
        File::open("/proc").unwrap(),
        Arc::clone(&foreign),
    );
    slot.retire();
    let deadline = std::time::Instant::now() + Duration::from_millis(20);
    watch_leaf(&held, &slot, deadline);
    assert!(std::time::Instant::now() >= deadline);
    assert_eq!(fs::read(leaf.path().join("cgroup.kill")).unwrap(), b"");
    assert!(!foreign.load(Ordering::Acquire));
}
