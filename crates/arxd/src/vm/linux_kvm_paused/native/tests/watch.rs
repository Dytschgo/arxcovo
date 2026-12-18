//! ADR 0100 X06 contract 6: the watchdog writes `cgroup.kill` only when the leaf provably holds
//! exactly the original, identity checked after each membership sample; anything else latches
//! `foreign` and signals only the original pidfd.
#![forbid(unsafe_code)]

use super::*;
use rustix::process::{PidfdFlags, pidfd_open};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    fs,
    process::Command,
};

/// Scripted facts: membership samples and identity checks answer in order.
struct Script {
    members: RefCell<VecDeque<io::Result<Members>>>,
    identity: RefCell<VecDeque<bool>>,
    live: bool,
    kill_ok: bool,
    kills: Cell<u32>,
    signals: Cell<u32>,
}

impl Script {
    fn new(members: Vec<io::Result<Members>>, identity: Vec<bool>) -> Self {
        Self {
            members: RefCell::new(members.into()),
            identity: RefCell::new(identity.into()),
            live: true,
            kill_ok: true,
            kills: Cell::new(0),
            signals: Cell::new(0),
        }
    }
}

impl Facts for Script {
    fn members(&self, _: Option<u32>) -> io::Result<Members> {
        self.members
            .borrow_mut()
            .pop_front()
            .unwrap_or(Ok(Members::Foreign))
    }
    fn identity(&self, _: &ProcessKey) -> bool {
        self.identity.borrow_mut().pop_front().unwrap_or(false)
    }
    fn live(&self) -> bool {
        self.live
    }
    fn kill_leaf(&self) -> io::Result<()> {
        self.kills.set(self.kills.get() + 1);
        if self.kill_ok {
            Ok(())
        } else {
            Err(io::Error::other("kill"))
        }
    }
    fn signal_original(&self) {
        self.signals.set(self.signals.get() + 1);
    }
}

fn key() -> ProcessKey {
    ProcessKey {
        attempt: AttemptId([3; 16]),
        boot: [4; 16],
        pid_namespace: 5,
        pid: 4242,
        start_ticks: 77,
        leaf: crate::vm::linux_kvm_worker::DirectoryKey {
            device: 1,
            inode: 2,
            mount: 3,
        },
    }
}

fn run(script: &Script, key: Option<ProcessKey>) -> (Fired, bool) {
    let foreign = AtomicBool::new(false);
    let fired = sequence(script, &foreign, key);
    (fired, foreign.load(Ordering::Acquire))
}

#[test]
fn only_a_proven_exact_leaf_is_killed_through_cgroup_kill() {
    let script = Script::new(
        vec![Ok(Members::Exact), Ok(Members::Exact)],
        vec![true, true],
    );
    assert_eq!(run(&script, Some(key())), (Fired::Killed, false));
    assert_eq!((script.kills.get(), script.signals.get()), (1, 0));
}

#[test]
fn a_foreign_member_means_no_cgroup_kill_only_the_original_pidfd() {
    for first in [Ok(Members::Foreign), Err(io::Error::other("unreadable"))] {
        let script = Script::new(vec![first], vec![true, true]);
        assert_eq!(run(&script, Some(key())), (Fired::Contained, true));
        assert_eq!((script.kills.get(), script.signals.get()), (0, 1));
    }
    // A foreign member that appears at the second sample.
    let script = Script::new(
        vec![Ok(Members::Exact), Ok(Members::Foreign)],
        vec![true, true],
    );
    assert_eq!(run(&script, Some(key())), (Fired::Contained, true));
    assert_eq!((script.kills.get(), script.signals.get()), (0, 1));
}

#[test]
fn identity_loss_between_the_samples_means_no_cgroup_kill() {
    // Pidfd death or a start-tick mismatch at the first check, and after the last sample.
    for identity in [vec![false], vec![true, false]] {
        let script = Script::new(vec![Ok(Members::Exact), Ok(Members::Exact)], identity);
        assert_eq!(run(&script, Some(key())), (Fired::Contained, true));
        assert_eq!((script.kills.get(), script.signals.get()), (0, 1));
    }
}

#[test]
fn an_empty_slot_only_samples_and_never_kills() {
    let script = Script::new(vec![Ok(Members::Empty)], vec![]);
    assert_eq!(run(&script, None), (Fired::Unattributed, false));
    for sample in [
        Ok(Members::Exact),
        Ok(Members::Foreign),
        Err(io::Error::other("unreadable")),
    ] {
        let script = Script::new(vec![sample], vec![]);
        assert_eq!(run(&script, None), (Fired::Unattributed, true));
        assert_eq!((script.kills.get(), script.signals.get()), (0, 0));
    }
}

#[test]
fn an_empty_leaf_with_the_original_gone_is_left_alone() {
    let mut script = Script::new(vec![Ok(Members::Empty)], vec![]);
    script.live = false;
    assert_eq!(run(&script, Some(key())), (Fired::Gone, false));
    assert_eq!((script.kills.get(), script.signals.get()), (0, 0));
    // Empty while the original still lives is not exclusive: contain it.
    let script = Script::new(vec![Ok(Members::Empty)], vec![]);
    assert_eq!(run(&script, Some(key())), (Fired::Contained, true));
    assert_eq!((script.kills.get(), script.signals.get()), (0, 1));
}

#[test]
fn a_failed_kill_write_falls_back_to_the_original_pidfd() {
    let mut script = Script::new(
        vec![Ok(Members::Exact), Ok(Members::Exact)],
        vec![true, true],
    );
    script.kill_ok = false;
    assert_eq!(run(&script, Some(key())), (Fired::Contained, true));
    assert_eq!((script.kills.get(), script.signals.get()), (1, 1));
}

/// A leaf directory whose membership files name exactly `pid`.
fn leaf_with(pid: u32) -> (tempfile::TempDir, File) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("cgroup.stat"), b"nr_descendants 0\n").unwrap();
    fs::write(dir.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    fs::write(dir.path().join("cgroup.kill"), b"").unwrap();
    let held = File::open(dir.path()).unwrap();
    (dir, held)
}

#[test]
fn the_kernel_slot_kills_a_proven_original_and_contains_a_stale_birth() {
    let procfs = File::open("/proc").unwrap();
    for stale in [false, true] {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let pidfd = pidfd_open(pid, PidfdFlags::empty()).unwrap();
        let start = read_stat(&pid_directory(&procfs, pid).unwrap())
            .unwrap()
            .start;
        let (dir, held) = leaf_with(child.id());
        let foreign = Arc::new(AtomicBool::new(false));
        let attempt = AttemptId([9; 16]);
        let slot = WatchSlot::new(attempt, procfs.try_clone().unwrap(), Arc::clone(&foreign));
        let key = ProcessKey {
            attempt,
            pid: child.id(),
            start_ticks: if stale { start + 1 } else { start },
            ..key()
        };
        // A key for another attempt is refused; the first publication wins.
        assert!(!slot.publish(
            pidfd.as_fd(),
            ProcessKey {
                attempt: AttemptId([8; 16]),
                ..key
            }
        ));
        assert!(slot.publish(pidfd.as_fd(), key));
        // While the host's waiter holds the reap exclusion, the watchdog waits; while the
        // watchdog holds it, the waiter answers `Pending`.
        let fired = std::thread::scope(|threads| {
            let waiter = slot.try_exclude().unwrap();
            let (sent, started) = std::sync::mpsc::channel();
            let watchdog = threads.spawn(|| {
                sent.send(()).unwrap();
                slot.fire_with(&held, || {
                    assert!(slot.try_exclude().is_none());
                    if !stale {
                        assert_eq!(fs::read(dir.path().join("cgroup.kill")).unwrap(), b"1");
                    }
                })
            });
            started.recv().unwrap();
            assert!(!watchdog.is_finished());
            drop(waiter);
            watchdog.join().unwrap()
        });
        assert!(slot.try_exclude().is_some());
        let killed = fs::read(dir.path().join("cgroup.kill")).unwrap();
        if stale {
            assert_eq!(fired, Fired::Contained);
            assert_eq!(killed, b"");
            assert!(foreign.load(Ordering::Acquire));
            // Only the original pidfd was signalled.
            let status = child.wait().unwrap();
            assert!(!status.success());
        } else {
            assert_eq!(fired, Fired::Killed);
            assert_eq!(killed, b"1");
            assert!(!foreign.load(Ordering::Acquire));
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }
}

#[test]
fn expiry_before_clone_or_publication_and_failed_dup_never_leave_a_live_original() {
    use tokio::time::Instant;
    for fault in ["expired", "dup", "key", "late"] {
        let foreign = Arc::new(AtomicBool::new(false));
        let slot = WatchSlot::new(key().attempt, File::open("/proc").unwrap(), foreign.clone());
        let mut child = Command::new("sleep").arg("5").spawn().unwrap();
        let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let pidfd = pidfd_open(pid, PidfdFlags::empty()).unwrap();
        let (dir, held) = leaf_with(child.id());
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        if fault == "expired" {
            assert_eq!(slot.fire(&held), Fired::Unattributed);
            assert!(
                slot.before_birth(deadline, || panic!("late clone"))
                    .is_none()
            );
        }
        let identity = (fault != "key").then_some(ProcessKey {
            pid: child.id(),
            ..key()
        });
        let cutoff = if fault == "late" {
            Instant::now()
        } else {
            deadline
        };
        assert!(!slot.arm_with(pidfd.as_fd(), identity, cutoff, || {
            if fault == "dup" {
                Err(io::Error::other("dup failed"))
            } else {
                pidfd.as_fd().try_clone_to_owned()
            }
        }));
        assert!(foreign.load(Ordering::Acquire));
        assert!(!child.wait().unwrap().success());
        assert!(fs::read(dir.path().join("cgroup.kill")).unwrap().is_empty());
    }
}
