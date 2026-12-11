//! Paired-clock regressions for the dormant native port: a failed clock opens no TEST state,
//! and a latched clock fences admission, closes release and revokes grants instead of
//! serving a frozen timestamp.
#![forbid(unsafe_code)]

use super::InstalledTestRuntime;
use crate::service::{
    application::tests::private_temp,
    linux_test_installed::{
        InstalledLinuxSelection, NativeDormantEffects,
        clock::{ClockDomain, ClockSource, PairedClock, RawSample},
    },
    linux_test_vm_enrollment::tests::active_for_peer,
};
use std::{
    io,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

type Script = Arc<Mutex<(ClockDomain, RawSample)>>;

struct Scripted(Script);

impl ClockSource for Scripted {
    fn domain(&self) -> io::Result<ClockDomain> {
        Ok(self.0.lock().unwrap().0)
    }
    fn read(&self) -> io::Result<RawSample> {
        Ok(self.0.lock().unwrap().1)
    }
}

fn scripted() -> (PairedClock, Script) {
    let raw = RawSample {
        utc_ms: 1_800_000_000_000,
        monotonic_ms: 50_000,
        instant: Instant::now(),
        bracket: Duration::from_micros(10),
    };
    let domain = ClockDomain {
        boot: [1; 16],
        time_namespace: [2; 16],
    };
    let script = Arc::new(Mutex::new((domain, raw)));
    let clock = PairedClock::open(Box::new(Scripted(script.clone()))).unwrap();
    (clock, script)
}

/// A boot turnover is a domain change the clock must refuse and latch on.
fn turn_over_boot(script: &Script) {
    script.lock().unwrap().0.boot = [9; 16];
}

fn open(state_root: &Path, clock: PairedClock) -> anyhow::Result<Arc<InstalledTestRuntime>> {
    let enrollment = Arc::new(active_for_peer(1000, 1000));
    let selection = Arc::new(InstalledLinuxSelection::default());
    selection.replace(Some(enrollment.clone())).unwrap();
    let effects = Arc::new(NativeDormantEffects::with_clock(enrollment, clock));
    InstalledTestRuntime::open(
        state_root,
        selection,
        effects,
        tokio::runtime::Handle::current(),
    )
}

#[tokio::test]
async fn failed_or_latched_clock_opens_no_test_state() {
    // The source fails on open's first sample.
    let dir = private_temp();
    let (clock, script) = scripted();
    turn_over_boot(&script);
    assert!(open(dir.path(), clock).is_err());
    assert!(!dir.path().join("linux-test").try_exists().unwrap());

    // The clock latched before open; recovering the source cannot reopen it.
    let dir = private_temp();
    let (clock, script) = scripted();
    turn_over_boot(&script);
    assert!(clock.sample().is_err());
    script.lock().unwrap().0.boot = [1; 16];
    assert!(clock.failed());
    assert!(open(dir.path(), clock).is_err());
    assert!(!dir.path().join("linux-test").try_exists().unwrap());
}

#[tokio::test]
async fn latched_clock_fences_admission_closes_release_and_revokes_grants() {
    let dir = private_temp();
    let (clock, script) = scripted();
    let runtime = open(dir.path(), clock).unwrap();
    assert!(!runtime.controller.installed_admission_fenced());
    assert!(!runtime.release.is_closed());
    assert_eq!(runtime.release.grants.take_revoke(), None);
    let before = runtime.now_ms();

    turn_over_boot(&script);
    // Advance the source: a frozen-timestamp bug would keep serving it as fresh.
    script.lock().unwrap().1.utc_ms += 60_000;
    let (reading, _) = runtime.effects.now();
    assert!(runtime.controller.installed_admission_fenced());
    assert!(runtime.release.is_closed());
    assert_eq!(runtime.release.grants.take_revoke(), Some(1));
    assert_eq!(
        runtime.release.grants.take_revoke(),
        None,
        "revoke is taken once"
    );
    // The last good sample stands in; never a sentinel and never the post-failure reading.
    assert_eq!(i64::try_from(reading.utc_ms).unwrap(), before);
    assert_eq!(runtime.now_ms(), before);
    // The TTL sweep skips while latched instead of expiring against a frozen clock.
    runtime.reap_expired_once().await.unwrap();
    assert!(runtime.controller.installed_admission_fenced());
}

#[tokio::test]
async fn clock_failure_waits_for_admitted_checkpoint_before_closing_release() {
    use crate::service::linux_test_installed::grants::{GrantKind, GrantRequest};
    let dir = private_temp();
    let (clock, script) = scripted();
    let runtime = open(dir.path(), clock).unwrap();
    let grants = &runtime.release.grants;
    let grant = grants
        .issue_fixture(
            GrantRequest {
                boot: [1; 16],
                operation: [2; 16],
                kind: GrantKind::Clone,
                activation_digest: [3; 32],
                by_mono_ms: 1000,
                receipts_expire_mono_ms: 1000,
            },
            1,
        )
        .unwrap();
    std::thread::scope(|threads| {
        let guard = grants.hold_clone_edge(&grant, 1).unwrap();
        turn_over_boot(&script);
        let failure = threads.spawn(|| runtime.effects.now());
        let by = Instant::now() + Duration::from_secs(5);
        while !grants.closing() {
            assert!(
                Instant::now() < by,
                "clock failure did not reach grant closure"
            );
            std::thread::yield_now();
        }
        assert!(runtime.controller.installed_admission_fenced());
        assert!(!runtime.release.is_closed());
        drop(guard);
        failure.join().unwrap();
    });
    assert!(runtime.release.is_closed());
    assert!(grants.hold_clone_edge(&grant, 1).is_none());
}
