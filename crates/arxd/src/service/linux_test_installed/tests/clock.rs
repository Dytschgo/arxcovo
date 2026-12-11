#![forbid(unsafe_code)]

use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

type Script = Arc<Mutex<(ClockDomain, RawSample)>>;
struct Fake(Script);
impl ClockSource for Fake {
    fn domain(&self) -> io::Result<ClockDomain> {
        Ok(self.0.lock().unwrap().0)
    }
    fn read(&self) -> io::Result<RawSample> {
        Ok(self.0.lock().unwrap().1)
    }
}

const DOMAIN: ClockDomain = ClockDomain {
    boot: [1; 16],
    time_namespace: [2; 16],
};

fn fake() -> (PairedClock, Script, Arc<AtomicUsize>) {
    let raw = RawSample {
        utc_ms: 1_800_000_000_000,
        monotonic_ms: 50_000,
        instant: Instant::now(),
        bracket: Duration::from_micros(10),
    };
    let script = Arc::new(Mutex::new((DOMAIN, raw)));
    let clock = PairedClock::open(Box::new(Fake(script.clone()))).unwrap();
    let fired = Arc::new(AtomicUsize::new(0));
    let hook_fired = fired.clone();
    clock.on_failure(Box::new(move |_| {
        hook_fired.fetch_add(1, Ordering::SeqCst);
    }));
    (clock, script, fired)
}

fn advance(script: &Script, ms: u64) {
    let mut s = script.lock().unwrap();
    s.1.utc_ms = s.1.utc_ms.saturating_add(ms);
    s.1.monotonic_ms += ms;
    s.1.instant += Duration::from_millis(ms);
}

#[test]
fn both_readings_derive_from_one_sample() {
    let (clock, script, fired) = fake();
    advance(&script, 250);
    let s = clock.sample().unwrap();
    let (vm, rel) = (s.vm(), s.release());
    assert_eq!(rel.utc_ms, u64::try_from(vm.utc_ms).unwrap());
    assert_eq!((rel.utc_ms, rel.monotonic_ms), (1_800_000_000_250, 50_250));
    assert_eq!((clock.last_good(), clock.failed()), (s, false));
    assert_eq!(fired.load(Ordering::SeqCst), 0);
}

type Breaker = fn(&mut (ClockDomain, RawSample));

#[test]
fn regression_boot_and_namespace_turnover_latch_and_refuse() {
    let cases: [(&str, Breaker); 8] = [
        ("monotonic regression", |s| s.1.monotonic_ms -= 1),
        ("utc regression", |s| s.1.utc_ms -= 1),
        ("instant regression", |s| {
            s.1.instant = s.1.instant.checked_sub(Duration::from_secs(1)).unwrap();
        }),
        ("boot turnover", |s| s.0.boot = [9; 16]),
        ("time namespace turnover", |s| s.0.time_namespace = [9; 16]),
        ("unbounded latency", |s| s.1.bracket *= 6_000),
        ("utc overflow", |s| s.1.utc_ms = u64::MAX),
        ("monotonic/instant skew", |s| s.1.monotonic_ms += 5_000),
    ];
    for (name, breaker) in cases {
        let (clock, script, fired) = fake();
        advance(&script, 10);
        let good = clock.sample().unwrap();
        breaker(&mut script.lock().unwrap());
        assert!(clock.sample().is_err(), "{name}");
        assert!(clock.failed(), "{name}");
        assert_eq!(clock.last_good(), good, "{name}");
        assert_eq!(fired.load(Ordering::SeqCst), 1, "{name}");
        // The latch is sticky: a restored source still refuses, hook once.
        script.lock().unwrap().0 = DOMAIN;
        advance(&script, 10_000);
        assert!(clock.sample().is_err(), "{name}");
        assert_eq!(fired.load(Ordering::SeqCst), 1, "{name}");
        let late = Arc::new(AtomicUsize::new(0));
        let late_hook = late.clone();
        clock.on_failure(Box::new(move |_| {
            late_hook.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(late.load(Ordering::SeqCst), 1, "{name}");
    }
}

#[test]
fn kernel_clock_samples_are_bound_and_nondecreasing() {
    if cfg!(all(target_os = "linux", not(target_arch = "x86_64"))) {
        return assert!(PairedClock::open(Box::new(KernelClock)).is_err());
    }
    let clock = PairedClock::open(Box::new(KernelClock)).unwrap();
    let first = clock.last_good();
    let second = clock.sample().unwrap();
    assert!(second.release().monotonic_ms >= first.release().monotonic_ms);
    assert!(second.vm().monotonic >= first.vm().monotonic);
    assert_ne!(KernelClock.domain().unwrap().boot, [0; 16]);
    assert!(KernelClock.read().unwrap().monotonic_ms >= second.release().monotonic_ms);
}

/// §7.8 item 19: one `CLOCK_MONOTONIC` domain across a re-exec of this test (no shell).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn monotonic_is_shared_across_reexec_helper() {
    const HELPER: &str = "ARX_F3A_CLOCK_REEXEC_HELPER";
    let now = || KernelClock.read().unwrap().monotonic_ms;
    if std::env::var_os(HELPER).is_some() {
        return println!("\nARXMONO={}", now());
    }
    let before = now();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "service::linux_test_installed::clock::tests::monotonic_is_shared_across_reexec_helper",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(HELPER, "1")
        .output()
        .unwrap();
    let after = now();
    assert!(out.status.success());
    let child: u64 = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("ARXMONO=")?.parse().ok())
        .expect("helper reading");
    assert!(before <= child && child <= after, "{before} {child}");
}
