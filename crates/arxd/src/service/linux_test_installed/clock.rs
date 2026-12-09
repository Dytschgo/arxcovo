//! One fallible paired sampler `(utc_ms, CLOCK_MONOTONIC ms, Instant)` bound to the host boot
//! and time namespace; both VM and release readings derive from one sample. A failure latches,
//! runs the fence hook once and keeps the last good sample (never a sentinel). Grant deadlines
//! cross processes as `CLOCK_MONOTONIC` milliseconds, never as `Instant`.
#![forbid(unsafe_code)]

use crate::{
    service::owner_cli::linux_test::ClockReading as ReleaseClock,
    vm::{ClockReading as VmClock, MAX_UTC_MS},
};
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};
use std::{
    io,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

/// Largest accepted UTC bracket and drift between monotonic and `Instant` deltas.
const SKEW_MS: u64 = 50;

/// Host boot and time-namespace identity a sample is bound to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClockDomain {
    pub(crate) boot: [u8; 16],
    pub(crate) time_namespace: [u8; 16],
}

/// Adjacent raw reads; `bracket` is the monotonic gap around the UTC read.
#[derive(Clone, Copy)]
pub(crate) struct RawSample {
    pub(crate) utc_ms: u64,
    pub(crate) monotonic_ms: u64,
    pub(crate) instant: Instant,
    pub(crate) bracket: Duration,
}

pub(crate) trait ClockSource: Send + Sync {
    fn domain(&self) -> io::Result<ClockDomain>;
    fn read(&self) -> io::Result<RawSample>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PairedSample {
    utc_ms: i64,
    monotonic_ms: u64,
    instant: Instant,
}

impl PairedSample {
    pub(crate) fn vm(&self) -> VmClock {
        VmClock {
            utc_ms: self.utc_ms,
            monotonic: self.instant,
        }
    }
    pub(crate) fn release(&self) -> ReleaseClock {
        ReleaseClock {
            utc_ms: self.utc_ms.unsigned_abs(),
            monotonic_ms: self.monotonic_ms,
        }
    }
}

type Hook = Box<dyn Fn() + Send + Sync>;

struct State {
    last: PairedSample,
    failed: bool,
}

/// Fallible sampler with a sticky failure latch and a fence hook.
pub(crate) struct PairedClock {
    source: Box<dyn ClockSource>,
    domain: ClockDomain,
    state: Mutex<State>,
    hook: Mutex<Option<Hook>>,
}

fn refused(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

impl PairedClock {
    /// The first sample must succeed; it pins the boot and time namespace.
    #[cfg(test)]
    pub(crate) fn open(source: Box<dyn ClockSource>) -> io::Result<Self> {
        let domain = source.domain()?;
        let last = validate(source.read()?, None)?;
        Ok(Self {
            source,
            domain,
            state: Mutex::new(State {
                last,
                failed: false,
            }),
            hook: Mutex::new(None),
        })
    }

    /// No production caller since F-3b removed the dormant effects port; the actor route
    /// composes it again.
    #[cfg(test)]
    pub(crate) fn kernel() -> io::Result<Self> {
        Self::open(Box::new(KernelClock))
    }

    /// Installs the fence hook; an already latched failure runs it at once. The hook slot is
    /// held while reading the latch, so a concurrent failure can never miss the hook.
    pub(crate) fn on_failure(&self, hook: Hook) {
        let mut slot = lock(&self.hook);
        if self.failed() {
            drop(slot);
            hook();
        } else {
            *slot = Some(hook);
        }
    }

    pub(crate) fn sample(&self) -> io::Result<PairedSample> {
        let mut state = lock(&self.state);
        if state.failed {
            return Err(refused("clock failed"));
        }
        let next = self
            .source
            .domain()
            .and_then(|d| (d == self.domain).then_some(()).ok_or(refused("domain")))
            .and_then(|()| self.source.read())
            .and_then(|raw| validate(raw, Some(&state.last)));
        match next {
            Ok(sample) => {
                state.last = sample;
                Ok(sample)
            }
            Err(error) => {
                state.failed = true;
                drop(state);
                let hook = lock(&self.hook).take();
                if let Some(hook) = hook {
                    hook();
                }
                Err(error)
            }
        }
    }

    /// The last good sample; never a sentinel, even after a failure.
    pub(crate) fn last_good(&self) -> PairedSample {
        lock(&self.state).last
    }

    pub(crate) fn failed(&self) -> bool {
        lock(&self.state).failed
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn validate(raw: RawSample, last: Option<&PairedSample>) -> io::Result<PairedSample> {
    let utc_ms = i64::try_from(raw.utc_ms).map_err(|_| refused("utc overflow"))?;
    if !(0..=MAX_UTC_MS).contains(&utc_ms) || raw.bracket > Duration::from_millis(SKEW_MS) {
        return Err(refused("utc range or unbounded latency"));
    }
    if let Some(prev) = last {
        let mono = raw
            .monotonic_ms
            .checked_sub(prev.monotonic_ms)
            .ok_or(refused("monotonic regression"))?;
        let elapsed = raw
            .instant
            .checked_duration_since(prev.instant)
            .ok_or(refused("instant regression"))?;
        let elapsed = u64::try_from(elapsed.as_millis()).map_err(|_| refused("overflow"))?;
        if utc_ms < prev.utc_ms || mono.abs_diff(elapsed) > SKEW_MS {
            return Err(refused("utc regression or monotonic skew"));
        }
    }
    Ok(PairedSample {
        utc_ms,
        monotonic_ms: raw.monotonic_ms,
        instant: raw.instant,
    })
}

/// The installed host clocks: UTC from `SystemTime`, monotonic from kernel `CLOCK_MONOTONIC`.
#[cfg(test)]
pub(crate) struct KernelClock;

#[cfg(test)]
impl ClockSource for KernelClock {
    fn domain(&self) -> io::Result<ClockDomain> {
        kernel::domain()
    }
    fn read(&self) -> io::Result<RawSample> {
        let instant = Instant::now();
        let start = kernel::monotonic_ns()?;
        let utc = SystemTime::now().duration_since(UNIX_EPOCH);
        let end = kernel::monotonic_ns()?;
        let bracket = Duration::from_nanos(end.checked_sub(start).ok_or(refused("monotonic"))?);
        let utc_ms = utc.map_err(|_| refused("utc before epoch"))?.as_millis();
        Ok(RawSample {
            utc_ms: u64::try_from(utc_ms).map_err(|_| refused("utc overflow"))?,
            monotonic_ms: start / 1_000_000,
            instant,
            bracket,
        })
    }
}

#[cfg(test)]
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod kernel {
    //! `CLOCK_MONOTONIC` through rustix (safe); the boot id and time namespace pin the domain.
    use super::{ClockDomain, refused};
    use rustix::time::{ClockId, clock_gettime};
    use std::{fs, io};

    pub(super) fn monotonic_ns() -> io::Result<u64> {
        let at = clock_gettime(ClockId::Monotonic);
        let nanos = Some(at.tv_nsec).filter(|n| (0..1_000_000_000).contains(n));
        nanos
            .and_then(|nanos| at.tv_sec.checked_mul(1_000_000_000)?.checked_add(nanos))
            .and_then(|ns| u64::try_from(ns).ok())
            .ok_or(refused("monotonic range"))
    }

    pub(super) fn domain() -> io::Result<ClockDomain> {
        let text = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let mut boot = [0; 16];
        hex::decode_to_slice(text.trim().replace('-', ""), &mut boot)
            .map_err(|_| refused("boot id"))?;
        let ns = rustix::fs::stat("/proc/self/ns/time").map_err(io::Error::from)?;
        let mut time_namespace = [0; 16];
        time_namespace[..8].copy_from_slice(&ns.st_ino.to_le_bytes());
        time_namespace[8..].copy_from_slice(&ns.st_dev.to_le_bytes());
        if boot == [0; 16] || ns.st_ino == 0 {
            return Err(refused("clock domain"));
        }
        Ok(ClockDomain {
            boot,
            time_namespace,
        })
    }
}

#[cfg(test)]
#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
)))]
mod kernel {
    //! Unsupported Linux targets refuse (no paired clock, TEST stays closed); off Linux this
    //! module is test-only: a process-anchored count and a fixed domain.
    use super::{ClockDomain, refused};
    use std::{io, sync::LazyLock, time::Instant};

    static ANCHOR: LazyLock<Instant> = LazyLock::new(Instant::now);

    pub(super) fn monotonic_ns() -> io::Result<u64> {
        let since = Instant::now()
            .checked_duration_since(*ANCHOR)
            .ok_or(refused("monotonic anchor"))?;
        u64::try_from(since.as_nanos()).map_err(|_| refused("monotonic overflow"))
    }

    pub(super) fn domain() -> io::Result<ClockDomain> {
        if cfg!(target_os = "linux") {
            return Err(refused("unsupported linux target"));
        }
        LazyLock::force(&ANCHOR);
        Ok(ClockDomain {
            boot: [1; 16],
            time_namespace: [1; 16],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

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
        clock.on_failure(Box::new(move || {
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
            clock.on_failure(Box::new(move || {
                late_hook.fetch_add(1, Ordering::SeqCst);
            }));
            assert_eq!(late.load(Ordering::SeqCst), 1, "{name}");
        }
    }

    #[test]
    fn kernel_clock_samples_are_bound_and_nondecreasing() {
        if cfg!(all(target_os = "linux", not(target_arch = "x86_64"))) {
            return assert!(PairedClock::kernel().is_err());
        }
        let clock = PairedClock::kernel().unwrap();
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
}
