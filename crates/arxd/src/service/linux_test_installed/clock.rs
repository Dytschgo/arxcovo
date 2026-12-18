//! One fallible paired sampler `(utc_ms, CLOCK_MONOTONIC ms, Instant)` bound to the host boot
//! and time namespace; both VM and release readings derive from one sample. A failure latches,
//! runs the fence hook once and keeps the last good sample (never a sentinel). Grant deadlines
//! cross processes as `CLOCK_MONOTONIC` milliseconds, never as `Instant`.
#![forbid(unsafe_code)]

use crate::{
    service::owner_cli::linux_test::ClockReading as ReleaseClock,
    vm::{ClockReading as VmClock, MAX_UTC_MS},
};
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

    /// The receiver needs the early `Instant`. For sending, keep that socket
    /// budget but measure the wire remainder *after* the kernel reading.
    /// Thus even with a run cap, floor(mono) + floor(until - after) <= until.
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    pub(crate) fn request_window(
        &self,
        timeout: Duration,
        cap: Option<Instant>,
    ) -> io::Result<(Instant, u64)> {
        let wait = self
            .instant
            .checked_add(timeout)
            .ok_or(refused("request timeout"))?;
        let until = cap.map_or(wait, |limit| wait.min(limit));
        let remaining = until
            .checked_duration_since(Instant::now())
            .ok_or(refused("request expired"))?;
        let ms = u64::try_from(remaining.as_millis()).map_err(|_| refused("request overflow"))?;
        let deadline = self
            .monotonic_ms
            .checked_add(ms)
            .ok_or(refused("request deadline"))?;
        Ok((until, deadline))
    }
}

type Hook = Box<dyn Fn(PairedSample) + Send + Sync>;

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
    #[cfg(any(
        test,
        all(
            target_os = "linux",
            target_arch = "x86_64",
            target_pointer_width = "64",
            any(target_env = "gnu", target_env = "musl")
        )
    ))]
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

    /// Installs the fence hook; an already latched failure runs it at once. The hook slot is
    /// held while reading the latch, so a concurrent failure can never miss the hook.
    pub(crate) fn on_failure(&self, hook: Hook) {
        let mut slot = lock(&self.hook);
        let failed_sample = {
            let state = lock(&self.state);
            state.failed.then_some(state.last)
        };
        if let Some(last_good) = failed_sample {
            drop(slot);
            hook(last_good);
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
                let last_good = state.last;
                drop(state);
                let hook = lock(&self.hook).take();
                if let Some(hook) = hook {
                    hook(last_good);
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
#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
pub(crate) struct KernelClock;

#[cfg(any(
    test,
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )
))]
impl ClockSource for KernelClock {
    fn domain(&self) -> io::Result<ClockDomain> {
        kernel::domain()
    }
    fn read(&self) -> io::Result<RawSample> {
        let instant = Instant::now();
        let start = kernel::monotonic_ns()?;
        let utc = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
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
#[path = "tests/clock.rs"]
mod tests;
