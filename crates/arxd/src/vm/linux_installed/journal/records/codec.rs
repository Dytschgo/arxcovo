//! Closed, single-body encoding. Integers are fixed-width LE, lengths are u16,
//! options and discriminants are one byte. No count controls an allocation.
#![forbid(unsafe_code)]

use super::{Refusal, Result};
use crate::service::linux_test_installed::protocol::MAX_BODY;
use std::{
    ffi::CString,
    sync::OnceLock,
    time::{Duration, Instant},
};

pub(super) const BAD: Refusal = Refusal::Binding;
pub(super) fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(BAD)
}

#[derive(Default)]
pub(super) struct Body(Vec<u8>);

impl Body {
    pub(super) fn tagged(tag: u8) -> Self {
        Self(vec![tag])
    }
    pub(super) fn finish(self) -> Vec<u8> {
        self.0
    }
    pub(super) fn bytes(&mut self, data: &[u8]) -> Result<()> {
        require(data.len() <= MAX_BODY - self.0.len())?;
        self.0.extend_from_slice(data);
        Ok(())
    }
    fn sized(&mut self, data: &[u8]) -> Result<()> {
        u16::try_from(data.len()).map_err(|_| BAD)?.put(self)?;
        self.bytes(data)
    }
}

pub(super) trait Wire: Sized {
    fn put(&self, out: &mut Body) -> Result<()>;
    fn get(input: &mut &[u8]) -> Result<Self>;
}

pub(super) fn read<T: Wire>(input: &mut &[u8]) -> Result<T> {
    T::get(input)
}

pub(super) fn exact<T: Wire>(mut input: &[u8]) -> Result<T> {
    require(input.len() <= MAX_BODY)?;
    let value = read(&mut input)?;
    require(input.is_empty())?;
    Ok(value)
}

fn sized<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = usize::from(u16::get(input)?);
    let (bytes, rest) = input.split_at_checked(len).ok_or(BAD)?;
    *input = rest;
    Ok(bytes)
}

impl<const N: usize> Wire for [u8; N] {
    fn put(&self, out: &mut Body) -> Result<()> {
        out.bytes(self)
    }
    fn get(input: &mut &[u8]) -> Result<Self> {
        let (bytes, rest) = input.split_first_chunk().ok_or(BAD)?;
        *input = rest;
        Ok(*bytes)
    }
}

macro_rules! integers {
    ($($ty:ty),*) => {$(impl Wire for $ty {
        fn put(&self,out:&mut Body)->Result<()> {out.bytes(&self.to_le_bytes())}
        fn get(input:&mut &[u8])->Result<Self> {Ok(Self::from_le_bytes(read(input)?))}
    })*};
}
integers!(u8, u16, u32, u64, i64);

impl Wire for bool {
    fn put(&self, out: &mut Body) -> Result<()> {
        u8::from(*self).put(out)
    }
    fn get(input: &mut &[u8]) -> Result<Self> {
        match u8::get(input)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(BAD),
        }
    }
}
impl<T: Wire> Wire for Option<T> {
    fn put(&self, out: &mut Body) -> Result<()> {
        self.is_some().put(out)?;
        if let Some(v) = self {
            v.put(out)?;
        }
        Ok(())
    }
    fn get(input: &mut &[u8]) -> Result<Self> {
        bool::get(input)?.then(|| read(input)).transpose()
    }
}
impl<A: Wire, B: Wire> Wire for (A, B) {
    fn put(&self, out: &mut Body) -> Result<()> {
        self.0.put(out)?;
        self.1.put(out)
    }
    fn get(input: &mut &[u8]) -> Result<Self> {
        Ok((read(input)?, read(input)?))
    }
}
impl<T: Wire> Wire for Vec<T> {
    fn put(&self, out: &mut Body) -> Result<()> {
        u16::try_from(self.len()).map_err(|_| BAD)?.put(out)?;
        for value in self {
            value.put(out)?;
        }
        Ok(())
    }
    fn get(input: &mut &[u8]) -> Result<Self> {
        let n = u16::get(input)?;
        require(usize::from(n) <= input.len())?;
        let mut v = Vec::new();
        for _ in 0..n {
            v.push(read(input)?);
        }
        Ok(v)
    }
}
impl Wire for String {
    fn put(&self, out: &mut Body) -> Result<()> {
        out.sized(self.as_bytes())
    }
    fn get(input: &mut &[u8]) -> Result<Self> {
        Ok(std::str::from_utf8(sized(input)?)
            .map_err(|_| BAD)?
            .to_owned())
    }
}
impl Wire for CString {
    fn put(&self, out: &mut Body) -> Result<()> {
        out.sized(self.as_bytes())
    }
    fn get(input: &mut &[u8]) -> Result<Self> {
        Self::new(sized(input)?).map_err(|_| BAD)
    }
}

// On Linux both processes share CLOCK_MONOTONIC. Pin the conversion once, so receive
// then re-encode is exact. Never serialize the process-local Instant representation.
//
// A sample brackets one CLOCK_MONOTONIC read between two Instant reads and is
// accepted only if the bracket is at most ORIGIN_BOUND wide. A preempted (or cold,
// first-call) sample is discarded and taken again, at most ORIGIN_ATTEMPTS times in
// one call; if none fits, the call refuses. Only an accepted sample is pinned, and
// concurrent first callers all return the one value that was pinned first.
const ORIGIN_BOUND: Duration = Duration::from_micros(50);
const ORIGIN_ATTEMPTS: usize = 4;

static BASE: OnceLock<Instant> = OnceLock::new();

fn origin() -> Result<Instant> {
    pinned(&BASE, sample)
}

struct Sample {
    before: Instant,
    ticks: Duration,
    width: Duration,
}

fn sample() -> Result<Sample> {
    use rustix::time::{ClockId, clock_gettime};
    let before = Instant::now();
    let now = clock_gettime(ClockId::Monotonic);
    let width = before.elapsed();
    Ok(Sample {
        before,
        ticks: Duration::try_from(now).map_err(|_| BAD)?,
        width,
    })
}

fn calibrate(attempts: usize, mut sample: impl FnMut() -> Result<Sample>) -> Result<Instant> {
    for _ in 0..attempts {
        let Sample {
            before,
            ticks,
            width,
        } = sample()?;
        if width <= ORIGIN_BOUND {
            return (before + width / 2).checked_sub(ticks).ok_or(BAD);
        }
    }
    Err(BAD)
}

fn pinned(base: &OnceLock<Instant>, sample: impl FnMut() -> Result<Sample>) -> Result<Instant> {
    if let Some(base) = base.get() {
        return Ok(*base);
    }
    let candidate = calibrate(ORIGIN_ATTEMPTS, sample)?;
    Ok(*base.get_or_init(|| candidate))
}

impl Wire for Instant {
    fn put(&self, out: &mut Body) -> Result<()> {
        let ticks = self.checked_duration_since(origin()?).ok_or(BAD)?;
        u64::try_from(ticks.as_nanos()).map_err(|_| BAD)?.put(out)
    }
    fn get(input: &mut &[u8]) -> Result<Self> {
        origin()?
            .checked_add(Duration::from_nanos(read(input)?))
            .ok_or(BAD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };

    const SLOW: Duration = ORIGIN_BOUND.saturating_add(Duration::from_nanos(1));

    /// A sampler whose first `slow` samples are one nanosecond too wide, then fit.
    /// `calls` counts every sample taken.
    fn sampler(
        before: Instant,
        ticks: Duration,
        slow: usize,
        calls: &AtomicUsize,
    ) -> impl FnMut() -> Result<Sample> + '_ {
        move || {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            Ok(Sample {
                before,
                ticks,
                width: if n < slow { SLOW } else { ORIGIN_BOUND },
            })
        }
    }

    fn expected(before: Instant, ticks: Duration) -> Instant {
        (before + ORIGIN_BOUND / 2).checked_sub(ticks).unwrap()
    }

    #[test]
    fn bound_is_fifty_microseconds_inclusive() {
        assert_eq!(ORIGIN_BOUND, Duration::from_micros(50));
        let (before, ticks) = (Instant::now(), Duration::from_secs(7));
        let calls = AtomicUsize::new(0);
        assert_eq!(
            calibrate(ORIGIN_ATTEMPTS, sampler(before, ticks, 0, &calls)),
            Ok(expected(before, ticks))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// The CI failure (#1104, `files.rs:473` `Err(Binding)`): the former single
    /// attempt refuses on one preempted first sample; the bounded retry accepts the
    /// next sample, which fits.
    #[test]
    fn one_preempted_sample_refused_the_single_attempt_and_is_now_resampled() {
        let (before, ticks) = (Instant::now(), Duration::from_secs(7));
        let calls = AtomicUsize::new(0);
        assert_eq!(calibrate(1, sampler(before, ticks, 1, &calls)), Err(BAD));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let calls = AtomicUsize::new(0);
        assert_eq!(
            calibrate(ORIGIN_ATTEMPTS, sampler(before, ticks, 1, &calls)),
            Ok(expected(before, ticks))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn slow_first_samples_are_discarded_and_a_fitting_one_is_pinned() {
        let (before, ticks) = (Instant::now(), Duration::from_secs(7));
        let calls = AtomicUsize::new(0);
        let base = OnceLock::new();
        assert_eq!(
            pinned(&base, sampler(before, ticks, 3, &calls)),
            Ok(expected(before, ticks))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        // The pinned value is the accepted sample's, never a discarded one's.
        assert_eq!(base.get(), Some(&expected(before, ticks)));
        // Pinned once: no further sample is taken.
        assert_eq!(
            pinned(&base, || panic!("resampled")),
            Ok(expected(before, ticks))
        );
    }

    #[test]
    fn every_slow_sample_refuses_after_a_bounded_number_and_pins_nothing() {
        let (before, ticks) = (Instant::now(), Duration::from_secs(7));
        let calls = AtomicUsize::new(0);
        let base = OnceLock::new();
        assert_eq!(
            pinned(&base, sampler(before, ticks, usize::MAX, &calls)),
            Err(BAD)
        );
        assert_eq!(calls.load(Ordering::SeqCst), ORIGIN_ATTEMPTS);
        assert!(base.get().is_none());
        // A later call samples afresh and may pin.
        let later = AtomicUsize::new(0);
        assert_eq!(
            pinned(&base, sampler(before, ticks, 0, &later)),
            Ok(expected(before, ticks))
        );
        assert_eq!(later.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_sampler_error_refuses_without_resampling() {
        let calls = AtomicUsize::new(0);
        let refused = calibrate(ORIGIN_ATTEMPTS, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(BAD)
        });
        assert_eq!(refused, Err(BAD));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn concurrent_first_use_returns_one_pinned_value() {
        const THREADS: usize = 8;
        let before = Instant::now();
        let base = OnceLock::new();
        let start = Barrier::new(THREADS);
        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..THREADS)
                .map(|i| {
                    let (base, start) = (&base, &start);
                    s.spawn(move || {
                        // Each thread would compute a different base, after one slow sample.
                        let ticks = Duration::from_secs(1 + u64::try_from(i).unwrap());
                        let calls = AtomicUsize::new(0);
                        start.wait();
                        pinned(base, sampler(before, ticks, 1, &calls)).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let held = *base.get().unwrap();
        assert!(results.iter().all(|r| *r == held));
        assert!((0..THREADS).any(|i| {
            held == expected(before, Duration::from_secs(1 + u64::try_from(i).unwrap()))
        }));
    }
}
