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
fn origin() -> Result<Instant> {
    use rustix::time::{ClockId, clock_gettime};
    static BASE: OnceLock<Instant> = OnceLock::new();
    if let Some(base) = BASE.get() {
        return Ok(*base);
    }
    let before = Instant::now();
    let now = clock_gettime(ClockId::Monotonic);
    let elapsed = before.elapsed();
    require(elapsed <= Duration::from_micros(50))?;
    let ticks = Duration::try_from(now).map_err(|_| BAD)?;
    let base = (before + elapsed / 2).checked_sub(ticks).ok_or(BAD)?;
    Ok(*BASE.get_or_init(|| base))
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
