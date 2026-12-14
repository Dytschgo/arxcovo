//! Byte primitives for the pre-relocation entry.
//!
//! The entry runs before relocation, so it may not call `memcmp`, `bcmp`,
//! `memcpy` or `memset`, or reach a panic. Comparisons are opaque explicit
//! loops (`#[inline(never)]`, so LLVM cannot fold a chain of them into a jump
//! table). Writes into stack buffers are volatile, so LLVM cannot turn a copy
//! loop into a `memcpy` call. Every access is bounds-checked by hand.

use core::mem::MaybeUninit;

/// Byte `i` of `s`, or 0 past its end.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(always)]
pub(crate) fn byte(s: &[u8], i: usize) -> u8 {
    if i < s.len() {
        // SAFETY: `i < s.len()`.
        unsafe { *s.as_ptr().add(i) }
    } else {
        0
    }
}

/// `s[start..start + len]`, or `None` when that range is not inside `s`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(always)]
pub(crate) fn sub(s: &[u8], start: usize, len: usize) -> Option<&[u8]> {
    if start > s.len() || len > s.len() - start {
        return None;
    }
    // SAFETY: `start + len <= s.len()`, checked above without overflow.
    Some(unsafe { core::slice::from_raw_parts(s.as_ptr().add(start), len) })
}

/// `buf[start..]` as a writable slice, or `None` when `start` is past its end.
/// An explicit pointer split, so the entry never depends on
/// `SliceIndex::get_mut` being inlined.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(always)]
pub(crate) fn sub_mut(buf: &mut [MaybeUninit<u8>], start: usize) -> Option<&mut [MaybeUninit<u8>]> {
    if start > buf.len() {
        return None;
    }
    // SAFETY: `start <= buf.len()`, so the tail lies inside `buf`, and the
    // returned slice reborrows `buf` mutably for its lifetime.
    Some(unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr().add(start), buf.len() - start) })
}

/// The first `n` bytes of `buf`, which the caller has initialised.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(always)]
pub(crate) fn filled(buf: &[MaybeUninit<u8>], n: usize) -> &[u8] {
    let n = if n < buf.len() { n } else { buf.len() };
    // SAFETY: the caller initialised `buf[..n]` (a kernel or host write), and
    // `n <= buf.len()`.
    unsafe { core::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) }
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if byte(a, i) != byte(b, i) {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn starts_with(s: &[u8], prefix: &[u8]) -> bool {
    match sub(s, 0, prefix.len()) {
        Some(head) => eq(head, prefix),
        None => false,
    }
}

/// `Some(s) == Some(want)`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn is(s: Option<&[u8]>, want: &[u8]) -> bool {
    match s {
        Some(s) => eq(s, want),
        None => false,
    }
}

/// Index of the first `b` in `s`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn find(s: &[u8], b: u8) -> Option<usize> {
    let mut i = 0;
    while i < s.len() {
        if byte(s, i) == b {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// A canonical unsigned decimal: 1 to 20 digits, no sign, no leading zero
/// except `0` itself, and no overflow. Uses no division.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn parse_decimal(s: &[u8]) -> Option<u64> {
    const LIMIT: u64 = u64::MAX / 10;
    if s.is_empty() || s.len() > 20 || (s.len() > 1 && byte(s, 0) == b'0') {
        return None;
    }
    let mut value: u64 = 0;
    let mut i = 0;
    while i < s.len() {
        let c = byte(s, i);
        if !c.is_ascii_digit() {
            return None;
        }
        let digit = u64::from(c - b'0');
        if value > LIMIT || (value == LIMIT && digit > u64::MAX % 10) {
            return None;
        }
        value = value * 10 + digit;
        i += 1;
    }
    Some(value)
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(always)]
fn lower_hex(c: u8) -> Option<u64> {
    if c.is_ascii_digit() {
        Some(u64::from(c - b'0'))
    } else if c.wrapping_sub(b'a') < 6 {
        Some(u64::from(c - b'a' + 10))
    } else {
        None
    }
}

/// Exactly `2 * count` lowercase hex digits, big-endian, `count <= 8`.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn hex_word(s: &[u8], start: usize) -> Option<u64> {
    let mut value: u64 = 0;
    let mut i = 0;
    while i < 16 {
        value = (value << 4) | lower_hex(byte(s, start + i))?;
        i += 1;
    }
    Some(value)
}

/// A 128-bit ID as two big-endian words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Id128 {
    pub hi: u64,
    pub lo: u64,
}

/// `INVOCATION_ID`: exactly 32 lowercase hex digits.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn parse_id128_hex(s: &[u8]) -> Option<Id128> {
    if s.len() != 32 {
        return None;
    }
    let hi = hex_word(s, 0)?;
    let lo = hex_word(s, 16)?;
    Some(Id128 { hi, lo })
}

/// A D-Bus `ay` of exactly 16 bytes.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn id128_bytes(s: &[u8]) -> Option<Id128> {
    if s.len() != 16 {
        return None;
    }
    let mut hi: u64 = 0;
    let mut lo: u64 = 0;
    let mut i = 0;
    while i < 8 {
        hi = (hi << 8) | u64::from(byte(s, i));
        lo = (lo << 8) | u64::from(byte(s, i + 8));
        i += 1;
    }
    Some(Id128 { hi, lo })
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn same_id(a: Id128, b: Id128) -> bool {
    a.hi == b.hi && a.lo == b.lo
}

/// A bounded stack buffer written with volatile stores.
pub(crate) struct Stack<const N: usize> {
    buf: [MaybeUninit<u8>; N],
    len: usize,
}

impl<const N: usize> Stack<N> {
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(always)]
    pub(crate) fn new() -> Self {
        Self {
            buf: [const { MaybeUninit::uninit() }; N],
            len: 0,
        }
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Appends one byte; `false` when full.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn put(&mut self, b: u8) -> bool {
        if self.len >= N {
            return false;
        }
        // SAFETY: `self.len < N`, so the slot is inside `self.buf`.
        unsafe {
            core::ptr::write_volatile(self.buf.as_mut_ptr().add(self.len).cast::<u8>(), b);
        }
        self.len += 1;
        true
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn put_all(&mut self, s: &[u8]) -> bool {
        let mut i = 0;
        while i < s.len() {
            if !self.put(byte(s, i)) {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Overwrites an already written byte.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn patch(&mut self, at: usize, b: u8) -> bool {
        if at >= self.len {
            return false;
        }
        // SAFETY: `at < self.len <= N`.
        unsafe {
            core::ptr::write_volatile(self.buf.as_mut_ptr().add(at).cast::<u8>(), b);
        }
        true
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(always)]
    pub(crate) fn bytes(&self) -> &[u8] {
        filled(&self.buf, self.len)
    }
}

/// Appends the decimal form of `n < 100000` without division.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn put_decimal<const N: usize>(out: &mut Stack<N>, n: u32) -> bool {
    if n >= 100_000 {
        return false;
    }
    let mut rest = n;
    let mut started = false;
    let mut power: u32 = 10_000;
    while power > 0 {
        let mut digit = 0u8;
        while rest >= power {
            rest -= power;
            digit += 1;
        }
        if digit != 0 || started || power == 1 {
            started = true;
            if !out.put(b'0' + digit) {
                return false;
            }
        }
        power = next_power_down(power);
    }
    true
}

/// 10000 -> 1000 -> 100 -> 10 -> 1 -> 0, without division. One explicit
/// comparison chain: a `match` could become a jump table.
#[allow(clippy::bool_to_int_with_if)]
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn next_power_down(power: u32) -> u32 {
    if power == 10_000 {
        1000
    } else if power == 1000 {
        100
    } else if power == 100 {
        10
    } else if power == 10 {
        1
    } else {
        0
    }
}
