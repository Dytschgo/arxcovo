//! Strict little-endian D-Bus wire format with fixed-size stack buffers.
//!
//! The writer builds only fixed method calls with fixed arguments. The reader
//! accepts only the exact shapes entry asks for: every padding byte is zero,
//! every string is NUL-terminated without an interior NUL, and every length is
//! bounded by the message it sits in.

use crate::refuse::Refuse;
use crate::text::{Stack, byte, sub};

pub(crate) const OUT_CAP: usize = 384;
pub(crate) type Out = Stack<OUT_CAP>;

pub(crate) const METHOD_CALL: u8 = 1;
pub(crate) const METHOD_RETURN: u8 = 2;
pub(crate) const ERROR: u8 = 3;
pub(crate) const SIGNAL: u8 = 4;

pub(crate) const FIELD_PATH: u8 = 1;
pub(crate) const FIELD_INTERFACE: u8 = 2;
pub(crate) const FIELD_MEMBER: u8 = 3;
pub(crate) const FIELD_ERROR_NAME: u8 = 4;
pub(crate) const FIELD_REPLY_SERIAL: u8 = 5;
pub(crate) const FIELD_DESTINATION: u8 = 6;
pub(crate) const FIELD_SENDER: u8 = 7;
pub(crate) const FIELD_SIGNATURE: u8 = 8;
pub(crate) const FIELD_UNIX_FDS: u8 = 9;

pub(crate) const DESTINATION: &[u8] = b"org.freedesktop.systemd1";

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn ok(written: bool) -> Result<(), Refuse> {
    if written {
        Ok(())
    } else {
        Err(Refuse::BusOverflow)
    }
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn pad(out: &mut Out, align: usize) -> Result<(), Refuse> {
    while out.len() & (align - 1) != 0 {
        ok(out.put(0))?;
    }
    Ok(())
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn put_u32(out: &mut Out, v: u32) -> Result<(), Refuse> {
    pad(out, 4)?;
    ok(out.put(v as u8)
        && out.put((v >> 8) as u8)
        && out.put((v >> 16) as u8)
        && out.put((v >> 24) as u8))
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn patch_u32(out: &mut Out, at: usize, v: u32) -> Result<(), Refuse> {
    ok(out.patch(at, v as u8)
        && out.patch(at + 1, (v >> 8) as u8)
        && out.patch(at + 2, (v >> 16) as u8)
        && out.patch(at + 3, (v >> 24) as u8))
}

/// A `s` or `o` value: length, bytes, NUL.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn put_string(out: &mut Out, s: &[u8]) -> Result<(), Refuse> {
    put_u32(out, s.len() as u32)?;
    ok(out.put_all(s) && out.put(0))
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
fn field_string(out: &mut Out, code: u8, kind: u8, s: &[u8]) -> Result<(), Refuse> {
    pad(out, 8)?;
    ok(out.put(code) && out.put(1) && out.put(kind) && out.put(0))?;
    put_string(out, s)
}

/// The fixed header of a method call to PID 1, up to the 8-aligned body
/// start, which it returns. [`finish`] fills in the body length.
#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn method_call(
    out: &mut Out,
    serial: u32,
    path: &[u8],
    interface: &[u8],
    member: &[u8],
    signature: &[u8],
    unix_fds: u32,
) -> Result<usize, Refuse> {
    // endian, type, flags, version, body length, serial, field array length
    ok(out.put(b'l') && out.put(METHOD_CALL) && out.put(0) && out.put(1))?;
    put_u32(out, 0)?;
    put_u32(out, serial)?;
    put_u32(out, 0)?;
    field_string(out, FIELD_PATH, b'o', path)?;
    field_string(out, FIELD_INTERFACE, b's', interface)?;
    field_string(out, FIELD_MEMBER, b's', member)?;
    field_string(out, FIELD_DESTINATION, b's', DESTINATION)?;
    pad(out, 8)?;
    ok(out.put(FIELD_SIGNATURE) && out.put(1) && out.put(b'g') && out.put(0))?;
    ok(out.put(signature.len() as u8) && out.put_all(signature) && out.put(0))?;
    if unix_fds != 0 {
        pad(out, 8)?;
        ok(out.put(FIELD_UNIX_FDS) && out.put(1) && out.put(b'u') && out.put(0))?;
        put_u32(out, unix_fds)?;
    }
    let fields = out.len() - 16;
    patch_u32(out, 12, fields as u32)?;
    pad(out, 8)?;
    Ok(out.len())
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn put_body_u32(out: &mut Out, v: u32) -> Result<(), Refuse> {
    put_u32(out, v)
}

#[cfg_attr(
    all(arx_entry_text, not(test)),
    unsafe(link_section = ".text.arx_entry")
)]
#[inline(never)]
pub(crate) fn finish(out: &mut Out, body_start: usize) -> Result<(), Refuse> {
    let body = out.len() - body_start;
    patch_u32(out, 4, body as u32)
}

/// A bounded reader over one complete message. Alignment is relative to the
/// message start, as the D-Bus specification defines it.
pub(crate) struct Rd<'a> {
    m: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Rd<'a> {
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(always)]
    pub(crate) fn new(m: &'a [u8], pos: usize, end: usize) -> Self {
        let end = if end < m.len() { end } else { m.len() };
        Self { m, pos, end }
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(always)]
    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(always)]
    pub(crate) fn done(&self) -> bool {
        self.pos == self.end
    }

    /// Skip zero padding up to a multiple of `align` (a power of two).
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn align(&mut self, align: usize) -> Result<(), Refuse> {
        while self.pos & (align - 1) != 0 {
            if self.pos >= self.end || byte(self.m, self.pos) != 0 {
                return Err(Refuse::BusMessage);
            }
            self.pos += 1;
        }
        Ok(())
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn u8(&mut self) -> Result<u8, Refuse> {
        if self.pos >= self.end {
            return Err(Refuse::BusMessage);
        }
        let b = byte(self.m, self.pos);
        self.pos += 1;
        Ok(b)
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn u32(&mut self) -> Result<u32, Refuse> {
        self.align(4)?;
        if self.end - self.pos < 4 {
            return Err(Refuse::BusMessage);
        }
        let p = self.pos;
        let v = u32::from(byte(self.m, p))
            | (u32::from(byte(self.m, p + 1)) << 8)
            | (u32::from(byte(self.m, p + 2)) << 16)
            | (u32::from(byte(self.m, p + 3)) << 24);
        self.pos += 4;
        Ok(v)
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn u64(&mut self) -> Result<u64, Refuse> {
        self.align(8)?;
        let lo = self.u32()?;
        let hi = self.u32()?;
        Ok(u64::from(lo) | (u64::from(hi) << 32))
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn i32(&mut self) -> Result<i32, Refuse> {
        Ok(self.u32()? as i32)
    }

    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn boolean(&mut self) -> Result<bool, Refuse> {
        let v = self.u32()?;
        if v > 1 {
            return Err(Refuse::BusMessage);
        }
        Ok(v == 1)
    }

    /// `len` bytes followed by a NUL, with no NUL inside.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    fn terminated(&mut self, len: usize) -> Result<&'a [u8], Refuse> {
        if len >= self.end - self.pos {
            return Err(Refuse::BusMessage);
        }
        let Some(s) = sub(self.m, self.pos, len) else {
            return Err(Refuse::BusMessage);
        };
        let mut i = 0;
        while i < len {
            if byte(s, i) == 0 {
                return Err(Refuse::BusMessage);
            }
            i += 1;
        }
        if byte(self.m, self.pos + len) != 0 {
            return Err(Refuse::BusMessage);
        }
        self.pos += len + 1;
        Ok(s)
    }

    /// An `s` or `o` value.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn string(&mut self) -> Result<&'a [u8], Refuse> {
        let len = self.u32()? as usize;
        self.terminated(len)
    }

    /// A `g` value.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn signature(&mut self) -> Result<&'a [u8], Refuse> {
        let len = self.u8()? as usize;
        self.terminated(len)
    }

    /// An `ay` value.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], Refuse> {
        let len = self.u32()? as usize;
        if len > self.end - self.pos {
            return Err(Refuse::BusMessage);
        }
        let Some(s) = sub(self.m, self.pos, len) else {
            return Err(Refuse::BusMessage);
        };
        self.pos += len;
        Ok(s)
    }

    /// Starts an array: reads its byte length and the padding to the element
    /// alignment, and returns the offset where the array ends.
    #[cfg_attr(
        all(arx_entry_text, not(test)),
        unsafe(link_section = ".text.arx_entry")
    )]
    #[inline(never)]
    pub(crate) fn array(&mut self, element_align: usize) -> Result<usize, Refuse> {
        let len = self.u32()? as usize;
        self.align(element_align)?;
        if len > self.end - self.pos {
            return Err(Refuse::BusMessage);
        }
        Ok(self.pos + len)
    }
}
