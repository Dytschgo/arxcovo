//! The static-PIE shape both sides require of a held image before it may be executed or
//! accepted as executed: an x86-64 little-endian `ET_DYN` ELF64 with no `PT_INTERP`, no
//! `DT_NEEDED` and no writable-and-executable segment. Bounded, read-only and portable.
//! The release build's full `verify_entry` audit stays the qualification evidence; this is
//! the runtime refusal of a loader-dependent or substituted image.
#![forbid(unsafe_code)]

const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const PHDR_MAX: usize = 64;
const DYN_MAX: usize = 4096;

/// Why an image is not an acceptable static PIE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    Header,
    NotPie,
    Machine,
    ProgramHeaders,
    Interpreter,
    WritableExecutable,
    Dynamic,
    Needed,
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}
fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}
fn index(value: u64) -> Option<usize> {
    usize::try_from(value).ok()
}

/// Checks the whole image `bytes`.
///
/// # Errors
///
/// The first [`Shape`] violation.
pub fn static_pie(bytes: &[u8]) -> Result<(), Shape> {
    let ident = bytes.get(..16).ok_or(Shape::Header)?;
    if ident[..4] != *b"\x7fELF" || ident[4] != 2 || ident[5] != 1 || ident[6] != 1 {
        return Err(Shape::Header);
    }
    if u16_at(bytes, 16).ok_or(Shape::Header)? != ET_DYN {
        return Err(Shape::NotPie);
    }
    if u16_at(bytes, 18).ok_or(Shape::Header)? != EM_X86_64 {
        return Err(Shape::Machine);
    }
    let phoff = index(u64_at(bytes, 32).ok_or(Shape::Header)?).ok_or(Shape::Header)?;
    let phentsize = usize::from(u16_at(bytes, 54).ok_or(Shape::Header)?);
    let phnum = usize::from(u16_at(bytes, 56).ok_or(Shape::Header)?);
    if phentsize != 56 || phnum == 0 || phnum > PHDR_MAX {
        return Err(Shape::ProgramHeaders);
    }
    let mut dynamic = None;
    for i in 0..phnum {
        let at = phoff
            .checked_add(i * phentsize)
            .ok_or(Shape::ProgramHeaders)?;
        let kind = u32_at(bytes, at).ok_or(Shape::ProgramHeaders)?;
        let flags = u32_at(bytes, at + 4).ok_or(Shape::ProgramHeaders)?;
        match kind {
            PT_INTERP => return Err(Shape::Interpreter),
            PT_LOAD if flags & (PF_W | PF_X) == PF_W | PF_X => {
                return Err(Shape::WritableExecutable);
            }
            PT_DYNAMIC => {
                if dynamic.is_some() {
                    return Err(Shape::Dynamic);
                }
                let offset = index(u64_at(bytes, at + 8).ok_or(Shape::Dynamic)?);
                let size = index(u64_at(bytes, at + 32).ok_or(Shape::Dynamic)?);
                dynamic = Some((offset.ok_or(Shape::Dynamic)?, size.ok_or(Shape::Dynamic)?));
            }
            _ => {}
        }
    }
    // A static PIE keeps a dynamic section for its own relocations; it needs no library.
    let (offset, size) = dynamic.ok_or(Shape::Dynamic)?;
    let entries = size / 16;
    if size % 16 != 0 || entries == 0 || entries > DYN_MAX {
        return Err(Shape::Dynamic);
    }
    for i in 0..entries {
        let at = offset.checked_add(i * 16).ok_or(Shape::Dynamic)?;
        match u64_at(bytes, at).ok_or(Shape::Dynamic)? {
            DT_NEEDED => return Err(Shape::Needed),
            DT_NULL => return Ok(()),
            _ => {}
        }
    }
    Err(Shape::Dynamic)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal well-formed static PIE image with one `PT_LOAD` and one `PT_DYNAMIC`.
    pub(crate) fn image(extra: &[(u32, u32)], dynamic: &[u64]) -> Vec<u8> {
        let mut phdrs: Vec<(u32, u32)> = vec![(PT_LOAD, 5), (PT_DYNAMIC, 6)];
        phdrs.extend_from_slice(extra);
        let phoff = 64_usize;
        let dyn_off = phoff + 56 * phdrs.len();
        let mut bytes = vec![0_u8; dyn_off + 16 * (dynamic.len() + 1)];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        bytes[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        bytes[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&u16::try_from(phdrs.len()).unwrap().to_le_bytes());
        for (i, (kind, flags)) in phdrs.iter().enumerate() {
            let at = phoff + 56 * i;
            bytes[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
            if *kind == PT_DYNAMIC {
                bytes[at + 8..at + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
                let size = 16 * (dynamic.len() + 1);
                bytes[at + 32..at + 40].copy_from_slice(&(size as u64).to_le_bytes());
            }
        }
        for (i, tag) in dynamic.iter().enumerate() {
            let at = dyn_off + 16 * i;
            bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn accepts_only_a_loader_free_x86_64_pie() {
        assert_eq!(static_pie(&image(&[], &[0x6fff_fffb, 7])), Ok(()));
        assert_eq!(
            static_pie(&image(&[(PT_INTERP, 4)], &[])),
            Err(Shape::Interpreter)
        );
        assert_eq!(static_pie(&image(&[], &[7, DT_NEEDED])), Err(Shape::Needed));
        assert_eq!(
            static_pie(&image(&[(PT_LOAD, PF_W | PF_X)], &[])),
            Err(Shape::WritableExecutable)
        );
        assert_eq!(
            static_pie(&image(&[(PT_DYNAMIC, 6)], &[])),
            Err(Shape::Dynamic)
        );
        let mut exec = image(&[], &[]);
        exec[16] = 2;
        assert_eq!(static_pie(&exec), Err(Shape::NotPie));
        let mut arm = image(&[], &[]);
        arm[18] = 183;
        assert_eq!(static_pie(&arm), Err(Shape::Machine));
        assert_eq!(static_pie(b"#!/bin/sh\n"), Err(Shape::Header));
        let full = image(&[], &[]);
        assert!(
            static_pie(&full[..full.len() - 16]).is_err(),
            "truncated dynamic"
        );
    }
}
