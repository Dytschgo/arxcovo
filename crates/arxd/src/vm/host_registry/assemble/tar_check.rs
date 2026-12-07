//! A bounded structural check of a base layer's uncompressed tar stream
//! (ADR 0087 PR 4b).
//!
//! Matching digests prove which bytes a layer holds, not that Docker can
//! apply them. The check accepts the POSIX ustar and GNU tar headers that
//! layer writers emit, with PAX (`x`, `g`) and GNU long-name (`L`, `K`)
//! records, and requires:
//!
//! - a valid header checksum and magic, plus octal or base-256 numeric
//!   fields (mode, uid, gid, size, mtime and both device numbers), with
//!   valid per-entry PAX numeric overrides;
//! - entry types Docker applies: regular files, hard and symbolic links,
//!   character and block devices, directories and FIFOs;
//! - valid PAX textual records and no GNU sparse metadata;
//! - no data on links, devices, directories or FIFOs;
//! - relative names without a `..` component, and hard-link targets of the
//!   same form. Symbolic-link targets may point anywhere, as Docker
//!   resolves them inside the root;
//! - the end-of-archive marker of two zero blocks, followed only by zero
//!   bytes.
//!
//! OCI whiteout names are valid here: base layers are copied unchanged.

use super::AssembleRefusal;
use std::{
    collections::BTreeMap,
    io::{self, Write},
};

const BLOCK: usize = 512;
/// At most this many bytes in one PAX or GNU long-name record.
const MAX_RECORD: u64 = 1 << 20;
/// At most this many headers in one layer.
const MAX_ENTRIES: u64 = 4_000_000;

/// What the next bytes of the stream are.
enum State {
    /// A header block.
    Header,
    /// Entry data and its padding. `record` collects an extension record.
    Data {
        remaining: u64,
        padding: u64,
        record: Option<(u8, Vec<u8>)>,
    },
    /// After the first zero block: only zero bytes may follow.
    End { zero_blocks: u64 },
}

/// A streaming tar checker. Feed it the uncompressed layer with
/// [`Write`], then call [`TarCheck::finish`].
pub(super) struct TarCheck {
    state: State,
    block: [u8; BLOCK],
    filled: usize,
    entries: u64,
    /// The latest per-entry PAX header. GNU overrides are tracked separately.
    pax: Option<BTreeMap<String, String>>,
    gnu_path: Option<String>,
    gnu_link: Option<String>,
    failed: bool,
}

impl TarCheck {
    pub(super) fn new() -> Self {
        Self {
            state: State::Header,
            block: [0; BLOCK],
            filled: 0,
            entries: 0,
            pax: None,
            gnu_path: None,
            gnu_link: None,
            failed: false,
        }
    }

    /// The stream ended: it must have ended at a complete archive.
    pub(super) fn finish(self) -> Result<(), AssembleRefusal> {
        match self.state {
            State::End { zero_blocks } if !self.failed && zero_blocks >= 2 && self.filled == 0 => {
                Ok(())
            }
            _ => Err(AssembleRefusal::BaseImage),
        }
    }

    fn feed(&mut self, mut bytes: &[u8]) -> Result<(), ()> {
        while !bytes.is_empty() {
            match &mut self.state {
                State::Data {
                    remaining,
                    padding,
                    record,
                } if *remaining > 0 || *padding > 0 => {
                    let wanted = usize::try_from((*remaining + *padding).min(bytes.len() as u64))
                        .map_err(|_| ())?;
                    let (chunk, rest) = bytes.split_at(wanted);
                    let data =
                        usize::try_from((*remaining).min(chunk.len() as u64)).map_err(|_| ())?;
                    if let Some((_, buffer)) = record {
                        buffer.extend_from_slice(&chunk[..data]);
                    }
                    if chunk[data..].iter().any(|byte| *byte != 0) {
                        return Err(());
                    }
                    *remaining -= data as u64;
                    *padding -= (chunk.len() - data) as u64;
                    bytes = rest;
                }
                State::Data { record, .. } => {
                    if let Some((kind, buffer)) = record.take() {
                        self.extension(kind, &buffer)?;
                    }
                    self.state = State::Header;
                }
                State::Header | State::End { .. } => {
                    let take = (BLOCK - self.filled).min(bytes.len());
                    self.block[self.filled..self.filled + take].copy_from_slice(&bytes[..take]);
                    self.filled += take;
                    bytes = &bytes[take..];
                    if self.filled == BLOCK {
                        self.filled = 0;
                        self.block()?;
                    }
                }
            }
        }
        Ok(())
    }

    /// One complete block in the header or end state.
    fn block(&mut self) -> Result<(), ()> {
        let zero = self.block.iter().all(|byte| *byte == 0);
        match &mut self.state {
            State::End { zero_blocks } => {
                if !zero {
                    return Err(());
                }
                *zero_blocks += 1;
                Ok(())
            }
            State::Header if zero => {
                if self.pax.is_some() || self.gnu_path.is_some() || self.gnu_link.is_some() {
                    return Err(());
                }
                self.state = State::End { zero_blocks: 1 };
                Ok(())
            }
            State::Header => self.header(),
            State::Data { .. } => Err(()),
        }
    }

    fn header(&mut self) -> Result<(), ()> {
        let block = self.block;
        self.entries += 1;
        if self.entries > MAX_ENTRIES || !checksum(&block) {
            return Err(());
        }
        let gnu = &block[257..265] == b"ustar  \0";
        if !gnu && &block[257..265] != b"ustar\x0000" {
            return Err(());
        }
        for field in [100..108, 108..116, 116..124, 136..148, 329..337, 337..345] {
            numeric(&block[field]).ok_or(())?;
        }
        let size = numeric(&block[124..136])
            .and_then(|size| u64::try_from(size).ok())
            .ok_or(())?;
        let kind = block[156];
        if matches!(kind, b'x' | b'g' | b'L' | b'K') {
            if size > MAX_RECORD {
                return Err(());
            }
            self.state = State::Data {
                remaining: size,
                padding: padding(size),
                record: Some((kind, Vec::new())),
            };
            return Ok(());
        }
        let mut pax = self.pax.take().unwrap_or_default();
        let size = pax_size(&pax)?.unwrap_or(size);
        // Go applies GNU names after merging PAX, in either record order.
        let path = self
            .gnu_path
            .take()
            .or_else(|| take_pax_name(&mut pax, "path"));
        let name = if let Some(path) = path {
            path
        } else {
            let name = text(&block[..100])?;
            let prefix = if gnu {
                String::new()
            } else {
                text(&block[345..500])?
            };
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };
        let link = match self
            .gnu_link
            .take()
            .or_else(|| take_pax_name(&mut pax, "linkpath"))
        {
            Some(link) => link,
            None => text(&block[157..257])?,
        };
        let directory = kind == b'5';
        if !safe_path(&name, directory) {
            return Err(());
        }
        match kind {
            b'0' | 0 | b'7' => {}
            b'1' if size == 0 && safe_path(&link, false) => {}
            b'2' if size == 0 && !link.is_empty() && !link.contains('\0') => {}
            b'3' | b'4' | b'5' | b'6' if size == 0 => {}
            _ => return Err(()),
        }
        self.state = State::Data {
            remaining: size,
            padding: padding(size),
            record: None,
        };
        Ok(())
    }

    /// Applies one PAX or GNU long-name record to the next entry.
    fn extension(&mut self, kind: u8, record: &[u8]) -> Result<(), ()> {
        match kind {
            b'L' | b'K' => {
                let end = record
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(record.len());
                let value = std::str::from_utf8(&record[..end])
                    .map_err(|_| ())?
                    .to_owned();
                if record[end..].iter().any(|byte| *byte != 0) || value.is_empty() {
                    return Err(());
                }
                let slot = if kind == b'L' {
                    &mut self.gnu_path
                } else {
                    &mut self.gnu_link
                };
                if slot.replace(value).is_some() {
                    return Err(());
                }
            }
            b'g' => {
                let pax = pax_records(record)?;
                if ["path", "linkpath", "size"]
                    .iter()
                    .any(|key| pax.contains_key(*key))
                {
                    return Err(());
                }
                // Go returns the global header as its own entry.
                self.pax = None;
                self.gnu_path = None;
                self.gnu_link = None;
            }
            _ => self.pax = Some(pax_records(record)?),
        }
        Ok(())
    }
}

fn take_pax_name(pax: &mut BTreeMap<String, String>, key: &str) -> Option<String> {
    pax.remove(key).filter(|value| !value.is_empty())
}

/// Go merges only the last value of each key in the latest local PAX
/// header. Empty values leave the fixed header intact.
fn pax_size(pax: &BTreeMap<String, String>) -> Result<Option<u64>, ()> {
    for value in ["uid", "gid"].iter().filter_map(|key| pax.get(*key)) {
        if !value.is_empty() {
            value.parse::<i64>().map_err(|_| ())?;
        }
    }
    for value in ["atime", "mtime", "ctime"]
        .iter()
        .filter_map(|key| pax.get(*key))
    {
        if !value.is_empty() {
            let (seconds, fraction) = value.split_once('.').unwrap_or((value, ""));
            seconds.parse::<i64>().map_err(|_| ())?;
            if !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(());
            }
        }
    }
    pax.get("size")
        .filter(|value| !value.is_empty())
        .map(|value| {
            let size = value.parse::<i64>().map_err(|_| ())?;
            u64::try_from(size).map_err(|_| ())
        })
        .transpose()
}

impl Write for TarCheck {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !self.failed && self.feed(bytes).is_err() {
            self.failed = true;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn padding(size: u64) -> u64 {
    (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64
}

/// The header checksum, in its unsigned or historical signed form.
fn checksum(block: &[u8; BLOCK]) -> bool {
    let Some(stored) = octal(&block[148..156]) else {
        return false;
    };
    let mut unsigned = 0_u64;
    let mut signed = 0_i64;
    for (index, byte) in block.iter().enumerate() {
        let byte = if (148..156).contains(&index) {
            b' '
        } else {
            *byte
        };
        unsigned += u64::from(byte);
        signed += i64::from(byte.cast_signed());
    }
    stored == unsigned || i64::try_from(stored).is_ok_and(|stored| stored == signed)
}

/// An octal checksum field: optional leading spaces, at least one octal
/// digit, then only NULs or spaces.
fn octal(field: &[u8]) -> Option<u64> {
    let start = field.iter().position(|byte| *byte != b' ')?;
    let digits = field[start..]
        .iter()
        .take_while(|byte| (b'0'..=b'7').contains(*byte))
        .count();
    let rest = &field[start + digits..];
    if digits == 0 || rest.iter().any(|byte| *byte != 0 && *byte != b' ') {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(&field[start..start + digits]).ok()?, 8).ok()
}

/// A tar header number as read by Go's archive/tar. The binary flag is
/// followed by a signed big-endian value. The widest field is 12 bytes,
/// so an i128 can hold it before checking the reader's i64 range.
fn numeric(field: &[u8]) -> Option<i64> {
    let (&first, rest) = field.split_first()?;
    if first & 0x80 == 0 {
        // Go trims both ends before parsing the NUL-terminated octal prefix.
        let non_padding = |byte: &u8| !matches!(byte, b' ' | 0);
        let Some(start) = field.iter().position(non_padding) else {
            return Some(0);
        };
        let end = field.iter().rposition(non_padding)?;
        let digits = field[start..=end].split(|byte| *byte == 0).next()?;
        if !digits.iter().all(|byte| matches!(byte, b'0'..=b'7')) {
            return None;
        }
        return i64::from_str_radix(std::str::from_utf8(digits).ok()?, 8).ok();
    }

    let signed_prefix = i128::from(first & 0x3f) - i128::from(first & 0x40);
    let value = rest.iter().fold(signed_prefix, |value, byte| {
        (value << 8) | i128::from(*byte)
    });
    i64::try_from(value).ok()
}

/// A NUL-terminated UTF-8 header string.
fn text(field: &[u8]) -> Result<String, ()> {
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    Ok(std::str::from_utf8(&field[..end])
        .map_err(|_| ())?
        .to_owned())
}

/// A relative name with no `..` component. Only a directory may name the
/// root itself (`./`).
fn safe_path(name: &str, directory: bool) -> bool {
    if name.is_empty() || name.starts_with('/') || name.contains('\0') {
        return false;
    }
    let mut parts = name
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".");
    let mut any = false;
    for part in parts.by_ref() {
        if part == ".." {
            return false;
        }
        any = true;
    }
    any || directory
}

/// The `<length> <key>=<value>\n` records of a PAX extended header.
fn pax_records(mut record: &[u8]) -> Result<BTreeMap<String, String>, ()> {
    let mut records = BTreeMap::new();
    while !record.is_empty() {
        let space = record.iter().position(|byte| *byte == b' ').ok_or(())?;
        let length: usize = std::str::from_utf8(&record[..space])
            .map_err(|_| ())?
            .parse()
            .map_err(|_| ())?;
        if length <= space + 1 || length > record.len() || record[length - 1] != b'\n' {
            return Err(());
        }
        let entry = std::str::from_utf8(&record[space + 1..length - 1]).map_err(|_| ())?;
        let (key, value) = entry.split_once('=').ok_or(())?;
        if key.is_empty()
            || key.contains('\0')
            || key.starts_with("GNU.sparse.")
            || (matches!(key, "path" | "linkpath" | "uname" | "gname") && value.contains('\0'))
        {
            return Err(());
        }
        records.insert(key.to_owned(), value.to_owned());
        record = &record[length..];
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::{octal, pax_records};

    #[test]
    fn octal_checksum_requires_at_least_one_digit() {
        assert_eq!(octal(b"000000\0 "), Some(0));
        for field in [b"        ", b"\0\0\0\0\0\0\0\0", b" \0 \0 \0 \0"] {
            assert_eq!(octal(field), None, "padding {field:?}");
        }
    }

    // A short record for the ingestion check, without a tar layer.
    fn record(key: &str, value: &str) -> String {
        let length = key.len() + value.len() + 5;
        assert!((10..100).contains(&length));
        format!("{length} {key}={value}\n")
    }

    #[test]
    fn ingestion_checks_each_textual_record_before_it_can_be_superseded() {
        for key in ["path", "linkpath", "uname", "gname"] {
            let valid = record(key, "example");
            assert!(pax_records(valid.as_bytes()).is_ok());
            let malformed = record(key, "exam\0ple") + &valid;
            assert!(pax_records(malformed.as_bytes()).is_err(), "{key}");
        }
        assert!(pax_records(record("la\0bel", "example").as_bytes()).is_err());
        assert!(pax_records(record("SCHILY.xattr.user.label", "a\0b").as_bytes()).is_ok());
    }

    #[test]
    fn ingestion_refuses_gnu_sparse_metadata() {
        for key in ["GNU.sparse.major", "GNU.sparse.map"] {
            assert!(pax_records(record(key, "0").as_bytes()).is_err(), "{key}");
        }
    }
}
