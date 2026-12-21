//! Decode one `org.freedesktop.DBus.Properties.GetAll` reply.
//!
//! systemd answers `GetAll` with every property of one interface as `a{sv}`.
//! Only the requested keys are returned. Each one is re-marshalled at body
//! offset 0, so it is byte-identical to the `v` body of a `Properties.Get`
//! reply for the same property and the existing typed decoders still apply.
//! Every other entry is fully validated and then discarded.
#![forbid(unsafe_code)]

use super::{OUTPUT_LIMIT, Result, UNKNOWN};
use std::collections::BTreeSet;

// The D-Bus specification limits arrays and structs to 32 nesting levels
// each, 64 in total. Variants count here too, so a chain of nested variants
// cannot recurse without bound.
const DEPTH: usize = 64;

struct Reader<'a> {
    body: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(len)?;
        let bytes = self.body.get(self.at..end)?;
        self.at = end;
        Some(bytes)
    }

    // Alignment padding is part of the wire format and must be zero.
    fn align(&mut self, alignment: usize) -> Option<()> {
        let len = self.at.next_multiple_of(alignment) - self.at;
        self.take(len)?.iter().all(|&b| b == 0).then_some(())
    }

    fn u32(&mut self) -> Option<u32> {
        self.align(4)?;
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn nul(&mut self) -> Option<()> {
        (self.take(1)? == [0]).then_some(())
    }

    fn text(&mut self) -> Option<&'a str> {
        let len = usize::try_from(self.u32()?).ok()?;
        let bytes = self.take(len)?;
        self.nul()?;
        if bytes.contains(&0) {
            return None;
        }
        std::str::from_utf8(bytes).ok()
    }

    fn signature(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.take(1)?[0]);
        let signature = self.take(len)?;
        self.nul()?;
        Some(signature)
    }
}

fn pad(out: &mut Vec<u8>, alignment: usize) {
    out.resize(out.len().next_multiple_of(alignment), 0);
}

fn push_text(out: &mut Vec<u8>, text: &str) -> Option<()> {
    pad(out, 4);
    out.extend(u32::try_from(text.len()).ok()?.to_le_bytes());
    out.extend(text.as_bytes());
    out.push(0);
    Some(())
}

fn push_signature(out: &mut Vec<u8>, signature: &[u8]) -> Option<()> {
    out.push(u8::try_from(signature.len()).ok()?);
    out.extend(signature);
    out.push(0);
    Some(())
}

fn alignment(code: u8) -> usize {
    match code {
        b'n' | b'q' => 2,
        b'b' | b'i' | b'u' | b'h' | b's' | b'o' | b'a' => 4,
        b'x' | b't' | b'd' | b'(' | b'{' => 8,
        _ => 1,
    }
}

fn basic(code: u8) -> bool {
    b"ybnqiuxtdhsog".contains(&code)
}

/// The length of the single complete type that starts `signature`.
fn complete(signature: &[u8], depth: usize) -> Option<usize> {
    if depth > DEPTH {
        return None;
    }
    match *signature.first()? {
        code if basic(code) || code == b'v' => Some(1),
        // A dict entry only occurs as an array element. It holds one basic
        // key and one complete value.
        b'a' if signature.get(1) == Some(&b'{') => {
            if !basic(*signature.get(2)?) {
                return None;
            }
            let end = 3 + complete(&signature[3..], depth + 1)?;
            (signature.get(end) == Some(&b'}')).then_some(end + 1)
        }
        b'a' => Some(1 + complete(&signature[1..], depth + 1)?),
        b'(' => {
            let mut end = 1;
            while *signature.get(end)? != b')' {
                end += complete(&signature[end..], depth + 1)?;
            }
            (end > 1).then_some(end + 1)
        }
        _ => None,
    }
}

fn single(signature: &[u8]) -> Option<()> {
    (complete(signature, 0)? == signature.len()).then_some(())
}

fn signature_value(signature: &[u8]) -> Option<()> {
    let mut at = 0;
    while at < signature.len() {
        at += complete(&signature[at..], 0)?;
    }
    Some(())
}

/// Copy one value of the complete type that starts `signature` and return
/// the rest of `signature`. Padding is recomputed for the value's position in
/// `out`, which is the start of its own message body.
fn copy<'s>(
    signature: &'s [u8],
    from: &mut Reader<'_>,
    out: &mut Vec<u8>,
    depth: usize,
) -> Option<&'s [u8]> {
    if depth > DEPTH {
        return None;
    }
    let (&code, rest) = signature.split_first()?;
    from.align(alignment(code))?;
    pad(out, alignment(code));
    match code {
        b'y' => out.extend(from.take(1)?),
        b'n' | b'q' => out.extend(from.take(2)?),
        b'i' | b'u' | b'h' => out.extend(from.take(4)?),
        b'x' | b't' | b'd' => out.extend(from.take(8)?),
        b'b' => {
            let value = from.u32()?;
            if value > 1 {
                return None;
            }
            out.extend(value.to_le_bytes());
        }
        b's' | b'o' => push_text(out, from.text()?)?,
        b'g' => {
            let value = from.signature()?;
            signature_value(value)?;
            push_signature(out, value)?;
        }
        b'v' => {
            let inner = from.signature()?;
            single(inner)?;
            push_signature(out, inner)?;
            copy(inner, from, out, depth + 1)?;
        }
        b'a' => {
            let end = complete(signature, depth)?;
            let element = &signature[1..end];
            let len = usize::try_from(from.u32()?).ok()?;
            let element_alignment = alignment(element[0]);
            // The padding before the first element is present even when the
            // array is empty and is not counted in its length.
            from.align(element_alignment)?;
            let last = from.at.checked_add(len)?;
            if last > from.body.len() {
                return None;
            }
            let length_at = out.len();
            out.extend([0; 4]);
            pad(out, element_alignment);
            let first = out.len();
            while from.at < last {
                if !copy(element, from, out, depth + 1)?.is_empty() {
                    return None;
                }
            }
            if from.at != last {
                return None;
            }
            let written = u32::try_from(out.len() - first).ok()?;
            out[length_at..length_at + 4].copy_from_slice(&written.to_le_bytes());
            return Some(&signature[end..]);
        }
        b'(' => {
            let mut rest = rest;
            while *rest.first()? != b')' {
                rest = copy(rest, from, out, depth + 1)?;
            }
            return Some(&rest[1..]);
        }
        b'{' => {
            let value = copy(rest, from, out, depth + 1)?;
            let close = copy(value, from, out, depth + 1)?;
            return close.strip_prefix(b"}");
        }
        _ => return None,
    }
    Some(rest)
}

/// Return the `Properties.Get` body of each of `keys`, in order. Every key
/// must be present exactly once. Any malformed, duplicate or trailing entry
/// refuses the whole reply, whether or not it was requested.
pub(super) fn properties(body: &[u8], keys: &[&str]) -> Result<Vec<Vec<u8>>> {
    decode(body, keys).ok_or(UNKNOWN)
}

fn decode(body: &[u8], keys: &[&str]) -> Option<Vec<Vec<u8>>> {
    if body.len() > OUTPUT_LIMIT {
        return None;
    }
    let mut from = Reader { body, at: 0 };
    let len = usize::try_from(from.u32()?).ok()?;
    from.align(8)?;
    if from.at.checked_add(len)? != body.len() {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut values = vec![None; keys.len()];
    while from.at < body.len() {
        from.align(8)?;
        let key = from.text()?;
        if !seen.insert(key) {
            return None;
        }
        let signature = from.signature()?;
        single(signature)?;
        let mut value = Vec::new();
        push_signature(&mut value, signature)?;
        copy(signature, &mut from, &mut value, 1)?;
        for (slot, &wanted) in values.iter_mut().zip(keys) {
            if wanted == key {
                *slot = Some(value.clone());
            }
        }
    }
    values.into_iter().collect()
}

/// Build a `GetAll` body from `Properties.Get` bodies. Bytes a value leaves
/// unread are appended verbatim, which makes that entry malformed.
#[cfg(test)]
pub(super) fn dictionary(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = vec![0; 8];
    for &(key, value) in entries {
        pad(&mut out, 8);
        push_text(&mut out, key).unwrap();
        let mut from = Reader { body: value, at: 0 };
        copy(b"v", &mut from, &mut out, 0).unwrap();
        out.extend(&value[from.at..]);
    }
    let len = u32::try_from(out.len() - 8).unwrap();
    out[..4].copy_from_slice(&len.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Hand-marshalled a{sv}. Each value sits at a different absolute
    // alignment than in its own Get reply. Offsets are from the body start.
    fn reply() -> Vec<u8> {
        let mut body = b"\xbe\0\0\0\0\0\0\0".to_vec();
        // [8] "Id" = s "a.service"
        body.extend(b"\x02\0\0\0Id\0\x01s\0\0\0");
        body.extend(b"\x09\0\0\0a.service\0");
        // [40] "PrivateDevices" = b true
        body.extend([0; 6]);
        body.extend(b"\x0e\0\0\0PrivateDevices\0\x01b\0\0\0");
        body.extend(b"\x01\0\0\0");
        // [72] "CapabilityBoundingSet" = t 5
        body.extend([0; 4]);
        body.extend(b"\x15\0\0\0CapabilityBoundingSet\0\x01t\0\0\0\0");
        body.extend(5_u64.to_le_bytes());
        // [112] "BindPaths" = a(ssbt) []
        body.extend(b"\x09\0\0\0BindPaths\0\x07a(ssbt)\0\0");
        body.extend(b"\0\0\0\0\0\0\0\0");
        // [144] "DeviceAllow" = a(ss) [("char-rtc", "r")]
        body.extend(b"\x0b\0\0\0DeviceAllow\0\x05a(ss)\0\0");
        body.extend(b"\x16\0\0\0\0\0\0\0");
        body.extend(b"\x08\0\0\0char-rtc\0\0\0\0\x01\0\0\0r\0");
        assert_eq!(body.len(), 8 + 0xbe);
        body
    }

    fn id(value: &str) -> Vec<u8> {
        let mut out = b"\x01s\0".to_vec();
        push_text(&mut out, value).unwrap();
        out
    }

    #[test]
    fn requested_values_match_their_get_bodies_in_request_order() {
        let body = reply();
        let values = properties(
            &body,
            &[
                "DeviceAllow",
                "BindPaths",
                "CapabilityBoundingSet",
                "PrivateDevices",
                "Id",
            ],
        )
        .unwrap();
        assert_eq!(
            values,
            [
                &b"\x05a(ss)\0\0\x16\0\0\0\0\0\0\0\x08\0\0\0char-rtc\0\0\0\0\x01\0\0\0r\0"[..],
                b"\x07a(ssbt)\0\0\0\0\0\0\0\0",
                b"\x01t\0\0\0\0\0\0\x05\0\0\0\0\0\0\0",
                b"\x01b\0\0\x01\0\0\0",
                b"\x01s\0\0\x09\0\0\0a.service\0",
            ]
        );
        // Only the requested keys are returned. An empty request still
        // validates every entry.
        assert_eq!(properties(&body, &["Id"]).unwrap(), [id("a.service")]);
        assert!(properties(&body, &[]).unwrap().is_empty());
        assert_eq!(properties(&body, &["Id", "Id"]).unwrap().len(), 2);
        assert_eq!(dictionary(&[]), b"\0\0\0\0\0\0\0\0");
        assert!(properties(&dictionary(&[]), &[]).unwrap().is_empty());
    }

    #[test]
    fn rebuilt_dictionaries_round_trip_nested_types() {
        let nested = b"\x05(bas)\0\0\x01\0\0\0\x0f\0\0\0\x01\0\0\0x\0\0\0\x02\0\0\0yz\0";
        let mut dict = b"\x05a{sv}\0\0\x20\0\0\0\0\0\0\0".to_vec();
        dict.extend(b"\x01\0\0\0k\0\x01y\0\x07\0\0\0\0\0\0");
        dict.extend(b"\x01\0\0\0m\0\x01b\0\0\0\0\x01\0\0\0");
        let signature = b"\x01g\0\x07a(sbt)y\0";
        for value in [&nested[..], &dict, signature] {
            let body = dictionary(&[("Odd", b"\x01y\0\x09"), ("Value", value)]);
            assert_eq!(properties(&body, &["Value"]).unwrap(), [value]);
        }
    }

    #[test]
    fn missing_duplicate_malformed_or_oversized_replies_refuse() {
        let body = reply();
        assert!(properties(&body, &["Id", "Missing"]).is_err());
        assert!(properties(&body, &["id"]).is_err());

        let duplicate = dictionary(&[
            ("Unread", b"\x01y\0\x01"),
            ("Id", &id("a")),
            ("Unread", b"\x01y\0\x02"),
        ]);
        assert!(properties(&duplicate, &["Id"]).is_err());

        let mut trailing = body.clone();
        trailing.push(0);
        assert!(properties(&trailing, &["Id"]).is_err());
        let mut short = body.clone();
        short.pop();
        assert!(properties(&short, &["Id"]).is_err());
        // Bytes a value leaves unread make the following entry malformed.
        let extra = [id("a"), vec![1]].concat();
        let extra = dictionary(&[("Id", &extra), ("Last", b"\x01y\0\x01")]);
        assert!(properties(&extra, &["Last"]).is_err());

        for (at, byte, defect) in [
            (0, 0xbf, "dictionary length beyond the body"),
            (4, 1, "non-zero padding after the length"),
            (14, 1, "key without its terminating NUL"),
            (12, 0, "embedded NUL in a key"),
            (15, 2, "two-byte variant signature"),
            (16, b'z', "unknown type code"),
            (64, 2, "boolean other than 0 or 1"),
            (62, 1, "non-zero padding before a value"),
            (140, 1, "non-zero padding inside an empty array"),
            (168, 0xff, "array length beyond the body"),
            (181, 0, "embedded NUL in a nested string"),
            (182, 0xff, "invalid UTF-8"),
        ] {
            let mut malformed = body.clone();
            assert_ne!(malformed[at], byte, "{defect}");
            malformed[at] = byte;
            assert!(properties(&malformed, &[]).is_err(), "{defect}");
        }

        // An otherwise valid reply over the bus output limit refuses.
        let bytes = |len: usize| {
            let mut value = b"\x02ay\0".to_vec();
            value.extend(u32::try_from(len).unwrap().to_le_bytes());
            value.resize(8 + len, b'x');
            dictionary(&[("Id", &id("a")), ("Big", &value)])
        };
        let fits = bytes(OUTPUT_LIMIT - 64);
        assert!(fits.len() <= OUTPUT_LIMIT);
        assert_eq!(properties(&fits, &["Id"]).unwrap(), [id("a")]);
        let over = bytes(OUTPUT_LIMIT);
        assert!(over.len() > OUTPUT_LIMIT);
        assert!(properties(&over, &["Id"]).is_err());
    }

    #[test]
    fn signatures_are_bounded_complete_types() {
        for good in [
            &b"y"[..],
            b"a{sv}",
            b"(bas)",
            b"a(sasbttttuii)",
            b"aay",
            b"v",
        ] {
            assert_eq!(complete(good, 0), Some(good.len()));
        }
        for bad in [
            &b""[..],
            b"a",
            b"()",
            b"(s",
            b"{sv}",
            b"a{vs}",
            b"a{s}",
            b"z",
            b"a{svv}",
        ] {
            assert_ne!(complete(bad, 0), Some(bad.len()), "{bad:?}");
        }
        let deep = [vec![b'a'; DEPTH + 1], vec![b'y']].concat();
        assert_eq!(complete(&deep, 0), None);
        // Nested variants count towards the same depth.
        let mut chain = Vec::new();
        for _ in 0..=DEPTH {
            chain.extend(b"\x01v\0");
        }
        chain.extend(b"\x01y\0\x01");
        let mut value = Vec::new();
        let mut from = Reader {
            body: &chain,
            at: 0,
        };
        assert!(copy(b"v", &mut from, &mut value, 0).is_none());
    }
}
