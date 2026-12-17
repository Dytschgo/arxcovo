//! Narrow D-Bus v1 profile for the pinned little-endian guest. Exactly one
//! outstanding method. No extensible type decoder, dispatch or signal loop.
use super::{Id, Missing, Observation};

pub(super) const DRIVER: &str = "org.freedesktop.DBus";
pub(super) const DRIVER_PATH: &str = "/org/freedesktop/DBus";
pub(super) const MAX: usize = 4096;

pub(super) fn require(yes: bool) -> Observation<()> {
    yes.then_some(()).ok_or(Missing)
}

pub(super) fn unique(name: &str) -> bool {
    let Some(number) = name.strip_prefix(":1.") else {
        return false;
    };
    !number.is_empty() && number.len() <= 20 && number.bytes().all(|b| b.is_ascii_digit())
}

fn pad(out: &mut Vec<u8>, align: usize) {
    out.resize(out.len().next_multiple_of(align), 0);
}

// Only local constants, kernel integers and length-checked enrollment data
// enter the encoder. Compare returned bodies byte-for-byte, including padding.
pub(super) fn string(out: &mut Vec<u8>, value: &str) {
    pad(out, 4);
    out.extend((value.len() as u32).to_le_bytes());
    out.extend(value.as_bytes());
    out.push(0);
}

pub(super) fn signature(out: &mut Vec<u8>, value: &str) {
    out.push(value.len() as u8);
    out.extend(value.as_bytes());
    out.push(0);
}

pub(super) fn text_field(out: &mut Vec<u8>, code: u8, value: &str) {
    pad(out, 8);
    out.push(code);
    if code == 8 {
        signature(out, "g");
        signature(out, value);
    } else {
        signature(out, if code == 1 { "o" } else { "s" });
        string(out, value);
    }
}

pub(super) fn number_field(out: &mut Vec<u8>, code: u8, value: u32) {
    pad(out, 8);
    out.extend([code, 1, b'u', 0]);
    out.extend(value.to_le_bytes());
}

pub(super) fn finish(mut out: Vec<u8>, serial: u32, body: &[u8]) -> Vec<u8> {
    let fields = (out.len() - 16) as u32;
    out[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    out[8..12].copy_from_slice(&serial.to_le_bytes());
    out[12..16].copy_from_slice(&fields.to_le_bytes());
    pad(&mut out, 8);
    out.extend(body);
    out
}

pub(super) struct Method<'a> {
    pub destination: &'a str,
    pub path: &'a str,
    pub interface: &'a str,
    pub member: &'a str,
    pub input: &'a str,
    pub output: &'a str,
}

impl Method<'_> {
    pub fn encode(&self, serial: u32, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0; 16];
        // METHOD_CALL | NO_AUTO_START. No activation, authorization prompts
        // or fallback to a different owner.
        out[..4].copy_from_slice(&[b'l', 1, 2, 1]);
        text_field(&mut out, 1, self.path);
        text_field(&mut out, 2, self.interface);
        text_field(&mut out, 3, self.member);
        text_field(&mut out, 6, self.destination);
        if !self.input.is_empty() {
            text_field(&mut out, 8, self.input);
        }
        if self.input == "h" {
            number_field(&mut out, 9, 1);
        }
        finish(out, serial, body)
    }
}

fn number(bytes: &[u8]) -> Observation<u32> {
    Ok(u32::from_le_bytes(bytes.try_into().map_err(|_| Missing)?))
}

pub(super) fn length(head: &[u8; 16]) -> Observation<usize> {
    bounded_length(head, MAX)
}

pub(super) fn bounded_length(head: &[u8; 16], limit: usize) -> Observation<usize> {
    require(head[0] == b'l' && matches!(head[1], 2 | 4) && head[2] & !7 == 0 && head[3] == 1)?;
    require(number(&head[8..12])? != 0)?;
    let fields = number(&head[12..])? as usize;
    let body = number(&head[4..8])? as usize;
    require((1..=MAX).contains(&fields) && (1..=limit).contains(&body))?;
    let len = 16 + fields.next_multiple_of(8) + body;
    require(len <= limit)?;
    Ok(len)
}

fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Observation<&'a [u8]> {
    let (value, rest) = bytes.split_at_checked(len).ok_or(Missing)?;
    *bytes = rest;
    Ok(value)
}

fn text<'a>(bytes: &mut &'a [u8], short: bool) -> Observation<&'a str> {
    let len = if short {
        usize::from(take(bytes, 1)?[0])
    } else {
        number(take(bytes, 4)?)? as usize
    };
    let value = take(bytes, len)?;
    require(!value.contains(&0) && take(bytes, 1)? == [0])?;
    std::str::from_utf8(value).map_err(|_| Missing)
}

pub(super) fn single_string(mut bytes: &[u8]) -> Observation<&str> {
    let name = text(&mut bytes, false)?;
    require(bytes.is_empty())?;
    Ok(name)
}

pub(super) fn bus_id(body: &[u8]) -> Observation<Id> {
    let value = single_string(body)?;
    let id = crate::service::release_manifest::decode_lower_hex(value.as_bytes()).ok_or(Missing)?;
    require(id != [0; 16])?;
    Ok(id)
}

// GetUnitByPIDFD returns osay. Only the invocation is discovered. The
// canonical object and ID are fixed before the request leaves the process.
pub(super) fn invocation(body: &[u8], object: &str, id: &str) -> Observation<Id> {
    let mut prefix = Vec::new();
    string(&mut prefix, object);
    string(&mut prefix, id);
    pad(&mut prefix, 4);
    prefix.extend(16u32.to_le_bytes());
    let value: Id = body
        .strip_prefix(prefix.as_slice())
        .ok_or(Missing)?
        .try_into()
        .map_err(|_| Missing)?;
    require(value != [0; 16])?;
    Ok(value)
}

// Properties.Get returns a single variant. Compare the complete body,
// including the contained type, alignment and exact array extent.
pub(super) fn variant_string(value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    signature(&mut out, "s");
    string(&mut out, value);
    out
}

pub(super) fn variant_u32(value: u32) -> Vec<u8> {
    let mut out = vec![1, b'u', 0, 0];
    out.extend(value.to_le_bytes());
    out
}

pub(super) fn variant_bool(value: bool) -> Vec<u8> {
    let mut out = vec![1, b'b', 0, 0];
    out.extend(u32::from(value).to_le_bytes());
    out
}

fn array(kind: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    signature(&mut out, kind);
    out.extend((payload.len() as u32).to_le_bytes());
    out.extend(payload);
    out
}

pub(super) fn variant_id(id: Id) -> Vec<u8> {
    array("ay", &id)
}

pub(super) fn variant_path(path: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    string(&mut payload, path);
    array("as", &payload)
}

pub(super) enum Expected<'a> {
    Reply {
        serial: u32,
        sender: &'a str,
        signature: &'a str,
    },
    Acquired,
}

/// On Hello the assigned unique name in the body must also be the
/// destination. Only the driver's directed NameAcquired is permitted after it.
pub(super) fn decode<'a>(
    bytes: &'a [u8],
    client: &str,
    expected: Expected<'_>,
) -> Observation<&'a [u8]> {
    bounded_decode(bytes, client, expected, MAX)
}

pub(super) fn bounded_decode<'a>(
    bytes: &'a [u8],
    client: &str,
    expected: Expected<'_>,
    limit: usize,
) -> Observation<&'a [u8]> {
    let head = bytes.first_chunk::<16>().ok_or(Missing)?;
    require(bounded_length(head, limit)? == bytes.len())?;
    let end = 16 + number(&head[12..])? as usize;
    let mut fields = &bytes[16..end];
    let body = &bytes[end.next_multiple_of(8)..];
    require(bytes[end..end.next_multiple_of(8)].iter().all(|v| *v == 0))?;
    let mut seen = [false; 10];
    let mut values = [""; 9];
    let mut reply = 0;
    while !fields.is_empty() {
        let code = usize::from(take(&mut fields, 1)?[0]);
        require(code < seen.len() && !seen[code])?;
        seen[code] = true;
        let kind = take(&mut fields, 3)?;
        match code {
            1 | 2 | 3 | 6 | 7 | 8 => {
                let ty = match code {
                    1 => b'o',
                    8 => b'g',
                    _ => b's',
                };
                require(kind == [1, ty, 0])?;
                values[code] = text(&mut fields, code == 8)?;
            }
            5 | 9 => {
                require(kind == b"\x01u\0")?;
                let n = number(take(&mut fields, 4)?)?;
                if code == 5 {
                    reply = n
                } else {
                    require(n == 0)?
                }
            }
            _ => return Err(Missing),
        }
        if !fields.is_empty() {
            let used = end - fields.len();
            let padding = used.next_multiple_of(8) - used;
            require(take(&mut fields, padding)?.iter().all(|v| *v == 0) && !fields.is_empty())?;
        }
    }
    let destination = if client.is_empty() {
        single_string(body)?
    } else {
        client
    };
    require(unique(destination) && values[6] == destination)?;
    match expected {
        Expected::Reply {
            serial,
            sender,
            signature,
        } => {
            require(
                head[1] == 2
                    && !seen[1]
                    && !seen[2]
                    && !seen[3]
                    && reply == serial
                    && serial != 0
                    && values[7] == sender
                    && values[8] == signature,
            )?;
        }
        Expected::Acquired => {
            require(
                head[1] == 4
                    && values[1] == DRIVER_PATH
                    && values[2] == DRIVER
                    && values[3] == "NameAcquired"
                    && !seen[5]
                    && values[7] == DRIVER
                    && values[8] == "s"
                    && single_string(body)? == client,
            )?;
        }
    }
    Ok(body)
}

#[cfg(test)]
#[path = "guest_manager_wire_tests.rs"]
mod tests;
