//! Match held fixture evidence to the digest in the signed report.
use super::{Hash, NativeRefusal, digest, fixture_schedule, witness};
use arx_guest::fixture_probe::Binding;
use std::ops::RangeInclusive;

const NETWORK: NativeRefusal = NativeRefusal::NetworkFenceUnverified;

type Constituent = (
    String,
    String,
    String,
    String,
    u32,
    u32,
    String,
    [u64; 2],
    u64,
);
type Manifest = (
    String,
    String,
    String,
    u64,
    u64,
    u8,
    String,
    Vec<Constituent>,
);

/// Native records the qualifier held for one row.
#[derive(Clone, Copy)]
pub(super) struct Held {
    pub attempt: Hash,
    pub trace: Option<Hash>,
    pub schedule: Option<Hash>,
}

pub(super) fn verify(
    raw: &[u8],
    row: &witness::Counts,
    binding: Binding,
    started: Hash,
    index: u8,
    held: &Held,
) -> Result<(), NativeRefusal> {
    let Held {
        attempt,
        trace,
        schedule,
    } = *held;
    if !(1..=4096).contains(&raw.len()) || row.evidence_sha256 != Some(digest(raw)) {
        return Err(NETWORK);
    }
    let manifest: Manifest = serde_json::from_slice(raw).map_err(|_| NETWORK)?;
    let enrolled = serde_json::to_vec(&row.target).map_err(|_| NETWORK)?;
    let hex = fixture_schedule::hex;
    if serde_json::to_vec(&manifest).map_err(|_| NETWORK)? != raw
        || manifest.0 != "arx-open-minimal-row-evidence-v1"
        || manifest.1 != hex(binding.request_sha256)
        || manifest.2 != hex(started)
        || [manifest.3, manifest.4] != binding.window
        || manifest.5 != index
        || manifest.6 != hex(digest(&enrolled))
        || !(1..=16).contains(&manifest.7.len())
    {
        return Err(NETWORK);
    }
    let interval = manifest.3..=manifest.4 - 1;
    let mut last = None;
    let mut matched_attempt = false;
    let mut matched_refusal = false;
    let mut matched_transcript = false;
    for item in &manifest.7 {
        let (role, source, instrument, pin, seq, length, hash, times, uncertainty) = item;
        let key = (role, source, seq);
        if last.is_some_and(|previous| previous >= key)
            || !label(role)
            || !label(source)
            || !label(instrument)
            || !hash_text(pin)
            || !hash_text(hash)
            || *seq == 0
            || *length == 0
            || !valid_interval(*times, *uncertainty, &interval)
        {
            return Err(NETWORK);
        }
        last = Some(key);
        match role.as_str() {
            "native_attempt"
                if !matched_attempt && source == "windows" && *hash == hex(attempt) =>
            {
                matched_attempt = true;
            }
            "native_refusal"
                if !matched_refusal
                    && source == "windows"
                    && trace.is_some_and(|proof| *hash == hex(proof)) =>
            {
                matched_refusal = true;
            }
            "native_schedule"
                if !matched_transcript
                    && source == "windows"
                    && schedule.is_some_and(|transcript| *hash == hex(transcript)) =>
            {
                matched_transcript = true;
            }
            "native_attempt" | "native_refusal" | "native_schedule" => return Err(NETWORK),
            _ => {}
        }
    }
    (matched_attempt
        && matched_refusal == trace.is_some()
        && matched_transcript == schedule.is_some())
    .then_some(())
    .ok_or(NETWORK)
}

fn label(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-".contains(&byte))
}

fn hash_text(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && text.bytes().any(|b| b != b'0')
}

fn valid_interval(times: [u64; 2], uncertainty: u64, allowed: &RangeInclusive<u64>) -> bool {
    times[0] <= times[1]
        && times[0]
            .checked_sub(uncertainty)
            .is_some_and(|time| allowed.contains(&time))
        && times[1]
            .checked_add(uncertainty)
            .is_some_and(|time| allowed.contains(&time))
}

#[cfg(test)]
mod tests;
