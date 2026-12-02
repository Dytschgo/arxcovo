//! The private Docker charge journal. Each v2 terminal record has a fixed
//! length and a SHA-256 digest. A provisional record alone retains the charge.
use super::{Instant2, MAX_TRIAL_MS, PEAK_BYTES, RELEASE_BUDGET_MS, Scope, WorkspaceRelease};
use crate::vm::qualification_record::{Diagnostic, Hash, clocks_agree, digest};

const V1: &[u8; 10] = b"ARXDOCKER1";
const V2: &[u8; 10] = b"ARXDOCKER2";
const PHASES: [u8; 4] = [0, 1, 2, 3];
const PROVISIONAL: u8 = b'P';
const WITNESS: u8 = b'W';
const CUSTODY_FLAGS: u8 = 0b11;
const PROOF_LEN: usize = 1 + 8 + 16 + 1;
const HASH_LEN: usize = 32;
const TIMING_LEN: usize = 8 * 8;
pub(in crate::vm::windows::qualification) const HEADER_LEN: usize = V2.len() + 16 + 32 + 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm::windows::qualification) enum Settlement {
    Released,
    Retained(Option<Diagnostic>),
}

impl Settlement {
    pub(super) const UNCERTAIN: Self = Self::Retained(None);

    pub(in crate::vm::windows::qualification) fn released(self) -> bool {
        self == Self::Released
    }

    pub(super) fn late(self) -> Option<Diagnostic> {
        match self {
            Self::Released => None,
            Self::Retained(late) => late,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ReleaseWindow {
    issued: Instant2,
    started: Instant2,
    trial_cutoff: u64,
    release_cutoff: u64,
}

impl ReleaseWindow {
    pub(super) fn new(issued: Instant2, started: Instant2) -> Self {
        Self {
            issued,
            started,
            trial_cutoff: MAX_TRIAL_MS,
            release_cutoff: started.mono_ms.saturating_add(RELEASE_BUDGET_MS),
        }
    }

    pub(super) fn cutoff(self) -> u64 {
        self.trial_cutoff.min(self.release_cutoff)
    }

    pub(super) fn refusal(self, now: Instant2, cancelled: bool) -> Option<Diagnostic> {
        if cancelled {
            return Some(Diagnostic::Cancelled);
        }
        if !clocks_agree(self.issued, self.started)
            || !clocks_agree(self.issued, now)
            || !clocks_agree(self.started, now)
        {
            return Some(Diagnostic::ClockInconsistent);
        }
        (closed(self.issued, self.trial_cutoff, now)
            || closed(self.started, self.release_cutoff, now))
        .then_some(Diagnostic::Expired)
    }

    fn timing(self, now: Instant2) -> [u64; 8] {
        [
            self.issued.mono_ms,
            self.issued.utc,
            self.started.mono_ms,
            self.started.utc,
            now.mono_ms,
            now.utc,
            self.trial_cutoff,
            self.release_cutoff,
        ]
    }
}

pub(super) fn closed(start: Instant2, cutoff: u64, now: Instant2) -> bool {
    // UTC has one-second resolution. Compare its checked elapsed time with
    // the same budget as the monotonic clock, with equality closed on either.
    now.mono_ms >= cutoff
        || now
            .utc
            .checked_sub(start.utc)
            .and_then(|elapsed| elapsed.checked_mul(1000))
            .is_none_or(|elapsed| elapsed >= cutoff.saturating_sub(start.mono_ms))
}

pub(super) fn header(scope: Scope) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER_LEN);
    bytes.extend_from_slice(V2);
    bytes.extend_from_slice(&scope.run);
    bytes.extend_from_slice(&scope.evidence);
    bytes.extend_from_slice(&PEAK_BYTES.to_le_bytes());
    bytes
}

pub(super) fn provisional(release: &WorkspaceRelease, dispatched: u16) -> Option<(Vec<u8>, usize)> {
    let phases = PHASES.get(..usize::from(dispatched))?;
    let mut bytes = header(release.scope);
    bytes.extend_from_slice(phases);
    let start = bytes.len();
    bytes.push(PROVISIONAL);
    bytes.extend_from_slice(&release.scope.workspace.volume.to_le_bytes());
    bytes.extend_from_slice(&release.scope.workspace.file);
    bytes.push(u8::from(release.owned_leaves_absent) | (u8::from(release.helpers_joined) << 1));
    bytes.extend_from_slice(&digest(&bytes));
    Some((bytes, start))
}

pub(super) fn append_witness(bytes: &mut Vec<u8>, window: ReleaseWindow, now: Instant2) -> usize {
    let start = bytes.len();
    let provisional_digest = digest(&bytes[..start - HASH_LEN]);
    bytes.push(WITNESS);
    bytes.extend_from_slice(&provisional_digest);
    for value in window.timing(now) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(&digest(&bytes[start..]));
    start
}

/// Decode the bounded journal format, failing closed on a missing, torn,
/// invalid or trailing record. A complete witness proves a timely decision
/// even if the writer received an error and could not confirm its durability.
pub(in crate::vm::windows::qualification) fn replay(bytes: &[u8]) -> Settlement {
    if has_release(bytes).is_some() {
        Settlement::Released
    } else {
        Settlement::UNCERTAIN
    }
}

fn has_release(bytes: &[u8]) -> Option<()> {
    let (header, mut remaining) = bytes.split_at_checked(HEADER_LEN)?;
    for phase in PHASES {
        if let Some(rest) = remaining.strip_prefix(&[phase]) {
            remaining = rest;
        } else {
            break;
        }
    }
    if header.starts_with(V1) {
        return (remaining == b"released").then_some(());
    }
    if !header.starts_with(V2) {
        return None;
    }
    let (proof, remaining_records) = remaining.split_first_chunk::<PROOF_LEN>()?;
    if proof[0] != PROVISIONAL || proof[PROOF_LEN - 1] != CUSTODY_FLAGS {
        return None;
    }
    let (proof_digest, witness) = remaining_records.split_first_chunk::<HASH_LEN>()?;
    let proof_end = bytes.len() - remaining_records.len();
    if digest(&bytes[..proof_end]) != *proof_digest {
        return None;
    }
    verify_witness(witness, proof_digest)
}

fn verify_witness(witness: &[u8], proof_digest: &Hash) -> Option<()> {
    const BODY_LEN: usize = 1 + HASH_LEN + TIMING_LEN;
    let (body, checksum) = witness.split_first_chunk::<BODY_LEN>()?;
    if checksum != digest(body) {
        return None;
    }
    let timing = body.strip_prefix(&[WITNESS])?.strip_prefix(proof_digest)?;
    let (timing, _) = timing.as_chunks::<8>();
    let [
        issued_mono,
        issued_utc,
        start_mono,
        start_utc,
        now_mono,
        now_utc,
        trial,
        release,
    ] = timing
    else {
        return None;
    };
    let instant = |mono, utc| Instant2 {
        mono_ms: u64::from_le_bytes(mono),
        utc: u64::from_le_bytes(utc),
    };
    let window = ReleaseWindow::new(
        instant(*issued_mono, *issued_utc),
        instant(*start_mono, *start_utc),
    );
    (u64::from_le_bytes(*trial) == window.trial_cutoff
        && u64::from_le_bytes(*release) == window.release_cutoff
        && window
            .refusal(instant(*now_mono, *now_utc), false)
            .is_none())
    .then_some(())
}

#[cfg(test)]
mod tests;
