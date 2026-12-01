//! Observer schedule for the open-minimal disposable fixture.
use super::{CaptureRequest, Deserialize, Hash, NativeRefusal, Serialize, digest, witness};
use arx_guest::fixture_probe::{Binding, MAX_ROWS};
use ring::signature::{ED25519, UnparsedPublicKey};

const NETWORK: NativeRefusal = NativeRefusal::NetworkFenceUnverified;
pub(super) const STEP_MAX: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub(super) enum Phase {
    RegularReady,
    RegularComplete,
    DriftReady,
    DriftStaged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Step {
    schedule: Hash,
    request: Hash,
    window: [u64; 2],
    next: u16,
    phase: Phase,
    index: u8,
    measured_ms: u64,
}

pub(super) struct Schedule {
    pub binding: Binding,
    pub started: Hash,
    pub digest: Hash,
    pub regular: Vec<u8>,
    pub drift: Vec<u8>,
    next: usize,
    last_ms: u64,
    transcript: Vec<Step>,
}

impl Schedule {
    pub fn new(
        request: &CaptureRequest<'_>,
        started: &[u8],
        window: std::ops::Range<u64>,
    ) -> Result<Self, NativeRefusal> {
        if request.profile_binding.is_none()
            || request.targets.is_empty()
            || request.targets.len() > MAX_ROWS
            || window.start < request.issued_ms
            || window.end != request.cutoff_ms
            || window.start >= window.end
        {
            return Err(NETWORK);
        }
        let (regular, drift): (Vec<_>, Vec<_>) = (0..u8::try_from(request.targets.len())
            .map_err(|_| NETWORK)?)
            .partition(|i| request.targets[usize::from(*i)].case != witness::Case::RouteDrift);
        if drift.is_empty() {
            return Err(NETWORK);
        }
        let request_hash = digest(&serde_json::to_vec(request).map_err(|_| NETWORK)?);
        let started_hash = digest(started);
        let bytes = serde_json::to_vec(&(
            "arx-open-minimal-schedule-v1",
            hex(request_hash),
            hex(started_hash),
            &regular,
            &drift,
        ))
        .map_err(|_| NETWORK)?;
        Ok(Self {
            binding: Binding {
                request_sha256: request_hash,
                run: request.run,
                boot: request.boot,
                generation: request.generation,
                nonce: request.nonce,
                window: [window.start, window.end],
            },
            started: started_hash,
            digest: digest(&bytes),
            regular,
            drift,
            next: 0,
            last_ms: window.start,
            transcript: Vec::with_capacity(request.targets.len() * 2),
        })
    }

    pub fn next_step(&self) -> Option<(Phase, u8)> {
        let row = self.next / 2;
        let readiness = self.next.is_multiple_of(2);
        if let Some(index) = self.regular.get(row) {
            Some((
                if readiness {
                    Phase::RegularReady
                } else {
                    Phase::RegularComplete
                },
                *index,
            ))
        } else {
            self.drift.get(row - self.regular.len()).map(|index| {
                (
                    if readiness {
                        Phase::DriftReady
                    } else {
                        Phase::DriftStaged
                    },
                    *index,
                )
            })
        }
    }

    pub fn accept(&mut self, raw: &[u8], signer: Hash, now: u64) -> Result<u64, NativeRefusal> {
        let (signature, body) = raw.split_at_checked(64).ok_or(NETWORK)?;
        if body.is_empty() || raw.len() as u64 > STEP_MAX {
            return Err(NETWORK);
        }
        let step: Step = serde_json::from_slice(body).map_err(|_| NETWORK)?;
        let (phase, index) = self.next_step().ok_or(NETWORK)?;
        let expected = Step {
            schedule: self.digest,
            request: self.binding.request_sha256,
            window: self.binding.window,
            next: u16::try_from(self.next).map_err(|_| NETWORK)?,
            phase,
            index,
            measured_ms: step.measured_ms,
        };
        if step != expected
            || step.measured_ms < self.last_ms
            || step.measured_ms > now
            || now >= step.window[1]
            || serde_json::to_vec(&step).map_err(|_| NETWORK)? != body
        {
            return Err(NETWORK);
        }
        let mut message = b"arx-open-minimal-step-v1\0".to_vec();
        message.extend_from_slice(body);
        UnparsedPublicKey::new(&ED25519, signer)
            .verify(&message, signature)
            .map_err(|_| NETWORK)?;
        self.next += 1;
        self.last_ms = step.measured_ms;
        self.transcript.push(step);
        Ok(step.measured_ms)
    }

    pub fn transcript(&self) -> Result<Vec<u8>, NativeRefusal> {
        if self.next_step().is_some() {
            return Err(NETWORK);
        }
        serde_json::to_vec(&self.transcript).map_err(|_| NETWORK)
    }
}

pub(super) fn hex(hash: Hash) -> String {
    ::hex::encode(hash)
}

#[cfg(test)]
mod tests;
