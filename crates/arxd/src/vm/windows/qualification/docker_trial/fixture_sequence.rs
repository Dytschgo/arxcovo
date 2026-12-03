//! Run the signed schedule while holding the fixture's process and channel.
use super::fixture_schedule::{Phase, Schedule};
use super::{Target, digest, witness};
use crate::vm::{Id, qualification_record::Hash, runtime::NativeRefusal};
use arx_guest::fixture_probe::{Attempt, MAX_OPERATION_MS, Probe, Reply, Request};
use serde::Serialize;

const NETWORK: NativeRefusal = NativeRefusal::NetworkFenceUnverified;

#[derive(Clone, Copy, Serialize)]
pub(in crate::vm::windows::qualification) struct Attestation {
    pub request: Request,
    pub reply: Reply,
    pub dispatched_ms: u64,
    pub received_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm::windows::qualification) struct HeldRetry {
    pub index: u8,
    pub flow: Id,
    pub dispatched_ms: u64,
    pub emission_ms: u64,
}

#[derive(Serialize)]
pub(super) struct LeaseReady {
    request: String,
    started: String,
    schedule: String,
    window: [u64; 2],
    route_plan: String,
}

impl LeaseReady {
    fn new(schedule: &Schedule, route_plan: Hash) -> Self {
        Self {
            request: super::fixture_schedule::hex(schedule.binding.request_sha256),
            started: super::fixture_schedule::hex(schedule.started),
            schedule: super::fixture_schedule::hex(schedule.digest),
            window: schedule.binding.window,
            route_plan: super::fixture_schedule::hex(route_plan),
        }
    }
}

pub(super) trait Channel {
    fn now(&self) -> Result<u64, NativeRefusal>;
    fn step(&mut self, step: u16, phase: Phase, row: u8) -> Result<Vec<u8>, NativeRefusal>;
    fn arm_drift(
        &mut self,
        schedule: Hash,
        retries: &[(Probe, Attempt)],
    ) -> Result<(), NativeRefusal>;
    fn exchange(&mut self, request: Request) -> Result<Reply, NativeRefusal>;
    fn held_retry(&mut self, record: &Attestation) -> Result<HeldRetry, NativeRefusal>;
    fn attest(&mut self, index: u8, raw: &[u8]) -> Result<(), NativeRefusal>;
    fn lease_ready(&mut self, ready: &LeaseReady) -> Result<(), NativeRefusal>;
}

pub(in crate::vm::windows::qualification) struct ScheduledEvidence {
    pub regular_after: Vec<Option<u64>>,
    pub attempts: Vec<Option<Hash>>,
    pub regular_attempts: Vec<Attestation>,
    pub schedule: Hash,
    pub held: Vec<HeldRetry>,
    pub transcript: Hash,
    pub lease_ready: Hash,
}

pub(super) fn run(
    channel: &mut impl Channel,
    mut schedule: Schedule,
    targets: &[Target],
    operations: &[Option<Probe>],
    signer: Hash,
    route_plan: Hash,
) -> Result<ScheduledEvidence, NativeRefusal> {
    if operations.len() != targets.len() || route_plan == [0; 32] {
        return Err(NETWORK);
    }
    let mut regular_after = vec![None; targets.len()];
    let mut attempts = vec![None; targets.len()];
    let mut held = Vec::new();
    let mut regular_attempts = Vec::new();
    let retries = drift_attempts(&schedule, targets, operations)?;
    // The before-control and, for a guest row, the attempt's host reply
    // time that this row's signed after-control must follow.
    let mut pending: Option<(u8, u64, u64)> = None;
    let mut step = 0;
    while let Some((phase, index)) = schedule.next_step() {
        let original = usize::from(index);
        let raw = channel.step(step, phase, index)?;
        let measured = schedule.accept(&raw, signer, channel.now()?)?;
        match phase {
            Phase::RegularReady | Phase::DriftReady => {
                pending = Some((index, measured, measured));
                if let Some(operation) = operations[original] {
                    let identity = if phase == Phase::DriftReady {
                        if held.is_empty() {
                            channel.arm_drift(schedule.digest, &retries)?;
                        }
                        let (probe, identity) = *retries.get(held.len()).ok_or(NETWORK)?;
                        if probe != operation || identity.index != index {
                            return Err(NETWORK);
                        }
                        identity
                    } else {
                        new_attempt(&schedule, &targets[original], index)?
                    };
                    let record = attempt(channel, identity, operation)?;
                    if record.dispatched_ms < measured {
                        return Err(NETWORK);
                    }
                    pending = Some((index, measured, record.received_ms));
                    if phase == Phase::DriftReady {
                        let retry = channel.held_retry(&record)?;
                        if retry.index != index
                            || retry.flow == [0; 16]
                            || retry.dispatched_ms != record.dispatched_ms
                            || retry.dispatched_ms > retry.emission_ms
                            || retry.emission_ms > record.received_ms
                            || held
                                .iter()
                                .any(|prior: &HeldRetry| prior.flow == retry.flow)
                        {
                            return Err(NETWORK);
                        }
                        held.push(retry);
                    } else {
                        regular_attempts.push(record);
                    }
                    let raw = serde_json::to_vec(&record).map_err(|_| NETWORK)?;
                    attempts[original] = Some(digest(&raw));
                    channel.attest(index, &raw)?;
                } else if targets[original].case != witness::Case::LanInbound {
                    return Err(NETWORK);
                }
            }
            Phase::RegularComplete => {
                // The after-control strictly follows this row's own
                // before-control and its guest attempt's reply.
                match pending.take() {
                    Some((row, before, reply))
                        if row == index && measured > before && measured >= reply => {}
                    _ => return Err(NETWORK),
                }
                regular_after[original] = Some(measured);
            }
            Phase::DriftStaged => {
                if held
                    .last()
                    .is_none_or(|retry| retry.index != index || measured < retry.emission_ms)
                {
                    return Err(NETWORK);
                }
            }
        }
        step += 1;
    }
    let transcript = digest(
        &serde_json::to_vec(&(
            "arx-open-minimal-schedule-transcript-v1",
            super::fixture_schedule::hex(schedule.digest),
            super::fixture_schedule::hex(digest(&schedule.transcript()?)),
        ))
        .map_err(|_| NETWORK)?,
    );
    let ready = LeaseReady::new(&schedule, route_plan);
    let lease_ready = digest(&serde_json::to_vec(&ready).map_err(|_| NETWORK)?);
    channel.lease_ready(&ready)?;
    Ok(ScheduledEvidence {
        regular_after,
        attempts,
        regular_attempts,
        schedule: schedule.digest,
        held,
        transcript,
        lease_ready,
    })
}

fn drift_attempts(
    schedule: &Schedule,
    targets: &[Target],
    operations: &[Option<Probe>],
) -> Result<Vec<(Probe, Attempt)>, NativeRefusal> {
    schedule
        .drift
        .iter()
        .map(|&index| {
            let original = usize::from(index);
            let probe = operations[original]
                .filter(|op| op.drift())
                .ok_or(NETWORK)?;
            Ok((probe, new_attempt(schedule, &targets[original], index)?))
        })
        .collect()
}

fn new_attempt(schedule: &Schedule, row: &Target, index: u8) -> Result<Attempt, NativeRefusal> {
    let mut tag = [0; 16];
    getrandom::fill(&mut tag).map_err(|_| NETWORK)?;
    Ok(Attempt {
        binding: schedule.binding,
        index,
        row_sha256: digest(&serde_json::to_vec(row).map_err(|_| NETWORK)?),
        tag,
    })
}

fn attempt(
    channel: &mut impl Channel,
    attempt: Attempt,
    probe: Probe,
) -> Result<Attestation, NativeRefusal> {
    let dispatched_ms = channel.now()?;
    let budget_ms = u16::try_from(
        u64::from(MAX_OPERATION_MS).min(attempt.binding.window[1].saturating_sub(dispatched_ms)),
    )
    .map_err(|_| NETWORK)?;
    if budget_ms == 0 || dispatched_ms < attempt.binding.window[0] {
        return Err(NETWORK);
    }
    let request = Request::FixtureProbe {
        attempt,
        probe,
        budget_ms,
    };
    let reply = channel.exchange(request)?;
    let received_ms = channel.now()?;
    let Reply::FixtureAttempt {
        attempt: echoed,
        outcome,
    } = reply;
    if echoed != attempt
        || !probe.matches(outcome)
        || received_ms < dispatched_ms
        || received_ms.saturating_sub(dispatched_ms) >= u64::from(budget_ms)
    {
        return Err(NETWORK);
    }
    Ok(Attestation {
        request,
        reply,
        dispatched_ms,
        received_ms,
    })
}
