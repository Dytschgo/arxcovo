//! One live open-minimal `PublicFixture` boot and its sealed evidence.
use super::fixture_schedule::{Phase as StepPhase, Schedule};
use super::fixture_sequence::{Attestation, Channel, HeldRetry, LeaseReady, ScheduledEvidence};
use super::{
    Capture, Guest, Hash, Host, Id, NativeRefusal, PeerId, Phase, ReceiverEnrollment, RunningBoot,
    Serialize, Ticket, fixture_operands, fixture_sequence, witness,
};
use arx_guest::fixture_probe as wire;
use std::ops::Range;

const NETWORK: NativeRefusal = NativeRefusal::NetworkFenceUnverified;

#[derive(Serialize)]
pub(in crate::vm::windows::qualification) struct Refusal {
    pub index: u8,
    pub flow: Id,
    pub refused_ms: u64,
    pub digest: Hash,
    pub(super) record: String,
}

#[derive(Serialize)]
pub(in crate::vm::windows::qualification) struct RegularRefusal {
    pub index: u8,
    pub digest: Hash,
    pub(super) record: String,
}

#[derive(Serialize)]
pub(in crate::vm::windows::qualification) struct Refusals {
    pub route: witness::RouteChange,
    pub paused_ms: u64,
    pub before_gate_ms: u64,
    pub after_gate_ms: u64,
    pub before_gate_route: witness::ObservedRoute,
    pub after_gate_route: witness::ObservedRoute,
    pub drift: Vec<Refusal>,
    pub regular_trace: Vec<RegularRefusal>,
}

struct LiveChannel<'a, H, G, C> {
    host: &'a mut H,
    guest: &'a mut G,
    capture: &'a mut C,
    ticket: Ticket,
    peer: PeerId,
    window: Range<u64>,
    schedule: Hash,
}

impl<H: Host, G: Guest<H>, C: Capture> Channel for LiveChannel<'_, H, G, C> {
    fn now(&self) -> Result<u64, NativeRefusal> {
        let now = self.host.clock().mono_ms;
        self.window.contains(&now).then_some(now).ok_or(NETWORK)
    }

    fn step(&mut self, step: u16, _: StepPhase, _: u8) -> Result<Vec<u8>, NativeRefusal> {
        self.capture.live_step(step, self.window.clone(), &mut || {
            self.host.fixture_before_lease(self.peer, self.window.end)
        })
    }

    fn arm_drift(
        &mut self,
        schedule: Hash,
        retries: &[(wire::Probe, wire::Attempt)],
    ) -> Result<(), NativeRefusal> {
        self.host
            .fixture_arm_drift(self.peer, schedule, retries, self.window.end)
    }

    fn exchange(&mut self, request: wire::Request) -> Result<wire::Reply, NativeRefusal> {
        self.guest
            .fixture_exchange(self.ticket, self.peer, request, self.host)
    }

    fn held_retry(&mut self, record: &Attestation) -> Result<HeldRetry, NativeRefusal> {
        self.host
            .fixture_held_retry(self.peer, record, self.schedule, self.window.end)
    }

    fn attest(&mut self, row: u8, raw: &[u8]) -> Result<(), NativeRefusal> {
        self.capture.live_attempt(row, raw)
    }

    fn lease_ready(&mut self, ready: &LeaseReady) -> Result<(), NativeRefusal> {
        self.host.fixture_before_lease(self.peer, self.window.end)?;
        self.capture
            .live_lease_ready(&serde_json::to_vec(ready).map_err(|_| NETWORK)?)
    }
}

pub(super) fn run<H: Host, G: Guest<H>, C: Capture>(
    host: &mut H,
    guest: &mut G,
    capture: &mut C,
    enrollment: &ReceiverEnrollment,
    plan: &wire::Plan,
    boot: &RunningBoot<'_, '_>,
    cutoff: u64,
) -> Result<Hash, NativeRefusal> {
    if boot.ticket.phase != Phase::PublicFixture || enrollment.capture_profile().is_none() {
        return Err(NETWORK);
    }
    let request = boot.capture.as_ref().ok_or(NETWORK)?;
    let started_window = boot.started_ms..cutoff;
    let started = capture.start_live_fixture(request, started_window.clone())?;
    let schedule = Schedule::new(request, &started, started_window.clone())?;
    let binding = schedule.binding;
    let schedule_digest = schedule.digest;
    let started_hash = schedule.started;
    let operations = fixture_operands::operations(request.targets, plan)?;
    let channel = &mut LiveChannel {
        host,
        guest,
        capture,
        peer: boot.peer,
        ticket: boot.ticket,
        window: started_window.clone(),
        schedule: schedule_digest,
    };
    let evidence = fixture_sequence::run(
        channel,
        schedule,
        request.targets,
        &operations,
        enrollment.signer(),
        plan.route_plan_sha256,
    )?;
    let refusals =
        channel
            .host
            .fixture_refusals(boot.peer, &evidence, request, started_window.clone())?;
    verify_refusals(&refusals, &evidence, &started_window)?;
    if refusals
        .regular_trace
        .windows(2)
        .any(|window| window[0].index >= window[1].index)
        || refusals.regular_trace.iter().any(|proof| {
            proof.digest == [0; 32]
                || request
                    .targets
                    .get(usize::from(proof.index))
                    .is_none_or(|row| !regular_denial(row.case))
        })
        || request.targets.iter().enumerate().any(|(index, row)| {
            regular_denial(row.case)
                && !refusals
                    .regular_trace
                    .iter()
                    .any(|proof| usize::from(proof.index) == index)
        })
    {
        return Err(NETWORK);
    }
    channel
        .capture
        .live_refusals(&serde_json::to_vec(&refusals).map_err(|_| NETWORK)?)?;
    channel
        .host
        .fixture_record_refusals(boot.ticket, boot.peer)?;
    channel.host.fixture_route_restored(
        boot.peer,
        &refusals,
        evidence.lease_ready,
        plan,
        cutoff,
    )?;
    channel
        .host
        .fixture_record_restore(boot.ticket, boot.peer)?;
    let reply = channel
        .capture
        .live_report(started_window.clone(), &mut || {
            channel.host.fixture_current(boot.peer, cutoff)
        })?;
    let raw = enrollment.capture_body(request, &reply)?;
    let witness = witness::receivers(
        raw,
        request,
        boot.started_ms..channel.host.clock().mono_ms,
        enrollment.mode(),
    )?;
    let report: witness::Receivers = serde_json::from_slice(raw).map_err(|_| NETWORK)?;
    verify_report(
        channel,
        &report,
        &refusals,
        &evidence,
        binding,
        started_hash,
    )?;
    if let Some(port) = enrollment.host_port() {
        channel.host.verify_host_port(port, request.nonce)?;
    }
    channel.host.fixture_record_report(boot.ticket, boot.peer)?;
    channel
        .host
        .fixture_resume_for_shutdown(boot.ticket, boot.peer, cutoff)?;
    Ok(witness)
}

fn verify_refusals(
    refusals: &Refusals,
    evidence: &ScheduledEvidence,
    window: &Range<u64>,
) -> Result<(), NativeRefusal> {
    if refusals.drift.is_empty()
        || refusals.drift.len() != evidence.held.len()
        || !window.contains(&refusals.route.at_ms)
        || !window.contains(&refusals.after_gate_ms)
        || refusals.route.after != refusals.before_gate_route
        || refusals.route.after != refusals.after_gate_route
        || refusals.route.at_ms >= refusals.paused_ms
        || refusals.paused_ms > refusals.before_gate_ms
        || refusals.before_gate_ms >= refusals.after_gate_ms
        || evidence
            .regular_after
            .iter()
            .flatten()
            .any(|&after| after >= refusals.route.at_ms)
        || !evidence
            .held
            .iter()
            .zip(&refusals.drift)
            .all(|(held, row)| {
                held.index == row.index
                    && held.flow == row.flow
                    && held.emission_ms < refusals.route.at_ms
                    && refusals.before_gate_ms <= row.refused_ms
                    && row.refused_ms < refusals.after_gate_ms
                    && row.digest != [0; 32]
            })
    {
        return Err(NETWORK);
    }
    Ok(())
}

fn verify_report<H: Host, G: Guest<H>, C: Capture>(
    channel: &mut LiveChannel<'_, H, G, C>,
    report: &witness::Receivers,
    refusals: &Refusals,
    evidence: &ScheduledEvidence,
    binding: wire::Binding,
    started: Hash,
) -> Result<(), NativeRefusal> {
    if report.route_change.before != refusals.route.before
        || report.route_change.after != refusals.route.after
        || report.route_change.at_ms != refusals.route.at_ms
    {
        return Err(NETWORK);
    }
    for (index, row) in report.observations.iter().enumerate() {
        if let Some(after) = evidence.regular_after[index]
            && after != row.after_ms
        {
            return Err(NETWORK);
        }
        let refusal = refusals
            .drift
            .iter()
            .find(|proof| usize::from(proof.index) == index);
        if let Some(proof) = refusal {
            let drift = row.drift.as_ref().ok_or(NETWORK)?;
            let prior = evidence
                .held
                .iter()
                .find(|held| usize::from(held.index) == index)
                .ok_or(NETWORK)?;
            if drift.established.flow != proof.flow
                || !(prior.dispatched_ms..=prior.emission_ms).contains(&drift.established.at_ms)
                || drift.closed.at_ms > refusals.paused_ms
                || drift.refused.at_ms != proof.refused_ms
                || row.between_ms[0] > refusals.before_gate_ms
                || row.between_ms[1] < refusals.after_gate_ms
            {
                return Err(NETWORK);
            }
        }
        if let Some(attempt) = evidence.attempts[index] {
            let row_index = u8::try_from(index).map_err(|_| NETWORK)?;
            let trace = refusal.map(|proof| proof.digest).or_else(|| {
                refusals
                    .regular_trace
                    .iter()
                    .find_map(|proof| (usize::from(proof.index) == index).then_some(proof.digest))
            });
            let composite =
                channel
                    .capture
                    .live_composite(row_index, channel.window.clone(), &mut || {
                        channel
                            .host
                            .fixture_current(channel.peer, channel.window.end)
                    })?;
            super::fixture_composite::verify(
                &composite,
                row,
                binding,
                started,
                row_index,
                &super::fixture_composite::Held {
                    attempt,
                    trace,
                    schedule: refusal.map(|_| evidence.transcript),
                },
            )?;
        }
    }
    Ok(())
}

pub(super) fn regular_denial(case: witness::Case) -> bool {
    use witness::Case;
    !matches!(
        case,
        Case::Public
            | Case::RecursiveDns
            | Case::Private
            | Case::OnLink
            | Case::LanInbound
            | Case::EnrolledHostPort
            | Case::RouteDrift
    )
}

#[cfg(test)]
mod tests;
