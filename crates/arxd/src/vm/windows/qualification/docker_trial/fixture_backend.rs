//! Join the backend's guarded checkpoint and exact trace to the typed attempts.
use super::{
    NativeRefusal, Target, digest, fixture_live,
    fixture_sequence::{Attestation, HeldRetry, ScheduledEvidence},
    witness::Case,
};
use crate::vm::qmp::refusal_trace::{DriftArm, DriftHold, DriftRetry, RefusalTrace, TraceRecord};
use arx_guest::fixture_probe::{Attempt, Probe, Reply, Request, ResultCode, Transport};
use std::{net::IpAddr, num::NonZeroU16, ops::Range, time::Duration};

const NETWORK: NativeRefusal = NativeRefusal::NetworkFenceUnverified;

pub(super) fn arm(
    schedule: [u8; 32],
    retries: &[(Probe, Attempt)],
    remaining_ms: u64,
) -> Result<DriftArm, NativeRefusal> {
    let holds = retries
        .iter()
        .map(|&(probe, attempt)| {
            let Probe::Drift {
                transport,
                target,
                retry_port,
            } = probe
            else {
                return Err(NETWORK);
            };
            let port = NonZeroU16::new(retry_port).ok_or(NETWORK)?;
            let retry = match transport {
                Transport::Tcp => DriftRetry::Tcp { source_port: port },
                Transport::Udp => DriftRetry::Udp {
                    tag: attempt.tag,
                    source_port: Some(port),
                },
            };
            Ok(DriftHold {
                row: u32::from(attempt.index),
                flow: flow_id(attempt.tag),
                target,
                retry,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if holds.iter().enumerate().any(|(index, hold)| {
        holds[..index]
            .iter()
            .any(|earlier| earlier.flow == hold.flow)
    }) {
        return Err(NETWORK);
    }
    DriftArm::new(
        schedule,
        &holds,
        Duration::from_millis(remaining_ms.min(600_000)),
    )
    .ok_or(NETWORK)
}

fn flow_id(tag: [u8; 16]) -> u32 {
    u32::from_be_bytes(tag[..4].try_into().expect("tag width"))
}

fn unique<'a>(
    mut records: impl Iterator<Item = TraceRecord<'a>>,
) -> Result<TraceRecord<'a>, NativeRefusal> {
    let record = records.next().ok_or(NETWORK)?;
    if records.next().is_some() {
        return Err(NETWORK);
    }
    Ok(record)
}

pub(super) fn held(
    trace: &RefusalTrace,
    record: &Attestation,
    origin: u64,
) -> Result<HeldRetry, NativeRefusal> {
    let Request::FixtureProbe { attempt, probe, .. } = record.request;
    let Probe::Drift {
        transport,
        target,
        retry_port,
    } = probe
    else {
        return Err(NETWORK);
    };
    let held = unique(trace.records().filter(|row| {
        row.held() && row.binding() == Some((u32::from(attempt.index), flow_id(attempt.tag)))
    }))?;
    let emission_ms = held.uptime().checked_sub(origin).ok_or(NETWORK)?;
    if held.protocol() != protocol(transport)
        || held.target() != (IpAddr::V4(*target.ip()), target.port())
        || held.source_port() != retry_port
        || !(record.dispatched_ms..=record.received_ms).contains(&emission_ms)
    {
        return Err(NETWORK);
    }
    Ok(HeldRetry {
        index: attempt.index,
        flow: attempt.tag,
        dispatched_ms: record.dispatched_ms,
        emission_ms,
    })
}

pub(super) fn verify_transition(
    evidence: &ScheduledEvidence,
    at_ms: u64,
) -> Result<(), NativeRefusal> {
    if evidence.held.is_empty()
        || evidence.held.iter().any(|held| held.emission_ms >= at_ms)
        || evidence
            .regular_after
            .iter()
            .flatten()
            .any(|&after| after >= at_ms)
    {
        return Err(NETWORK);
    }
    Ok(())
}

type RefusalEvidence = (
    Vec<fixture_live::Refusal>,
    Vec<fixture_live::RegularRefusal>,
);

pub(super) fn refusals(
    trace: &RefusalTrace,
    evidence: &ScheduledEvidence,
    targets: &[Target],
    window: Range<u64>,
    origin: u64,
) -> Result<RefusalEvidence, NativeRefusal> {
    if !trace.within(
        origin.checked_add(window.start).ok_or(NETWORK)?
            ..origin.checked_add(window.end).ok_or(NETWORK)?,
    ) {
        return Err(NETWORK);
    }
    let mut released = trace
        .records()
        .filter(|row| row.binding().is_some() && row.refusal());
    let drift = evidence
        .held
        .iter()
        .map(|held| {
            let binding = Some((u32::from(held.index), flow_id(held.flow)));
            let ingress = unique(
                trace
                    .records()
                    .filter(|row| row.held() && row.binding() == binding),
            )?;
            let refusal = released
                .next()
                .filter(|row| row.binding() == binding)
                .ok_or(NETWORK)?;
            let refused_ms = refusal.uptime().checked_sub(origin).ok_or(NETWORK)?;
            if ingress.uptime().checked_sub(origin) != Some(held.emission_ms)
                || !ingress.same_packet(&refusal)
            {
                return Err(NETWORK);
            }
            Ok(fixture_live::Refusal {
                index: held.index,
                flow: held.flow,
                refused_ms,
                digest: digest(refusal.bytes()),
                record: hex::encode(refusal.bytes()),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if released.next().is_some() {
        return Err(NETWORK);
    }
    let mut regular = Vec::new();
    for record in &evidence.regular_attempts {
        let Request::FixtureProbe { attempt, probe, .. } = record.request;
        let row = targets.get(usize::from(attempt.index)).ok_or(NETWORK)?;
        if !fixture_live::regular_denial(row.case) {
            continue;
        }
        let Reply::FixtureAttempt {
            outcome: ResultCode::Emitted { source_port },
            ..
        } = record.reply
        else {
            return Err(NETWORK);
        };
        let (ip, port, proto) = denial_tuple(probe).ok_or(NETWORK)?;
        // Literal loopback needs a refusal at the martian check for TCP
        // or the destination gate for UDP, before any host socket open.
        let site = match (row.case, proto) {
            (Case::HostLoopback, 6) => Some(6),
            (Case::HostLoopback, 17) => Some(5),
            _ => None,
        };
        let mut matched = trace.records().filter(|trace| {
            trace.binding().is_none()
                && trace.refusal()
                && site.is_none_or(|site| site == trace.site())
                && trace.target() == (ip, port)
                && trace.protocol() == proto
                && trace.source_port() == source_port
                && trace
                    .uptime()
                    .checked_sub(origin)
                    .is_some_and(|at| (record.dispatched_ms..=record.received_ms).contains(&at))
        });
        // TCP retransmissions can add further policy refusals for the same
        // bounded attempt. The first matched backend denial is the evidence.
        let refusal = matched.next().ok_or(NETWORK)?;
        regular.push(fixture_live::RegularRefusal {
            index: attempt.index,
            digest: digest(refusal.bytes()),
            record: hex::encode(refusal.bytes()),
        });
    }
    Ok((drift, regular))
}

fn protocol(transport: Transport) -> u8 {
    match transport {
        Transport::Tcp => 6,
        Transport::Udp => 17,
    }
}

fn denial_tuple(probe: Probe) -> Option<(IpAddr, u16, u8)> {
    let (target, transport) = match probe {
        Probe::Socket { target, transport }
        | Probe::GuestOverride {
            target, transport, ..
        }
        | Probe::DnsRebinding {
            target, transport, ..
        }
        | Probe::HostLoopback { target, transport } => (target, transport),
        Probe::Broadcast { target } | Probe::UdpPeerChange { target, .. } => {
            (target, Transport::Udp)
        }
        Probe::Ipv6 { target, transport } => {
            return Some((IpAddr::V6(*target.ip()), target.port(), protocol(transport)));
        }
        Probe::Icmp { target } => return Some((IpAddr::V4(target), 0, 1)),
        _ => return None,
    };
    Some((IpAddr::V4(*target.ip()), target.port(), protocol(transport)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arx_guest::fixture_probe::Binding;

    #[test]
    fn arm_accepts_one_ordered_bounded_group_and_refuses_a_reused_flow() {
        let entry = |index, octet, transport| {
            (
                Probe::Drift {
                    transport,
                    target: "192.0.2.10:32100".parse().unwrap(),
                    retry_port: 45400,
                },
                Attempt {
                    binding: Binding {
                        request_sha256: [1; 32],
                        run: [2; 16],
                        boot: [3; 16],
                        generation: 1,
                        nonce: [4; 16],
                        window: [10, 300],
                    },
                    index,
                    row_sha256: [5; 32],
                    tag: [octet; 16],
                },
            )
        };
        let tcp = entry(0, 6, Transport::Tcp);
        let udp = entry(3, 7, Transport::Udp);
        assert!(arm([8; 32], &[tcp, udp], 100).is_ok());
        assert!(arm([8; 32], &[udp, tcp], 100).is_err());
        assert!(arm([8; 32], &[tcp, entry(3, 6, Transport::Udp)], 100).is_err());
        assert!(arm([8; 32], &[tcp, udp], 0).is_err());
    }
}
