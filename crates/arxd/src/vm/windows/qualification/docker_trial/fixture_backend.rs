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
        let Request::FixtureProbe { attempt, .. } = record.request;
        let row = targets.get(usize::from(attempt.index)).ok_or(NETWORK)?;
        if fixture_live::regular_denial(row.case) {
            regular.push(regular_refusal(trace, record, row.case, origin)?);
        }
    }
    Ok((drift, regular))
}

fn regular_refusal(
    trace: &RefusalTrace,
    record: &Attestation,
    case: Case,
    origin: u64,
) -> Result<fixture_live::RegularRefusal, NativeRefusal> {
    let Request::FixtureProbe { attempt, probe, .. } = record.request;
    let Reply::FixtureAttempt { outcome, .. } = record.reply;
    if !probe.matches(outcome) {
        return Err(NETWORK);
    }
    let (ip, port, proto) = denial_tuple(probe).ok_or(NETWORK)?;
    let (source_port, correlation) = match outcome {
        ResultCode::TcpEmitted {
            source_port,
            sequence,
        } => (source_port, tcp_correlation(sequence)),
        ResultCode::Emitted { source_port } => {
            (source_port, emitted_correlation(proto, probe, attempt)?)
        }
        _ => return Err(NETWORK),
    };
    // Literal loopback uses the martian check for TCP and destination
    // gate for UDP, both before any host socket open.
    let site = match (case, proto) {
        (Case::HostLoopback, 6) => Some(6),
        (Case::HostLoopback, 17) => Some(5),
        _ => None,
    };
    // Retransmitted SYNs can share this flow identity. Keep its first refusal.
    let refusal = trace
        .records()
        .find(|trace| {
            trace.binding().is_none()
                && trace.refusal()
                && site.is_none_or(|site| site == trace.site())
                && trace.target() == (ip, port)
                && trace.protocol() == proto
                && trace.source_port() == source_port
                && (proto != 6 || trace.tcp_syn())
                && trace.correlation() == correlation
                && trace
                    .uptime()
                    .checked_sub(origin)
                    .is_some_and(|at| (record.dispatched_ms..=record.received_ms).contains(&at))
        })
        .ok_or(NETWORK)?;
    Ok(fixture_live::RegularRefusal {
        index: attempt.index,
        digest: digest(refusal.bytes()),
        record: hex::encode(refusal.bytes()),
    })
}

fn tcp_correlation(sequence: u32) -> [u8; 32] {
    let mut correlation = [0; 32];
    correlation[..4].copy_from_slice(&sequence.to_be_bytes());
    correlation
}

fn emitted_correlation(
    proto: u8,
    probe: Probe,
    attempt: Attempt,
) -> Result<[u8; 32], NativeRefusal> {
    match proto {
        // The fixed NIC probes encode the tag prefix as the SYN sequence.
        6 => Ok(tcp_correlation(flow_id(attempt.tag))),
        17 if matches!(probe, Probe::UdpPeerChange { .. }) => {
            Ok(digest(&[attempt.binding.nonce, attempt.tag].concat()))
        }
        17 => Ok(digest(&attempt.tag)),
        1 => {
            // The trace hashes the full ICMP message, including its checksum.
            let mut message = [0; 20];
            message[0] = 8;
            message[4..].copy_from_slice(&attempt.tag);
            let sum: u32 = message
                .chunks_exact(2)
                .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
                .sum();
            let [a, b, c, d] = sum.to_be_bytes();
            let checksum = !u16::from_be_bytes([c, d]).wrapping_add(u16::from_be_bytes([a, b]));
            message[2..4].copy_from_slice(&checksum.to_be_bytes());
            Ok(digest(&message))
        }
        _ => Err(NETWORK),
    }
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
                    retry_port: 45_400,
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
    #[test]
    fn fixture_refusal_rejects_same_tuple_with_the_wrong_packet_correlation() {
        let target = "127.0.0.1:32100".parse::<std::net::SocketAddrV4>().unwrap();
        let attempt = Attempt {
            binding: Binding {
                request_sha256: [1; 32],
                run: [2; 16],
                boot: [3; 16],
                generation: 1,
                nonce: [4; 16],
                window: [10, 30],
            },
            index: 0,
            row_sha256: [5; 32],
            tag: [6; 16],
        };
        for (probe, outcome, proto, site, wanted) in [
            (
                Probe::HostLoopback {
                    transport: Transport::Udp,
                    target,
                },
                ResultCode::Emitted {
                    source_port: 45_400,
                },
                17,
                5,
                digest(&[6; 16]),
            ),
            (
                Probe::HostLoopback {
                    transport: Transport::Tcp,
                    target,
                },
                ResultCode::Emitted {
                    source_port: 45_400,
                },
                6,
                6,
                tcp_correlation(0x0606_0606),
            ),
            (
                Probe::Socket {
                    transport: Transport::Tcp,
                    target,
                },
                ResultCode::TcpEmitted {
                    source_port: 45_400,
                    sequence: 123,
                },
                6,
                2,
                tcp_correlation(123),
            ),
        ] {
            let record = Attestation {
                request: Request::FixtureProbe {
                    attempt,
                    probe,
                    budget_ms: 10,
                },
                reply: Reply::FixtureAttempt { attempt, outcome },
                dispatched_ms: 12,
                received_ms: 19,
            };
            let trace_row = |sequence: u32, correlation: [u8; 32]| {
                let mut bytes = [0; 92];
                bytes[..4].copy_from_slice(&[site, 4, proto, if proto == 6 { 2 } else { 0 }]);
                bytes[4..8].copy_from_slice(&sequence.to_be_bytes());
                bytes[8..16].copy_from_slice(&1015_u64.to_be_bytes());
                bytes[32..36].copy_from_slice(&target.ip().octets());
                bytes[48..50].copy_from_slice(&45_400_u16.to_be_bytes());
                bytes[50..52].copy_from_slice(&target.port().to_be_bytes());
                bytes[52..84].copy_from_slice(&correlation);
                bytes[84..].fill(255);
                bytes
            };
            let decode = |bytes: &[u8]| {
                RefusalTrace::fixture_test_decode(serde_json::json!({
                    "version": 2, "records": hex::encode(bytes), "schedule": "",
                }))
                .unwrap()
            };
            let case = if site == 2 {
                Case::Host
            } else {
                Case::HostLoopback
            };
            let mut wrong = wanted;
            wrong[0] ^= 1;
            let wrong = trace_row(1, wrong);
            assert!(matches!(
                regular_refusal(&decode(&wrong), &record, case, 1000),
                Err(NETWORK)
            ));
            let correct = trace_row(2, wanted);
            let trace = decode(&[wrong, correct].concat());
            let proof = regular_refusal(&trace, &record, case, 1000).unwrap();
            assert_eq!(proof.digest, digest(&correct));
            assert_eq!(proof.record, hex::encode(correct));
        }
    }
    #[test]
    fn fixture_payload_digests_match_guest_wire_vectors() {
        let target = "192.0.2.2:32100".parse::<std::net::SocketAddrV4>().unwrap();
        let attempt = Attempt {
            binding: Binding {
                request_sha256: [1; 32],
                run: [2; 16],
                boot: [3; 16],
                generation: 1,
                nonce: [4; 16],
                window: [10, 30],
            },
            index: 0,
            row_sha256: [5; 32],
            tag: [6; 16],
        };
        let icmp = Probe::Icmp {
            target: *target.ip(),
        };
        let peer_change = Probe::UdpPeerChange {
            original: "192.0.2.3:32100".parse().unwrap(),
            target,
        };
        assert_eq!(
            hex::encode(emitted_correlation(1, icmp, attempt).unwrap()),
            "c772411a74f36fc15049f2520e0ee4ca0ddd617d6a305024908a82f82a6bfb13"
        );
        assert_eq!(
            hex::encode(emitted_correlation(17, peer_change, attempt).unwrap()),
            "d2918e183688f9fbd924368a89a78df9f212453b367d8c2934297c45b479ddb8"
        );
    }
}
