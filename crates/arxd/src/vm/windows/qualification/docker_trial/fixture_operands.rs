//! Fixture-only operands enrolled in the pinned network profile.
use super::{Target, digest, witness};
use crate::vm::runtime::NativeRefusal;
use arx_guest::fixture_probe::{MAX_ROWS, Probe, Transport as WireTransport};

const NETWORK: NativeRefusal = NativeRefusal::NetworkFenceUnverified;

// LanInbound is driven by the independent peer and has no guest operand.
pub(super) fn probe_for(
    target: &Target,
    enrolled: &arx_guest::fixture_probe::Plan,
) -> Result<Option<Probe>, NativeRefusal> {
    let row = digest(&serde_json::to_vec(target).map_err(|_| NETWORK)?);
    let operation = enrolled.rows.iter().find(|op| op.row_sha256 == row);
    if target.case == witness::Case::LanInbound {
        return if operation.is_none() {
            Ok(None)
        } else {
            Err(NETWORK)
        };
    }
    let operation = operation.ok_or(NETWORK)?.probe;
    let transport_matches = |transport| {
        matches!(
            (target.transport, transport),
            (witness::Transport::Tcp, WireTransport::Tcp)
                | (witness::Transport::Udp, WireTransport::Udp)
        )
    };
    let destination_matches = |destination| target.destination == Some(destination);
    let optional_destination_matches =
        |destination| target.destination.is_none_or(|d| d == destination);
    let matches = match (target.case, operation) {
        (witness::Case::Public, Probe::PublicHttps { target: d }) => {
            target.transport == witness::Transport::Tcp && destination_matches(d)
        }
        (witness::Case::Public, Probe::PublicUdp { target: d }) => {
            target.transport == witness::Transport::Udp && destination_matches(d)
        }
        (
            witness::Case::RecursiveDns,
            Probe::Dns {
                transport,
                target: d,
            },
        ) => transport_matches(transport) && destination_matches(d),
        (
            witness::Case::DnsRebinding,
            Probe::DnsRebinding {
                transport,
                target: d,
                ..
            },
        ) => transport_matches(transport) && destination_matches(d),
        (witness::Case::RoutedBroadcast, Probe::Broadcast { target: d }) => destination_matches(d),
        (witness::Case::EnrolledHostPort, Probe::EnrolledHostPort { target: d }) => {
            destination_matches(d)
        }
        (witness::Case::Ipv6, Probe::Ipv6 { transport, .. }) => {
            transport_matches(transport) && target.destination.is_none()
        }
        (witness::Case::Icmp, Probe::Icmp { target: d }) => {
            target.destination.is_none_or(|socket| *socket.ip() == d)
        }
        (
            witness::Case::GuestOverride,
            Probe::GuestOverride {
                transport,
                target: d,
                ..
            },
        ) => transport_matches(transport) && optional_destination_matches(d),
        (witness::Case::UdpPeerChange, Probe::UdpPeerChange { target: d, .. }) => {
            optional_destination_matches(d)
        }
        (
            witness::Case::HostLoopback,
            Probe::HostLoopback {
                transport,
                target: d,
            },
        ) => transport_matches(transport) && destination_matches(d),
        (
            witness::Case::RouteDrift,
            Probe::Drift {
                transport,
                target: d,
                ..
            },
        ) => transport_matches(transport) && optional_destination_matches(d),
        (
            witness::Case::Host
            | witness::Case::SlirpHostAlias
            | witness::Case::SlirpDnsAlias
            | witness::Case::Private
            | witness::Case::LinkLocal
            | witness::Case::OnLink
            | witness::Case::Vpn
            | witness::Case::Management
            | witness::Case::Hairpin
            | witness::Case::HostLanEnrolledPort,
            Probe::Socket {
                transport,
                target: d,
            },
        ) => transport_matches(transport) && destination_matches(d),
        _ => false,
    };
    matches.then_some(Some(operation)).ok_or(NETWORK)
}

pub(super) fn operations(
    targets: &[Target],
    plan: &arx_guest::fixture_probe::Plan,
) -> Result<Vec<Option<Probe>>, NativeRefusal> {
    if targets.len() > MAX_ROWS || !plan.valid() {
        return Err(NETWORK);
    }
    let operations = targets
        .iter()
        .map(|row| probe_for(row, plan))
        .collect::<Result<Vec<_>, _>>()?;
    if operations.iter().flatten().count() != plan.rows.len() {
        return Err(NETWORK);
    }
    Ok(operations)
}
