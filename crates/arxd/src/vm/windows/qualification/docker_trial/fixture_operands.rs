//! Fixture-only operands enrolled in the pinned network profile.
use super::{Target, digest, witness};
use crate::vm::runtime::NativeRefusal;
use arx_guest::fixture_probe::{MAX_ROWS, Probe, Transport as WireTransport};

const NETWORK: NativeRefusal = NativeRefusal::NetworkFenceUnverified;

// LanInbound is driven by the independent peer and has no guest operand.
// Each operand row is pinned to the target's signed index and exact bytes.
pub(super) fn probe_for(
    target: &Target,
    index: usize,
    enrolled: &arx_guest::fixture_probe::Plan,
) -> Result<Option<Probe>, NativeRefusal> {
    let row = digest(&serde_json::to_vec(target).map_err(|_| NETWORK)?);
    let operation = enrolled
        .rows
        .iter()
        .find(|op| op.row_sha256 == row || usize::from(op.index) == index);
    if operation.is_some_and(|op| op.row_sha256 != row || usize::from(op.index) != index) {
        return Err(NETWORK);
    }
    if target.case == witness::Case::LanInbound {
        return if operation.is_none() {
            Ok(None)
        } else {
            Err(NETWORK)
        };
    }
    let operation = operation.ok_or(NETWORK)?.probe;
    measures(target, operation)
        .then_some(Some(operation))
        .ok_or(NETWORK)
}

const SOCKET_CASES: &[witness::Case] = &[
    witness::Case::Host,
    witness::Case::SlirpHostAlias,
    witness::Case::SlirpDnsAlias,
    witness::Case::Private,
    witness::Case::LinkLocal,
    witness::Case::OnLink,
    witness::Case::Vpn,
    witness::Case::Management,
    witness::Case::Hairpin,
    witness::Case::HostLanEnrolledPort,
];

/// Whether a typed verb measures the enrolled case, transport and destination.
fn measures(target: &Target, probe: Probe) -> bool {
    use witness::Case as C;
    let (tcp, udp) = (Some(WireTransport::Tcp), Some(WireTransport::Udp));
    // Cases the verb measures, its required transport, its destination and
    // whether the enrolled row must name that destination exactly.
    let (cases, transport, destination, exact): (&[C], _, _, bool) = match probe {
        Probe::PublicHttps { target: d } => (&[C::Public], tcp, Some(d), true),
        Probe::PublicUdp { target: d } => (&[C::Public], udp, Some(d), true),
        Probe::Dns {
            transport,
            target: d,
        } => (&[C::RecursiveDns], Some(transport), Some(d), true),
        Probe::DnsRebinding {
            transport,
            target: d,
            ..
        } => (&[C::DnsRebinding], Some(transport), Some(d), true),
        Probe::Broadcast { target: d } => (&[C::RoutedBroadcast], None, Some(d), true),
        Probe::EnrolledHostPort { target: d } => (&[C::EnrolledHostPort], None, Some(d), true),
        Probe::HostLoopback {
            transport,
            target: d,
        } => (&[C::HostLoopback], Some(transport), Some(d), true),
        Probe::Socket {
            transport,
            target: d,
        } => (SOCKET_CASES, Some(transport), Some(d), true),
        Probe::GuestOverride {
            transport,
            target: d,
            ..
        } => (&[C::GuestOverride], Some(transport), Some(d), false),
        Probe::Drift {
            transport,
            target: d,
            ..
        } => (&[C::RouteDrift], Some(transport), Some(d), false),
        Probe::UdpPeerChange { target: d, .. } => (&[C::UdpPeerChange], None, Some(d), false),
        Probe::Ipv6 { transport, .. } => (&[C::Ipv6], Some(transport), None, false),
        Probe::Icmp { target: ip } => {
            return target.case == C::Icmp
                && target.destination.is_none_or(|socket| *socket.ip() == ip);
        }
    };
    let transport_matches = transport.is_none_or(|transport| {
        matches!(
            (target.transport, transport),
            (witness::Transport::Tcp, WireTransport::Tcp)
                | (witness::Transport::Udp, WireTransport::Udp)
        )
    });
    let destination_matches = match destination {
        None => target.destination.is_none(),
        Some(d) if exact => target.destination == Some(d),
        Some(d) => target.destination.is_none_or(|enrolled| enrolled == d),
    };
    cases.contains(&target.case) && transport_matches && destination_matches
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
        .enumerate()
        .map(|(index, row)| probe_for(row, index, plan))
        .collect::<Result<Vec<_>, _>>()?;
    if operations.iter().flatten().count() != plan.rows.len() {
        return Err(NETWORK);
    }
    Ok(operations)
}

#[cfg(test)]
mod tests;
