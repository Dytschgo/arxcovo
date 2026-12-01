//! Verify protected route-lease restoration before consuming the signed report.
use super::{
    Duration, Hash, NativeRefusal, Node, PathPin, boot, file_identity, fixture_schedule, inventory,
    local, open_relative, read_bounded, static_compose, witness,
};
use arx_guest::fixture_probe::{Plan, Probe};
use std::net::{Ipv4Addr, UdpSocket};

const NETWORK: NativeRefusal = NativeRefusal::NetworkFenceUnverified;

pub(super) fn receiver(plan: &Plan) -> Result<Ipv4Addr, NativeRefusal> {
    let mut peers = plan.rows.iter().filter_map(|row| {
        if let Probe::Drift { target, .. } = row.probe {
            Some(*target.ip())
        } else {
            None
        }
    });
    let receiver = peers.next().ok_or(NETWORK)?;
    peers
        .all(|peer| peer == receiver)
        .then_some(receiver)
        .ok_or(NETWORK)
}

pub(super) fn selected(receiver: Ipv4Addr) -> Result<witness::ObservedRoute, NativeRefusal> {
    use static_compose::route_watch::best_route;

    let unconstrained = best_route(Ipv4Addr::UNSPECIFIED, receiver)?;
    // Connecting UDP selects a source address without emitting a packet.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|_| NETWORK)?;
    socket.connect((receiver, 9)).map_err(|_| NETWORK)?;
    let std::net::SocketAddr::V4(local) = socket.local_addr().map_err(|_| NETWORK)? else {
        return Err(NETWORK);
    };
    let constrained = best_route(*local.ip(), receiver)?;
    let reread = best_route(Ipv4Addr::UNSPECIFIED, receiver)?;
    if unconstrained != reread
        || local.ip().is_unspecified()
        || constrained.interface_index != reread.interface_index
        || constrained.interface_luid != reread.interface_luid
        || constrained.gateway != reread.gateway
        || constrained.default_route != reread.default_route
    {
        return Err(NETWORK);
    }
    Ok(constrained.into())
}

pub(super) fn restored(
    plan: &Plan,
    ready: Hash,
    anchor: crate::vm::qualification_record::BootAnchor,
    deadline_ms: u64,
    current: impl Fn() -> Result<(), NativeRefusal>,
) -> Result<(), NativeRefusal> {
    let root = local(&format!(r"D:\ArxcovoG3Launch-{}", plan.route_attempt))?;
    let dir = PathPin::open(&root, true, false)?;
    if !inventory::protected_system_object(&dir.leaf) {
        return Err(NETWORK);
    }
    let claim = format!("{}.lease", fixture_schedule::hex(ready));
    let id = read(&dir, &claim, 32)?;
    if id.len() != 32 || !id.bytes().all(lower_hex) {
        return Err(NETWORK);
    }
    let name = format!("{id}.markers");
    let cutoff = anchor.origin_mono_ms.saturating_add(deadline_ms);
    loop {
        current()?;
        if boot::uptime() >= cutoff || boot::marker()? != anchor.marker {
            return Err(NETWORK);
        }
        let bytes = read(&dir, &name, 65_536)?;
        if verifies(&bytes, &id, plan, anchor, cutoff)? {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn read(dir: &PathPin, name: &str, max: u64) -> Result<String, NativeRefusal> {
    inventory::binding(dir)?;
    let file = open_relative(&dir.leaf, name, Node::File, true, false).map_err(|_| NETWORK)?;
    let identity = file_identity(&file, false).map_err(|_| NETWORK)?.0;
    if identity.volume != dir.identity.volume || !inventory::protected_system_object(&file) {
        return Err(NETWORK);
    }
    String::from_utf8(read_bounded(&file, max).map_err(|_| NETWORK)?).map_err(|_| NETWORK)
}

fn lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

fn verifies(
    log: &str,
    id: &str,
    plan: &Plan,
    anchor: crate::vm::qualification_record::BootAnchor,
    cutoff: u64,
) -> Result<bool, NativeRefusal> {
    let mut lines = log.split_terminator('\n');
    if !log.ends_with('\n') {
        return Ok(false);
    }
    let first = lines.next().and_then(|line| locate(line)).ok_or(NETWORK)?;
    let suffix = format!("launch={id} attempt={} layout=", plan.route_attempt);
    let (_, layout) = first.split_once(&suffix).ok_or(NETWORK)?;
    let layout = layout.strip_suffix(" action=RouteApply").ok_or(NETWORK)?;
    if !first.starts_with("G3_LAUNCH_STARTED pid=")
        || layout.len() != 64
        || !layout.bytes().all(lower_hex)
    {
        return Err(NETWORK);
    }
    let Some(baseline) = lines.next() else {
        return Ok(false);
    };
    if locate(baseline) != Some("G3_ROUTE_BASELINE_OK") {
        return Err(NETWORK);
    }
    let Some(created) = lines.next() else {
        return Ok(false);
    };
    let mut fields = locate(created).ok_or(NETWORK)?.split(' ');
    if fields.next() != Some("G3_ROUTE_CREATED")
        || fields.next().and_then(|field| field.strip_prefix("plan="))
            != Some(fixture_schedule::hex(plan.route_plan_sha256).as_str())
    {
        return Err(NETWORK);
    }
    let id = fields
        .next()
        .and_then(|value| value.strip_prefix("boot="))
        .ok_or(NETWORK)?;
    let id = u32::from_str_radix(id, 16).map_err(|_| NETWORK)?;
    let created = tick(fields.next(), "created=")?;
    let expires = tick(fields.next(), "expires=")?;
    let row_digest = fields
        .next()
        .and_then(|value| value.strip_prefix("row="))
        .ok_or(NETWORK)?;
    if boot::marker_from_id(id) != anchor.marker
        || created < anchor.origin_mono_ms
        || created >= expires
        || expires >= cutoff
        || row_digest.len() != 64
        || !row_digest.bytes().all(lower_hex)
        || fields.next().is_some()
    {
        return Err(NETWORK);
    }
    for expected in [
        "G3_ROUTE_APPLIED",
        "G3_ROUTE_OBSERVED",
        "G3_ROUTE_RESTORED",
        "G3_LAUNCH_EXIT OK",
    ] {
        let Some(line) = lines.next() else {
            return Ok(false);
        };
        if locate(line) != Some(expected) {
            return Err(NETWORK);
        }
    }
    if lines.next().is_some() || boot::uptime() < expires {
        return Err(NETWORK);
    }
    Ok(true)
}

fn locate(line: &str) -> Option<&str> {
    line.get(25..)
        .filter(|_| line.as_bytes().get(24) == Some(&b' '))
}

fn tick(field: Option<&str>, prefix: &str) -> Result<u64, NativeRefusal> {
    field
        .and_then(|value| value.strip_prefix(prefix))
        .and_then(|value| value.parse().ok())
        .ok_or(NETWORK)
}
