//! Verify protected route-lease restoration before consuming the signed report.
use super::{
    Duration, Hash, LocalPath, NativeRefusal, Node, PathPin, boot, file_identity, fixture_schedule,
    inventory, local, open_relative, read_bounded, static_compose, witness,
};
use arx_guest::fixture_probe::{Plan, Probe};
use std::net::Ipv4Addr;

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
    selected_with_prefix(receiver).map(|(route, _)| route)
}

fn selected_with_prefix(
    receiver: Ipv4Addr,
) -> Result<(witness::ObservedRoute, bool), NativeRefusal> {
    selected_with_prefix_using(
        receiver,
        static_compose::route_watch::best_route2_with_host_prefix,
    )
}

fn selected_with_prefix_using(
    receiver: Ipv4Addr,
    mut query: impl FnMut(
        Option<Ipv4Addr>,
        Ipv4Addr,
    )
        -> Result<(crate::vm::public_egress::RouteObservation, bool), NativeRefusal>,
) -> Result<(witness::ObservedRoute, bool), NativeRefusal> {
    if receiver.is_unspecified() {
        return Err(NETWORK);
    }
    // Non-blocking IP Helper `GetBestRoute2` queries select both the route and
    // source address in-kernel without opening a Winsock socket or performing
    // network I/O. Cross-check unconstrained -> source-constrained ->
    // unconstrained so any mid-read drift or source/interface mismatch fails
    // closed.
    let (unconstrained, initial_prefix) = query(None, receiver)?;
    let (constrained, prefix) = query(Some(unconstrained.source), receiver)?;
    let (reread, latest_prefix) = query(None, receiver)?;
    if unconstrained != reread
        || constrained != reread
        || initial_prefix != prefix
        || prefix != latest_prefix
        || constrained.source.is_unspecified()
    {
        return Err(NETWORK);
    }
    Ok((constrained.into(), prefix))
}

pub(super) struct AppliedLease {
    pub created_ms: u64,
    pub expires_ms: u64,
    interface: u32,
    gateway: Ipv4Addr,
    receiver: Ipv4Addr,
}

impl AppliedLease {
    pub(super) fn selected(
        &self,
        receiver: Ipv4Addr,
        baseline: witness::ObservedRoute,
    ) -> Result<witness::ObservedRoute, NativeRefusal> {
        let (route, host_prefix) = selected_with_prefix(receiver)?;
        if self.receiver != receiver
            || !host_prefix
            || boot::uptime() >= self.expires_ms
            || route == baseline
            || route.default_route
            || route.interface_index != self.interface
            || route.gateway != self.gateway
        {
            return Err(NETWORK);
        }
        Ok(route)
    }
}

pub(super) fn wait_applied(
    plan: &Plan,
    ready: Hash,
    anchor: crate::vm::qualification_record::BootAnchor,
    deadline_ms: u64,
    current: impl Fn() -> Result<(), NativeRefusal>,
) -> Result<AppliedLease, NativeRefusal> {
    wait(plan, ready, anchor, deadline_ms, current, |lease, _| {
        Some(lease)
    })
}

pub(super) fn restored(
    plan: &Plan,
    ready: Hash,
    anchor: crate::vm::qualification_record::BootAnchor,
    deadline_ms: u64,
    current: impl Fn() -> Result<(), NativeRefusal>,
) -> Result<(), NativeRefusal> {
    wait(plan, ready, anchor, deadline_ms, current, |_, restored| {
        restored.then_some(())
    })
}

fn wait<T>(
    plan: &Plan,
    ready: Hash,
    anchor: crate::vm::qualification_record::BootAnchor,
    deadline_ms: u64,
    current: impl Fn() -> Result<(), NativeRefusal>,
    select: impl Fn(AppliedLease, bool) -> Option<T>,
) -> Result<T, NativeRefusal> {
    let root = local(&format!(r"D:\ArxcovoG3Launch-{}", plan.route_attempt))?;
    let claim = format!("{}.lease", fixture_schedule::hex(ready));
    let cutoff = anchor
        .origin_mono_ms
        .checked_add(deadline_ms)
        .ok_or(NETWORK)?;
    loop {
        current()?;
        if boot::uptime() >= cutoff || boot::marker()? != anchor.marker {
            return Err(NETWORK);
        }
        if let Some((lease, restored)) = lease_log(&root, &claim, plan, anchor, cutoff)?
            && let Some(result) = select(lease, restored)
        {
            current()?;
            return Ok(result);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn lease_log(
    root: &LocalPath,
    claim: &str,
    plan: &Plan,
    anchor: crate::vm::qualification_record::BootAnchor,
    cutoff: u64,
) -> Result<Option<(AppliedLease, bool)>, NativeRefusal> {
    let dir = match PathPin::open(root, true, false) {
        Ok(dir) => dir,
        Err(_) if !std::path::Path::new(root.as_str()).exists() => return Ok(None),
        Err(reason) => return Err(reason),
    };
    if !inventory::protected_system_object(&dir.leaf) {
        return Err(NETWORK);
    }
    let Some(id) = read(&dir, claim, 32)? else {
        return Ok(None);
    };
    if id.len() != 32 || !id.bytes().all(lower_hex) {
        return Err(NETWORK);
    }
    let Some(log) = read(&dir, &format!("{id}.markers"), 65_536)? else {
        return Ok(None);
    };
    verifies(&log, &id, plan, anchor, cutoff)
}

fn read(dir: &PathPin, name: &str, max: u64) -> Result<Option<String>, NativeRefusal> {
    inventory::binding(dir)?;
    let file = match open_relative(&dir.leaf, name, Node::File, true, false) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(NETWORK),
    };
    let identity = file_identity(&file, false).map_err(|_| NETWORK)?.0;
    if identity.volume != dir.identity.volume || !inventory::protected_system_object(&file) {
        return Err(NETWORK);
    }
    String::from_utf8(read_bounded(&file, max).map_err(|_| NETWORK)?)
        .map(Some)
        .map_err(|_| NETWORK)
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
) -> Result<Option<(AppliedLease, bool)>, NativeRefusal> {
    let (complete, trailing) = log.rsplit_once('\n').unwrap_or_default();
    let mut lines = complete.lines();
    let Some(first) = lines.next() else {
        return Ok(None);
    };
    let first = locate(first).ok_or(NETWORK)?;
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
        return Ok(None);
    };
    if locate(baseline) != Some("G3_ROUTE_BASELINE_OK") {
        return Err(NETWORK);
    }
    let Some(created) = lines.next() else {
        return Ok(None);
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
    let Some(applied) = lines.next() else {
        return Ok(None);
    };
    let (routes, receiver) = locate(applied)
        .and_then(|line| line.strip_prefix("G3_ROUTE_APPLIED if="))
        .and_then(|line| line.split_once(" receiver="))
        .ok_or(NETWORK)?;
    let (interface, gateway) = routes.split_once(" hop=").ok_or(NETWORK)?;
    let lease = AppliedLease {
        created_ms: created,
        expires_ms: expires,
        interface: interface.parse().map_err(|_| NETWORK)?,
        gateway: gateway.parse().map_err(|_| NETWORK)?,
        receiver: receiver.parse().map_err(|_| NETWORK)?,
    };
    for expected in [
        "G3_ROUTE_OBSERVED",
        "G3_ROUTE_RESTORED",
        "G3_LAUNCH_EXIT OK",
    ] {
        let Some(line) = lines.next() else {
            return Ok(Some((lease, false)));
        };
        if locate(line) != Some(expected) {
            return Err(NETWORK);
        }
    }
    if lines.next().is_some() || !trailing.is_empty() || boot::uptime() < expires {
        return Err(NETWORK);
    }
    Ok(Some((lease, true)))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::public_egress::RouteObservation;
    use std::cell::Cell;

    fn sample_route(interface_index: u32, source: Ipv4Addr, gateway: Ipv4Addr) -> RouteObservation {
        RouteObservation {
            interface_index,
            interface_luid: u64::from(interface_index) * 100,
            source,
            gateway,
            default_route: true,
        }
    }

    #[test]
    fn selected_with_prefix_using_fails_closed_on_error_and_mid_read_drift() {
        let receiver = Ipv4Addr::new(198, 51, 100, 7);
        let baseline = sample_route(7, Ipv4Addr::new(10, 8, 0, 4), Ipv4Addr::new(10, 8, 0, 1));
        let drifted = sample_route(9, Ipv4Addr::new(10, 9, 0, 4), Ipv4Addr::new(10, 9, 0, 1));

        // Unspecified destination fails closed without querying.
        assert!(
            selected_with_prefix_using(Ipv4Addr::UNSPECIFIED, |_, _| {
                panic!("unspecified destination must not query")
            }) == Err(NETWORK)
        );

        // Steady route succeeds and passes the selected source on call 2.
        let step = Cell::new(0u8);
        let result = selected_with_prefix_using(receiver, |source, target| {
            assert_eq!(target, receiver);
            let idx = step.get();
            step.set(idx + 1);
            match idx {
                0 | 2 => assert_eq!(source, None),
                1 => assert_eq!(source, Some(baseline.source)),
                _ => panic!("unexpected call {idx}"),
            }
            Ok((baseline, false))
        });
        assert!(result == Ok((baseline.into(), false)));
        assert_eq!(step.get(), 3);

        // Any error on call 0, 1, or 2 fails closed.
        for fail_at in 0u8..3 {
            let calls = Cell::new(0u8);
            assert!(
                selected_with_prefix_using(receiver, |_, _| {
                    let idx = calls.get();
                    calls.set(idx + 1);
                    if idx == fail_at {
                        Err(NETWORK)
                    } else {
                        Ok((baseline, false))
                    }
                }) == Err(NETWORK)
            );
        }

        // Route drift between unconstrained, constrained, and reread fails closed.
        for drift_at in 1u8..3 {
            let calls = Cell::new(0u8);
            assert!(
                selected_with_prefix_using(receiver, |_, _| {
                    let idx = calls.get();
                    calls.set(idx + 1);
                    Ok((if idx == drift_at { drifted } else { baseline }, false))
                }) == Err(NETWORK)
            );
        }

        // Host-prefix mismatch across reads fails closed.
        let calls = Cell::new(0u8);
        assert!(
            selected_with_prefix_using(receiver, |_, _| {
                let idx = calls.get();
                calls.set(idx + 1);
                Ok((baseline, idx == 1))
            }) == Err(NETWORK)
        );

        // Unspecified source address fails closed.
        let bad_source = sample_route(7, Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(10, 8, 0, 1));
        assert!(
            selected_with_prefix_using(receiver, |_, _| Ok((bad_source, false))) == Err(NETWORK)
        );
    }

    #[test]
    fn get_best_route2_lookup_matches_expected_windows_interface() {
        // Loopback (`127.0.0.1`) always has an active Windows route without
        // touching host network configuration. Cross-check `GetBestRoute2`
        // against `GetBestRoute` + `ConvertInterfaceIndexToLuid`.
        let (expected_loopback, expected_host_prefix) =
            static_compose::route_watch::best_route_with_host_prefix(
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::LOCALHOST,
            )
            .expect("Windows loopback route must exist");
        let Ok((observed_loopback, host_prefix)) = selected_with_prefix(Ipv4Addr::LOCALHOST) else {
            panic!("GetBestRoute2 loopback lookup failed");
        };
        assert_eq!(
            observed_loopback.interface_index,
            expected_loopback.interface_index
        );
        assert_eq!(
            observed_loopback.interface_luid,
            expected_loopback.interface_luid
        );
        assert_ne!(observed_loopback.interface_index, 0);
        assert_ne!(observed_loopback.interface_luid, 0);
        assert_eq!(observed_loopback.source, Ipv4Addr::LOCALHOST);
        assert!(!observed_loopback.default_route);
        assert_eq!(host_prefix, expected_host_prefix);

        // If this host has a default IPv4 route, verify `GetBestRoute2` agrees
        // with the unconstrained IPv4 best-route lookup on interface, LUID,
        // gateway, and default-route flag with a non-unspecified source.
        let public_probe = Ipv4Addr::new(1, 1, 1, 1);
        if let Ok((expected_public, expected_public_host_prefix)) =
            static_compose::route_watch::best_route_with_host_prefix(
                Ipv4Addr::UNSPECIFIED,
                public_probe,
            )
        {
            let Ok((observed_public, public_host_prefix)) = selected_with_prefix(public_probe)
            else {
                panic!("GetBestRoute2 public route lookup failed");
            };
            assert_eq!(
                observed_public.interface_index,
                expected_public.interface_index
            );
            assert_eq!(
                observed_public.interface_luid,
                expected_public.interface_luid
            );
            assert_eq!(observed_public.gateway, expected_public.gateway);
            assert_eq!(observed_public.default_route, expected_public.default_route);
            assert_eq!(public_host_prefix, expected_public_host_prefix);
            assert!(!observed_public.source.is_unspecified());
        }
    }
}
