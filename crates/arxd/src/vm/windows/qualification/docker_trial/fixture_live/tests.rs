use super::*;

#[test]
fn fake_backend_refusal_requires_same_flow_gate_window_and_paused_route() {
    let before = witness::ObservedRoute {
        interface_index: 1,
        interface_luid: 2,
        source: "192.0.2.1".parse().unwrap(),
        gateway: "192.0.2.254".parse().unwrap(),
        default_route: true,
    };
    let after = witness::ObservedRoute {
        interface_index: 3,
        interface_luid: 4,
        default_route: false,
        ..before
    };
    let proof = ScheduledEvidence {
        regular_after: vec![None, Some(11)],
        regular_attempts: vec![],
        schedule: [9; 32],
        attempts: vec![Some([1; 32]), Some([2; 32])],
        held: vec![HeldRetry {
            index: 0,
            flow: [5; 16],
            dispatched_ms: 12,
            emission_ms: 13,
        }],
        transcript: [6; 32],
        lease_ready: [7; 32],
    };
    let good = || Refusals {
        route: witness::RouteChange {
            at_ms: 14,
            before,
            after,
        },
        paused_ms: 16,
        before_gate_ms: 17,
        after_gate_ms: 21,
        before_gate_route: after,
        after_gate_route: after,
        drift: vec![Refusal {
            index: 0,
            flow: [5; 16],
            refused_ms: 19,
            digest: [8; 32],
            record: String::new(),
        }],
        regular_trace: vec![],
    };
    assert_eq!(verify_refusals(&good(), &proof, &(10..30)), Ok(()));
    for change in 0..5 {
        let mut trace = good();
        match change {
            0 => trace.paused_ms = 21,
            1 => trace.drift[0].flow = [9; 16],
            2 => trace.after_gate_route = before,
            3 => trace.drift.clear(),
            _ => trace.drift[0].refused_ms = 21,
        }
        assert_eq!(verify_refusals(&trace, &proof, &(10..30)), Err(NETWORK));
    }
}
