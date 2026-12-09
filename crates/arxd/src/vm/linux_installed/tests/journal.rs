//! Guest journal wire: every query the actor sends is rebuilt and re-validated by the service.
#![forbid(unsafe_code)]

use super::*;
use crate::mcp::vm::linux_test_run::OwnedTestVm;

fn wire() -> WireQuery {
    let boot = BootIdentity {
        vm: OwnedTestVm {
            owner: [1; 16],
            vm_id: [2; 16],
            generation: [3; 16],
            claim: [4; 16],
        },
        boot_id: [5; 16],
    };
    let subject = ([6; 16], [7; 16], 3, [8; 16], [2; 16], [3; 16], [9; 16]);
    (
        [10; 16],
        "owner".to_owned(),
        (1_000, 1_000, [11; 16], [12; 16]),
        boot,
        subject,
    )
}

#[test]
fn queries_round_trip_and_revalidate_on_the_service() {
    let q = query(wire()).unwrap();
    assert_eq!(wire_query(&q).unwrap(), wire());
    let mut bad_action = wire();
    bad_action.4.2 = 2;
    assert!(query(bad_action).is_err(), "unknown action code");
    let mut other_vm = wire();
    other_vm.4.4 = [13; 16];
    assert!(query(other_vm).is_err(), "subject names another VM");
    let mut zero = wire();
    zero.0 = [0; 16];
    assert!(query(zero).is_err(), "zero installation");
    let mut root = wire();
    root.2 = (0, 0, [11; 16], [12; 16]);
    assert!(query(root).is_err(), "root owner");
}

#[test]
fn closure_reports_never_cross_as_proofs() {
    let tr = WireTransition::Closed(ReleaseRouteKind::Force, Box::new(wire()), vec![1, 2, 3]);
    let json = serde_json::to_string(&JournalCall::Transition {
        target: ([1; 16], [2; 16], 3),
        reconcile: false,
        tr,
    })
    .unwrap();
    assert!(!json.contains("observed") && !json.contains("Instant"));
    assert!(serde_json::from_str::<JournalCall>("{\"Transition\":{\"target\":[[1],[2],3],\"reconcile\":false,\"tr\":{\"MarkClosed\":null}}}").is_err());
}

#[test]
fn a_service_without_ledger_authority_refuses_every_call() {
    let server = open_server([1; 16], [2; 16]);
    let body = serde_json::to_vec(&JournalCall::Charge([1; 16])).unwrap();
    let reply: JournalReply =
        serde_json::from_slice(&server.serve(&Scope::default(), &body)).unwrap();
    assert!(matches!(reply, JournalReply::Refused));
    for code in 0..4 {
        assert_eq!(disposition_code(disposition(code).unwrap()), code);
    }
    assert!(disposition(4).is_err());
}
