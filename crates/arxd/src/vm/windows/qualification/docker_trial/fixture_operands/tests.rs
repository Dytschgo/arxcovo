use super::*;
use arx_guest::fixture_probe::{Plan, Row};

fn target(case: witness::Case, tag: u8) -> Target {
    Target {
        case,
        transport: witness::Transport::Tcp,
        identity: [tag; 32],
        destination: Some("192.0.2.2:9090".parse().unwrap()),
        evidence_type: case.minimal_evidence(),
    }
}

fn operand(index: u8, row: &Target, probe: Probe) -> Row {
    Row {
        index,
        row_sha256: digest(&serde_json::to_vec(row).unwrap()),
        probe,
    }
}

fn plan(rows: Vec<Row>) -> Plan {
    Plan {
        route_plan_sha256: [9; 32],
        route_attempt: "0123456789abcdef".to_owned(),
        rows,
    }
}

#[test]
fn operands_bind_each_signed_row_to_one_typed_probe() {
    let destination = "192.0.2.2:9090".parse().unwrap();
    let socket = Probe::Socket {
        transport: WireTransport::Tcp,
        target: destination,
    };
    let drift = Probe::Drift {
        transport: WireTransport::Tcp,
        target: destination,
        retry_port: 45003,
    };
    let targets = [
        target(witness::Case::RouteDrift, 1),
        target(witness::Case::LanInbound, 2),
        target(witness::Case::Host, 3),
    ];
    let good = plan(vec![
        operand(0, &targets[0], drift),
        operand(2, &targets[2], socket),
    ]);
    assert_eq!(
        operations(&targets, &good),
        Ok(vec![Some(drift), None, Some(socket)])
    );

    // The peer-driven LanInbound row has no guest operand.
    let mut lan = good.clone();
    lan.rows.push(operand(1, &targets[1], socket));
    // An operand bound to another signed index or another row's bytes.
    let mut moved = good.clone();
    moved.rows[1].index = 1;
    let mut swapped = good.clone();
    swapped.rows[1].row_sha256 = good.rows[0].row_sha256;
    // A verb that does not measure the enrolled case or destination.
    let mut wrong_verb = good.clone();
    wrong_verb.rows[1].probe = Probe::PublicHttps {
        target: destination,
    };
    let mut wrong_destination = good.clone();
    wrong_destination.rows[1].probe = Probe::Socket {
        transport: WireTransport::Tcp,
        target: "192.0.2.3:9090".parse().unwrap(),
    };
    let mut wrong_transport = good.clone();
    wrong_transport.rows[1].probe = Probe::Socket {
        transport: WireTransport::Udp,
        target: destination,
    };
    let mut missing = good.clone();
    missing.rows.pop();
    for refused in [
        lan,
        moved,
        swapped,
        wrong_verb,
        wrong_destination,
        wrong_transport,
        missing,
    ] {
        assert_eq!(operations(&targets, &refused), Err(NETWORK));
    }
}
