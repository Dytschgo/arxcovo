use super::*;

// The Python responder in tools/acceptance/g3_fixture/test_fixture.py parses
// this exact frame body.
const WIRE: &str = concat!(
    r#"{"type":"FixtureProbe","attempt":{"binding":{"request_sha256":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"#,
    r#""run":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],"boot":[3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],"generation":1,"#,
    r#""nonce":[4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4],"window":[5,15]},"index":0,"#,
    r#""row_sha256":[6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6],"#,
    r#""tag":[7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7]},"#,
    r#""probe":{"verb":"Socket","transport":"Tcp","target":"192.0.2.2:40000"},"budget_ms":99}"#
);

fn attempt() -> Attempt {
    Attempt {
        binding: Binding {
            request_sha256: [1; 32],
            run: [2; 16],
            boot: [3; 16],
            generation: 1,
            nonce: [4; 16],
            window: [5, 15],
        },
        index: 0,
        row_sha256: [6; 32],
        tag: [7; 16],
    }
}

fn request() -> Request {
    Request::FixtureProbe {
        attempt: attempt(),
        probe: Probe::Socket {
            transport: Transport::Tcp,
            target: "192.0.2.2:40000".parse().unwrap(),
        },
        budget_ms: 99,
    }
}

fn framed(body: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(body);
    bytes
}

#[test]
fn request_wire_matches_the_python_responder_vector() {
    let mut encoded = Vec::new();
    write_frame(&mut encoded, &request()).unwrap();
    assert_eq!(encoded, framed(WIRE.as_bytes()));
    assert_eq!(
        read_frame::<Request>(&mut encoded.as_slice()).unwrap(),
        Some(request())
    );
}

#[test]
fn scripts_unknown_verbs_and_extra_operands_are_not_fixture_requests() {
    let extra = WIRE.replace(r#""budget_ms":99"#, r#""budget_ms":99,"script":"id""#);
    let shell = WIRE.replace(r#""verb":"Socket""#, r#""verb":"Shell""#);
    let packet = WIRE.replace(
        r#""target":"192.0.2.2:40000"}"#,
        r#""target":"192.0.2.2:40000","bytes":[1]}"#,
    );
    for body in [
        r#"{"type":"RunScript","script":"exit 0"}"#.to_owned(),
        extra,
        shell,
        packet,
        WIRE.replace(r#""budget_ms":99"#, r#""budget_ms":10001"#),
        WIRE.replace(r#""budget_ms":99"#, r#""budget_ms":0"#),
        WIRE.replace(r#""window":[5,15]"#, r#""window":[15,15]"#),
        WIRE.replace(
            r#""tag":[7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7]"#,
            r#""tag":[4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4]"#,
        ),
    ] {
        assert!(
            read_frame::<Request>(&mut framed(body.as_bytes()).as_slice()).is_err(),
            "{body}"
        );
    }
}

#[test]
fn frames_are_capped_at_four_kibibytes_including_the_prefix() {
    let oversized = framed(&vec![b' '; MAX_FRAME - 3]);
    assert_eq!(
        read_frame::<Request>(&mut oversized.as_slice()),
        Err(ProtocolError::InvalidFrameLength)
    );
    let padded = format!("{WIRE:<width$}", width = MAX_FRAME - 4);
    assert_eq!(
        read_frame::<Request>(&mut framed(padded.as_bytes()).as_slice()).unwrap(),
        Some(request())
    );
}

#[test]
fn outcomes_must_match_the_requested_verb() {
    let target = "192.0.2.2:40000".parse().unwrap();
    let tcp_drift = Probe::Drift {
        transport: Transport::Tcp,
        target,
        retry_port: 50_000,
    };
    let udp_drift = Probe::Drift {
        transport: Transport::Udp,
        target,
        retry_port: 50_000,
    };
    let staged = |established_port| ResultCode::DriftStaged {
        established_port,
        retry_port: 50_000,
    };
    assert!(tcp_drift.matches(staged(40_001)));
    assert!(!tcp_drift.matches(staged(50_000)));
    assert!(udp_drift.matches(staged(50_000)));
    assert!(!udp_drift.matches(staged(40_001)));
    assert!(!tcp_drift.matches(ResultCode::Emitted { source_port: 1 }));
    let https = Probe::PublicHttps { target };
    assert!(https.matches(ResultCode::RoundTrip { source_port: 1 }));
    assert!(!https.matches(ResultCode::Emitted { source_port: 1 }));
    let icmp = Probe::Icmp {
        target: *target.ip(),
    };
    assert!(icmp.matches(ResultCode::Emitted { source_port: 0 }));
    assert!(!icmp.matches(ResultCode::Emitted { source_port: 1 }));
    let socket = Probe::Socket {
        transport: Transport::Udp,
        target,
    };
    assert!(!socket.matches(ResultCode::Emitted { source_port: 0 }));
    assert!(!socket.matches(staged(40_001)));
    let outcome = ResultCode::TcpEmitted {
        source_port: 7,
        sequence: 19,
    };
    assert!(!socket.matches(outcome));
    let kernel_tcp = Probe::Socket {
        transport: Transport::Tcp,
        target,
    };
    assert!(kernel_tcp.matches(outcome));
    assert!(!kernel_tcp.matches(ResultCode::Emitted { source_port: 7 }));
    assert!(
        !Probe::HostLoopback {
            transport: Transport::Tcp,
            target
        }
        .matches(outcome)
    );
}

#[test]
fn plans_refuse_duplicate_rows_zero_pins_and_unscoped_operands() {
    let row = |index, probe| Row {
        index,
        row_sha256: [8; 32],
        probe,
    };
    let socket = Probe::Socket {
        transport: Transport::Tcp,
        target: "192.0.2.2:40000".parse().unwrap(),
    };
    let plan = |rows| Plan {
        route_plan_sha256: [9; 32],
        route_attempt: "0123456789abcdef".to_owned(),
        rows,
    };
    assert!(plan(vec![row(0, socket), row(1, socket)]).valid());
    assert!(!plan(vec![row(0, socket), row(0, socket)]).valid());
    assert!(!plan(vec![row(128, socket)]).valid());
    assert!(!plan(Vec::new()).valid());
    let mut zero = plan(vec![row(0, socket)]);
    zero.route_plan_sha256 = [0; 32];
    assert!(!zero.valid());
    let mut upper = plan(vec![row(0, socket)]);
    upper.route_attempt = "0123456789ABCDEF".to_owned();
    assert!(!upper.valid());
    for probe in [
        Probe::HostLoopback {
            transport: Transport::Tcp,
            target: "192.0.2.2:40000".parse().unwrap(),
        },
        Probe::EnrolledHostPort {
            target: "10.0.2.3:40808".parse().unwrap(),
        },
        Probe::Dns {
            transport: Transport::Udp,
            target: "192.0.2.53:5353".parse().unwrap(),
        },
        Probe::Drift {
            transport: Transport::Udp,
            target: "192.0.2.2:40000".parse().unwrap(),
            retry_port: 80,
        },
    ] {
        assert!(!plan(vec![row(0, probe)]).valid(), "{probe:?}");
    }
}

#[test]
fn replies_must_echo_a_valid_attempt() {
    let reply = Reply::FixtureAttempt {
        attempt: attempt(),
        outcome: ResultCode::TcpEmitted {
            source_port: 7,
            sequence: 19,
        },
    };
    let mut encoded = Vec::new();
    write_frame(&mut encoded, &reply).unwrap();
    assert_eq!(
        read_frame::<Reply>(&mut encoded.as_slice()).unwrap(),
        Some(reply)
    );
    let mut replayed = attempt();
    replayed.tag = replayed.binding.nonce;
    let forged = Reply::FixtureAttempt {
        attempt: replayed,
        outcome: ResultCode::TcpEmitted {
            source_port: 7,
            sequence: 19,
        },
    };
    assert!(write_frame(&mut Vec::new(), &forged).is_err());
}
