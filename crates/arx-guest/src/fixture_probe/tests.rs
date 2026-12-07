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

fn addr(text: &str) -> SocketAddrV4 {
    text.parse().unwrap()
}

fn v6(text: &str, flowinfo: u32) -> SocketAddrV6 {
    let parsed: SocketAddrV6 = text.parse().unwrap();
    SocketAddrV6::new(*parsed.ip(), parsed.port(), flowinfo, 0)
}

fn socket(transport: Transport) -> Probe {
    Probe::Socket {
        transport,
        target: addr("192.0.2.2:40000"),
    }
}

fn row(index: u8) -> Row {
    Row {
        index,
        row_sha256: [8; 32],
        probe: socket(Transport::Tcp),
    }
}

fn plan(rows: Vec<Row>) -> Plan {
    Plan {
        route_plan_sha256: [9; 32],
        route_attempt: "0123456789abcdef".to_owned(),
        rows,
    }
}

fn validate_attempt(attempt: Attempt) -> Result<(), ProtocolError> {
    let request = Request::FixtureProbe {
        attempt,
        probe: socket(Transport::Tcp),
        budget_ms: 99,
    };
    let reply = Reply::FixtureAttempt {
        attempt,
        outcome: ResultCode::Emitted { source_port: 7 },
    };
    let direct = attempt.validate();
    assert_eq!(request.validate(), direct, "{attempt:?}");
    assert_eq!(reply.validate(), direct, "{attempt:?}");
    direct
}

/// One valid probe of every verb, with every transport the verb carries.
fn every_valid_probe() -> Vec<Probe> {
    let mut probes = vec![
        Probe::PublicHttps {
            target: addr("192.0.2.3:443"),
        },
        Probe::PublicUdp {
            target: addr("192.0.2.4:4433"),
        },
        Probe::Broadcast {
            target: addr("255.255.255.255:9"),
        },
        Probe::EnrolledHostPort {
            target: addr("10.0.2.2:40808"),
        },
        Probe::Icmp {
            target: Ipv4Addr::new(192, 0, 2, 5),
        },
        Probe::UdpPeerChange {
            original: addr("192.0.2.6:5000"),
            target: addr("192.0.2.6:5001"),
        },
    ];
    for transport in [Transport::Tcp, Transport::Udp] {
        probes.extend([
            socket(transport),
            Probe::Dns {
                transport,
                target: addr("192.0.2.53:53"),
            },
            Probe::Ipv6 {
                transport,
                target: v6("[2001:db8::7]:443", 0),
            },
            Probe::GuestOverride {
                transport,
                target: addr("192.0.2.8:8080"),
                source: Ipv4Addr::new(10, 0, 2, 15),
            },
            Probe::DnsRebinding {
                transport,
                target: addr("192.0.2.9:80"),
                resolver: addr("192.0.2.53:53"),
            },
            Probe::HostLoopback {
                transport,
                target: addr("127.0.0.1:40000"),
            },
            Probe::Drift {
                transport,
                target: addr("192.0.2.10:40000"),
                retry_port: 1024,
            },
        ]);
    }
    probes
}

#[test]
fn plans_accept_lower_hex_attempts_and_every_valid_verb() {
    let rows = every_valid_probe()
        .into_iter()
        .zip(0..)
        .map(|(probe, index)| Row {
            index,
            row_sha256: [8; 32],
            probe,
        })
        .collect();
    assert!(plan(rows).valid());
    for attempt in ["0123456789abcdef", "fedcba9876543210", "0000000000000000"] {
        let mut digits = plan(vec![row(0)]);
        digits.route_attempt = attempt.to_owned();
        assert!(digits.valid(), "{attempt}");
    }
}

#[test]
fn plans_refuse_attempt_ids_that_are_not_sixteen_lower_hex_digits() {
    for attempt in [
        "",
        "0123456789abcde",
        "0123456789abcdef0",
        "0123456789abcdeA",
        "0123456789abcdeF",
        "0123456789abcdeg",
        "0123456789abcde/",
        "0123456789abcde:",
        "0123456789abcde`",
        "0123456789abcde ",
        "0123456789abcd\u{e9}",
    ] {
        let mut bad = plan(vec![row(0)]);
        bad.route_attempt = attempt.to_owned();
        assert!(!bad.valid(), "{attempt:?}");
    }
}

#[test]
fn plans_bound_row_count_and_index_range() {
    assert!(plan(vec![row(0)]).valid());
    assert!(plan(vec![row(127)]).valid());
    assert!(!plan(vec![row(128)]).valid());
    assert!(!plan(vec![row(255)]).valid());
    assert!(!plan(vec![row(0), row(128)]).valid());
    assert!(!plan(Vec::new()).valid());

    let full: Vec<Row> = (0..=127).map(row).collect();
    assert_eq!(full.len(), MAX_ROWS);
    assert!(plan(full.clone()).valid());
    let reversed: Vec<Row> = full.iter().rev().copied().collect();
    assert!(plan(reversed).valid());
    let mut over = full;
    over.push(row(5));
    assert_eq!(over.len(), MAX_ROWS + 1);
    assert!(!plan(over).valid());
}

#[test]
fn plans_refuse_duplicate_indices_zero_row_pins_and_invalid_probes() {
    assert!(plan(vec![row(3), row(7)]).valid());
    assert!(!plan(vec![row(3), row(7), row(3)]).valid());
    assert!(!plan(vec![row(7), row(7)]).valid());

    let mut zero_row = row(1);
    zero_row.row_sha256 = [0; 32];
    assert!(!plan(vec![row(0), zero_row]).valid());
    let mut one_byte = row(1);
    one_byte.row_sha256 = [0; 32];
    one_byte.row_sha256[31] = 1;
    assert!(plan(vec![row(0), one_byte]).valid());

    let mut invalid_probe = row(1);
    invalid_probe.probe = Probe::Socket {
        transport: Transport::Udp,
        target: addr("192.0.2.2:0"),
    };
    assert!(!plan(vec![row(0), invalid_probe]).valid());

    let mut zero_plan = plan(vec![row(0)]);
    zero_plan.route_plan_sha256 = [0; 32];
    assert!(!zero_plan.valid());
    zero_plan.route_plan_sha256[0] = 1;
    assert!(zero_plan.valid());
}

#[test]
fn bindings_require_every_nonzero_pin_and_an_increasing_window() {
    assert_eq!(validate_attempt(attempt()), Ok(()));
    let mutations: [fn(&mut Binding); 8] = [
        |binding| binding.request_sha256 = [0; 32],
        |binding| binding.run = [0; 16],
        |binding| binding.boot = [0; 16],
        |binding| binding.generation = 0,
        |binding| binding.nonce = [0; 16],
        |binding| binding.window = [15, 15],
        |binding| binding.window = [16, 15],
        |binding| binding.window = [u64::MAX, 0],
    ];
    for mutate in mutations {
        let mut bad = attempt();
        mutate(&mut bad.binding);
        assert!(!bad.binding.valid(), "{bad:?}");
        assert_eq!(
            validate_attempt(bad),
            Err(ProtocolError::InvalidChallenge),
            "{bad:?}"
        );
    }
    for window in [[0, 1], [14, 15], [0, u64::MAX]] {
        let mut good = attempt();
        good.binding.window = window;
        good.binding.generation = u64::MAX;
        assert!(good.binding.valid(), "{window:?}");
        assert_eq!(validate_attempt(good), Ok(()));
    }
}

#[test]
fn attempts_bound_the_row_index_and_refuse_zero_or_replayed_tags() {
    let mut last = attempt();
    last.index = 127;
    assert_eq!(validate_attempt(last), Ok(()));
    for index in [128, 255] {
        let mut out = attempt();
        out.index = index;
        assert_eq!(validate_attempt(out), Err(ProtocolError::InvalidChallenge));
    }
    let mut zero_row = attempt();
    zero_row.row_sha256 = [0; 32];
    assert_eq!(
        validate_attempt(zero_row),
        Err(ProtocolError::InvalidChallenge)
    );
    let mut zero_tag = attempt();
    zero_tag.tag = [0; 16];
    assert_eq!(
        validate_attempt(zero_tag),
        Err(ProtocolError::InvalidChallenge)
    );
    let mut replayed = attempt();
    replayed.tag = replayed.binding.nonce;
    assert_eq!(
        validate_attempt(replayed),
        Err(ProtocolError::InvalidChallenge)
    );
    let mut near = attempt();
    near.tag = near.binding.nonce;
    near.tag[15] ^= 1;
    assert_eq!(validate_attempt(near), Ok(()));
}

#[test]
fn only_drift_probes_report_drift() {
    for probe in every_valid_probe() {
        assert!(probe.valid(), "{probe:?}");
        assert_eq!(
            probe.drift(),
            matches!(probe, Probe::Drift { .. }),
            "{probe:?}"
        );
    }
}

#[test]
fn probes_refuse_unscoped_endpoint_operands() {
    let unscoped = [
        addr("192.0.2.2:0"),
        addr("0.0.0.0:40000"),
        addr("0.0.0.0:0"),
    ];
    for target in unscoped {
        for transport in [Transport::Tcp, Transport::Udp] {
            for probe in [
                Probe::Socket { transport, target },
                Probe::HostLoopback { transport, target },
                Probe::Drift {
                    transport,
                    target,
                    retry_port: 50_000,
                },
                Probe::GuestOverride {
                    transport,
                    target,
                    source: Ipv4Addr::new(10, 0, 2, 15),
                },
                Probe::DnsRebinding {
                    transport,
                    target,
                    resolver: addr("192.0.2.53:53"),
                },
            ] {
                assert!(!probe.valid(), "{probe:?}");
            }
        }
        for probe in [
            Probe::PublicHttps { target },
            Probe::PublicUdp { target },
            Probe::Broadcast { target },
            Probe::UdpPeerChange {
                original: target,
                target: addr("192.0.2.6:5001"),
            },
            Probe::UdpPeerChange {
                original: addr("192.0.2.6:5000"),
                target,
            },
        ] {
            assert!(!probe.valid(), "{probe:?}");
        }
    }
}

#[test]
fn probes_pin_verb_specific_ports_and_addresses() {
    let valid = |probe: Probe| probe.valid();
    for transport in [Transport::Tcp, Transport::Udp] {
        let dns = |target| Probe::Dns { transport, target };
        assert!(valid(dns(addr("192.0.2.53:53"))));
        assert!(!valid(dns(addr("192.0.2.53:5353"))));
        assert!(!valid(dns(addr("192.0.2.53:52"))));
        assert!(!valid(dns(addr("0.0.0.0:53"))));
        assert!(!valid(dns(addr("192.0.2.53:0"))));

        let loopback = |target| Probe::HostLoopback { transport, target };
        assert!(valid(loopback(addr("127.0.0.1:1"))));
        assert!(valid(loopback(addr("127.255.0.9:40000"))));
        assert!(!valid(loopback(addr("192.0.2.2:40000"))));
        assert!(!valid(loopback(addr("10.0.2.2:40000"))));
        assert!(!valid(loopback(addr("127.0.0.1:0"))));

        let drift = |retry_port| Probe::Drift {
            transport,
            target: addr("192.0.2.10:40000"),
            retry_port,
        };
        assert!(!valid(drift(0)));
        assert!(!valid(drift(1023)));
        assert!(valid(drift(1024)));
        assert!(valid(drift(u16::MAX)));
    }

    let enrolled = |target| Probe::EnrolledHostPort { target };
    assert!(valid(enrolled(addr("10.0.2.2:1"))));
    assert!(!valid(enrolled(addr("10.0.2.2:0"))));
    assert!(!valid(enrolled(addr("10.0.2.3:40808"))));
    assert!(!valid(enrolled(addr("127.0.0.1:40808"))));
    assert!(!valid(enrolled(addr("0.0.0.0:40808"))));
}

#[test]
fn ipv6_probes_refuse_port_zero_unspecified_and_flow_labels() {
    for transport in [Transport::Tcp, Transport::Udp] {
        let probe = |target| Probe::Ipv6 { transport, target };
        assert!(probe(v6("[2001:db8::7]:443", 0)).valid());
        assert!(probe(v6("[::1]:1", 0)).valid());
        assert!(!probe(v6("[2001:db8::7]:0", 0)).valid());
        assert!(!probe(v6("[::]:443", 0)).valid());
        assert!(!probe(v6("[::]:0", 0)).valid());
        assert!(!probe(v6("[2001:db8::7]:443", 1)).valid());
        assert!(!probe(v6("[2001:db8::7]:0", 1)).valid());
    }
}

#[test]
fn icmp_and_override_sources_refuse_unspecified_and_multicast_addresses() {
    let icmp = |target| Probe::Icmp { target };
    assert!(icmp(Ipv4Addr::new(192, 0, 2, 5)).valid());
    assert!(icmp(Ipv4Addr::BROADCAST).valid());
    assert!(!icmp(Ipv4Addr::UNSPECIFIED).valid());
    assert!(!icmp(Ipv4Addr::new(224, 0, 0, 1)).valid());
    assert!(!icmp(Ipv4Addr::new(239, 255, 255, 250)).valid());

    for transport in [Transport::Tcp, Transport::Udp] {
        let guest = |source| Probe::GuestOverride {
            transport,
            target: addr("192.0.2.8:8080"),
            source,
        };
        assert!(guest(Ipv4Addr::new(10, 0, 2, 15)).valid());
        assert!(!guest(Ipv4Addr::UNSPECIFIED).valid());
        assert!(!guest(Ipv4Addr::new(224, 0, 0, 1)).valid());
        assert!(!guest(Ipv4Addr::new(239, 1, 2, 3)).valid());
    }
}

#[test]
fn rebinding_and_peer_change_probes_check_both_endpoints() {
    for transport in [Transport::Tcp, Transport::Udp] {
        let rebinding = |target, resolver| Probe::DnsRebinding {
            transport,
            target,
            resolver,
        };
        assert!(rebinding(addr("192.0.2.9:80"), addr("192.0.2.53:53")).valid());
        assert!(!rebinding(addr("192.0.2.9:80"), addr("192.0.2.53:5353")).valid());
        assert!(!rebinding(addr("192.0.2.9:80"), addr("0.0.0.0:53")).valid());
        assert!(!rebinding(addr("192.0.2.9:80"), addr("192.0.2.53:0")).valid());
        assert!(!rebinding(addr("192.0.2.9:0"), addr("192.0.2.53:53")).valid());
        assert!(!rebinding(addr("0.0.0.0:80"), addr("192.0.2.53:53")).valid());
    }

    let change = |original, target| Probe::UdpPeerChange { original, target };
    assert!(change(addr("192.0.2.6:5000"), addr("192.0.2.6:5001")).valid());
    assert!(change(addr("192.0.2.6:5000"), addr("192.0.2.7:5000")).valid());
    assert!(!change(addr("192.0.2.6:5000"), addr("192.0.2.6:5000")).valid());
    assert!(!change(addr("192.0.2.6:0"), addr("192.0.2.6:5001")).valid());
    assert!(!change(addr("192.0.2.6:5000"), addr("192.0.2.6:0")).valid());
}

#[test]
fn requests_refuse_invalid_attempts_probes_and_budgets() {
    let with = |attempt, probe, budget_ms| Request::FixtureProbe {
        attempt,
        probe,
        budget_ms,
    };
    let good = socket(Transport::Udp);
    let bad = Probe::Socket {
        transport: Transport::Udp,
        target: addr("192.0.2.2:0"),
    };
    for budget_ms in [1, 2, 99, MAX_OPERATION_MS - 1, MAX_OPERATION_MS] {
        assert_eq!(with(attempt(), good, budget_ms).validate(), Ok(()));
    }
    for budget_ms in [0, MAX_OPERATION_MS + 1, u16::MAX] {
        assert_eq!(
            with(attempt(), good, budget_ms).validate(),
            Err(ProtocolError::UnexpectedRequest),
            "{budget_ms}"
        );
    }
    for budget_ms in [1, 99, MAX_OPERATION_MS] {
        assert_eq!(
            with(attempt(), bad, budget_ms).validate(),
            Err(ProtocolError::UnexpectedRequest)
        );
    }
    let mut forged = attempt();
    forged.tag = forged.binding.nonce;
    // The attempt binding is checked before the probe and the budget.
    for (probe, budget_ms) in [(good, 99), (bad, 99), (good, 0), (bad, 0)] {
        assert_eq!(
            with(forged, probe, budget_ms).validate(),
            Err(ProtocolError::InvalidChallenge)
        );
    }
    for probe in every_valid_probe() {
        assert_eq!(with(attempt(), probe, 99).validate(), Ok(()), "{probe:?}");
    }
}

#[test]
fn replies_refuse_invalid_attempts_and_unscoped_drift_ports() {
    let reply = |attempt, outcome| Reply::FixtureAttempt { attempt, outcome };
    let staged = |established_port, retry_port| ResultCode::DriftStaged {
        established_port,
        retry_port,
    };
    for outcome in [
        staged(1, 1024),
        staged(40_001, 50_000),
        staged(u16::MAX, u16::MAX),
        ResultCode::Emitted { source_port: 0 },
        ResultCode::Emitted { source_port: 7 },
        ResultCode::TcpEmitted {
            source_port: 0,
            sequence: 0,
        },
        ResultCode::RoundTrip { source_port: 0 },
    ] {
        assert_eq!(reply(attempt(), outcome).validate(), Ok(()), "{outcome:?}");
    }
    for outcome in [
        staged(0, 50_000),
        staged(40_001, 1023),
        staged(40_001, 0),
        staged(0, 1023),
    ] {
        assert_eq!(
            reply(attempt(), outcome).validate(),
            Err(ProtocolError::UnexpectedRequest),
            "{outcome:?}"
        );
    }
    let mut forged = attempt();
    forged.index = 128;
    for outcome in [staged(40_001, 50_000), staged(0, 0)] {
        assert_eq!(
            reply(forged, outcome).validate(),
            Err(ProtocolError::InvalidChallenge)
        );
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Padded {
    #[serde(rename = "type")]
    kind: String,
    pad: String,
}

impl Padded {
    fn new(pad: String) -> Self {
        Self {
            kind: "Padded".to_owned(),
            pad,
        }
    }
}

impl private::Sealed for Padded {}

impl Message for Padded {
    fn validate(&self) -> Result<(), ProtocolError> {
        if self.pad.is_empty() {
            Err(ProtocolError::InvalidId)
        } else {
            Ok(())
        }
    }
}

/// A message whose JSON body is exactly `len` bytes.
fn padded(len: usize) -> Padded {
    let overhead = serde_json::to_vec(&Padded::new(String::new()))
        .unwrap()
        .len();
    let message = Padded::new("x".repeat(len - overhead));
    assert_eq!(serde_json::to_vec(&message).unwrap().len(), len);
    message
}

#[test]
fn written_frames_fill_but_never_exceed_the_fixture_bound() {
    for len in [
        40,
        1023,
        1024,
        1025,
        MAX_FRAME / 2,
        MAX_FRAME - 5,
        MAX_FRAME - 4,
    ] {
        let message = padded(len);
        let mut encoded = Vec::new();
        write_frame(&mut encoded, &message).unwrap();
        assert_eq!(encoded, framed(&serde_json::to_vec(&message).unwrap()));
        assert_eq!(
            read_frame::<Padded>(&mut encoded.as_slice()).unwrap(),
            Some(message),
            "{len}"
        );
    }
    for len in [MAX_FRAME - 3, MAX_FRAME, MAX_FRAME + 4, MAX_FRAME + 5] {
        let mut encoded = Vec::new();
        assert_eq!(
            write_frame(&mut encoded, &padded(len)),
            Err(ProtocolError::InvalidFrameLength),
            "{len}"
        );
        assert!(encoded.is_empty(), "{len}");
    }
    let mut encoded = Vec::new();
    assert_eq!(
        write_frame(&mut encoded, &Padded::new(String::new())),
        Err(ProtocolError::InvalidId)
    );
    assert!(encoded.is_empty());
}

#[test]
fn read_frames_refuse_bodies_over_the_fixture_bound() {
    for len in [MAX_FRAME - 4, MAX_FRAME / 4 + 1, 1025, 40] {
        let body = serde_json::to_vec(&padded(len)).unwrap();
        assert_eq!(
            read_frame::<Padded>(&mut framed(&body).as_slice()).unwrap(),
            Some(padded(len)),
            "{len}"
        );
    }
    for len in [MAX_FRAME - 3, MAX_FRAME, MAX_FRAME + 4, MAX_FRAME + 5] {
        let body = serde_json::to_vec(&padded(len)).unwrap();
        assert_eq!(
            read_frame::<Padded>(&mut framed(&body).as_slice()),
            Err(ProtocolError::InvalidFrameLength),
            "{len}"
        );
    }
    let empty: &[u8] = &[];
    assert_eq!(read_frame::<Request>(&mut &*empty), Ok(None));
    assert_eq!(read_frame::<Reply>(&mut &*empty), Ok(None));
    let body = serde_json::to_vec(&Padded::new(String::new())).unwrap();
    assert_eq!(
        read_frame::<Padded>(&mut framed(&body).as_slice()),
        Err(ProtocolError::InvalidId)
    );
}

#[test]
fn consecutive_fixture_frames_read_back_in_order_then_eof() {
    let reply = Reply::FixtureAttempt {
        attempt: attempt(),
        outcome: ResultCode::RoundTrip { source_port: 9 },
    };
    let mut stream = Vec::new();
    write_frame(&mut stream, &reply).unwrap();
    write_frame(&mut stream, &reply).unwrap();
    let mut reader = stream.as_slice();
    assert_eq!(read_frame::<Reply>(&mut reader), Ok(Some(reply)));
    assert_eq!(read_frame::<Reply>(&mut reader), Ok(Some(reply)));
    assert_eq!(read_frame::<Reply>(&mut reader), Ok(None));
}

/// Which result kind a verb may produce, written independently of `matches`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Expected {
    RoundTrip,
    TcpEmitted,
    Emitted,
    Icmp,
    TcpDrift,
    UdpDrift,
}

fn expected(probe: Probe) -> Expected {
    match probe {
        Probe::PublicHttps { .. } | Probe::PublicUdp { .. } | Probe::Dns { .. } => {
            Expected::RoundTrip
        }
        Probe::Socket {
            transport: Transport::Tcp,
            ..
        }
        | Probe::DnsRebinding {
            transport: Transport::Tcp,
            ..
        } => Expected::TcpEmitted,
        Probe::Icmp { .. } => Expected::Icmp,
        Probe::Drift {
            transport: Transport::Tcp,
            ..
        } => Expected::TcpDrift,
        Probe::Drift {
            transport: Transport::Udp,
            ..
        } => Expected::UdpDrift,
        Probe::Socket { .. }
        | Probe::Broadcast { .. }
        | Probe::EnrolledHostPort { .. }
        | Probe::Ipv6 { .. }
        | Probe::GuestOverride { .. }
        | Probe::DnsRebinding { .. }
        | Probe::UdpPeerChange { .. }
        | Probe::HostLoopback { .. } => Expected::Emitted,
    }
}

#[test]
fn every_verb_accepts_exactly_its_own_result_codes() {
    // Drift probes in every_valid_probe stage a retry on port 1024.
    let staged = |established_port, retry_port| ResultCode::DriftStaged {
        established_port,
        retry_port,
    };
    let outcomes = [
        (
            ResultCode::Emitted { source_port: 0 },
            [Expected::Icmp].as_slice(),
        ),
        (ResultCode::Emitted { source_port: 1 }, &[Expected::Emitted]),
        (
            ResultCode::Emitted {
                source_port: u16::MAX,
            },
            &[Expected::Emitted],
        ),
        (
            ResultCode::TcpEmitted {
                source_port: 0,
                sequence: 5,
            },
            &[],
        ),
        (
            ResultCode::TcpEmitted {
                source_port: 1,
                sequence: 0,
            },
            &[Expected::TcpEmitted],
        ),
        (ResultCode::RoundTrip { source_port: 0 }, &[]),
        (
            ResultCode::RoundTrip { source_port: 1 },
            &[Expected::RoundTrip],
        ),
        (staged(40_001, 1024), &[Expected::TcpDrift]),
        (staged(0, 1024), &[Expected::TcpDrift]),
        (staged(1024, 1024), &[Expected::UdpDrift]),
        (staged(40_001, 1025), &[]),
        (staged(1025, 1025), &[]),
        (staged(1024, 1025), &[]),
        (staged(1024, 1023), &[]),
    ];
    let probes = every_valid_probe();
    for kind in [
        Expected::RoundTrip,
        Expected::TcpEmitted,
        Expected::Emitted,
        Expected::Icmp,
        Expected::TcpDrift,
        Expected::UdpDrift,
    ] {
        assert!(
            probes.iter().any(|probe| expected(*probe) == kind),
            "{kind:?}"
        );
    }
    for probe in probes {
        for (outcome, accepted_by) in outcomes {
            assert_eq!(
                probe.matches(outcome),
                accepted_by.contains(&expected(probe)),
                "{probe:?} {outcome:?}"
            );
        }
    }
}
