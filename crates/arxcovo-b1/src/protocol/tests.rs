use super::*;

const OWNER: (u32, u32) = (1000, 1001);
const PARENT: u32 = 50;
const CHILD: u32 = 100;

fn activation() -> Activation {
    let (b1, arxd) = ([0xb1; 32], [0xad; 32]);
    Activation {
        launch_id: [0x1d; 16],
        invocation: [0x1a; 16],
        boot: [0xb0; 16],
        installation: [0x15; 16],
        release: [0x5e; 32],
        unit_definition: [0x0d; 32],
        arxd,
        b1,
        closure: launch_closure(&b1, &arxd),
        owner: OWNER,
        supervisor_pid: PARENT,
        child_pid: CHILD,
        clock: crate::protocol::CLOCK_MONOTONIC,
        supervisor_start: 77,
        deadline_ms: 9_000,
        supervisor_image: (3, 33),
        namespaces: [(4, 40), (4, 41), (4, 42), (4, 43)],
        leaf: (5, 6, 60),
    }
}

#[test]
fn rights_and_senders_are_the_repaired_nine_record_contract() {
    let rights: Vec<usize> = Kind::ALL.iter().map(|k| k.rights()).collect();
    assert_eq!(rights, [0, 5, 6, 0, 0, 0, 6, 2, 0]);
    let owner: Vec<bool> = Kind::ALL.iter().map(|k| k.from_owner()).collect();
    assert_eq!(
        owner,
        [false, false, false, false, true, false, true, false, true]
    );
    let supervisor: Vec<bool> = Kind::ALL.iter().map(|k| k.from_supervisor()).collect();
    assert_eq!(
        supervisor,
        [false, true, false, true, false, true, false, true, false]
    );
    for (i, kind) in Kind::ALL.iter().enumerate() {
        assert_eq!(*kind as usize, i + 1);
        assert!(kind.wire_len() <= Kind::MAX_LEN);
    }
}

#[test]
fn every_record_round_trips_at_its_exact_length() {
    let a = activation();
    let records: Vec<(Kind, Vec<u8>)> = vec![
        (Kind::B1Hello, B1Hello { nonce: [1; 32] }.encode()),
        (
            Kind::SupervisorAttest,
            SupervisorAttest {
                echo: [1; 32],
                challenge: [2; 32],
                activation: a,
            }
            .encode(),
        ),
        (
            Kind::B1Attest,
            B1Attest {
                echo: [2; 32],
                launch_id: a.launch_id,
                transcript: [3; 32],
                arxd: a.arxd,
            }
            .encode(),
        ),
        (
            Kind::Go,
            Go {
                transcript: [4; 32],
                launch_id: a.launch_id,
                child_start: 9,
            }
            .encode(),
        ),
        (Kind::ActorHello, ActorHello { nonce: [5; 32] }.encode()),
        (
            Kind::ActorChallenge,
            ActorChallenge {
                echo: [5; 32],
                challenge: [6; 32],
                stage_one: [7; 32],
                child_start: 9,
                activation: a,
            }
            .encode(),
        ),
        (
            Kind::ActorAttest,
            ActorAttest {
                echo: [6; 32],
                launch_id: a.launch_id,
                transcript: [8; 32],
            }
            .encode(),
        ),
        (
            Kind::Confirm,
            Confirm {
                confirmation: [9; 32],
                fields: Confirmed {
                    launch_id: a.launch_id,
                    generation: 3,
                    cutoff_ms: 4,
                    leaf: (5, 6, 7),
                    child_start: 9,
                    generation_object: (1, 2, 4096),
                },
            }
            .encode(),
        ),
        (
            Kind::Accepted,
            Accepted {
                confirmation: [9; 32],
                cutoff_ms: 4,
            }
            .encode(),
        ),
    ];
    for (kind, bytes) in &records {
        assert_eq!(bytes.len(), kind.wire_len(), "{kind:?}");
        assert!(body(bytes, *kind).is_ok());
    }
    assert_eq!(
        SupervisorAttest::decode(&records[1].1).unwrap().activation,
        a
    );
    assert_eq!(ActorChallenge::decode(&records[5].1).unwrap().activation, a);
    assert_eq!(
        Confirm::decode(&records[7].1).unwrap().fields.leaf,
        (5, 6, 7)
    );
    assert_eq!(
        Confirm::decode(&records[7].1)
            .unwrap()
            .fields
            .generation_object,
        (1, 2, 4096)
    );
    assert_eq!(Accepted::decode(&records[8].1).unwrap().cutoff_ms, 4);
    assert_eq!(Go::decode(&records[3].1).unwrap().child_start, 9);
}

#[test]
fn wrong_magic_version_kind_reserved_or_length_refuses() {
    let good = Go {
        transcript: [4; 32],
        launch_id: [1; 16],
        child_start: 9,
    }
    .encode();
    let mut long = good.clone();
    long.push(0);
    assert_eq!(Go::decode(&long), Err(WireError::Length));
    assert_eq!(Go::decode(&good[..good.len() - 1]), Err(WireError::Length));
    for (at, error) in [
        (0, WireError::Magic),
        (4, WireError::Version),
        (6, WireError::Reserved),
        (7, WireError::Reserved),
    ] {
        let mut bad = good.clone();
        bad[at] ^= 0x40;
        assert_eq!(Go::decode(&bad), Err(error), "byte {at}");
    }
    // A record of another kind with the same length never decodes as this one.
    assert_eq!(
        B1Hello::decode(&ActorHello { nonce: [0; 32] }.encode()),
        Err(WireError::Kind)
    );
    assert_eq!(
        ActorHello::decode(&B1Hello { nonce: [0; 32] }.encode()),
        Err(WireError::Kind)
    );
}

#[test]
fn activation_invariants_reject_zero_equal_and_sentinel_values() {
    assert!(activation().well_formed());
    let cases: [fn(&mut Activation); 23] = [
        |a| a.unit_definition = [0; 32],
        |a| a.release = [0; 32],
        |a| a.clock = 0,
        |a| a.clock = 7,
        |a| a.supervisor_start = 0,
        |a| a.deadline_ms = 0,
        |a| a.supervisor_image.1 = 0,
        |a| a.namespaces[2].1 = 0,
        |a| a.leaf.0 = 0,
        |a| a.leaf.2 = 0,
        |a| a.child_pid = 0,
        |a| a.launch_id = [0; 16],
        |a| a.launch_id = a.invocation,
        |a| a.invocation = [0; 16],
        |a| a.boot = [0; 16],
        |a| a.installation = [0; 16],
        |a| a.owner.0 = 0,
        |a| a.owner.1 = u32::MAX,
        |a| a.supervisor_pid = 0,
        |a| a.child_pid = a.supervisor_pid,
        |a| a.arxd = a.b1,
        |a| a.closure[31] ^= 1,
        |a| a.closure = launch_closure(&a.arxd, &a.b1),
    ];
    for (i, mutate) in cases.into_iter().enumerate() {
        let mut a = activation();
        mutate(&mut a);
        assert!(!a.well_formed(), "case {i}");
    }
}

#[test]
fn the_closure_is_the_astra_golden_vector() {
    let b1: Digest = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let arxd: Digest = core::array::from_fn(|i| u8::try_from(i + 32).unwrap());
    assert_eq!(
        launch_closure(&b1, &arxd),
        lower_hex::<32>(b"5f40233a51788cda09da5cf8acc47d5bf50644dfa32825a7eb915340533373e5")
            .unwrap()
    );
}

#[test]
fn transcript_stages_bind_order_and_every_record() {
    let mut a = Transcript::stage_one();
    a.absorb(b"one");
    a.absorb(b"two");
    let mut b = Transcript::stage_one();
    b.absorb(b"two");
    b.absorb(b"one");
    assert_ne!(a.digest(), b.digest());
    let mut joined = Transcript::stage_one();
    joined.absorb(b"onetwo");
    assert_ne!(a.digest(), joined.digest(), "records are length-delimited");
    let one = a.digest();
    assert_ne!(
        Transcript::stage_two(&one).digest(),
        Transcript::stage_two(&b.digest()).digest()
    );
    let fields = Confirmed {
        launch_id: [1; 16],
        generation: 2,
        cutoff_ms: 3,
        leaf: (4, 5, 8),
        child_start: 6,
        generation_object: (9, 10, 4096),
    };
    let base = confirmation(&one, &fields);
    for changed in [
        Confirmed {
            generation: 3,
            ..fields
        },
        Confirmed {
            cutoff_ms: 4,
            ..fields
        },
        Confirmed {
            leaf: (4, 5, 9),
            ..fields
        },
        Confirmed {
            generation_object: (9, 11, 4096),
            ..fields
        },
        Confirmed {
            generation_object: (9, 10, 8192),
            ..fields
        },
        Confirmed {
            child_start: 7,
            ..fields
        },
        Confirmed {
            launch_id: [2; 16],
            ..fields
        },
    ] {
        assert_ne!(confirmation(&one, &changed), base);
    }
    assert_ne!(confirmation(&b.digest(), &fields), base);
}

#[test]
fn manifest_boot_status_and_cgroup_parsers_are_exact() {
    let line = |d: u8, n: &str| format!("{}  {n}\n", format!("{d:02x}").repeat(32));
    let good = [
        line(1, "arxcovo-b1"),
        line(2, "arx-lookup"),
        line(3, "arxd"),
    ]
    .concat();
    assert_eq!(
        parse_manifest(good.as_bytes()),
        Some(([1; 32], [2; 32], [3; 32]))
    );
    for bad in [
        good.trim_end().to_owned(),
        good.replace("arxd", "arxe"),
        good.replace("  arx-lookup", " arx-lookup"),
        good.to_uppercase(),
        format!("{good}{}", line(4, "extra")),
        [
            line(2, "arx-lookup"),
            line(1, "arxcovo-b1"),
            line(3, "arxd"),
        ]
        .concat(),
    ] {
        assert_eq!(parse_manifest(bad.as_bytes()), None, "{bad:?}");
    }

    assert_eq!(
        parse_boot_id(b"00112233-4455-6677-8899-aabbccddeeff\n"),
        Some([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff
        ])
    );
    assert_eq!(
        parse_boot_id(b"00112233-4455-6677-8899-AABBCCDDEEFF\n"),
        None
    );
    assert_eq!(parse_boot_id(b"00112233445566778899aabbccddeeff\n"), None);

    let status = "Threads:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\nNoNewPrivs:\t1\n\
                  Seccomp:\t2\nCapInh:\t0000000000000000\nCapPrm:\t00000000000001c1\n\
                  CapEff:\t00000000000001c1\nCapBnd:\t00000000000001c1\nCapAmb:\t0000000000000000\n";
    let c = Credentials::parse(status).unwrap();
    assert_eq!(
        (
            c.threads,
            c.uid,
            c.gid,
            c.groups_empty,
            c.no_new_privs,
            c.filtered
        ),
        (1, Some(0), Some(0), true, true, true)
    );
    assert_eq!(c.caps, (0x1c1, 0x1c1, 0, 0x1c1, 0));
    assert_eq!(
        Credentials::parse(&status.replace("Uid:\t0\t0\t0\t0", "Uid:\t0\t0\t1000\t0"))
            .unwrap()
            .uid,
        None
    );
    assert!(Credentials::parse(&format!("{status}CapEff:\t0000000000000000\n")).is_none());
    assert!(Credentials::parse(&status.replace("00000000000001c1", "00000000000001C1")).is_none());
    assert!(
        !Credentials::parse(&status.replace("Seccomp:\t2", "Seccomp:\t0"))
            .unwrap()
            .filtered
    );

    assert_eq!(
        unified_cgroup("0::/system.slice/arxd.service/supervisor\n"),
        Some("/system.slice/arxd.service/supervisor")
    );
    for bad in [
        "0::/a\n1:x:/b\n",
        "0::/a",
        "0::/a/../b\n",
        "0::/\n",
        "0::/a//b\n",
    ] {
        assert_eq!(unified_cgroup(bad), None, "{bad:?}");
    }
    assert_eq!(
        supervisor_unit("/system.slice/arxd.service/supervisor"),
        Some("/system.slice/arxd.service")
    );
    assert_eq!(
        supervisor_unit("/system.slice/other.service/supervisor"),
        None
    );
    assert_eq!(
        supervisor_unit("/system.slice/arxd.service/actor/process"),
        None
    );

    let stat = "100 (a ) b) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 4242 20";
    assert_eq!(stat_start_ticks(stat), Some(4242));
    assert_eq!(stat_start_ticks("100 (x) S 1"), None);
}
