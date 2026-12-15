#![forbid(unsafe_code)]

use super::*;

fn status(overrides: &[(&str, &str)]) -> String {
    let mut fields = vec![
        ("Name", "arxd"),
        ("Uid", "1000\t1000\t1000\t1000"),
        ("Gid", "1000\t1000\t1000\t1000"),
        ("Groups", ""),
        ("NoNewPrivs", "1"),
        ("CapInh", "0000000000000000"),
        ("CapPrm", "0000000000000000"),
        ("CapEff", "0000000000000000"),
        ("CapBnd", "0000000000000000"),
        ("CapAmb", "0000000000000000"),
    ];
    for (key, value) in overrides {
        match fields.iter_mut().find(|(k, _)| k == key) {
            Some(field) => field.1 = value,
            None => fields.push((key, value)),
        }
    }
    let mut text = String::new();
    for (key, value) in fields.iter().filter(|(_, v)| *v != "<absent>") {
        for part in [*key, ":\t", *value, "\n"] {
            text.push_str(part);
        }
    }
    text
}

#[test]
fn actor_entry_pins_unit_argv_record_name_and_distinct_exits() {
    // The actor unit's `ExecStart=` and the issuer's record name are fixed strings.
    assert_eq!(ACTOR_ARG, "linux-test-actor");
    assert_eq!(ENROLLMENT_FILE, "owner-enrollment.v1");
    let codes = [EXIT_USAGE, EXIT_REFUSED, EXIT_UNAVAILABLE];
    assert!(codes.iter().all(|c| *c > 1));
    assert!(codes[0] != codes[1] && codes[1] != codes[2] && codes[0] != codes[2]);
}

#[test]
fn actor_status_accepts_only_the_unit_profile_of_a_non_root_owner() {
    assert_eq!(check_actor_status(&status(&[])).unwrap(), (1000, 1000));
    for (key, value) in [
        ("Uid", "0\t0\t0\t0"),
        ("Uid", "1000\t0\t1000\t1000"),
        ("Uid", "1000\t1000\t1000"),
        ("Gid", "1000\t1000\t1000\t27"),
        ("Gid", "0\t0\t0\t0"),
        ("Groups", "27"),
        ("NoNewPrivs", "0"),
        ("NoNewPrivs", "<absent>"),
        ("CapEff", "0000000000000400"),
        ("CapPrm", "0000000000000001"),
        ("CapBnd", "000001ffffffffff"),
        ("CapBnd", "0000000000000100"),
        ("CapAmb", "0000000000002000"),
        ("CapInh", "00"),
    ] {
        assert!(
            check_actor_status(&status(&[(key, value)])).is_err(),
            "{key}={value}"
        );
    }
    let duplicated = format!("{}NoNewPrivs:\t1\n", status(&[]));
    assert!(check_actor_status(&duplicated).is_err());
    assert!(check_actor_status(status(&[]).trim_end()).is_err());
    let huge = format!("{}{}\n", status(&[]), "x".repeat(STATUS_BOUND));
    assert!(check_actor_status(&huge).is_err());
}

#[test]
fn invocation_and_preamble_bind_the_session_exactly() {
    let text = "0123456789abcdef0123456789abcdef";
    let id = parse_invocation(text).unwrap();
    assert_eq!(hex::encode(id), text);
    for bad in [
        "",
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdef0",
        "00000000000000000000000000000000",
        "0123456789abcdef-123456789abcdef",
    ] {
        assert!(parse_invocation(bad).is_err(), "{bad:?}");
    }
    let mut pre = [0; PREAMBLE];
    pre[..16].fill(1);
    pre[16..32].fill(2);
    pre[32..].fill(3);
    let binding = binding_from_preamble(&pre, id);
    assert_eq!(
        (binding.challenge, binding.installation, binding.boot),
        ([1; 16], [2; 16], [3; 16])
    );
    assert_eq!(binding.invocation, id);
}

fn record() -> EnrollmentRecord {
    let inv = |seed: u8, pid, start_ticks| RecordInvocation {
        id: [seed; 16],
        pid,
        start_ticks,
        image: (u64::from(seed) << 8, [seed + 1; 16]),
    };
    EnrollmentRecord {
        owner: (1000, 1001),
        peer: [0x11; 16],
        session: [0x12; 16],
        enrollment: [0x13; 16],
        issuer_epoch: [0x14; 16],
        service: inv(0x20, 400, 9_000),
        actor: inv(0x30, 401, 9_100),
        namespaces: [[0x41; 16], [0x42; 16], [0x43; 16], [0x44; 16], [0x45; 16]],
        policy_generation: 7,
        workload_policy: [0x50; 32],
        writer_epoch: [0x60; 16],
        service_ids: (0, 0),
    }
}

#[test]
fn enrollment_record_matches_the_issuer_layout_byte_for_byte() {
    let b = record().encode().unwrap();
    assert_eq!(b.len(), ENROLLMENT_LEN);
    assert_eq!(&b[..8], b"ARXENRL1");
    let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    assert_eq!((u32_at(8), u32_at(12), u32_at(16)), (1, 1000, 1001));
    for (i, seed) in [0x11, 0x12, 0x13, 0x14].into_iter().enumerate() {
        assert_eq!(b[20 + 16 * i..36 + 16 * i], [seed; 16]);
    }
    // Service invocation at 84, actor at 140: id, birth id, image volume, image file.
    for (at, seed, pid, start) in [(84, 0x20, 400, 9_000), (140, 0x30, 401, 9_100)] {
        assert_eq!(b[at..at + 16], [seed; 16]);
        assert_eq!(b[at + 16..at + 32], birth_id(pid, start));
        assert_eq!(u64_at(at + 32), u64::from(seed) << 8);
        assert_eq!(b[at + 40..at + 56], [seed + 1; 16]);
    }
    for (i, seed) in (0x41..=0x45).enumerate() {
        assert_eq!(b[196 + 16 * i..212 + 16 * i], [seed; 16]);
    }
    assert_eq!(u64_at(276), 7);
    assert_eq!(b[284..316], [0x50; 32]);
    assert_eq!(b[316..332], [0x60; 16]);
    assert_eq!((u32_at(332), u32_at(336)), (400, 401));
    assert_eq!((u64_at(340), u64_at(348)), (9_000, 9_100));
    assert_eq!((u32_at(356), u32_at(360)), (0, 0));
    assert_eq!(birth_id(400, 9_000)[..4], 400u32.to_le_bytes());
    assert_eq!(birth_id(400, 9_000)[12..], [0; 4]);
}

#[test]
fn enrollment_record_refuses_root_dead_or_aliased_processes() {
    let cases: [fn(&mut EnrollmentRecord); 6] = [
        |r| r.owner.0 = 0,
        |r| r.owner.1 = 0,
        |r| r.service.pid = 0,
        |r| r.actor.start_ticks = 0,
        |r| r.actor.pid = r.service.pid,
        |r| r.service.start_ticks = 0,
    ];
    for mutate in cases {
        let mut r = record();
        mutate(&mut r);
        assert!(r.encode().is_err());
    }
}

#[test]
fn enrollment_record_decode_is_the_exact_inverse_of_encode() {
    let r = record();
    let bytes = r.encode().unwrap();
    assert_eq!(EnrollmentRecord::decode(&bytes).unwrap(), r);
    // Byte parity: every distinct record re-encodes to exactly the bytes it decoded from.
    let mut other = r;
    other.service_ids = (991, 992);
    other.namespaces[3] = [0x77; 16];
    let other_bytes = other.encode().unwrap();
    assert_ne!(other_bytes, bytes);
    assert_eq!(EnrollmentRecord::decode(&other_bytes).unwrap(), other);
    assert_eq!(
        EnrollmentRecord::decode(&other_bytes)
            .unwrap()
            .encode()
            .unwrap(),
        other_bytes
    );
}

#[test]
fn enrollment_record_decode_refuses_every_malformed_record() {
    let bytes = record().encode().unwrap();
    let refuses = |b: &[u8]| EnrollmentRecord::decode(b).is_err();
    assert!(refuses(&bytes[..ENROLLMENT_LEN - 1]), "short");
    assert!(refuses(&[&bytes[..], &[0][..]].concat()), "long");
    assert!(refuses(&[]), "empty");
    let field = |at: usize, value: &[u8]| {
        let mut b = bytes;
        b[at..at + value.len()].copy_from_slice(value);
        b
    };
    let cases: [(&str, [u8; ENROLLMENT_LEN]); 12] = [
        ("magic", field(0, b"ARXENRL2")),
        ("version 0", field(8, &0u32.to_le_bytes())),
        ("version 2", field(8, &2u32.to_le_bytes())),
        ("root owner", field(12, &0u32.to_le_bytes())),
        ("root group", field(16, &0u32.to_le_bytes())),
        ("service birth", field(100, &[0xee; 16])),
        ("actor birth", field(156, &[0xee; 16])),
        ("service pid", field(332, &0u32.to_le_bytes())),
        ("aliased actor", field(336, &400u32.to_le_bytes())),
        ("service ticks", field(340, &0u64.to_le_bytes())),
        ("actor ticks", field(348, &0u64.to_le_bytes())),
        // The recorded pid moves while its birth stays: the births no longer match.
        ("moved actor pid", field(336, &402u32.to_le_bytes())),
    ];
    for (name, case) in cases {
        assert!(refuses(&case), "{name}");
    }
    // A self-consistent birth for another pid and start still decodes as that record.
    let mut moved = field(336, &402u32.to_le_bytes());
    moved[156..172].copy_from_slice(&birth_id(402, 9_100));
    assert_eq!(EnrollmentRecord::decode(&moved).unwrap().actor.pid, 402);
}

#[test]
fn the_grant_payload_derives_from_the_record_alone() {
    let r = record();
    let g = r.grant();
    let ids = [
        r.enrollment,
        r.issuer_epoch,
        r.writer_epoch,
        r.service.id,
        r.actor.id,
        r.peer,
        r.session,
    ];
    for (i, id) in ids.into_iter().enumerate() {
        assert_eq!(g[16 * i..16 * i + 16], id, "id {i}");
    }
    assert_eq!(g[112..120], 7u64.to_le_bytes());
    assert_eq!(g[120..], [0x50; 32]);
    assert_eq!(
        EnrollmentRecord::decode(&r.encode().unwrap())
            .unwrap()
            .grant(),
        g
    );
}

#[test]
fn cgroup_lines_parse_strictly() {
    let unit = "/system.slice/arxd.service";
    assert_eq!(parse_cgroup(&format!("0::{unit}\n")).unwrap(), unit);
    for bad in [
        "",
        "1:name=systemd:/x\n0::/a.service\n",
        "0::relative\n",
        "0::/a/../b\n",
        "1:cpu:/a\n",
    ] {
        assert!(parse_cgroup(bad).is_err(), "{bad:?}");
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod native_tests {
    use super::super::native::{entry, serve_on};
    use super::*;
    use crate::service::{
        launch::issuer_ready::{CHALLENGE_LEN, kernel::KernelChannel},
        linux_test_installed::{
            peer::{
                Latch, Revocation, Sender,
                registered::{LinkAuthority, LinkFacts, PhaseTwo},
                wire::peer_credentials,
            },
            protocol::{Verb, read_frame},
        },
    };
    use std::sync::Mutex;
    use std::{
        io::{Read as _, Write as _},
        os::{
            fd::{BorrowedFd, OwnedFd},
            unix::net::UnixStream,
        },
        path::Path,
        sync::Arc,
        time::{Duration, Instant},
    };

    const LAUNCH: [u8; 16] = [7; 16];

    /// A connected pair whose actor end is armed before any traffic, as `connect_armed`
    /// arms it before `connect`.
    fn armed_pair() -> (UnixStream, UnixStream) {
        let (actor, service) = UnixStream::pair().unwrap();
        crate::service::linux_test_installed::peer::wire::arm_credentials(&actor).unwrap();
        (actor, service)
    }

    /// A registered link whose supervisor is this test process (or, when `refuse` is set,
    /// a peer that never authenticates).
    #[derive(Default)]
    struct FixtureLink {
        refuse: bool,
        latch: Latch,
        /// Queue a record on the registration channel before the actor's control `Hello`.
        early: bool,
        /// The supervisor's far ends of handed-off registration channels, kept open.
        far: Mutex<Vec<OwnedFd>>,
    }

    impl LinkAuthority for FixtureLink {
        fn facts(&self) -> LinkFacts {
            LinkFacts {
                supervisor: Sender {
                    pid: std::process::id(),
                    uid: rustix::process::getuid().as_raw(),
                    gid: rustix::process::getgid().as_raw(),
                },
                supervisor_start: 9,
                supervisor_image: (1, 2),
                launch_id: LAUNCH,
                invocation: [8; 16],
                generation: 5,
                boot: [3; 16],
                installation: [2; 16],
                namespaces: [(4, 5); 4],
                owner: (1000, 1001),
                child_pid: std::process::id() + 1,
                child_start: 11,
            }
        }

        fn check_lane(&self, socket: BorrowedFd<'_>) -> anyhow::Result<OwnedFd> {
            anyhow::ensure!(!self.refuse, "fixture refusal");
            anyhow::ensure!(
                peer_credentials(socket)? == self.facts().supervisor,
                "fixture peer"
            );
            Ok(rustix::process::pidfd_open(
                rustix::process::getpid(),
                rustix::process::PidfdFlags::empty(),
            )?)
        }

        fn check_pidfd(&self, _: BorrowedFd<'_>) -> anyhow::Result<()> {
            Ok(())
        }

        fn census(&self) -> anyhow::Result<()> {
            anyhow::ensure!(!self.latch.tripped(), "fixture census");
            Ok(())
        }

        fn revalidate(&self, _: Instant) -> anyhow::Result<()> {
            self.census()
        }

        fn revocation(&self) -> Arc<dyn Revocation> {
            Arc::new(self.latch.clone())
        }

        fn invalidate(&self) {
            self.latch.trip();
        }

        fn issuer_ready_channel(&self) -> anyhow::Result<PhaseTwo> {
            use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair, sockopt};
            let (near, far) = socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )?;
            sockopt::set_socket_passcred(&near, true)?;
            sockopt::set_socket_passcred(&far, true)?;
            if self.early {
                arxcovo_b1::net::send(&far, &[0; CHALLENGE_LEN], &[])?;
            }
            self.far.lock().unwrap().push(far);
            let me = rustix::process::pidfd_open(
                rustix::process::getpid(),
                rustix::process::PidfdFlags::empty(),
            )?;
            Ok(PhaseTwo {
                channel: Box::new(KernelChannel::new(near, me, None)?),
                transcript: [0x7a; 32],
                generation: self.facts().generation,
            })
        }
    }

    #[test]
    fn cli_invocations_exit_before_any_effect() {
        let os = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        assert_eq!(entry(&os(&[])), EXIT_USAGE);
        assert_eq!(entry(&os(&["linux-test-actor", "--x"])), EXIT_USAGE);
        assert_eq!(entry(&os(&["linux-test-actor "])), EXIT_USAGE);
        // M1 retired this route: the exact argv stays reserved and always refuses.
        assert_eq!(entry(&os(&["linux-test-actor"])), EXIT_REFUSED);
    }

    fn preamble(challenge: u8, installation: u8, boot: u8) -> [u8; PREAMBLE] {
        let mut pre = [0u8; PREAMBLE];
        pre[..16].fill(challenge);
        pre[16..32].fill(installation);
        pre[32..].fill(boot);
        pre
    }

    /// ADR 0101 (c): the actor reads and writes nothing unless its lane peer is the
    /// registered supervisor, and binds `Hello` to the registered launch ID.
    #[test]
    fn actor_requires_the_registered_supervisor_before_any_byte() {
        let (actor_end, mut service_end) = armed_pair();
        let mut lanes = vec![actor_end];
        let worker = std::thread::spawn(move || {
            serve_on(
                &FixtureLink::default(),
                Path::new("/unused-runtime"),
                move || {
                    lanes
                        .pop()
                        .ok_or_else(|| anyhow::anyhow!("no authority channel"))
                },
            )
        });
        let pre = preamble(1, 2, 3);
        service_end.write_all(&pre).unwrap();
        let hello = read_frame(&mut service_end).unwrap();
        assert_eq!((hello.verb, hello.sequence), (Verb::Hello, 1));
        assert_eq!(hello.binding, binding_from_preamble(&pre, LAUNCH));
        drop(service_end);
        worker.join().unwrap().unwrap();

        let (actor_end, mut service_end) = armed_pair();
        let mut lanes = vec![actor_end];
        let refusing = FixtureLink {
            refuse: true,
            ..FixtureLink::default()
        };
        let refused = serve_on(&refusing, Path::new("/unused-runtime"), move || {
            lanes.pop().ok_or_else(|| anyhow::anyhow!("no lane"))
        });
        assert!(refused.is_err());
        let mut rest = Vec::new();
        service_end
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(service_end.read_to_end(&mut rest).unwrap(), 0, "no Hello");
    }

    #[test]
    fn a_preamble_for_another_installation_or_boot_gets_no_hello() {
        for pre in [preamble(1, 9, 3), preamble(1, 2, 9)] {
            let (actor_end, mut service_end) = armed_pair();
            let mut lanes = vec![actor_end];
            let worker = std::thread::spawn(move || {
                serve_on(
                    &FixtureLink::default(),
                    Path::new("/unused-runtime"),
                    move || lanes.pop().ok_or_else(|| anyhow::anyhow!("no lane")),
                )
            });
            service_end.write_all(&pre).unwrap();
            let error = worker.join().unwrap().unwrap_err();
            assert!(
                error.to_string().contains("another installation"),
                "{error:#}"
            );
            let mut rest = Vec::new();
            service_end
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            assert_eq!(service_end.read_to_end(&mut rest).unwrap(), 0, "no Hello");
        }
    }

    /// The service side of one enrolled connection: preamble, the actor's `Hello`, `Enrolled`.
    fn enroll(service_end: &mut UnixStream, pre: [u8; PREAMBLE], body: &[u8]) {
        enroll_until(service_end, pre, body, 0);
    }

    /// As [`enroll`], with `Enrolled`'s deadline `extend` ms past the `Hello`'s.
    fn enroll_until(service_end: &mut UnixStream, pre: [u8; PREAMBLE], body: &[u8], extend: u64) {
        use crate::service::linux_test_installed::protocol::{Role, Session, write_frame};
        service_end.write_all(&pre).unwrap();
        let hello = read_frame(service_end).unwrap();
        assert_eq!(hello.verb, Verb::Hello);
        let mut session = Session::new(Role::Service, binding_from_preamble(&pre, LAUNCH)).unwrap();
        session
            .accept(&hello, hello.deadline_mono_ms.saturating_sub(1))
            .unwrap();
        let enrolled = session
            .next(
                Verb::Enrolled,
                hello.scope,
                hello.deadline_mono_ms + extend,
                body.to_vec(),
            )
            .unwrap();
        write_frame(service_end, &enrolled).unwrap();
    }

    /// Fix 1/3 #5: an `Enrolled` reaching past its `Hello`'s deadline, a truncated
    /// `Enrolled` and a lane that never connected armed all refuse before any authority
    /// channel or issuer.
    #[test]
    fn the_actor_refuses_an_extended_truncated_or_unarmed_enrollment() {
        let mut body = 9u64.to_le_bytes().to_vec();
        body.extend_from_slice(&[2; 16]);
        body.extend_from_slice(b"owner");
        for case in ["extended", "truncated", "unarmed"] {
            let (actor_end, mut service_end) = if case == "unarmed" {
                UnixStream::pair().unwrap()
            } else {
                armed_pair()
            };
            let (authority, mut authority_far) = armed_pair();
            let mut lanes = vec![authority, actor_end];
            let worker = std::thread::spawn(move || {
                serve_on(
                    &FixtureLink::default(),
                    Path::new("/unused-runtime"),
                    move || lanes.pop().ok_or_else(|| anyhow::anyhow!("no lane")),
                )
            });
            match case {
                "extended" => enroll_until(&mut service_end, preamble(1, 2, 3), &body, 1),
                "truncated" => {
                    service_end.write_all(&preamble(1, 2, 3)).unwrap();
                    let _ = read_frame(&mut service_end).unwrap();
                    service_end.write_all(&[0]).unwrap();
                    drop(service_end);
                }
                _ => {
                    service_end
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut rest = Vec::new();
                    assert_eq!(service_end.read_to_end(&mut rest).unwrap(), 0);
                }
            }
            assert!(worker.join().unwrap().is_err(), "{case}");
            let mut byte = [0; 1];
            authority_far
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            assert_eq!(
                authority_far.read(&mut byte).unwrap(),
                0,
                "no authority channel or issuer ({case})"
            );
        }
    }

    /// After `Enrolled` the actor connects its authority channel and then its control lane,
    /// which must be enrolled into the same session (same installation, boot and `Enrolled`
    /// body); a control lane enrolled otherwise, or never enrolled, refuses before any custody.
    #[test]
    fn the_actor_requires_its_control_lane_in_the_same_enrolled_session() {
        let mut body = 9u64.to_le_bytes().to_vec();
        body.extend_from_slice(&[2; 16]);
        body.extend_from_slice(b"owner");
        for (lane_pre, lane_body, expect) in [
            (preamble(5, 2, 3), b"other".to_vec(), "different session"),
            (preamble(5, 2, 3), Vec::new(), "not enrolled"),
            (
                preamble(5, 2, 4),
                body.clone(),
                "another installation or boot",
            ),
        ] {
            let (actor_end, mut service_end) = armed_pair();
            let (authority, mut authority_far) = armed_pair();
            let (control, mut control_far) = armed_pair();
            let mut lanes = vec![control, authority, actor_end];
            let worker = std::thread::spawn(move || {
                serve_on(
                    &FixtureLink::default(),
                    Path::new("/unused-runtime"),
                    move || {
                        lanes
                            .pop()
                            .ok_or_else(|| anyhow::anyhow!("a fourth connection"))
                    },
                )
            });
            enroll(&mut service_end, preamble(1, 2, 3), &body);
            if lane_body.is_empty() {
                control_far.write_all(&lane_pre).unwrap();
                let _ = read_frame(&mut control_far).unwrap();
                drop(control_far);
            } else if expect.starts_with("another") {
                control_far.write_all(&lane_pre).unwrap();
            } else {
                enroll(&mut control_far, lane_pre, &lane_body);
            }
            let err = worker.join().unwrap().unwrap_err();
            assert!(err.to_string().contains(expect), "{expect}: {err:#}");
            let mut byte = [0; 1];
            authority_far
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            assert_eq!(
                authority_far.read(&mut byte).unwrap(),
                0,
                "no issuer was opened"
            );
        }
    }

    /// C5: before its control `Hello` the actor's registration channel must be quiet (the
    /// supervisor cannot send record 10 yet). An early record refuses and retires the link
    /// before the control lane is even connected.
    #[test]
    fn an_early_record_10_before_the_control_hello_refuses() {
        let mut body = 9u64.to_le_bytes().to_vec();
        body.extend_from_slice(&[2; 16]);
        body.extend_from_slice(b"owner");
        let (actor_end, mut service_end) = armed_pair();
        let (authority, _authority_far) = armed_pair();
        let (control, mut control_far) = armed_pair();
        let mut lanes = vec![control, authority, actor_end];
        let worker = std::thread::spawn(move || {
            let link = FixtureLink {
                early: true,
                ..FixtureLink::default()
            };
            let result = serve_on(&link, Path::new("/unused-runtime"), move || {
                lanes.pop().ok_or_else(|| anyhow::anyhow!("no lane"))
            });
            (result, link.latch.tripped())
        });
        enroll(&mut service_end, preamble(1, 2, 3), &body);
        let (result, retired) = worker.join().unwrap();
        let error = result.unwrap_err();
        assert!(
            format!("{error:#}").contains("before control Enrolled"),
            "{error:#}"
        );
        assert!(retired, "the link is invalidated");
        let mut rest = Vec::new();
        control_far
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(
            control_far.read_to_end(&mut rest).unwrap(),
            0,
            "no control Hello"
        );
    }

    /// Fix 1/3 #2: the supervisor withholds the control lane's preamble and queues record 10
    /// after the actor's first quiet check. When the preamble arrives, the check immediately
    /// before `Hello` refuses: the link is retired, no control `Hello` is written and no
    /// record 11 is sent.
    #[test]
    fn an_early_record_10_queued_while_the_control_preamble_is_withheld_refuses() {
        let mut body = 9u64.to_le_bytes().to_vec();
        body.extend_from_slice(&[2; 16]);
        body.extend_from_slice(b"owner");
        let (actor_end, mut service_end) = armed_pair();
        let (authority, _authority_far) = armed_pair();
        let (control, mut control_far) = armed_pair();
        let link = Arc::new(FixtureLink::default());
        let (connected, control_connected) = std::sync::mpsc::channel();
        let mut lanes = vec![control, authority, actor_end];
        let worker = {
            let link = Arc::clone(&link);
            std::thread::spawn(move || {
                serve_on(&*link, Path::new("/unused-runtime"), move || {
                    let lane = lanes.pop().ok_or_else(|| anyhow::anyhow!("no lane"))?;
                    if lanes.is_empty() {
                        // The control lane: the first quiet check has already passed.
                        connected.send(()).unwrap();
                    }
                    Ok(lane)
                })
            })
        };
        enroll(&mut service_end, preamble(1, 2, 3), &body);
        control_connected
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
        let far = link
            .far
            .lock()
            .unwrap()
            .pop()
            .expect("registration channel");
        arxcovo_b1::net::send(&far, &[0; CHALLENGE_LEN], &[]).unwrap();
        control_far.write_all(&preamble(1, 2, 3)).unwrap();
        let error = worker.join().unwrap().unwrap_err();
        assert!(
            format!("{error:#}").contains("before control Hello"),
            "{error:#}"
        );
        assert!(link.latch.tripped(), "the link is retired");
        let mut rest = Vec::new();
        control_far
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(
            control_far.read_to_end(&mut rest).unwrap(),
            0,
            "no control Hello"
        );
        // The actor refused without consuming the queued challenge. Linux can
        // reset that socket on close. No packet (even an empty one) may precede it.
        assert!(
            matches!(
                arxcovo_b1::net::receive(
                    &far,
                    crate::service::launch::issuer_ready::MAX_LEN,
                    0,
                    rustix::net::RecvFlags::DONTWAIT
                ),
                Err(arxcovo_b1::net::RecvError::Eof
                    | arxcovo_b1::net::RecvError::Os(rustix::io::Errno::CONNRESET))
            ),
            "no record 11, then the channel closes"
        );
    }
}
