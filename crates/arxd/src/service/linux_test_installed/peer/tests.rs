//! D2-2 C3 portable rules: latches, cutoffs, scoped operation contexts, `ARXAUTH1`
//! framing and payloads, the per-lane role tables, placement and thread census, and the
//! post-acknowledgement `issuer-ready` join.
#![forbid(unsafe_code)]

use super::*;

const LAUNCH: [u8; 16] = [0x4c; 16];
const INVOCATION: [u8; 16] = [0x49; 16];
const VIEW: IssuerView = ([0x10; 16], [0x11; 16]);

fn context(purpose: Purpose, cutoff: Instant) -> (OperationContext, Latch) {
    let revoked = Latch::default();
    let binding = OperationBinding {
        registration: LAUNCH,
        generation: 7,
        request: [1; 16],
        attempt: [2; 16],
        purpose,
        issuer: Some(VIEW),
    };
    let context = OperationContext::new(binding, cutoff, Arc::new(revoked.clone()));
    (context, revoked)
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

#[test]
fn a_latch_is_permanent_and_shared_by_clones() {
    let latch = Latch::default();
    let clone = latch.clone();
    assert!(!latch.tripped());
    clone.trip();
    assert!(latch.tripped() && clone.tripped());
    assert!(Revocation::revoked(&latch));
}

#[test]
fn an_exchange_shortens_but_never_extends_its_cutoff() {
    let entry = Instant::now();
    let limit = EXCHANGE_LIMIT;
    assert_eq!(limit, Duration::from_secs(2), "installed.rs DEADLINE");
    assert_eq!(shortened(None, entry, limit), entry + limit);
    let earlier = entry + Duration::from_millis(10);
    assert_eq!(shortened(Some(earlier), entry, limit), earlier);
    let far = entry + Duration::from_secs(30);
    assert_eq!(shortened(Some(far), entry, limit), entry + limit);
}

#[test]
fn a_context_is_entered_scoped_and_never_replaced() {
    assert!(OperationContext::current().is_none());
    let (first, _) = context(Purpose::Operation, later());
    let (second, _) = context(Purpose::Operation, later());
    assert_eq!(first.expect_current(), Err(ScopeFault::Missing));
    {
        let _scope = first.enter().unwrap();
        assert!(OperationContext::current().unwrap().same(&first));
        first.expect_current().unwrap();
        // Re-entering the same context nests; another one is a replacement and refuses.
        let nested = first.enter().unwrap();
        assert!(matches!(second.enter(), Err(ScopeFault::Replaced)));
        assert_eq!(second.expect_current(), Err(ScopeFault::Mismatched));
        drop(nested);
        first.expect_current().unwrap();
    }
    assert!(OperationContext::current().is_none(), "the guard restores");
}

#[test]
fn a_context_propagates_explicitly_to_another_thread() {
    let (context, _) = context(Purpose::Operation, later());
    let clone = context.clone();
    let seen = std::thread::spawn(move || {
        let before = OperationContext::current().is_none();
        let _scope = clone.enter().unwrap();
        (before, clone.expect_current().is_ok())
    })
    .join()
    .unwrap();
    assert_eq!(
        seen,
        (true, true),
        "no ambient context leaks across threads"
    );
    assert!(OperationContext::current().is_none());
}

#[test]
fn cancellation_revocation_and_expiry_refuse_in_order() {
    let (live, revoked) = context(Purpose::Operation, later());
    assert_eq!(live.check(Instant::now()), Ok(()));
    revoked.trip();
    assert_eq!(live.check(Instant::now()), Err(ScopeFault::Revoked));
    live.cancel();
    assert_eq!(live.check(Instant::now()), Err(ScopeFault::Cancelled));
    let (expired, _) = context(Purpose::Operation, Instant::now());
    assert_eq!(expired.check(Instant::now()), Err(ScopeFault::Expired));
}

#[test]
fn a_shared_cutoff_only_shortens_across_clones() {
    let (context, _) = context(Purpose::Operation, later());
    let clone = context.clone();
    let soon = Instant::now() + Duration::from_millis(5);
    assert_eq!(clone.shorten(soon), soon);
    assert_eq!(context.cutoff(), soon, "clones share the earliest cutoff");
    assert_eq!(context.shorten(later()), soon, "never extended");
    assert_eq!(
        context.check(soon + Duration::from_millis(1)),
        Err(ScopeFault::Expired)
    );
}

#[test]
fn the_shared_cutoff_is_lock_free_and_keeps_the_minimum_of_racing_shortenings() {
    let (context, _) = context(Purpose::Operation, later());
    let base = Instant::now();
    let limits: Vec<Instant> = (1..=16_u64)
        .map(|i| base + Duration::from_millis(100 * i))
        .collect();
    let earliest = limits[0];
    std::thread::scope(|scope| {
        for until in limits.iter().rev() {
            let clone = context.clone();
            let until = *until;
            scope.spawn(move || clone.shorten(until));
        }
    });
    assert_eq!(context.cutoff(), earliest);
    // A cutoff already in the past (before the context existed) reads as expired.
    let (past, _) = context_at(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
    assert!(past.cutoff() <= Instant::now());
    assert_eq!(past.check(Instant::now()), Err(ScopeFault::Expired));
    // Shortened to before its own origin, it never reads later than that origin.
    assert!(context.shorten(base.checked_sub(Duration::from_secs(1)).unwrap()) <= base);
    assert_eq!(context.check(Instant::now()), Err(ScopeFault::Expired));
}

/// An operation context whose original cutoff is `cutoff`.
fn context_at(cutoff: Instant) -> (OperationContext, Latch) {
    context(Purpose::Operation, cutoff)
}

#[test]
fn a_binding_permits_only_its_own_verbs() {
    let (operation, _) = context(Purpose::Operation, later());
    assert!(operation.permits(VERB_GRANT, [0; 16]));
    assert!(
        !operation.permits(VERB_GRANT, [2; 16]),
        "grant with an argument"
    );
    assert!(operation.permits(VERB_CHILD, [2; 16]));
    assert!(!operation.permits(VERB_CHILD, [3; 16]), "another attempt");
    assert!(!operation.permits(9, [0; 16]), "unknown verb");
    let enrollment =
        OperationContext::enrollment_only(LAUNCH, 7, later(), Arc::new(Latch::default()));
    assert_eq!(enrollment.binding().purpose, Purpose::EnrollmentOnly);
    assert!(enrollment.permits(VERB_GRANT, [0; 16]));
    assert!(!enrollment.permits(VERB_CHILD, [0; 16]));
    assert!(!enrollment.permits(VERB_CHILD, [2; 16]));
}

fn request(verb: u8, arg: [u8; 16]) -> [u8; AUTH_REQUEST] {
    let mut request = [0; AUTH_REQUEST];
    request[0] = verb;
    request[1..17].fill(0x3c);
    request[17..].copy_from_slice(&arg);
    request
}

#[test]
fn only_an_exact_grant_request_is_answered() {
    assert_eq!(
        grant_request(&request(VERB_GRANT, [0; 16])),
        Some([0x3c; 16])
    );
    assert_eq!(
        grant_request(&request(VERB_GRANT, [1; 16])),
        None,
        "argument"
    );
    assert_eq!(
        grant_request(&request(VERB_CHILD, [1; 16])),
        None,
        "child stays closed"
    );
    assert_eq!(
        grant_request(&request(VERB_GRANT, [0; 16])[..32]),
        None,
        "short"
    );
    let mut long = request(VERB_GRANT, [0; 16]).to_vec();
    long.push(0);
    assert_eq!(grant_request(&long), None, "trailing");
    let reply = auth_reply(VERB_GRANT, [0x3c; 16], &[0x77; AUTH_PAYLOAD]);
    assert_eq!(reply.len(), AUTH_REPLY);
    assert_eq!((&reply[..8], reply[8]), (&AUTH_MAGIC[..], VERB_GRANT));
    assert_eq!(&reply[9..25], &[0x3c; 16]);
}

fn grant() -> [u8; AUTH_PAYLOAD] {
    let mut p = [0; AUTH_PAYLOAD];
    for (i, chunk) in p[..112].chunks_mut(16).enumerate() {
        chunk.fill(0x10 + u8::try_from(i).unwrap());
    }
    p[48..64].copy_from_slice(&INVOCATION);
    p[64..80].copy_from_slice(&LAUNCH);
    p[112..120].copy_from_slice(&5_u64.to_le_bytes());
    p[120..].fill(0x77);
    p
}

fn child() -> [u8; AUTH_PAYLOAD] {
    let mut p = [0; AUTH_PAYLOAD];
    p[..16].fill(0x3d);
    p[16..20].copy_from_slice(&12_u32.to_le_bytes());
    p[20..28].copy_from_slice(&5_u64.to_le_bytes());
    p[28..60].fill(0x77);
    p
}

#[test]
fn payloads_are_validated_inside_the_exchange() {
    let registered = Some((INVOCATION, LAUNCH));
    assert_eq!(payload_fault(VERB_GRANT, &grant(), None), None);
    assert_eq!(payload_fault(VERB_GRANT, &grant(), registered), None);
    let swapped = Some((LAUNCH, INVOCATION));
    assert_eq!(
        payload_fault(VERB_GRANT, &grant(), swapped),
        Some(PayloadFault::Binding),
        "the actor invocation must be the launch ID, not the manager invocation"
    );
    let mut same = grant();
    same[64..80].copy_from_slice(&INVOCATION);
    assert_eq!(
        payload_fault(VERB_GRANT, &same, None),
        Some(PayloadFault::Binding),
        "launch ID equal to the invocation"
    );
    for (at, len) in [(0, 16), (32, 16), (96, 16), (112, 8), (120, 32)] {
        let mut zero = grant();
        zero[at..at + len].fill(0);
        assert_eq!(
            payload_fault(VERB_GRANT, &zero, None),
            Some(PayloadFault::Binding),
            "{at}"
        );
    }
    assert_eq!(payload_fault(VERB_CHILD, &child(), None), None);
    for mutate in [
        (|p: &mut [u8; AUTH_PAYLOAD]| p[..16].fill(0)) as fn(&mut [u8; AUTH_PAYLOAD]),
        |p| p[16..20].copy_from_slice(&11_u32.to_le_bytes()),
        |p| p[20..28].fill(0),
        |p| p[28..60].fill(0),
        |p| p[151] = 1,
    ] {
        let mut bad = child();
        mutate(&mut bad);
        assert_eq!(
            payload_fault(VERB_CHILD, &bad, None),
            Some(PayloadFault::Child)
        );
    }
    assert_eq!(
        payload_fault(3, &grant(), None),
        Some(PayloadFault::Binding)
    );
}

const CHILD: Sender = Sender {
    pid: 401,
    uid: 1000,
    gid: 1001,
};
const SUPERVISOR: Sender = Sender {
    pid: 400,
    uid: 0,
    gid: 0,
};

fn seen(credentials: Sender, pidfs: (u64, u64)) -> PeerSeen {
    PeerSeen {
        credentials,
        pidfs,
        live: true,
    }
}

#[test]
fn the_supervisor_accepts_only_the_live_birth_child_as_the_owner() {
    let birth = (9, 77);
    check_actor_peer(&seen(CHILD, birth), CHILD, birth, 400).unwrap();
    let dead = PeerSeen {
        live: false,
        ..seen(CHILD, birth)
    };
    assert_eq!(
        check_actor_peer(&dead, CHILD, birth, 400),
        Err(PeerFault::Exited)
    );
    for credentials in [
        Sender { uid: 0, ..CHILD },
        Sender { gid: 7, ..CHILD },
        Sender { pid: 402, ..CHILD },
        SUPERVISOR,
    ] {
        assert_eq!(
            check_actor_peer(&seen(credentials, birth), CHILD, birth, 400),
            Err(PeerFault::Credentials),
            "{credentials:?}"
        );
    }
    let root_child = Sender { uid: 0, ..CHILD };
    assert_eq!(
        check_actor_peer(&seen(root_child, birth), root_child, birth, 400),
        Err(PeerFault::Credentials),
        "a root actor is never accepted"
    );
    assert_eq!(
        check_actor_peer(&seen(CHILD, (9, 78)), CHILD, birth, 400),
        Err(PeerFault::Handle),
        "another task with the same PID"
    );
    assert_eq!(
        check_actor_peer(&seen(CHILD, (0, 0)), CHILD, (0, 0), 400),
        Err(PeerFault::Handle)
    );
    assert_eq!(
        check_actor_peer(&seen(CHILD, birth), CHILD, birth, 401),
        Err(PeerFault::Role),
        "the supervisor itself"
    );
}

#[test]
fn the_actor_accepts_only_the_registered_supervisor_as_root() {
    let registration = (9, 66);
    check_supervisor_peer(
        &seen(SUPERVISOR, registration),
        SUPERVISOR,
        registration,
        401,
    )
    .unwrap();
    let dead = PeerSeen {
        live: false,
        ..seen(SUPERVISOR, registration)
    };
    assert_eq!(
        check_supervisor_peer(&dead, SUPERVISOR, registration, 401),
        Err(PeerFault::Exited)
    );
    for credentials in [
        CHILD,
        Sender {
            pid: 399,
            ..SUPERVISOR
        },
    ] {
        assert_eq!(
            check_supervisor_peer(
                &seen(credentials, registration),
                SUPERVISOR,
                registration,
                401
            ),
            Err(PeerFault::Credentials)
        );
    }
    assert_eq!(
        check_supervisor_peer(&seen(CHILD, registration), CHILD, registration, 401),
        Err(PeerFault::Credentials),
        "a non-root supervisor"
    );
    assert_eq!(
        check_supervisor_peer(&seen(SUPERVISOR, (9, 67)), SUPERVISOR, registration, 401),
        Err(PeerFault::Handle)
    );
    assert_eq!(
        check_supervisor_peer(
            &seen(SUPERVISOR, registration),
            SUPERVISOR,
            registration,
            400
        ),
        Err(PeerFault::Role),
        "the actor itself"
    );
}

#[test]
fn placement_is_the_exact_unit_leaf() {
    let unit = "/system.slice/arxd.service";
    assert_eq!(
        unit_cgroup(&format!("0::{unit}/supervisor\n"), "supervisor").as_deref(),
        Some(unit)
    );
    assert_eq!(
        unit_cgroup(&format!("0::{unit}/actor/process\n"), "actor/process").as_deref(),
        Some(unit)
    );
    for bad in [
        format!("0::{unit}/actor/process\n"),
        format!("0::{unit}/supervisorx\n"),
        format!("0::{unit}/x/supervisor\n0::/b\n"),
        format!("1:cpu:{unit}/supervisor\n"),
        "0::/supervisor\n".to_owned(),
        "0::supervisor\n".to_owned(),
        "0::/a/../b/supervisor\n".to_owned(),
        "0::/a//b/supervisor\n".to_owned(),
        String::new(),
    ] {
        assert_eq!(unit_cgroup(&bad, "supervisor"), None, "{bad:?}");
    }
}

fn status(uid: &str) -> String {
    filtered(uid, "2", "3")
}

fn filtered(uid: &str, mode: &str, filters: &str) -> String {
    format!(
        "Name:\tarxd\nUid:\t{uid}\nGid:\t1001\t1001\t1001\t1001\nGroups:\t\nNoNewPrivs:\t1\n\
         CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
         CapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nSeccomp:\t{mode}\n\
         Seccomp_filters:\t{filters}\n"
    )
}

const UNIT: &str = "/system.slice/arxd.service";
const OWNER: (u32, u32) = (1000, 1001);

fn actor_place() -> String {
    format!("0::{UNIT}/actor/process\n")
}

#[test]
fn every_actor_task_keeps_the_enrolled_profile_filter_and_placement() {
    let good = status("1000\t1000\t1000\t1000");
    actor_task(&good, &actor_place(), OWNER, 3, UNIT).unwrap();
    assert!(
        actor_task(&good, &actor_place(), (1000, 1002), 3, UNIT).is_err(),
        "other IDs"
    );
    let root = status("0\t0\t0\t0");
    assert!(actor_task(&root, &actor_place(), OWNER, 3, UNIT).is_err());
    // A missing or altered inherited filter refuses.
    let owner = "1000\t1000\t1000\t1000";
    for (mode, count) in [("0", "0"), ("1", "0"), ("2", "0"), ("2", "4"), ("2", "x")] {
        assert!(
            actor_task(
                &filtered(owner, mode, count),
                &actor_place(),
                OWNER,
                3,
                UNIT
            )
            .is_err(),
            "filter {mode}/{count}"
        );
    }
    let no_filter_lines = good.replace("Seccomp:\t2\nSeccomp_filters:\t3\n", "");
    assert!(actor_task(&no_filter_lines, &actor_place(), OWNER, 3, UNIT).is_err());
    // Placement drift: another leaf, another unit or a second line.
    for place in [
        format!("0::{UNIT}/supervisor\n"),
        "0::/other.service/actor/process\n".to_owned(),
        format!("0::{UNIT}/actor/process\n0::/x\n"),
        format!("0::{UNIT}/actor/process"),
    ] {
        assert!(
            actor_task(&good, &place, OWNER, 3, UNIT).is_err(),
            "{place:?}"
        );
    }
}

#[test]
fn filter_evidence_needs_filter_mode_and_a_nonzero_count() {
    assert_eq!(filter_evidence(&status("1\t1\t1\t1")), Some(3));
    assert_eq!(
        filter_evidence(&filtered("1", "1", "0")),
        None,
        "strict mode"
    );
    assert_eq!(filter_evidence(&filtered("1", "2", "0")), None, "no filter");
    let twice = format!("{}Seccomp:\t2\n", status("1"));
    assert_eq!(filter_evidence(&twice), None, "a duplicated field");
}

#[test]
fn a_supervisor_task_keeps_its_profile_groups_filter_and_placement() {
    let root =
        format!("{}Groups:\t0\n", filtered("0\t0\t0\t0", "2", "5")).replace("Groups:\t\n", "");
    let place = format!("0::{UNIT}/supervisor\n");
    assert_eq!(supervisor_pins(&root), Some(("0".to_owned(), 5)));
    supervisor_task(&root, &place, true, ("0", 5), UNIT).unwrap();
    assert!(
        supervisor_task(&root, &place, false, ("0", 5), UNIT).is_err(),
        "profile"
    );
    assert!(
        supervisor_task(&root, &place, true, ("0 4", 5), UNIT).is_err(),
        "groups"
    );
    assert!(
        supervisor_task(&root, &place, true, ("0", 6), UNIT).is_err(),
        "filter"
    );
    for drift in [
        format!("0::{UNIT}/actor/process\n"),
        "0::/other.service/supervisor\n".to_owned(),
    ] {
        assert!(
            supervisor_task(&root, &drift, true, ("0", 5), UNIT).is_err(),
            "{drift:?}"
        );
    }
}

#[test]
fn a_roster_census_keeps_its_tids_and_refuses_churn() {
    let tids = || Ok(vec![12, 10, 11]);
    let mut seen = Vec::new();
    let kept = bracketed_roster(10, tids, |tid| {
        seen.push(tid);
        Ok(())
    })
    .unwrap();
    assert_eq!(kept, [10, 11, 12], "every TID is kept and checked");
    assert_eq!(seen, [10, 11, 12]);
    // A thread appears, exits or is replaced between the two reads.
    for after in [vec![10, 11, 12, 13], vec![10, 11], vec![10, 11, 14]] {
        let mut reads = 0;
        let churn = bracketed_roster(
            10,
            || {
                reads += 1;
                Ok(if reads == 1 {
                    vec![10, 11, 12]
                } else {
                    after.clone()
                })
            },
            |_| Ok(()),
        );
        let churn = churn.unwrap_err();
        assert!(churn.downcast_ref::<Churn>().is_some(), "{after:?}");
    }
    // A main thread missing from either read is a refusal, never churn.
    for reads in [
        [vec![11, 12], vec![10, 11, 12]],
        [vec![10, 11, 12], vec![11, 12]],
        [vec![10, 11, 12], Vec::new()],
        [Vec::new(), Vec::new()],
    ] {
        let mut next = reads.iter();
        let refused = bracketed_roster(10, || Ok(next.next().unwrap().clone()), |_| Ok(()));
        let refused = refused.unwrap_err();
        assert!(refused.downcast_ref::<Churn>().is_none(), "{reads:?}");
    }
    let huge: Vec<u32> = (1..=u32::try_from(ROSTER_MAX).unwrap() + 1).collect();
    assert!(
        bracketed_roster(10, || Ok(huge.clone()), |_| Ok(())).is_err(),
        "bound"
    );
    assert!(
        bracketed_roster(10, tids, |tid| {
            anyhow::ensure!(tid != 11, "one task refused");
            Ok(())
        })
        .is_err()
    );
}

#[test]
fn a_bounded_lock_never_waits_past_its_cutoff_or_recovers_poison() {
    let lock = Arc::new(Mutex::new(0_u8));
    let (held, release) = std::sync::mpsc::channel::<()>();
    let (taken, ready) = std::sync::mpsc::channel::<()>();
    let holder = {
        let lock = Arc::clone(&lock);
        std::thread::spawn(move || {
            let _stalled = lock.lock().unwrap();
            taken.send(()).unwrap();
            let _ = release.recv();
        })
    };
    ready.recv().unwrap();
    let started = Instant::now();
    assert!(lock_until(&lock, Instant::now() + Duration::from_millis(30)).is_err());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a stalled holder is bounded"
    );
    held.send(()).unwrap();
    holder.join().unwrap();
    assert_eq!(*lock_until(&lock, later()).unwrap(), 0);
    let poisoned = Arc::clone(&lock);
    let _ = std::thread::spawn(move || {
        let _guard = poisoned.lock().unwrap();
        panic!("poison the lock");
    })
    .join();
    assert!(
        lock_until(&lock, later()).is_err(),
        "poison is never recovered"
    );
}

#[test]
fn an_operation_must_carry_its_issuer_view_and_enrollment_none() {
    let (operation, _) = context(Purpose::Operation, later());
    assert!(operation.binding().well_formed());
    let mut unbound = operation.binding();
    unbound.issuer = None;
    let unbound = OperationContext::new(unbound, later(), Arc::new(Latch::default()));
    assert_eq!(
        unbound.check(Instant::now()),
        Err(ScopeFault::Cancelled),
        "a guest operation without its issuer view never authorizes"
    );
    let enrollment =
        OperationContext::enrollment_only(LAUNCH, 7, later(), Arc::new(Latch::default()));
    assert!(enrollment.binding().well_formed() && enrollment.binding().issuer.is_none());
    let mut grant = [0; AUTH_PAYLOAD];
    grant[..16].fill(0x10);
    grant[16..32].fill(0x11);
    assert_eq!(grant_view(&grant), VIEW);
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[test]
fn post_ack_retirement_wins_over_queued_traffic_and_success_preserves_the_frame() {
    use std::{
        io::{Read, Write},
        os::{fd::AsFd, unix::net::UnixStream},
    };
    for lost in 0..=3 {
        let (mut request, mut tx) = UnixStream::pair().unwrap();
        let (control, control_tx) = UnixStream::pair().unwrap();
        let (authority, auth_tx) = UnixStream::pair().unwrap();
        tx.write_all(b"first").unwrap();
        let peers = [tx, control_tx, auth_tx];
        if let Some(socket) = peers.get(lost) {
            socket.shutdown(std::net::Shutdown::Both).unwrap();
        }
        let result = join_issuer_ready(
            request.as_fd(),
            control.as_fd(),
            authority.as_fd(),
            &Latch::default(),
            later(),
        );
        assert_eq!(result.is_ok(), lost == 3);
        if result.is_ok() {
            let mut bytes = [0; 5];
            request.read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes, b"first");
        }
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[test]
fn post_ack_silent_supervisor_expires_and_revocation_wins_even_with_data() {
    use std::{io::Write, os::fd::AsFd, os::unix::net::UnixStream};

    struct RevokeAfterFirstRead(AtomicBool);
    impl Revocation for RevokeAfterFirstRead {
        fn revoked(&self) -> bool {
            self.0.swap(true, Ordering::SeqCst)
        }
    }

    let (request, mut tx) = UnixStream::pair().unwrap();
    let (control, _control_tx) = UnixStream::pair().unwrap();
    let (authority, _auth_tx) = UnixStream::pair().unwrap();
    let refusal = |revocation: &dyn Revocation, until| {
        join_issuer_ready(
            request.as_fd(),
            control.as_fd(),
            authority.as_fd(),
            revocation,
            until,
        )
        .unwrap_err()
        .to_string()
    };
    let until = Instant::now() + Duration::from_millis(10);
    assert_eq!(
        refusal(&Latch::default(), until),
        "issuer-ready join expired"
    );
    assert!(Instant::now() >= until);
    for queued in [false, true] {
        if queued {
            tx.write_all(b"first").unwrap();
        }
        let revoked = RevokeAfterFirstRead(AtomicBool::new(false));
        assert_eq!(refusal(&revoked, later()), "issuer-ready link revoked");
    }
}
