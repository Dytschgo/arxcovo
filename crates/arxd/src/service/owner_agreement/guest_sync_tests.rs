//! Private socket pairs only. No manager, named endpoint, NSS or guest launch.
use super::super::super::tests::CALL;
use super::*;
use rustix::io::Errno;

fn until() -> Ns {
    Monotonic.now().unwrap() + 10_000_000_000
}

fn pair() -> (OwnedFd, OwnedFd) {
    net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, FLAGS, None).unwrap()
}

fn last() -> Scope {
    Scope {
        role: Role::Service,
        call: Call {
            operation: Operation::Preflight,
            deadline_ns: until(),
            ..CALL
        },
        policy: [8; 32],
        image: [9; 32],
    }
}

#[test]
fn observer_monitor_refusal_survives_later_witness_failure() {
    let (listener, _peer) = pair();
    let (result, stage) = diagnostic::track(|| {
        Stage::ObserverListen.enter();
        // Expired horizon on a private pair. No real listener or guest.
        let worker = spawn(listener, Role::Candidate, 1, 0)?;
        assert!(collect(worker, until()).is_err());
        Stage::ObserverWitness.enter();
        Err::<(), _>(Missing)
    });
    assert!(result.is_err());
    assert_eq!(stage, Some(Stage::Monitor));
}

#[test]
fn handoff_moves_one_endpoint_and_preserves_loss_detection() {
    let (subject, observer) = pair();
    let (worker, monitor) = pair();
    let bound = until();
    transfer(&subject, monitor, bound).unwrap();
    let (remote, horizon) = take_pair(&observer, bound).unwrap();
    assert_eq!(horizon, bound);
    net::send(&worker, b"arm", SendFlags::NOSIGNAL).unwrap();
    expect(&remote, b"arm").unwrap();
    drop(remote);
    assert_eq!(rustix::io::read(&worker, &mut [0]).unwrap(), 0);
}

#[test]
fn handoff_refuses_missing_or_duplicate_rights_and_bad_horizons() {
    for (count, bound) in [(0, until()), (2, until()), (1, 0), (1, Ns::MAX)] {
        let (subject, observer) = pair();
        let (worker, monitor) = pair();
        {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
            let mut controls = SendAncillaryBuffer::new(&mut space);
            let rights = [monitor.as_fd(), monitor.as_fd()];
            if count != 0 {
                assert!(controls.push(SendAncillaryMessage::ScmRights(&rights[..count])));
            }
            net::sendmsg(
                &subject,
                &[IoSlice::new(&bound.to_be_bytes())],
                &mut controls,
                SendFlags::NOSIGNAL,
            )
            .unwrap();
        }
        drop(monitor);
        assert!(take_pair(&observer, until()).is_err());
        assert_eq!(rustix::io::read(&worker, &mut [0]).unwrap(), 0);
    }
}

#[test]
fn every_discharge_must_match_in_order_and_end_at_the_observed_bound() {
    let scope = last();
    let end = scope.call.deadline_ns;
    let both = [1, 2, end];
    assert!(matched(3, &both, &both, scope).is_ok());
    assert!(matched(2, &both[1..], &both[1..], scope).is_ok());
    assert!(matched(3, &both[1..], &both[1..], scope).is_err());
    assert!(matched(3, &both, &[2, 1, end], scope).is_err());
    assert!(matched(3, &both, &both[..2], scope).is_err());
    assert!(matched(2, &[1, 2], &[1, 2], scope).is_err());
    assert!(
        matched(
            3,
            &both,
            &both,
            Scope {
                role: Role::Candidate,
                ..scope
            }
        )
        .is_err()
    );
    let (tx, rx) = mpsc::sync_channel(1);
    drop(tx);
    assert!(collect(rx, end).is_err());
}

#[test]
fn exact_finish_rejects_replay_wrong_role_expiry_and_oversize() {
    let scope = last();
    let expected = frame(scope, Phase::Done).unwrap();
    let (writer, reader) = pair();
    let send = |bytes: &[u8]| {
        net::send(&writer, bytes, SendFlags::NOSIGNAL).unwrap();
        expect(&reader, &expected)
    };
    assert!(send(&expected).is_ok());
    let mut oversized = expected.clone();
    oversized.push(0);
    assert!(send(&oversized).is_err());
    assert!(send(&frame(scope, Phase::Ack).unwrap()).is_err());
    let mut other = scope;
    other.role = Role::Candidate;
    assert!(send(&frame(other, Phase::Done).unwrap()).is_err());
    other = scope;
    other.call.challenge[0] ^= 1;
    assert!(send(&frame(other, Phase::Done).unwrap()).is_err());
    other = scope;
    other.call.deadline_ns -= 1;
    assert!(send(&frame(other, Phase::Done).unwrap()).is_err());
    other.call.deadline_ns = 0;
    assert!(frame(other, Phase::Done).is_err());
    other = scope;
    other.call.operation = Operation::Bind;
    assert!(frame(other, Phase::Done).is_err());
}

// Only exercise live-pidfd I/O on kernels with the same prerequisites as
// native_transport. These same-process socket pairs do not attest unit identity.
fn supported() -> bool {
    let (fd, _peer) = pair();
    let original = match uapi::peer_pidfd(&fd) {
        Ok(pidfd) => pidfd,
        Err(Errno::NOPROTOOPT | Errno::OPNOTSUPP | Errno::NOSYS) => return false,
        Err(e) => panic!("unexpected pidfd error {e}"),
    };
    uapi::is_pidfs(rustix::fs::fstatfs(&original).unwrap().f_type)
        && !matches!(
            uapi::task_info(original.as_fd()),
            Err(Errno::NOTTY | Errno::INVAL | Errno::NOSYS)
        )
}

fn endpoints(scope: Scope) -> (Final, Final) {
    let endpoint = |fd: OwnedFd| {
        let original = Pidfd::from_peer(&fd, scope.call.deadline_ns).unwrap();
        let task = original.live(scope.call.deadline_ns).unwrap();
        let identity = Identity {
            task,
            invocation: [5; 16],
        };
        Final {
            link: Link {
                fd,
                original,
                identity,
            },
            scope,
        }
    };
    let (a, b) = pair();
    (endpoint(a), endpoint(b))
}

#[test]
fn candidate_release_requires_an_exact_ack_from_the_live_service() {
    if !supported() {
        eprintln!("Final handshake requires live pidfs identity");
        return;
    }
    for ack in [Some(Phase::Ack), Some(Phase::Done), None] {
        let scope = last();
        let (service, lookup) = endpoints(scope);
        let (candidate, client) = endpoints(Scope {
            role: Role::Candidate,
            ..scope
        });
        let observer = thread::spawn(move || {
            let result = release(&candidate, &service);
            (result, candidate, service)
        });
        client.receive(Phase::Prepare).unwrap();
        client.send(Phase::Ack).unwrap();
        lookup.receive(Phase::Prepare).unwrap();
        let held = ack.map(|phase| {
            lookup.send(phase).unwrap();
            lookup
        });
        let (released, retained, _service) = observer.join().unwrap();
        assert_eq!(released.is_ok(), matches!(ack, Some(Phase::Ack)));
        if released.is_ok() {
            client.receive(Phase::Release).unwrap();
        } else {
            assert!(client.link.quiet(scope.call.deadline_ns).is_ok());
        }
        drop((retained, held));
    }
}

#[test]
fn transferred_pair_delivers_the_external_monitors_tightened_receipt() {
    if getuid().is_root() || rustix::process::getgid().is_root() {
        eprintln!("Deadline monitor requires ordinary credentials");
        return;
    }
    let (subject, observer) = pair();
    let (worker, monitor) = pair();
    let limit = until();
    let short = limit - 1_000_000_000;
    transfer(&subject, monitor, limit).unwrap();
    let (remote, horizon) = take_pair(&observer, limit).unwrap();
    let watching = thread::spawn(move || deadline::monitor(remote, Role::Service, horizon));
    // Speak the arm, shorten and finish records directly. Never arm a
    // Deadline loss detector in the libtest process itself.
    for (tag, bound) in [(2, limit), (3, short), (4, short)] {
        let mut record = [tag; 9];
        record[1..].copy_from_slice(&bound.to_be_bytes());
        net::send(&worker, &record, SendFlags::NOSIGNAL).unwrap();
        ready(&worker, PollFlags::IN, None, true, short).unwrap();
        expect(&worker, &record).unwrap();
    }
    assert_eq!(watching.join().unwrap().unwrap(), short);
}
