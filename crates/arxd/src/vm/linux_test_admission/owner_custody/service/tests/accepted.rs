//! The actor is the parent of this isolated test process. Its socket is inherited
//! as stdin so the kernel supplies a real peer distinct from the service.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    service::application::tests::private_temp,
    store::vm::VmStore,
    vm::{
        linux_installed::{GuestInputs, LiveAuthorization, ServiceLedger},
        linux_storage::native::installed::InstalledStorageCustody,
        linux_test_admission::native::tests::NOW_MS,
    },
};
use rustix::process::{Pid, PidfdFlags, getpid, pidfd_open};
use std::{
    os::{fd::OwnedFd, unix::net::UnixStream},
    process::{Command, Stdio},
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

fn session(base: &Path, socket: UnixStream, pidfd: OwnedFd) -> ActorSession<'static> {
    let own = Own::sample().unwrap();
    let mut f = facts();
    f.owner = me();
    f.child = Sender {
        pid: peer_credentials(socket.as_fd()).unwrap().0,
        uid: me().0,
        gid: me().1,
    };
    f.supervisor_pid = own.pid;
    f.supervisor_start = own.start;
    f.supervisor_image = own.image;
    f.namespaces = own.namespaces;
    f.boot = own.boot;
    f.invocation = own.invocation;
    let mut r = record(me(), own.ids);
    r.actor.pid = f.child.pid;
    r.service = RecordInvocation {
        id: own.invocation,
        pid: own.pid,
        start_ticks: own.start,
        image: (own.image.0, ino(own.image.1)),
    };
    r.namespaces[0] = own.boot;
    for (dest, ns) in r.namespaces[1..].iter_mut().zip(own.namespaces) {
        *dest = ino(ns.1);
    }
    let (root, pin, _) = published(base, &r);
    ActorSession::witness_fixture(socket, pidfd, (root, pin), f, &r)
}

struct NoEffects;
impl LiveAuthorization for NoEffects {
    fn authorize(&self, _: Instant, _: &mut dyn FnMut()) -> bool {
        panic!("P3 must not request a journal effect")
    }
}

fn ledger_requires_matching_p1(s: &ActorSession) {
    let state = private_temp();
    let store = Arc::new(VmStore::open(state.path(), NOW_MS).unwrap());
    let created = || {
        store
            .read_only(|db| {
                Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='linux_test_guest_attempt_v1')",
        [], |row| row.get::<_,bool>(0),
    )?)
            })
            .unwrap()
    };
    assert!(!created());
    for epoch in [None, Some(0), Some(11), Some(10)] {
        let custody = Arc::new(InstalledStorageCustody::ledger_fixture(
            store.clone(),
            epoch,
        ));
        let result = ServiceLedger::attested(
            s,
            store.clone(),
            &custody,
            Arc::new(NoEffects),
            Arc::new(NoEffects),
            GuestInputs::for_peer(s, state.path()),
        );
        let coherent = epoch == Some(10);
        assert_eq!(
            custody.grant_requests.load(Ordering::SeqCst),
            usize::from(coherent)
        );
        assert_eq!(created(), coherent);
        if coherent {
            result.unwrap();
        } else {
            assert_eq!(
                result.err().unwrap().to_string(),
                "missing or mismatched P1 writer epoch"
            );
        }
    }
}

fn check_samples(s: &mut ActorSession<'static>) {
    let mut probe = ServiceScopeProbe::new(s).unwrap();
    let expected = probe.enrollment().unwrap();
    assert_eq!(probe.observe_invocations().unwrap(), expected);
    probe.second = |mut live| {
        live.peer.1 ^= 1;
        live
    };
    assert_eq!(probe.observe_invocations(), Err(Refusal::Binding));
    probe.second = |mut live| {
        live.pidfd.1 ^= 1;
        live
    };
    assert_eq!(probe.observe_invocations(), Err(Refusal::Binding));
    for field in ["installation", "principal", "grant"] {
        s.cross_witness(field);
        let crossed = ServiceScopeProbe::new(s).unwrap();
        if field == "grant" {
            assert_eq!(crossed.enrollment(), Err(Refusal::Binding));
        } else {
            assert_eq!(crossed.observe_invocations(), Err(Refusal::Binding));
        }
        s.cross_witness(field);
    }
    let other = pidfd_open(getpid(), PidfdFlags::empty()).unwrap();
    let original = s.swap_witness_pidfd(other);
    assert_eq!(Live::sample(s), Err(Refusal::Binding), "wrong live task");
    let mut child = Command::new("/usr/bin/sleep").arg("10").spawn().unwrap();
    let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    let dead = pidfd_open(pid, PidfdFlags::empty()).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(!net::pidfd_live(&dead));
    s.swap_witness_pidfd(dead);
    assert_eq!(
        ServiceScopeProbe::new(s).unwrap().observe_invocations(),
        Err(Refusal::Binding)
    );
    s.swap_witness_pidfd(original);
    assert_eq!(
        ServiceScopeProbe::new(s)
            .unwrap()
            .observe_invocations()
            .unwrap(),
        expected
    );
}

#[test]
fn accepted_peer_and_ledger() {
    const CHILD: &str = "ARX_B2_ACCEPTED_TEST";
    if getuid().is_root() {
        return;
    }
    if std::env::var_os(CHILD).is_none() {
        let (actor, service) = UnixStream::pair().unwrap();
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "vm::linux_test_admission::owner_custody::service::tests::accepted::accepted_peer_and_ledger", "--nocapture"])
            .env(CHILD, "1")
            .env("INVOCATION_ID", "49494949494949494949494949494949")
            .stdin(Stdio::from(OwnedFd::from(service)))
            .output().unwrap();
        drop(actor);
        assert!(
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "{result:?}"
        );
        return;
    }
    let socket = UnixStream::from(rustix::io::dup(std::io::stdin()).unwrap());
    let pidfd = pidfd_open(rustix::process::getppid().unwrap(), PidfdFlags::empty()).unwrap();
    let supported = net::pidfd_identity(&pidfd).is_ok() && net::peer_pidfd(&socket).is_ok();
    let tmp = private_temp();
    let mut s = session(tmp.path(), socket, pidfd);
    if !supported {
        assert_eq!(Live::sample(&s), Err(Refusal::Binding));
        return;
    }
    check_samples(&mut s);
    ledger_requires_matching_p1(&s);
    ServiceLedger::exercise_installed(&s);
    rustix::net::shutdown(s.peer_fd().unwrap(), rustix::net::Shutdown::Both).unwrap();
    assert_eq!(Live::sample(&s), Err(Refusal::Binding));
}
