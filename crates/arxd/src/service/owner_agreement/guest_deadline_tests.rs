//! Only the disposable re-exec can arm a worker. All account and peer
//! observations are synthetic. The two watchdogs, clocks and I/O are real.
use super::super::{
    super::tests::{BIND, CALL, Handle, VIEW, Wire, lab, reply},
    *,
};
use super::*;
use crate::service::native::owner_handles::AccountFixture;
use lookup::tests::{Evidence as Qualified, paired::provider};
use std::{
    io::{self, Read, Write},
    os::{fd::AsFd, unix::process::ExitStatusExt},
    process::{Child, Command, ExitStatus, Stdio},
    time::Instant,
};

const MODE: &str = "ARX_GUEST_WATCH_FIXTURE";
const HORIZON: &str = "ARX_GUEST_WATCH_HORIZON";
const SECOND: Ns = 1_000_000_000;

struct Proof {
    remote: Option<OwnedFd>,
    backing: Backing,
    role: Role,
}

impl Evidence<Handle> for Proof {
    type Deadline = Deadline;
    type Pin = FileId;

    fn enforce(&mut self, role: Role, until: Ns) -> Observation<Deadline> {
        assert!(role == self.role);
        Deadline::enforce(self.remote.take().ok_or(Missing)?, role, until)
    }

    fn backing(&mut self, _: Role, _: Ns) -> Observation<Backing> {
        Ok(self.backing)
    }

    fn launches(&mut self, _: Ns) -> Observation<Launches> {
        Ok(Launches {
            epoch: VIEW.epoch,
            candidate: VIEW.candidate_launch,
            service: VIEW.service_launch,
        })
    }

    fn pin(&mut self, original: &Handle, _: Ns) -> Observation<FileId> {
        Ok(original.task.pidfs)
    }

    fn peer(&mut self, pin: &FileId, _: Option<&Handle>, _: Ns) -> Observation<Peer> {
        let (role, launch) = match self.role {
            Role::Service => (Role::Candidate, VIEW.candidate_launch),
            Role::Candidate => (Role::Service, VIEW.service_launch),
        };
        Ok(Peer {
            role,
            launch,
            epoch: VIEW.epoch,
            policy: VIEW.policy,
            pidfs: *pin,
            invocation: [5; 16],
        })
    }
}

struct Transport {
    wire: Wire,
    block_eof: Option<Ns>,
}

impl Kernel for Transport {
    type Socket = u64;
    type Pidfd = Handle;

    fn open(&mut self, role: Role, until: Ns) -> Observation<Connected<u64, Handle>> {
        self.wire.open(role, until)
    }
    fn socket(&mut self, s: &u64, until: Ns) -> Observation<Socket> {
        self.wire.socket(s, until)
    }
    fn live(&mut self, h: &Handle, until: Ns) -> Observation<Task> {
        self.wire.live(h, until)
    }
    fn challenge(&mut self, until: Ns) -> Observation<Digest> {
        self.wire.challenge(until)
    }
    fn send_record(&mut self, s: &u64, bytes: &[u8], until: Ns) -> Observation<usize> {
        self.wire.send_record(s, bytes, until)
    }
    fn shutdown_write(&mut self, s: &u64, until: Ns) -> Observation<()> {
        self.wire.shutdown_write(s, until)
    }
    fn recv(&mut self, s: &u64, out: &mut [u8], until: Ns) -> Observation<Message<Handle>> {
        if out.len() == 1
            && let Some(expected) = self.block_eof
        {
            assert_eq!(until, expected);
            block(until);
        }
        self.wire.recv(s, out, until)
    }
}

fn block(until: Ns) -> ! {
    // Hold the writer in this same process. Even losing the parent or
    // closing every control socket cannot complete this blocking read.
    let (reader, _writer) = rustix::pipe::pipe().unwrap();
    io::stderr().write_all(&until.to_be_bytes()).unwrap();
    let _ = rustix::io::read(reader, &mut [0; 1]);
    panic!("blocking read returned");
}

#[test]
fn disposable_role() {
    let Ok(mode) = std::env::var(MODE) else {
        return;
    };
    let horizon: Ns = std::env::var(HORIZON).unwrap().parse().unwrap();
    let remote = io::stdin().as_fd().try_clone_to_owned().unwrap();
    validate(&remote).unwrap();
    if mode == "stalled" {
        // Deliberately no worker watchdog or clock checks after the ack.
        // Only the external monitor can interrupt the pipe read.
        exchange(&remote, arm(Role::Service), horizon).unwrap();
        let until = Monotonic.now().unwrap() + SECOND;
        exchange(&remote, SHORTEN, until).unwrap();
        block(until);
    }
    if mode == "lost-guard" {
        let watch = Deadline::enforce(remote, Role::Service, horizon).unwrap();
        io::stderr().write_all(&horizon.to_be_bytes()).unwrap();
        net::shutdown(&watch.fd, net::Shutdown::Both).unwrap();
        block(horizon);
    }
    if mode == "blocked" || mode == "loss" {
        let mut watch = Deadline::enforce(remote, Role::Candidate, horizon).unwrap();
        assert!(watch.tighten(horizon + 1).is_err());
        watch.now().unwrap();
        block(horizon);
    }
    let role = if mode == "candidate" {
        Role::Candidate
    } else {
        Role::Service
    };
    let fx = lab(role);
    let mut pins = fx.pins;
    let accounts = AccountFixture::new(VIEW.files.passwd, VIEW.files.group);
    let objects = Handles::open(accounts.clone(), &mut || Ok(()))
        .unwrap()
        .objects();
    pins.view.files.held = leaf_ids(objects);
    pins.view.files.named = pins.view.files.held;
    let backing = Backing {
        epoch: VIEW.epoch,
        policy: VIEW.policy,
        image: [18; 32],
        objects,
    };
    let proof = Proof {
        remote: Some(remote),
        backing,
        role,
    };
    let deadline_ns = match mode.as_str() {
        "candidate" => horizon,
        "service" => horizon - SECOND,
        "eof" => Monotonic.now().unwrap() + SECOND,
        _ => panic!("unknown deadline fixture"),
    };
    let request = Call {
        deadline_ns,
        ..CALL
    };
    let mut wire = fx.kernel;
    wire.incoming = match role {
        Role::Candidate => reply(request, false),
        Role::Service => codec::encode_request(request, Monotonic.now().unwrap()).unwrap(),
    };
    let kernel = Transport {
        wire,
        block_eof: (mode == "eof").then_some(deadline_ns),
    };
    let mut resolver = Resolver::with_origin(
        role,
        pins,
        backing,
        (kernel, fx.manager, proof, Monotonic),
        accounts,
    )
    .unwrap();
    resolver
        .run(horizon, |rt| {
            let mut script = provider(false);
            let qualify = |call: Call<'_>| {
                assert!(call == request);
                Ok(Qualified::qualified())
            };
            match role {
                Role::Service => rt.serve_inner(horizon, qualify, Some(&mut script)),
                Role::Candidate => rt
                    .client_inner(BIND, horizon, qualify, Some(&mut script))
                    .map(drop),
            }
        })
        .unwrap();
    assert!(!resolver.runtime.kernel.wire.sent.is_empty());
    io::stderr().write_all(&deadline_ns.to_be_bytes()).unwrap();
}

struct Worker {
    child: Child,
    // The parent owns cleanup even when SIGKILL prevents fixture destructors.
    _scratch: tempfile::TempDir,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Worker {
    fn start(mode: &str, horizon: Ns) -> (Self, OwnedFd) {
        let (supervisor, role) = net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let (_, module) = module_path!().split_once("::").unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("{module}::disposable_role")])
            .env_clear()
            .env("TMPDIR", scratch.path())
            .env(MODE, mode)
            .env(HORIZON, horizon.to_string())
            .stdin(Stdio::from(role))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        (
            Self {
                child,
                _scratch: scratch,
            },
            supervisor,
        )
    }

    fn marker(&mut self) -> Ns {
        let pipe = self.child.stderr.as_mut().unwrap();
        let timeout = Timespec::try_from(Duration::from_secs(5)).unwrap();
        assert_eq!(
            poll(&mut [PollFd::new(pipe, PollFlags::IN)], Some(&timeout)).unwrap(),
            1
        );
        let mut bytes = [0; 8];
        pipe.read_exact(&mut bytes).unwrap();
        Ns::from_be_bytes(bytes)
    }

    fn wait(&mut self) -> ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(start.elapsed() < Duration::from_secs(3), "worker survived");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn ordinary() -> bool {
    if getuid().is_root() || geteuid().is_root() || getgid().is_root() || getegid().is_root() {
        eprintln!("Guest deadline subprocess tests require an ordinary UID and GID");
        return false;
    }
    true
}

#[test]
fn both_resolvers_require_a_live_monitor_through_return() {
    if !ordinary() {
        return;
    }
    for (mode, role, delta) in [
        ("candidate", Role::Candidate, 0),
        ("service", Role::Service, SECOND),
    ] {
        let horizon = Monotonic.now().unwrap() + 10 * SECOND;
        let (mut worker, fd) = Worker::start(mode, horizon);
        assert_eq!(monitor(fd, role, horizon).unwrap(), horizon - delta);
        assert_eq!(worker.marker(), horizon - delta);
        assert!(worker.wait().success());
    }
}

#[test]
fn blocked_worker_dies_at_original_bound_and_at_request_bound_before_eof() {
    if !ordinary() {
        return;
    }
    for (mode, role, window) in [
        ("blocked", Role::Candidate, SECOND),
        ("eof", Role::Service, 10 * SECOND),
    ] {
        let horizon = Monotonic.now().unwrap() + window;
        let (mut worker, fd) = Worker::start(mode, horizon);
        let watching = thread::spawn(move || monitor(fd, role, horizon));
        let bound = worker.marker();
        if mode == "blocked" {
            assert_eq!(bound, horizon);
        } else {
            assert!(bound + 5 * SECOND < horizon);
        }
        assert!(Monotonic.now().unwrap() < bound);
        assert!(worker.child.try_wait().unwrap().is_none());
        assert!(watching.join().unwrap().is_err());
        assert_eq!(worker.wait().signal(), Some(Signal::KILL.as_raw()));
        let now = Monotonic.now().unwrap();
        assert!((bound..bound + 3 * SECOND).contains(&now));
    }
}

#[test]
fn losing_either_end_while_blocked_never_completes_the_trial() {
    if !ordinary() {
        return;
    }
    for lose_monitor in [true, false] {
        let horizon = Monotonic.now().unwrap() + 10 * SECOND;
        let (mut worker, fd) = Worker::start("loss", horizon);
        let control = fd.try_clone().unwrap();
        let watching = thread::spawn(move || monitor(fd, Role::Candidate, horizon));
        assert_eq!(worker.marker(), horizon);
        if lose_monitor {
            net::shutdown(&control, net::Shutdown::Both).unwrap();
        } else {
            worker.child.kill().unwrap();
        }
        drop(control);
        assert_eq!(worker.wait().signal(), Some(Signal::KILL.as_raw()));
        assert!(watching.join().unwrap().is_err());
        assert!(Monotonic.now().unwrap() < horizon);
    }
}

#[test]
fn supervisor_refuses_extension_after_acknowledging_shorter_bound() {
    if !ordinary() {
        return;
    }
    let horizon = Monotonic.now().unwrap() + 10 * SECOND;
    let (supervisor, worker) = net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let watching = thread::spawn(move || monitor(supervisor, Role::Service, horizon));
    exchange(&worker, arm(Role::Service), horizon).unwrap();
    exchange(&worker, SHORTEN, horizon - SECOND).unwrap();
    assert!(exchange(&worker, SHORTEN, horizon).is_err());
    assert!(watching.join().unwrap().is_err());
}

#[test]
fn external_monitor_stops_a_stalled_child_without_worker_cooperation() {
    if !ordinary() {
        return;
    }
    let horizon = Monotonic.now().unwrap() + 10 * SECOND;
    let (mut worker, fd) = Worker::start("stalled", horizon);
    assert!(monitor_child(&mut worker.child, fd, Role::Service, horizon).is_err());
    let bound = worker.marker();
    assert!(bound + 5 * SECOND < horizon);
    assert_eq!(worker.wait().signal(), Some(Signal::KILL.as_raw()));
    assert!((bound..bound + 3 * SECOND).contains(&Monotonic.now().unwrap()));
}

#[test]
fn loss_of_the_local_guard_channel_stops_the_role_without_a_receipt() {
    if !ordinary() {
        return;
    }
    let horizon = Monotonic.now().unwrap() + 10 * SECOND;
    let (mut worker, fd) = Worker::start("lost-guard", horizon);
    assert!(monitor(fd, Role::Service, horizon).is_err());
    assert_eq!(worker.marker(), horizon);
    assert_eq!(worker.wait().signal(), Some(Signal::KILL.as_raw()));
    assert!(Monotonic.now().unwrap() < horizon);
}

#[test]
fn losing_the_final_receipt_cannot_return_a_candidate_agreement() {
    if !ordinary() {
        return;
    }
    let horizon = Monotonic.now().unwrap() + 10 * SECOND;
    let (mut worker, fd) = Worker::start("candidate", horizon);
    let start = record(arm(Role::Candidate), horizon);
    assert_eq!(receive(&fd, None, horizon).unwrap(), start);
    send(&fd, start, horizon).unwrap();
    assert_eq!(
        receive(&fd, None, horizon).unwrap(),
        record(FINISH, horizon)
    );
    drop(fd);
    assert_eq!(worker.wait().signal(), Some(Signal::KILL.as_raw()));
    let mut marker = [0; 8];
    assert_eq!(
        worker
            .child
            .stderr
            .as_mut()
            .unwrap()
            .read(&mut marker)
            .unwrap(),
        0
    );
    assert!(Monotonic.now().unwrap() < horizon);
}
